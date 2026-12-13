#!/usr/bin/env python3
"""Build explicit portable source snapshots. Never operates a service or Git."""
import argparse
import ast
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

DOCS = frozenset({'AGENT_HISTORY.md', 'README.md', 'LICENSE', 'RELEASE_NOTES.md', 'REPOSITORY_ACCESS.md',
                 'CODEX_HISTORY.md', 'HISTORY_CONTINUATION.md', 'CANDIDATE_DELIVERY.md',
                 'ORIGINAL_FILE_SAVE.md', 'ORIGINAL_FILE_EXPORT.md', 'PROGRESSIVE_FILE_EXPORT.md',
                 'requirements.txt', 'requirements.lock'})
EXAMPLES = frozenset({'agent-history-access.example.json', 'projects.example.json', 'history-access.example.json',
                     'original-files.example.json', 'original-exports.example.json',
                     'chunked-exports.example.json', 'deployment/access.example.json'})
PORTABLE_TOOLS = frozenset({'tools/native_receiver_loader.py'})
REQUIRED = frozenset({'peters_mcp/__init__.py', 'peters_mcp/__main__.py',
                     'peters_mcp/cloudflare.py', 'peters_mcp/catalog.py', 'peters_mcp/private_roots.py',
                     'peters_mcp/file_config.py', 'peters_mcp/file_jobs.py', 'peters_mcp/file_tools.py',
                     'ORIGINAL_FILE_SAVE.md', 'README.md', 'RELEASE_NOTES.md', 'LICENSE',
                     'requirements.lock', 'requirements.txt'})
MARKER = 'peters_mcp/_file_release_mode.py'
LAUNCHER = 'run_release.py'
VERSION_MODULE = 'peters_mcp/_version.py'
REDACTION_MODULE = 'peters_mcp/history_redaction.py'
SERVER_MODULE = 'peters_mcp/server.py'
REQUIREMENTS_LOCK = 'requirements.lock'
MANIFEST_SCHEMA_VERSION = 2
HEX64 = re.compile(r'[0-9a-f]{64}')
EXPORT_PROTOCOL_FILES = (
    'peters_mcp/chunked_export_config.py',
    'peters_mcp/file_export.py',
    'peters_mcp/file_export_tools.py',
    'peters_mcp/native_chunk_receiver.py',
    'peters_mcp/transport_asset.py',
    'tools/native_receiver_loader.py',
)

DOMAIN_SPECS = (
    ('core_auth', ('cloudflare_auth',), (), ('_version',)),
    ('project_files_read', ('catalog', 'workspaces', 'fs_identity', 'project_guard'), (), ('_version',)),
    ('candidate_markdown', ('candidates',), (), ('_version',)),
    ('native_file_save', ('file_config', 'file_tools', 'file_jobs', 'file_receiver',
                          'file_source', 'file_targets', 'file_discovery', 'private_roots'), (), ('_version',)),
    ('original_file_export', ('file_export', 'file_export_tools', 'transport_asset'), (), ('_version',)),
    ('chunked_file_export', ('chunked_export_config', 'native_chunk_receiver',
                             'file_export', 'file_export_tools'), ('tools/native_receiver_loader.py',), ('_version',)),
    ('agent_history', ('agent_history_service', 'agent_history', 'agent_history_aggregate'), (), ('_version',)),
    ('unauthorized_project_isolation', ('catalog', 'workspaces', 'agent_history_policy', 'project_guard'), (), ('_version',)),
    ('private_exclude_isolation', ('catalog', 'workspaces', 'private_roots', 'project_guard'), (), ('_version',)),
    ('revocation_and_denied_threads', (
        'agent_history_policy', 'project_guard', 'catalog',
        'agent_history_service', 'agent_history', 'agent_history_aggregate',
        'history', 'history_process',
    ), (), ('_version', 'history_redaction')),
    ('non_public_content_redaction', (
        'history_redaction', 'history_projection', 'history_scan',
        'agent_history_antigravity', 'agent_history_antigravity_native',
        'agent_history_codeg', 'agent_history_deepseek', 'agent_history',
    ), (), ('_version',)),
)
DOMAIN_KEYS = frozenset(name for name, _, _, _ in DOMAIN_SPECS)
DOMAIN_EXCLUDED_PATHS = {
    name: frozenset(f'peters_mcp/{mod}.py' for mod in excluded)
    for name, _, _, excluded in DOMAIN_SPECS
}

SCAN_RULES = (
    ('personal_home', re.compile(r'/(?:Users|home)/[^\s/"\'<>]+')),
    ('local_drive', re.compile(r'[A-Za-z]:[\\/]Users[\\/][^\s\\/"\']+')),
    ('conversation_identifier', re.compile(r'\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b', re.I)),
    ('temporary_endpoint', re.compile(r'https?://[^\s"\']*\.(?:trycloudflare\.com|ngrok(?:-free)?\.app)\b', re.I)),
    ('private_key', re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----')),
    ('provider_token', re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b')),
    ('jwt_value', re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b')),
    ('signed_download', re.compile(r'https?://[^\s"\']*[?&](?:sig|signature|token|X-Amz-Signature)=[^\s"\'&]{8,}', re.I)),
)
ASSIGNMENT = re.compile(r'''(?i)\b(?:api_key|api_token|client_secret|access_token|refresh_token|password|secret|token|private_key)["']?\s*[:=]\s*["']([^"'\r\n]{8,})["']''')
PLACEHOLDERS = frozenset({'replace-me', 'your-secret', 'example-only', '<redacted>', '<your-secret>'})
MAX_SOURCE_BYTES = 16 * 1024 * 1024  # Packaging control limit, never a saved-file size limit.

_SCHEMA_PROBE_SCRIPT = '''
import asyncio
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

stage_dir = sys.argv[1]
sys.path.insert(0, stage_dir)

from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.catalog import Catalog
from peters_mcp.file_export_tools import PROTOCOL as EXPORT_PROTOCOL
from peters_mcp.fs_identity import persistent_identity
from peters_mcp.server import create_server


def _digest_tier(instructions, export_protocol_version, tools):
    normalized = []
    for tool in tools:
        row = tool.model_dump(by_alias=True, exclude_none=True)
        annotations = row.get("annotations")
        if hasattr(annotations, "model_dump"):
            annotations = annotations.model_dump(by_alias=True, exclude_none=True)
        normalized.append({
            "name": row.get("name"),
            "description": row.get("description"),
            "inputSchema": row.get("inputSchema"),
            "annotations": annotations,
        })
    normalized.sort(key=lambda item: item["name"] or "")
    payload = {
        "instructions": instructions,
        "export_protocol_version": export_protocol_version,
        "tools": normalized,
    }
    raw = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


with tempfile.TemporaryDirectory(prefix="peters-schema-sandbox-") as tmp:
    root = Path(tmp).resolve()
    proj = root / "project"
    proj.mkdir()
    ctrl = root / "control"
    ctrl.mkdir(mode=0o700)
    doc = {
        "version": 2,
        "projects": [{
            "id": "synthetic",
            "name": "Synthetic",
            "root": str(proj),
            "directory_identity": persistent_identity(proj),
        }],
        "sources": {},
        "legacy_history": None,
    }
    store = initialize_store(ctrl / "generations")
    pv, dg = preview_activation(doc)
    activate_preview(store, pv, dg, initial=True)
    desc = ctrl / "policy.json"
    write_descriptor(desc, store)
    policy = AgentPolicy(desc, mode="v2", read_only=True)
    try:
        catalog = Catalog.from_policy(policy)
        catalog.set_agent_history_policy(policy)
        files_stub = SimpleNamespace(close=lambda: None, inspection_only=False)
        exports_stub = SimpleNamespace(
            protocol=None,
            close=lambda: {"state": "stopped"},
            start_lifespan=None,
            close_lifespan=None,
        )
        out = {}
        tiers = (
            ("core", 16, dict(agent_policy=policy, files=files_stub, file_inspection_only=True, exports=None), None),
            ("save", 20, dict(agent_policy=policy, files=files_stub, file_inspection_only=False, exports=None), None),
            ("full", 29, dict(agent_policy=policy, files=files_stub, file_inspection_only=False, exports=exports_stub), EXPORT_PROTOCOL),
        )
        for label, expected_count, kwargs, proto in tiers:
            srv = create_server(catalog, **kwargs)
            tools = asyncio.run(srv.list_tools())
            if len(tools) != expected_count:
                raise RuntimeError(f"tier_count_mismatch:{label}:{len(tools)}!={expected_count}")
            out[label] = _digest_tier(srv.instructions, proto, tools)
        print(json.dumps(out, sort_keys=True))
    finally:
        policy.store.locations.close()
'''


class BuildError(ValueError):
    pass


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode() + b'\n'


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _unique_json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate_json_key')
        result[key] = value
    return result


def canonical_tool_schema_digest(instructions, export_protocol_version, tools):
    """Canonical SHA-256 of MCP tool schemas and server instructions (excluding serverInfo.version)."""
    normalized = []
    for tool in tools:
        if hasattr(tool, 'model_dump'):
            row = tool.model_dump(by_alias=True, exclude_none=True)
        else:
            row = dict(tool)
        annotations = row.get('annotations')
        if hasattr(annotations, 'model_dump'):
            annotations = annotations.model_dump(by_alias=True, exclude_none=True)
        normalized.append({
            'name': row.get('name'),
            'description': row.get('description'),
            'inputSchema': row.get('inputSchema'),
            'annotations': annotations,
        })
    normalized.sort(key=lambda item: item['name'] or '')
    payload = {
        'instructions': instructions,
        'export_protocol_version': export_protocol_version,
        'tools': normalized,
    }
    raw = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return _sha(raw)


def _allowed(name):
    path = PurePosixPath(name)
    if (not isinstance(name, str) or '\\' in name or path.is_absolute() or
            any(part in ('', '.', '..') for part in name.split('/')) or str(path) != name):
        raise BuildError('invalid_selection_path')
    module = len(path.parts) == 2 and path.parts[0] == 'peters_mcp' and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*\.py', path.name)
    if name == MARKER or not (module or name in DOCS or name in EXAMPLES or name in PORTABLE_TOOLS):
        raise BuildError('path_not_in_release_allowlist')
    return name


def scan_public(data, denied_text=()):
    try:
        text = data.decode('utf-8')
    except UnicodeError:
        raise BuildError('non_text_source') from None
    for label, pattern in SCAN_RULES:
        if pattern.search(text):
            raise BuildError('privacy_scan_failed:' + label)
    if any(match.group(1).casefold() not in PLACEHOLDERS for match in ASSIGNMENT.finditer(text)):
        raise BuildError('privacy_scan_failed:credential_literal')
    if any(value and value.casefold() in text.casefold() for value in denied_text):
        raise BuildError('privacy_scan_failed:operator_denied_text')


def _read(root, name):
    path = root / name
    if path.resolve() != path:
        raise BuildError('linked_source_rejected')
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > MAX_SOURCE_BYTES:
                raise BuildError('unsupported_source_file')
            raw = bytearray()
            while len(raw) <= MAX_SOURCE_BYTES:
                chunk = os.read(fd, min(65536, MAX_SOURCE_BYTES + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
            after = os.fstat(fd)
            fields = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
            if fields(before) != fields(after) or len(raw) != before.st_size:
                raise BuildError('source_changed_during_build')
            return bytes(raw), fields(after)
        finally:
            os.close(fd)
    except OSError:
        raise BuildError('source_unavailable') from None


def _check_runtime(files):
    if not REQUIRED <= files.keys():
        raise BuildError('required_runtime_or_document_missing')
    if ('peters_mcp/native_chunk_receiver.py' in files and
            not PORTABLE_TOOLS <= files.keys()):
        raise BuildError('native_loader_missing_from_selection')
    trees = {}
    for name, raw in files.items():
        if (name.startswith('peters_mcp/') and name.endswith('.py')) or name in PORTABLE_TOOLS:
            try:
                trees[name] = ast.parse(raw)
            except (SyntaxError, ValueError):
                raise BuildError('source_python_invalid') from None
    for name, tree in trees.items():
        for node in ast.walk(tree):
            if name in PORTABLE_TOOLS:
                if isinstance(node, ast.ImportFrom):
                    if node.level or not node.module or node.module.split('.')[0] not in sys.stdlib_module_names:
                        raise BuildError('native_loader_must_be_standalone_stdlib')
                elif isinstance(node, ast.Import):
                    if any(alias.name.split('.')[0] not in sys.stdlib_module_names for alias in node.names):
                        raise BuildError('native_loader_must_be_standalone_stdlib')
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module:
                required = 'peters_mcp/' + node.module.replace('.', '/') + '.py'
                if required != MARKER and required not in files:
                    raise BuildError('local_import_missing_from_selection')
    for name in ('peters_mcp/__main__.py', 'peters_mcp/cloudflare.py'):
        if not any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'load_file_service'
                   for node in ast.walk(trees[name])):
            raise BuildError('entrypoint_missing_private_loader')
    loader = trees['peters_mcp/file_config.py']
    names = {alias.asname or alias.name for node in ast.walk(loader)
             if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module == '_file_release_mode'
             for alias in node.names if alias.name == 'INSPECTION_ONLY'}
    required_imports = {alias.name for node in ast.walk(loader)
                        if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module == '_file_release_mode'
                        for alias in node.names}
    config_names = {alias.asname or alias.name for node in ast.walk(loader)
                    if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module == '_file_release_mode'
                    for alias in node.names if alias.name == 'REQUIRE_PRIVATE_CONFIG'}
    if ('REQUIRE_PRIVATE_CONFIG' not in required_imports or
            not any(isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in config_names
                    for node in ast.walk(loader))):
        raise BuildError('loader_missing_required_config_guard')
    if not names or not any(isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in names
                            for node in ast.walk(loader)):
        raise BuildError('loader_missing_release_mode_consumer')
    if not any(isinstance(node, ast.ClassDef) and node.name == 'FileSaveInspector'
               for tree in trees.values() for node in ast.walk(tree)):
        raise BuildError('compatible_inspector_missing')
    return trees


def _extract_release_version(files):
    raw = files.get(VERSION_MODULE)
    if raw is None:
        return None
    try:
        tree = ast.parse(raw)
    except (SyntaxError, ValueError):
        raise BuildError('version_module_invalid') from None
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == 'VERSION':
                    if (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
                            and re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z._-]{0,63}', node.value.value)):
                        return node.value.value
                    raise BuildError('version_constant_invalid')
    raise BuildError('version_constant_missing')


def compute_domain_closures(files, inventory):
    """Compute AST transitive-closure module lists and canonical SHA-256 digests per domain."""
    row_by_path = {row['path']: row for row in inventory}
    pkg_modules = {}
    for name, raw in files.items():
        if name.startswith('peters_mcp/') and name.endswith('.py'):
            mod = PurePosixPath(name).stem
            try:
                pkg_modules[mod] = ast.parse(raw)
            except (SyntaxError, ValueError):
                raise BuildError('source_python_invalid') from None

    graph = {}
    for mod, tree in pkg_modules.items():
        deps = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level == 1:
                    if node.module:
                        deps.add(node.module.split('.')[0])
                    else:
                        for alias in node.names:
                            if alias.name in pkg_modules:
                                deps.add(alias.name)
                elif node.level == 0 and node.module:
                    if node.module == 'peters_mcp':
                        for alias in node.names:
                            if alias.name in pkg_modules:
                                deps.add(alias.name)
                    elif node.module.startswith('peters_mcp.'):
                        deps.add(node.module.split('.')[1])
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith('peters_mcp.'):
                        deps.add(alias.name.split('.')[1])
        graph[mod] = deps

    domain_modules = {}
    domain_digests = {}
    for domain, seeds, extras, excluded in DOMAIN_SPECS:
        excluded_set = frozenset(excluded)
        seed_paths = [f'peters_mcp/{m}.py' for m in seeds] + list(extras)
        if not all(path in row_by_path for path in seed_paths):
            continue
        visited = set()
        stack = list(seeds)
        while stack:
            current = stack.pop()
            if current in visited or current in excluded_set:
                continue
            if current not in pkg_modules:
                continue
            visited.add(current)
            for nxt in graph.get(current, ()):
                if nxt not in visited and nxt not in excluded_set:
                    stack.append(nxt)
        paths = sorted({f'peters_mcp/{m}.py' for m in visited} | set(extras))
        domain_modules[domain] = paths
        domain_digests[domain] = _sha(_json([row_by_path[p] for p in paths]))

    if SERVER_MODULE in files and set(domain_digests) != DOMAIN_KEYS:
        raise BuildError('incomplete_domain_closures')

    history_core_digest = None
    if 'agent_history' in domain_modules:
        core_paths = [p for p in domain_modules['agent_history']
                      if p not in (REDACTION_MODULE, VERSION_MODULE)]
        history_core_digest = _sha(_json([row_by_path[p] for p in core_paths]))

    export_protocol_digest = None
    if all(path in row_by_path for path in EXPORT_PROTOCOL_FILES):
        export_protocol_digest = _sha(_json([row_by_path[p] for p in EXPORT_PROTOCOL_FILES]))

    return domain_modules, domain_digests, history_core_digest, export_protocol_digest


def compute_tool_schema_digests(selected_files):
    """Compute canonical 14/18/27 tool schema digests in an isolated temp sandbox."""
    required_for_schema = {
        SERVER_MODULE,
        'peters_mcp/agent_history_generation.py',
        'peters_mcp/agent_history_admin.py',
        'peters_mcp/agent_history_policy.py',
        'peters_mcp/file_export_tools.py',
    }
    if not required_for_schema <= selected_files.keys():
        return {}

    with tempfile.TemporaryDirectory(prefix='peters-schema-stage-') as tmp:
        stage = Path(tmp).resolve()
        for name, raw in selected_files.items():
            if (name.startswith('peters_mcp/') and name.endswith('.py')) or name in PORTABLE_TOOLS:
                target = stage / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
        marker = stage / MARKER
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_bytes(b'INSPECTION_ONLY = False\nREQUIRE_PRIVATE_CONFIG = True\n')

        env = dict(os.environ)
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        env.pop('PETERS_MCP_SERVER_NAME', None)
        proc = subprocess.run(
            [sys.executable, '-B', '-c', _SCHEMA_PROBE_SCRIPT, str(stage)],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        if proc.returncode != 0:
            raise BuildError('tool_schema_probe_failed')
        try:
            parsed = json.loads(proc.stdout)
        except ValueError:
            raise BuildError('tool_schema_probe_invalid') from None
        if (not isinstance(parsed, dict) or set(parsed) != {'core', 'save', 'full'}
                or any(not isinstance(v, str) or not HEX64.fullmatch(v) for v in parsed.values())):
            raise BuildError('tool_schema_probe_invalid')
        return {k: parsed[k] for k in ('core', 'save', 'full')}


def _launcher():
    return b'''"""Run an explicitly configured protected release; never edit this generated launcher."""
import runpy
import sys
from pathlib import Path
from peters_mcp._file_release_mode import INSPECTION_ONLY

if __name__ == '__main__':
    args = sys.argv[1:]
    if not any(value == '--file-config' or value.startswith('--file-config=') for value in args):
        raise SystemExit('An explicit --file-config is required to retain private-root protection.')
    if INSPECTION_ONLY and '--file-inspection-only' not in args:
        args.append('--file-inspection-only')
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.argv = ['peters_mcp.cloudflare', *args]
    runpy.run_module('peters_mcp.cloudflare', run_name='__main__')
'''


def _inventory(files):
    return [{'path': name, 'bytes': len(raw), 'sha256': _sha(raw)} for name, raw in sorted(files.items())]


def _code_fingerprint(inventory):
    return _sha(_json([row for row in inventory if row['path'].endswith('.py')]))


def build(source, destination, includes, *, snapshot_id, denied_text=()):
    source = Path(source).absolute()
    destination = Path(destination).absolute()
    if source.resolve() != source or not source.is_dir():
        raise BuildError('source_must_be_explicit_canonical_directory')
    if destination.parent.resolve() != destination.parent or not destination.parent.is_dir():
        raise BuildError('output_parent_must_be_existing_canonical_directory')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', snapshot_id):
        raise BuildError('invalid_snapshot_id')
    scan_public(snapshot_id.encode(), denied_text)
    names = [_allowed(name) for name in includes]
    if not names or len(set(names)) != len(names):
        raise BuildError('selection_empty_or_duplicated')
    selected, stamps = {}, {}
    for name in sorted(names):
        selected[name], stamps[name] = _read(source, name)
        scan_public(selected[name], denied_text)
    _check_runtime(selected)
    # No source is re-read during output. Refuse a changing input snapshot first.
    for name, raw in selected.items():
        current, stamp = _read(source, name)
        if current != raw or stamp != stamps[name]:
            raise BuildError('source_changed_during_build')
    source_fingerprint = _sha(_json(_inventory(selected)))
    release_version = _extract_release_version(selected)
    tool_schema_digests = compute_tool_schema_digests(selected)
    requirements_sha256 = _sha(selected[REQUIREMENTS_LOCK])
    server_wiring_digest = _sha(selected[SERVER_MODULE]) if SERVER_MODULE in selected else None

    bundles = {}
    for mode in ('candidate', 'rollback'):
        payload = {**selected, MARKER: ('# Generated immutable release mode.\nINSPECTION_ONLY = ' +
                                      ('True' if mode == 'rollback' else 'False') + '\nREQUIRE_PRIVATE_CONFIG = True\n').encode(),
                   LAUNCHER: _launcher()}
        inventory = _inventory(payload)
        domain_modules, domain_digests, history_core_digest, export_protocol_digest = compute_domain_closures(payload, inventory)
        manifest = {
            'format_version': 1,
            'manifest_schema_version': MANIFEST_SCHEMA_VERSION,
            'release_version': release_version,
            'snapshot_id': snapshot_id,
            'bundle_mode': mode,
            'source_content_fingerprint': source_fingerprint,
            'content_fingerprint': _sha(_json(inventory)),
            'code_fingerprint': _code_fingerprint(inventory),
            'requirements_sha256': requirements_sha256,
            'server_wiring_digest': server_wiring_digest,
            'history_core_digest': history_core_digest,
            'export_protocol_digest': export_protocol_digest,
            'tool_schema_digests': tool_schema_digests,
            'domain_code_digests': domain_digests,
            'domain_code_modules': domain_modules,
            'files': inventory,
            'startup_module': 'peters_mcp.cloudflare',
            'explicit_file_config_required': True,
            'require_private_config': True,
            'rollback_mode': 'inspection-only' if mode == 'rollback' else None,
            'background_writer_enabled': False if mode == 'rollback' else 'operator-configured',
            'deployment_status': 'prepared-not-deployed',
        }
        bundles[mode] = (payload, manifest)
    # Destination is exclusively created; never replace a release or arbitrary path.
    try:
        destination.mkdir(mode=0o700)
    except OSError:
        raise BuildError('destination_must_not_exist') from None
    results = {}
    for mode, (payload, manifest) in bundles.items():
        root = destination / mode
        root.mkdir(mode=0o700)
        for name, raw in payload.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as stream:
                stream.write(raw)
        with (root / 'manifest.json').open('xb') as stream:
            stream.write(_json(manifest))
        results[mode] = verify(root, allow_work=False, verify_ast=True, verify_tool_schemas=False)
    return results


def verify(root, *, allow_work=True, verify_ast=True, verify_tool_schemas=True):
    root = Path(root).absolute()
    if root.resolve() != root:
        raise BuildError('linked_release_rejected')
    raw, _ = _read(root, 'manifest.json')
    try:
        manifest = json.loads(raw, object_pairs_hook=_unique_json_pairs)
        if not isinstance(manifest, dict):
            raise ValueError()
        rows = manifest['files']
        mode = manifest['bundle_mode']
        if (manifest.get('format_version') != 1 or manifest.get('startup_module') != 'peters_mcp.cloudflare'
                or manifest.get('explicit_file_config_required') is not True
                or manifest.get('deployment_status') != 'prepared-not-deployed'):
            raise ValueError()
        if mode not in ('candidate', 'rollback') or rows != sorted(rows, key=lambda item: item['path']):
            raise ValueError()
        names = [row['path'] for row in rows]
        if len(set(names)) != len(names):
            raise ValueError()
        for name in names:
            if name not in (MARKER, LAUNCHER):
                _allowed(name)
        if not REQUIRED.union({MARKER, LAUNCHER}) <= set(names):
            raise ValueError()

        work_path = root / 'work'
        ignore_work = False
        if allow_work and (work_path.exists() or work_path.is_symlink()):
            if work_path.is_symlink() or not work_path.is_dir():
                raise ValueError()
            ignore_work = True

        actual = set()
        actual_dirs = set()
        for path in root.rglob('*'):
            rel_parts = path.relative_to(root).parts
            if ignore_work and rel_parts and rel_parts[0] == 'work':
                continue
            if path.is_symlink():
                raise ValueError()
            rel = path.relative_to(root).as_posix()
            if path.is_dir():
                actual_dirs.add(rel)
            else:
                actual.add(rel)

        expected_dirs = {str(parent) for name in names for parent in PurePosixPath(name).parents if str(parent) != '.'}
        if actual_dirs != expected_dirs:
            raise ValueError()
        if actual != set(names) | {'manifest.json'}:
            raise ValueError()

        verified_contents = {}
        for row in rows:
            content, _ = _read(root, row['path'])
            if len(content) != row['bytes'] or _sha(content) != row['sha256']:
                raise ValueError()
            verified_contents[row['path']] = content
        marker = verified_contents[MARKER]
        expected = ('# Generated immutable release mode.\nINSPECTION_ONLY = ' + ('True' if mode == 'rollback' else 'False') + '\nREQUIRE_PRIVATE_CONFIG = True\n').encode()
        source_rows = [row for row in rows if row['path'] not in (MARKER, LAUNCHER)]
        if (manifest.get('require_private_config') is not True or
                manifest['source_content_fingerprint'] != _sha(_json(source_rows)) or
                marker != expected or manifest['content_fingerprint'] != _sha(_json(rows))):
            raise ValueError()
        if mode == 'rollback' and (manifest['rollback_mode'] != 'inspection-only' or manifest['background_writer_enabled'] is not False):
            raise ValueError()
        if mode == 'candidate' and (manifest['rollback_mode'] is not None or manifest['background_writer_enabled'] != 'operator-configured'):
            raise ValueError()

        schema_ver = manifest.get('manifest_schema_version')
        if VERSION_MODULE in verified_contents and schema_ver != MANIFEST_SCHEMA_VERSION:
            raise ValueError()
        if schema_ver is not None:
            if type(schema_ver) is not int or schema_ver != MANIFEST_SCHEMA_VERSION:
                raise ValueError()
            row_by_path = {row['path']: row for row in rows}
            if manifest.get('code_fingerprint') != _code_fingerprint(rows):
                raise ValueError()
            if manifest.get('requirements_sha256') != row_by_path[REQUIREMENTS_LOCK]['sha256']:
                raise ValueError()
            expected_wiring = row_by_path[SERVER_MODULE]['sha256'] if SERVER_MODULE in row_by_path else None
            if manifest.get('server_wiring_digest') != expected_wiring:
                raise ValueError()
            expected_version = _extract_release_version(verified_contents)
            if manifest.get('release_version') != expected_version:
                raise ValueError()
            domain_modules = manifest.get('domain_code_modules')
            domain_digests = manifest.get('domain_code_digests')
            if not isinstance(domain_modules, dict) or not isinstance(domain_digests, dict):
                raise ValueError()
            if set(domain_modules) != set(domain_digests):
                raise ValueError()
            if SERVER_MODULE in row_by_path and set(domain_digests) != DOMAIN_KEYS:
                raise ValueError()
            for domain, paths in domain_modules.items():
                excluded_paths = DOMAIN_EXCLUDED_PATHS.get(domain, frozenset())
                if (domain not in DOMAIN_KEYS or not isinstance(paths, list) or not paths
                        or paths != sorted(set(paths))
                        or any(p in excluded_paths for p in paths)
                        or any(p not in row_by_path for p in paths)):
                    raise ValueError()
                if domain_digests[domain] != _sha(_json([row_by_path[p] for p in paths])):
                    raise ValueError()
            expected_history_core = None
            if 'agent_history' in domain_modules:
                core_paths = [p for p in domain_modules['agent_history']
                              if p not in (REDACTION_MODULE, VERSION_MODULE)]
                expected_history_core = _sha(_json([row_by_path[p] for p in core_paths]))
            if manifest.get('history_core_digest') != expected_history_core:
                raise ValueError()
            expected_export_protocol = None
            if all(p in row_by_path for p in EXPORT_PROTOCOL_FILES):
                expected_export_protocol = _sha(_json([row_by_path[p] for p in EXPORT_PROTOCOL_FILES]))
            if SERVER_MODULE in row_by_path and expected_export_protocol is None:
                raise ValueError()
            if manifest.get('export_protocol_digest') != expected_export_protocol:
                raise ValueError()
            if verify_ast:
                ast_modules, ast_digests, ast_history_core, ast_export_protocol = compute_domain_closures(verified_contents, rows)
                if (ast_modules != domain_modules or ast_digests != domain_digests
                        or ast_history_core != expected_history_core
                        or ast_export_protocol != expected_export_protocol):
                    raise ValueError()
            tool_digests = manifest.get('tool_schema_digests')
            if not isinstance(tool_digests, dict):
                raise ValueError()
            if SERVER_MODULE in row_by_path:
                if (set(tool_digests) != {'core', 'save', 'full'}
                        or any(not isinstance(v, str) or not HEX64.fullmatch(v) for v in tool_digests.values())):
                    raise ValueError()
                if verify_tool_schemas:
                    expected_tool_digests = compute_tool_schema_digests(verified_contents)
                    if tool_digests != expected_tool_digests:
                        raise ValueError()
            elif tool_digests:
                raise ValueError()
    except (ValueError, KeyError, TypeError, BuildError):
        raise BuildError('release_verification_failed') from None
    return manifest


def pack_tarball(bundle_dir, tarball_path, *, sha256sums_path=None):
    """Create a byte-deterministic gzipped tarball (and optional SHA256SUMS) from a verified bundle."""
    bundle_dir = Path(bundle_dir).absolute()
    manifest = verify(bundle_dir, allow_work=False, verify_ast=True)

    tarball_path = Path(tarball_path).absolute()
    if tarball_path.is_symlink():
        raise BuildError('linked_tarball_destination_rejected')
    if tarball_path.parent.resolve() != tarball_path.parent or not tarball_path.parent.is_dir():
        raise BuildError('tarball_parent_must_be_existing_canonical_directory')

    file_names = sorted([row['path'] for row in manifest['files']] + ['manifest.json'])
    dir_names = sorted({
        parent.as_posix()
        for rel in file_names
        for parent in PurePosixPath(rel).parents
        if parent.as_posix() != '.'
    })

    buf = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=buf, mtime=0, compresslevel=9) as gz:
        with tarfile.TarFile.open(fileobj=gz, mode='w', format=tarfile.GNU_FORMAT) as tar:
            for drel in dir_names:
                info = tarfile.TarInfo(name=drel)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.uid = 0
                info.gid = 0
                info.uname = ''
                info.gname = ''
                info.mtime = 0
                tar.addfile(info)
            for rel in file_names:
                raw, _ = _read(bundle_dir, rel)
                info = tarfile.TarInfo(name=rel)
                info.type = tarfile.REGTYPE
                info.size = len(raw)
                info.mode = 0o755 if rel == LAUNCHER else 0o644
                info.uid = 0
                info.gid = 0
                info.uname = ''
                info.gname = ''
                info.mtime = 0
                tar.addfile(info, io.BytesIO(raw))

    tarball_bytes = buf.getvalue()
    tarball_sha256 = _sha(tarball_bytes)

    fd, tmp_name = tempfile.mkstemp(dir=tarball_path.parent, prefix='.tarball-')
    try:
        with os.fdopen(fd, 'wb') as out:
            os.fchmod(out.fileno(), 0o644)
            out.write(tarball_bytes)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp_name, tarball_path)
    finally:
        if os.path.lexists(tmp_name):
            os.unlink(tmp_name)

    if sha256sums_path is not None:
        sums_path = Path(sha256sums_path).absolute()
        if sums_path.is_symlink():
            raise BuildError('linked_sha256sums_destination_rejected')
        if sums_path.parent.resolve() != sums_path.parent or not sums_path.parent.is_dir():
            raise BuildError('sha256sums_parent_must_be_existing_canonical_directory')
        line = f'{tarball_sha256}  {tarball_path.name}\n'.encode('ascii')
        sfd, stmp = tempfile.mkstemp(dir=sums_path.parent, prefix='.sha256sums-')
        try:
            with os.fdopen(sfd, 'wb') as out:
                os.fchmod(out.fileno(), 0o644)
                out.write(line)
                out.flush()
                os.fsync(out.fileno())
            os.replace(stmp, sums_path)
        finally:
            if os.path.lexists(stmp):
                os.unlink(stmp)

    return {
        'bundle_mode': manifest['bundle_mode'],
        'content_fingerprint': manifest['content_fingerprint'],
        'source_content_fingerprint': manifest['source_content_fingerprint'],
        'tarball_path': str(tarball_path),
        'tarball_sha256': tarball_sha256,
        'tarball_bytes': len(tarball_bytes),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--snapshot-id')
    parser.add_argument('--include', action='append', default=[])
    parser.add_argument('--spec', type=Path, help='Optional BUILD_SPEC.json supplying snapshot_id and include.')
    parser.add_argument('--deny-text-file', type=Path)
    parser.add_argument('--verify', type=Path)
    parser.add_argument('--strict-no-work', action='store_true',
                        help='Reject any top-level work/ directory during --verify.')
    parser.add_argument('--skip-tool-schema-probe', action='store_true',
                        help='Skip sandbox MCP tool-schema recomputation during --verify (AST and payload digests still verified).')
    parser.add_argument('--pack', type=Path, help='Pack an existing verified bundle directory into --tarball.')
    parser.add_argument('--tarball', type=Path, help='Write deterministic candidate .tar.gz asset to this path.')
    parser.add_argument('--sha256sums', type=Path, help='Write standard SHA256SUMS file alongside --tarball.')
    args = parser.parse_args()
    try:
        if args.verify:
            result = verify(
                args.verify,
                allow_work=not args.strict_no_work,
                verify_ast=True,
                verify_tool_schemas=not args.skip_tool_schema_probe,
            )
            print(json.dumps({key: result[key] for key in ('bundle_mode', 'content_fingerprint')}, sort_keys=True))
            return
        if args.pack:
            if args.tarball is None:
                parser.error('--pack requires --tarball')
            packed = pack_tarball(args.pack, args.tarball, sha256sums_path=args.sha256sums)
            print(json.dumps(packed, sort_keys=True))
            return

        includes = list(args.include)
        snapshot_id = args.snapshot_id
        if args.spec is not None:
            spec = json.loads(args.spec.read_text(encoding='utf-8'))
            if not includes:
                includes = list(spec.get('include', ()))
            if snapshot_id is None:
                snapshot_id = spec.get('snapshot_id')
        if args.source is None or args.output is None or snapshot_id is None:
            parser.error('--source, --output, --snapshot-id and an explicit --include selection are required')
        denied = args.deny_text_file.read_text().splitlines() if args.deny_text_file else ()
        result = build(args.source, args.output, includes, snapshot_id=snapshot_id, denied_text=denied)
        output_summary = {mode: value['content_fingerprint'] for mode, value in result.items()}
        if args.tarball is not None:
            packed = pack_tarball(args.output / 'candidate', args.tarball, sha256sums_path=args.sha256sums)
            output_summary['tarball_sha256'] = packed['tarball_sha256']
            output_summary['tarball_bytes'] = packed['tarball_bytes']
        print(json.dumps(output_summary, sort_keys=True))
    except (BuildError, OSError, ValueError) as exc:
        parser.exit(1, str(exc) if isinstance(exc, BuildError) else 'build_io_failure')


if __name__ == '__main__':
    main()
