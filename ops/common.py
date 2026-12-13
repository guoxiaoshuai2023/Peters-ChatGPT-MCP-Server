"""Shared atomic I/O, canonical hashing, path-exclusion boundary guards, and iCloud Drive helpers."""

from __future__ import annotations

from datetime import datetime, timezone
import ast
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tempfile
from typing import Any

HOST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Common macOS iCloud Drive / Finder conflict copy suffixes: "snapshot 2.json", "foo (2).json"
ICLOUD_CONFLICT_RE = re.compile(r"(?:\s+\d+|\s+\(\d+\)|\s+conflict[^/]*)\.[A-Za-z0-9]+$", re.IGNORECASE)
MAX_STATE_JSON_BYTES = 4 * 1024 * 1024

DEFAULT_OUTPUT_FILENAMES = (
    "dashboard.html",
    "acceptance-targets.json",
    ".observed-watermarks.json",
    ".local-inspect-status.json",
    ".local-host-probe.json",
    "last-inspect-error.local.txt",
)

HOST_ROLES = frozenset({"producer", "consumer"})
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REQUIRED_TOOL_SCHEMA_TIERS = frozenset({"14", "18", "27"})
SEMANTIC_TOOL_SCHEMA_TIERS = frozenset({"core", "save", "full"})
VALID_TOOL_SCHEMA_TIER_SETS = (REQUIRED_TOOL_SCHEMA_TIERS, SEMANTIC_TOOL_SCHEMA_TIERS)
LEGACY_TO_SEMANTIC_TIER = {"14": "core", "18": "save", "27": "full"}
SEMANTIC_TO_LEGACY_TIER = {"core": "14", "save": "18", "full": "27"}


def is_valid_tool_schema_digests(schemas: Any) -> bool:
    """Return True iff `schemas` has exact legacy {14,18,27} OR semantic {core,save,full} SHA-256 keys."""
    if not isinstance(schemas, dict) or set(schemas.keys()) not in VALID_TOOL_SCHEMA_TIER_SETS:
        return False
    return all(isinstance(v, str) and SHA256_RE.fullmatch(v) for v in schemas.values())


def normalize_tool_tier_for_schema(tier: str | None, schema_keys: Any) -> str | None:
    """Map legacy ('14'/'18'/'27') or semantic ('core'/'save'/'full') tier to match `schema_keys`."""
    if not isinstance(tier, str) or not tier:
        return None
    keys = set(schema_keys) if schema_keys is not None else set()
    if tier in keys:
        return tier
    if tier in LEGACY_TO_SEMANTIC_TIER and LEGACY_TO_SEMANTIC_TIER[tier] in keys:
        return LEGACY_TO_SEMANTIC_TIER[tier]
    if tier in SEMANTIC_TO_LEGACY_TIER and SEMANTIC_TO_LEGACY_TIER[tier] in keys:
        return SEMANTIC_TO_LEGACY_TIER[tier]
    return None
CANONICAL_MANIFEST_DOMAINS = (
    "core_auth",
    "project_files_read",
    "candidate_markdown",
    "native_file_save",
    "original_file_export",
    "chunked_file_export",
    "agent_history",
    "unauthorized_project_isolation",
    "private_exclude_isolation",
    "revocation_and_denied_threads",
    "non_public_content_redaction",
)
CANONICAL_MANIFEST_DOMAINS_SET = frozenset(CANONICAL_MANIFEST_DOMAINS)
EXPORT_PROTOCOL_PATHS = (
    "peters_mcp/chunked_export_config.py",
    "peters_mcp/file_export.py",
    "peters_mcp/file_export_tools.py",
    "peters_mcp/native_chunk_receiver.py",
    "peters_mcp/transport_asset.py",
    "tools/native_receiver_loader.py",
)
_MINIMUM_DOMAIN_SEEDS: dict[str, tuple[str, ...]] = {
    "core_auth": ("peters_mcp/cloudflare_auth.py",),
    "project_files_read": (
        "peters_mcp/catalog.py",
        "peters_mcp/workspaces.py",
        "peters_mcp/fs_identity.py",
        "peters_mcp/project_guard.py",
    ),
    "candidate_markdown": ("peters_mcp/candidates.py",),
    "native_file_save": (
        "peters_mcp/file_config.py",
        "peters_mcp/file_tools.py",
        "peters_mcp/file_jobs.py",
        "peters_mcp/file_receiver.py",
        "peters_mcp/file_source.py",
        "peters_mcp/file_targets.py",
        "peters_mcp/file_discovery.py",
        "peters_mcp/private_roots.py",
    ),
    "original_file_export": (
        "peters_mcp/file_export.py",
        "peters_mcp/file_export_tools.py",
        "peters_mcp/transport_asset.py",
    ),
    "chunked_file_export": (
        "peters_mcp/chunked_export_config.py",
        "peters_mcp/native_chunk_receiver.py",
        "peters_mcp/file_export.py",
        "peters_mcp/file_export_tools.py",
        "tools/native_receiver_loader.py",
    ),
    "agent_history": (
        "peters_mcp/agent_history_service.py",
        "peters_mcp/agent_history.py",
        "peters_mcp/agent_history_aggregate.py",
    ),
    "unauthorized_project_isolation": (
        "peters_mcp/catalog.py",
        "peters_mcp/workspaces.py",
        "peters_mcp/agent_history_policy.py",
        "peters_mcp/project_guard.py",
    ),
    "private_exclude_isolation": (
        "peters_mcp/catalog.py",
        "peters_mcp/workspaces.py",
        "peters_mcp/private_roots.py",
        "peters_mcp/project_guard.py",
    ),
    "revocation_and_denied_threads": (
        "peters_mcp/agent_history_policy.py",
        "peters_mcp/project_guard.py",
        "peters_mcp/catalog.py",
        "peters_mcp/agent_history_service.py",
        "peters_mcp/agent_history.py",
        "peters_mcp/agent_history_aggregate.py",
        "peters_mcp/history.py",
        "peters_mcp/history_process.py",
    ),
    "non_public_content_redaction": (
        "peters_mcp/history_redaction.py",
        "peters_mcp/history_projection.py",
        "peters_mcp/history_scan.py",
        "peters_mcp/agent_history_antigravity.py",
        "peters_mcp/agent_history_antigravity_native.py",
        "peters_mcp/agent_history_codeg.py",
        "peters_mcp/agent_history_deepseek.py",
        "peters_mcp/agent_history.py",
    ),
}
_DOMAIN_EXCLUDED_MODS: dict[str, frozenset[str]] = {
    "revocation_and_denied_threads": frozenset({"_version", "history_redaction"}),
}


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise RuntimeError(f"Duplicate JSON key in manifest: {k!r}")
        out[k] = v
    return out


def _manifest_json_nl(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def _extract_version_from_module(raw: bytes) -> str:
    """AST-extract VERSION string constant from peters_mcp/_version.py (mirrors build_file_release.py)."""
    try:
        tree = ast.parse(raw)
    except (SyntaxError, ValueError) as exc:
        raise RuntimeError(f"Invalid peters_mcp/_version.py AST: {exc}") from exc
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "VERSION":
                    if (
                        isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)
                        and re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._-]{0,63}", node.value.value)
                    ):
                        return node.value.value
                    raise RuntimeError("Invalid VERSION constant in peters_mcp/_version.py")
    raise RuntimeError("Missing VERSION constant in peters_mcp/_version.py")


def _compute_pkg_import_graph(verified_bytes: dict[str, bytes]) -> dict[str, set[str]]:
    """Build local peters_mcp/ AST import graph from already-verified payload bytes."""
    pkg_trees: dict[str, ast.AST] = {}
    for rel, raw in verified_bytes.items():
        if rel.startswith("peters_mcp/") and rel.endswith(".py"):
            mod = PurePosixPath(rel).stem
            try:
                pkg_trees[mod] = ast.parse(raw)
            except (SyntaxError, ValueError) as exc:
                raise RuntimeError(f"Invalid Python AST in verified payload {rel}: {exc}") from exc

    graph: dict[str, set[str]] = {}
    for mod, tree in pkg_trees.items():
        deps: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level == 1:
                    if node.module:
                        deps.add(node.module.split(".")[0])
                    else:
                        for alias in node.names:
                            if alias.name in pkg_trees:
                                deps.add(alias.name)
                elif node.level == 0 and node.module:
                    if node.module == "peters_mcp":
                        for alias in node.names:
                            if alias.name in pkg_trees:
                                deps.add(alias.name)
                    elif node.module.startswith("peters_mcp."):
                        deps.add(node.module.split(".")[1])
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("peters_mcp."):
                        deps.add(alias.name.split(".")[1])
        graph[mod] = deps
    return graph


def normalize_path_preserving_symlink(raw: str | Path) -> Path:
    """Normalize ~ and relative segments without dereferencing a final symlink (e.g. runtime/current, .venv/bin/python)."""
    return Path(os.path.abspath(os.path.expanduser(str(raw))))


def compute_ops_tool_provenance(ops_dir: Path | None = None) -> dict[str, Any]:
    """Compute deterministic ops/*.py source digest and best-effort Git commit provenance."""
    base = (ops_dir or Path(__file__).resolve().parent).resolve()
    repo_root = base.parent
    file_hashes: list[tuple[str, str]] = []
    for py_file in sorted(base.glob("*.py")):
        if py_file.is_file() and not py_file.is_symlink():
            file_hashes.append((py_file.name, sha256_bytes(py_file.read_bytes())))
    ops_files_sha = sha256_canonical(file_hashes)

    git_commit: str | None = None
    git_dirty: bool | None = None
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if head.returncode == 0:
            cand = head.stdout.strip()
            if re.fullmatch(r"[0-9a-f]{40}", cand):
                git_commit = cand
                st = subprocess.run(
                    ["git", "-C", str(repo_root), "status", "--porcelain", "--", "ops", "RELEASES.json"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if st.returncode == 0:
                    git_dirty = bool(st.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass

    return {
        "git_commit": git_commit,
        "git_dirty": git_dirty,
        "ops_files_sha256": ops_files_sha,
    }


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None, *, subsecond: bool = True) -> str:
    """Format UTC timestamp with microsecond precision by default for unambiguous event ordering."""
    value = (dt or utc_now()).astimezone(timezone.utc)
    if subsecond:
        return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError("Missing UTC timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp must include timezone: {value!r}")
    return dt.astimezone(timezone.utc)


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_canonical(obj: Any) -> str:
    return sha256_bytes(canonical_bytes(obj))


def validate_host_id(host_id: str) -> str:
    if not isinstance(host_id, str) or not HOST_ID_RE.fullmatch(host_id):
        raise ValueError(f"Invalid host_id {host_id!r}; expected lowercase [a-z0-9][a-z0-9_-]{{0,63}}")
    return host_id


def paths_overlap(a: Path, b: Path) -> bool:
    """Return True if resolved path a is equal to, ancestor of, or descendant of resolved path b."""
    ra = a.expanduser().resolve()
    rb = b.expanduser().resolve()
    return ra == rb or ra.is_relative_to(rb) or rb.is_relative_to(ra)


def _allow_parts(pattern: str) -> list[str]:
    raw = pattern[1:].strip("/")
    return [part.casefold() for part in raw.split("/") if part]


def catalog_path_excluded(rel_posix: str, patterns: tuple[str, ...] | list[str], *, positive_only: bool = False) -> bool:
    """Mirror versions/0.5.8/peters_mcp/catalog.py path_excluded semantics, including !allowlist rules."""
    if not patterns:
        return False
    parts = [part for part in rel_posix.strip("/").split("/") if part]
    if not parts:
        return False
    folded = [part.casefold() for part in parts]
    length = len(folded)
    for depth in range(1, length + 1):
        prefix = "/".join(folded[:depth])
        name = folded[depth - 1]
        matched_patterns: list[str] = []
        for pattern in patterns:
            if pattern.startswith("!"):
                if positive_only:
                    continue
                allow = _allow_parts(pattern)
                allow_len = len(allow)
                if allow_len and length >= allow_len and folded[:allow_len] == allow:
                    allow_prefix = "/".join(allow)
                    matched_patterns = [
                        pat_fold
                        for pat_fold in matched_patterns
                        if not (depth <= allow_len or fnmatchcase(allow_prefix, pat_fold))
                    ]
            else:
                pat_fold = pattern.casefold()
                if fnmatchcase(prefix, pat_fold) or fnmatchcase(name, pat_fold):
                    matched_patterns.append(pat_fold)
        if matched_patterns:
            return True
    return False


def check_target_boundary(
    target_path: Path,
    worktree_scopes: list[dict[str, Any]],
    *,
    allow_excluded_subdir: bool = False,
    forbid_overlap_with: Path | None = None,
    probe_filenames: tuple[str, ...] = DEFAULT_OUTPUT_FILENAMES,
) -> tuple[bool, list[str]]:
    """Verify target_path cannot be exposed via any authorized project root or valid worktree.

    - If forbid_overlap_with is provided, rejects any overlap with that directory (e.g. output_dir vs state_dir).
    - If allow_excluded_subdir is False (used for shared iCloud state_dir), ANY overlap with any
      project root or valid worktree root is rejected.
    - If allow_excluded_subdir is True (used for local output_dir), placing target_path inside a
      project root or worktree root is permitted ONLY when catalog_path_excluded excludes the
      directory AND every probe filename inside it (respecting !allowlist exceptions).
    """
    issues: list[str] = []
    resolved_target = target_path.expanduser().resolve()

    if forbid_overlap_with is not None and paths_overlap(resolved_target, forbid_overlap_with):
        issues.append("target_overlaps_forbidden_boundary")

    for scope in worktree_scopes:
        pid = scope.get("project_id") or "unknown"
        patterns = list(scope.get("exclude") or [])
        roots = list(scope.get("roots") or [])
        for raw_root in roots:
            wroot = Path(raw_root).expanduser().resolve()
            if not paths_overlap(resolved_target, wroot):
                continue
            if not allow_excluded_subdir:
                issues.append(f"overlaps_authorized_worktree:{pid}")
                continue
            # target_path must be strictly INSIDE wroot (never equal to or ancestor of wroot)
            if resolved_target == wroot or wroot.is_relative_to(resolved_target):
                issues.append(f"overlaps_authorized_worktree_root:{pid}")
                continue
            rel_dir = resolved_target.relative_to(wroot).as_posix()
            dir_excl = catalog_path_excluded(rel_dir, patterns)
            files_excl = all(
                catalog_path_excluded(f"{rel_dir}/{fname}", patterns)
                for fname in probe_filenames
            )
            if not (dir_excl and files_excl):
                issues.append(f"unexcluded_overlap_in_worktree:{pid}")

    return len(issues) == 0, sorted(set(issues))


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600, create_dir_mode: int = 0o700) -> None:
    if not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, create_dir_mode)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".ops-tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), mode)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def atomic_write_json(path: Path, doc: dict[str, Any], *, mode: int = 0o600) -> None:
    payload = (json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(path, payload, mode=mode)


def with_self_sha256(doc: dict[str, Any]) -> dict[str, Any]:
    body = {k: v for k, v in doc.items() if k != "self_sha256"}
    out = dict(body)
    out["self_sha256"] = sha256_canonical(body)
    return out


def verify_self_sha256(doc: dict[str, Any]) -> bool:
    expected = doc.get("self_sha256")
    if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
        return False
    body = {k: v for k, v in doc.items() if k != "self_sha256"}
    return sha256_canonical(body) == expected


def read_json_strict(path: Path, *, max_bytes: int = MAX_STATE_JSON_BYTES) -> dict[str, Any]:
    """Read a regular non-symlink JSON object with bounded size."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink state file: {path}")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Not a regular file: {path}")
    if info.st_size > max_bytes:
        raise ValueError(f"State file exceeds {max_bytes} bytes: {path}")
    raw = path.read_bytes()
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return doc


def is_icloud_placeholder(name: str) -> bool:
    return name.startswith(".") and name.endswith(".icloud")


def icloud_placeholder_real_name(name: str) -> str:
    if is_icloud_placeholder(name):
        return name[1 : -len(".icloud")]
    return name


def try_materialize_icloud(path: Path, *, timeout_s: float = 5.0) -> bool:
    """Attempt best-effort macOS brctl download for an evicted .icloud stub."""
    brctl = shutil.which("brctl")
    if not brctl:
        return False
    try:
        subprocess.run([brctl, "download", str(path)], capture_output=True, text=True, timeout=timeout_s, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    real_path = path.parent / icloud_placeholder_real_name(path.name)
    return real_path.is_file() and not path.exists()


def verify_runtime_payload(root: Path, *, ignore_top: tuple[str, ...] = ("work",)) -> dict[str, Any]:
    """Byte-for-byte manifest check matching release_cutover.py guarantees."""
    root = root.resolve()
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise RuntimeError(f"Missing or symlinked manifest.json in {root}")
    manifest = json.loads(manifest_path.read_bytes().decode("utf-8"), object_pairs_hook=_unique_json_pairs)
    if not isinstance(manifest, dict):
        raise RuntimeError(f"Invalid manifest root object in {root}")
    rows = manifest.get("files")
    if not isinstance(rows, list) or not rows:
        raise RuntimeError(f"Invalid manifest files list in {root}")
    expected_map: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str) or not row["path"]:
            raise RuntimeError(f"Invalid manifest entry in {root}")
        rel = row["path"]
        if rel in expected_map:
            raise RuntimeError(f"Duplicate manifest entry: {rel}")
        expected_map[rel] = row

    actual_files: set[str] = set()
    for entry in root.rglob("*"):
        rel = entry.relative_to(root).as_posix()
        top = entry.relative_to(root).parts[0]
        if top in ignore_top:
            continue
        if entry.is_symlink():
            raise RuntimeError(f"Unexpected symlink inside runtime payload: {rel}")
        if "__pycache__" in entry.parts or entry.suffix == ".pyc":
            raise RuntimeError(f"Bytecode artifact pollutes runtime payload: {rel}")
        if entry.is_file():
            actual_files.add(rel)

    expected_all = set(expected_map) | {"manifest.json"}
    extra = sorted(actual_files - expected_all)
    missing = sorted(expected_all - actual_files)
    if extra or missing:
        raise RuntimeError(f"Runtime payload drift in {root}: extra={extra[:5]} missing={missing[:5]}")

    verified_bytes: dict[str, bytes] = {}
    for rel, row in expected_map.items():
        data = (root / rel).read_bytes()
        if len(data) != row["bytes"] or sha256_bytes(data) != row["sha256"]:
            raise RuntimeError(f"Digest mismatch for {rel} in {root}")
        verified_bytes[rel] = data

    recomputed = sha256_bytes(_manifest_json_nl(rows))
    if recomputed != manifest.get("content_fingerprint"):
        raise RuntimeError(f"Manifest content_fingerprint mismatch in {root}")

    # Authenticate release bundle_mode, immutable mode marker, and source_content_fingerprint (P1-01 Bypass 3).
    marker_rel = "peters_mcp/_file_release_mode.py"
    launcher_rel = "run_release.py"
    if marker_rel in verified_bytes:
        mode = manifest.get("bundle_mode")
        if mode not in ("candidate", "rollback"):
            raise RuntimeError(f"Invalid manifest bundle_mode in {root}: {mode!r}")
        if rows != sorted(rows, key=lambda item: item["path"]):
            raise RuntimeError(f"Manifest files list is not canonically sorted in {root}")
        expected_marker = (
            "# Generated immutable release mode.\n"
            f"INSPECTION_ONLY = {'True' if mode == 'rollback' else 'False'}\n"
            "REQUIRE_PRIVATE_CONFIG = True\n"
        ).encode("utf-8")
        if verified_bytes[marker_rel] != expected_marker:
            raise RuntimeError(f"Manifest bundle_mode={mode!r} contradicts {marker_rel} in {root}")
        if manifest.get("require_private_config") is not True:
            raise RuntimeError(f"Manifest require_private_config must be True in {root}")
        if mode == "rollback":
            if manifest.get("rollback_mode") != "inspection-only" or manifest.get("background_writer_enabled") is not False:
                raise RuntimeError(f"Invalid rollback mode metadata in {root}")
        else:
            if manifest.get("rollback_mode") is not None or manifest.get("background_writer_enabled") != "operator-configured":
                raise RuntimeError(f"Invalid candidate mode metadata in {root}")
        source_rows = [row for row in rows if row["path"] not in (marker_rel, launcher_rel)]
        recomputed_source = sha256_bytes(_manifest_json_nl(source_rows))
        if manifest.get("source_content_fingerprint") != recomputed_source:
            raise RuntimeError(f"Manifest source_content_fingerprint mismatch in {root}")

    # Authenticate manifest v2 cryptographic metadata directly against verified payload bytes (P1-01).
    if "peters_mcp/_version.py" in expected_map and manifest.get("manifest_schema_version") != 2:
        raise RuntimeError(f"Manifest missing mandatory manifest_schema_version=2 for v2 payload in {root}")
    if manifest.get("manifest_schema_version") is not None:
        msv = manifest.get("manifest_schema_version")
        if type(msv) is not int or msv < 1:
            raise RuntimeError(f"Invalid manifest_schema_version in {root}: {msv!r}")
        if msv >= 2:
            # 0. Verify release_version directly against AST-parsed VERSION in peters_mcp/_version.py (P1-01 Bypass 2).
            if "peters_mcp/_version.py" in verified_bytes:
                expected_ver = _extract_version_from_module(verified_bytes["peters_mcp/_version.py"])
                if manifest.get("release_version") != expected_ver:
                    raise RuntimeError(
                        f"Manifest release_version={manifest.get('release_version')!r} != {expected_ver!r} in {root}"
                    )
            elif manifest.get("release_version") is not None:
                raise RuntimeError(f"Manifest declares release_version without peters_mcp/_version.py in {root}")

            # 1. Recompute code_fingerprint, requirements_sha256, server_wiring_digest, export_protocol_digest
            expected_code_fp = sha256_bytes(_manifest_json_nl([row for row in rows if row["path"].endswith(".py")]))
            if manifest.get("code_fingerprint") != expected_code_fp:
                raise RuntimeError(f"Manifest code_fingerprint mismatch in {root}")

            req_sha = manifest.get("requirements_sha256")
            if not isinstance(req_sha, str) or not SHA256_RE.fullmatch(req_sha):
                raise RuntimeError(f"Invalid manifest requirements_sha256 in {root}")
            if "requirements.lock" not in expected_map or expected_map["requirements.lock"]["sha256"] != req_sha:
                raise RuntimeError(f"Manifest requirements_sha256 mismatch in {root}")

            wiring_sha = manifest.get("server_wiring_digest")
            if not isinstance(wiring_sha, str) or not SHA256_RE.fullmatch(wiring_sha):
                raise RuntimeError(f"Invalid manifest server_wiring_digest in {root}")
            if "peters_mcp/server.py" not in expected_map or expected_map["peters_mcp/server.py"]["sha256"] != wiring_sha:
                raise RuntimeError(f"Manifest server_wiring_digest mismatch in {root}")

            exp_proto = manifest.get("export_protocol_digest")
            if not isinstance(exp_proto, str) or not SHA256_RE.fullmatch(exp_proto):
                raise RuntimeError(f"Missing or invalid manifest export_protocol_digest in {root}")
            if not all(p in expected_map for p in EXPORT_PROTOCOL_PATHS):
                raise RuntimeError(f"Missing export protocol files for export_protocol_digest in {root}")
            recomputed_exp_proto = sha256_bytes(_manifest_json_nl([expected_map[p] for p in EXPORT_PROTOCOL_PATHS]))
            if exp_proto != recomputed_exp_proto:
                raise RuntimeError(f"Manifest export_protocol_digest mismatch in {root}")

            # 2. Require exact tool_schema_digests key set: legacy {"14", "18", "27"} OR semantic {"core", "save", "full"}
            schemas = manifest.get("tool_schema_digests")
            if not is_valid_tool_schema_digests(schemas):
                raise RuntimeError(f"Incomplete or invalid manifest tool_schema_digests in {root}")

            # 3. Require exact 11-key domain_code_digests & domain_code_modules; enforce EXACT minimal BFS closure (P1-01 Bypass 1)!
            dom_digests = manifest.get("domain_code_digests")
            dom_modules = manifest.get("domain_code_modules")
            if (
                not isinstance(dom_digests, dict)
                or set(dom_digests.keys()) != CANONICAL_MANIFEST_DOMAINS_SET
                or any(not isinstance(v, str) or not SHA256_RE.fullmatch(v) for v in dom_digests.values())
            ):
                raise RuntimeError(f"Incomplete or invalid manifest domain_code_digests in {root}")
            if not isinstance(dom_modules, dict) or set(dom_modules.keys()) != CANONICAL_MANIFEST_DOMAINS_SET:
                raise RuntimeError(f"Incomplete or invalid manifest domain_code_modules in {root}")

            pkg_graph = _compute_pkg_import_graph(verified_bytes)
            pkg_mod_names = set(pkg_graph.keys())
            for domain in CANONICAL_MANIFEST_DOMAINS:
                declared = dom_modules.get(domain)
                if (
                    not isinstance(declared, list)
                    or not declared
                    or any(not isinstance(p, str) or p not in expected_map for p in declared)
                    or declared != sorted(set(declared))
                ):
                    raise RuntimeError(f"Invalid manifest domain_code_modules[{domain}] in {root}")
                excluded_mods = _DOMAIN_EXCLUDED_MODS.get(domain, frozenset({"_version"}))
                seed_paths = _MINIMUM_DOMAIN_SEEDS[domain]
                if not all(sp in expected_map for sp in seed_paths):
                    raise RuntimeError(f"Missing required seed files for domain_code_modules[{domain}] in {root}")
                pkg_seeds: list[str] = []
                extra_paths: set[str] = set()
                for sp in seed_paths:
                    if sp.startswith("peters_mcp/") and sp.endswith(".py"):
                        pkg_seeds.append(PurePosixPath(sp).stem)
                    else:
                        extra_paths.add(sp)
                visited: set[str] = set()
                queue = list(pkg_seeds)
                while queue:
                    current = queue.pop(0)
                    if current in visited or current in excluded_mods or current not in pkg_mod_names:
                        continue
                    visited.add(current)
                    for nxt in pkg_graph.get(current, ()):
                        if nxt not in visited and nxt not in excluded_mods:
                            queue.append(nxt)
                expected_paths = sorted({f"peters_mcp/{m}.py" for m in visited} | extra_paths)
                if declared != expected_paths:
                    raise RuntimeError(
                        f"Manifest domain_code_modules[{domain}] does not match exact AST closure in {root}"
                    )
                recomputed_dom = sha256_bytes(_manifest_json_nl([expected_map[p] for p in expected_paths]))
                if dom_digests[domain] != recomputed_dom:
                    raise RuntimeError(f"Manifest domain_code_digests[{domain}] mismatch against verified payload in {root}")

            # 4. Recompute history_core_digest from verified agent_history closure excluding history_redaction & _version
            hist_core = manifest.get("history_core_digest")
            if not isinstance(hist_core, str) or not SHA256_RE.fullmatch(hist_core):
                raise RuntimeError(f"Invalid manifest history_core_digest in {root}")
            core_paths = [
                p for p in dom_modules["agent_history"]
                if p not in ("peters_mcp/history_redaction.py", "peters_mcp/_version.py")
            ]
            recomputed_hist_core = sha256_bytes(_manifest_json_nl([expected_map[p] for p in core_paths]))
            if hist_core != recomputed_hist_core:
                raise RuntimeError(f"Manifest history_core_digest mismatch in {root}")
    return manifest
