"""Authenticated origin for Cloudflare Access Managed OAuth.

This is a separate entry point so the existing local-only server is unchanged.
Cloudflare owns OAuth discovery, login and grants. The origin validates its JWT.
"""

import argparse
from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import secrets
import sys

from .catalog import AccessError, Catalog
from .cloudflare_auth import AccessMiddleware, AccessSettings, AccessVerifier
from .history import HistoryAccess


def resolve_work_dir(base, catalog, history=None, *, private_registry=None,
                     export_config_path=None, raw_env=None):
    """Resolve and validate PETERS_MCP_WORK_DIR, defaulting to base / 'work' when unset."""
    if raw_env is None:
        if "PETERS_MCP_WORK_DIR" not in os.environ:
            return Path(base) / "work", False
        raw = os.environ["PETERS_MCP_WORK_DIR"]
    else:
        raw = raw_env

    if (not isinstance(raw, str) or not raw or len(raw) > 4096 or raw != raw.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)):
        raise AccessError("Work directory must be an absolute canonical 0700 directory.", code="work_dir_invalid")

    path = Path(raw)
    try:
        if (not path.is_absolute() or ".." in path.parts or path.resolve() != path
                or path in (Path("/"), Path.home().resolve())):
            raise AccessError("Work directory must be an absolute canonical 0700 directory.", code="work_dir_invalid")
    except OSError:
        raise AccessError("Work directory must be an absolute canonical 0700 directory.", code="work_dir_invalid") from None

    from .private_roots import _close, _directory, _key, _overlap, _private

    fd = None
    try:
        fd = _directory(path)
        info = os.fstat(fd)
        if not _private(info, directory=True):
            raise AccessError("Work directory must be an existing canonical non-symlink 0700 directory.",
                              code="work_dir_invalid")
    except AccessError as exc:
        if exc.code == "work_dir_invalid":
            raise
        raise AccessError("Work directory must be an existing canonical non-symlink 0700 directory.",
                          code="work_dir_invalid") from None
    except OSError:
        raise AccessError("Work directory must be an existing canonical non-symlink 0700 directory.",
                          code="work_dir_invalid") from None
    finally:
        if fd is not None:
            _close(fd)

    forbidden = [Path(project.root) for project in catalog.projects.values()]
    forbidden.extend(Path(p) for p in catalog.agent_history_protected_paths)
    for snapshot in catalog.repositories.discover_all().values():
        for entry in snapshot.get("worktrees", ()):
            root = entry.get("root")
            if isinstance(root, str) and root:
                forbidden.append(Path(root))
    if history is not None:
        from .file_config import retained_history_home
        home = retained_history_home(history)
        if home is not None:
            forbidden.append(Path(home))
    if private_registry is not None:
        forbidden.append(Path(private_registry.control_dir))
        forbidden.extend(Path(r) for r in private_registry.allowed_roots)
        config_path = getattr(private_registry, "config_path", None)
        if config_path is not None:
            forbidden.append(Path(config_path))
    if export_config_path is not None:
        from .file_export import read_export_config
        try:
            export_cfg = read_export_config(export_config_path)
            forbidden.append(Path(export_cfg.spool_root))
        except AccessError:
            # Invalid export config is diagnosed cleanly at stage='export'.
            pass

    work_key = _key(path)
    for root in forbidden:
        aliases = [Path(os.path.abspath(root))]
        try:
            resolved = Path(root).resolve()
            if resolved not in aliases:
                aliases.append(resolved)
        except OSError:
            pass
        if any(_overlap(work_key, _key(alias)) for alias in aliases):
            raise AccessError(
                "Work directory must be outside all authorized project, worktree, and spool roots.",
                code="work_dir_overlap",
            )
    return path, True


def build_app(catalog, settings, audit=None, history=None, *, files=None, file_inspection_only=False, exports=None,
              agent_policy=None, close_after_response=True, body_read_timeout=None):
    from mcp.server.transport_security import TransportSecuritySettings
    from .http_transport import (
        ConnectionLifecycleMiddleware,
        DEFAULT_BODY_READ_TIMEOUT_SECONDS,
        StatelessPostOnlyMiddleware,
    )
    from .server import create_server

    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[settings.public_hostname, "127.0.0.1:*", "localhost:*"],
        allowed_origins=[f"https://{settings.public_hostname}"],
    )
    server = create_server(catalog, audit, history, files=files, file_inspection_only=file_inspection_only,
                           exports=exports, agent_policy=agent_policy)
    app = server.streamable_http_app(
        host="127.0.0.1", stateless_http=True, json_response=True,
        max_request_body_size=262144,
        transport_security=transport_security,
    )
    if exports is not None:
        app = exports.protocol.wrap(app)
    if getattr(agent_policy, "mode", None) == "v2":
        from .project_guard import ProjectResponseGate
        app = ProjectResponseGate(app, agent_policy, catalog._private_registry)
    app = StatelessPostOnlyMiddleware(app, transport_security=transport_security)
    app = AccessMiddleware(app, AccessVerifier(settings), audit)
    timeout = DEFAULT_BODY_READ_TIMEOUT_SECONDS if body_read_timeout is None else body_read_timeout
    return ConnectionLifecycleMiddleware(
        app, close_after_response=close_after_response, body_read_timeout=timeout,
    )


def main():
    base = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Loopback-only MCP origin protected by Cloudflare Access JWTs.")
    parser.add_argument("--access-config", required=True, type=Path)
    parser.add_argument("--config", type=Path,
                        help="Explicit project allowlist for v1.")
    parser.add_argument("--history-config", type=Path,
                        help="History policy file; absent default history-access.json disables history.")
    parser.add_argument("--agent-history-config", type=Path,
                        help="Explicit multi-agent history policy for verified principals.")
    parser.add_argument("--history-policy-mode", choices=("v1", "v2"), default="v1",
                        help="Select the policy mode explicitly; v2 never falls back to v1.")
    parser.add_argument("--file-config", type=Path,
                        help="Explicit original-file policy; never auto-loads package delivery or local grants.")
    parser.add_argument("--file-export-config", type=Path,
                        help="Independent default-off original export policy; requires initialized private infrastructure.")
    parser.add_argument("--chunked-export-config", type=Path,
                        help="Independent default-off raw-parts-v1 policy; authenticated original reads only.")
    parser.add_argument("--file-inspection-only", action="store_true",
                        help="Compatible rollback: retain private protection and read-only job inspection, with no new file jobs.")
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Invalid port.")
    if args.history_policy_mode == "v2":
        if not args.agent_history_config or args.config is not None or args.history_config is not None:
            parser.error("v2 requires --agent-history-config and uses its single project and history policy.")
    elif args.config is None:
        parser.error("--config is required in v1.")
    files = exports = None
    stage = 'access'
    startup_id = secrets.token_hex(12)
    try:
        settings = AccessSettings.from_file(args.access_config)
        from .agent_history_policy import AgentPolicy
        stage = 'agent_history'
        agent_policy = AgentPolicy(args.agent_history_config, mode=args.history_policy_mode)
        unified = agent_policy if agent_policy.mode == "v2" else None
        stage = 'catalog'
        catalog = Catalog.from_policy(unified) if unified is not None else Catalog.from_config(args.config)
        if agent_policy.path is not None:
            catalog.set_agent_history_policy(agent_policy)
        if args.check:
            for snapshot in catalog.repositories.discover_all().values():
                default = next((entry for entry in snapshot['worktrees'] if entry['is_default']), None)
                if default is None or default['state'] != 'valid':
                    raise AccessError('The configured repository cannot be verified.',
                                      code='repository_pin_mismatch')
        default_history = base / "history-access.json"
        history_path = args.history_config
        if unified is None and history_path is None and (default_history.exists() or default_history.is_symlink()):
            history_path = default_history
        stage = 'history'
        history = HistoryAccess(history_path, catalog.projects, catalog=catalog, unified_policy=unified)
        history.protection_home()
        stage = 'private_protection'
        from .file_config import load_file_service
        _, files = load_file_service(args.file_config, catalog, history,
                                     inspection_only=args.file_inspection_only or args.check)
        stage = 'work_dir'
        resolved_work_dir, explicit_work_dir = resolve_work_dir(
            base, catalog, history, private_registry=catalog._private_registry,
            export_config_path=args.file_export_config,
        )
        from .file_export import load_export_service
        stage = 'export'
        exports = load_export_service(args.file_export_config, catalog, history, files=files,
            protected_paths=(args.access_config, args.config or agent_policy.path, resolved_work_dir),
            inspection_only=args.file_inspection_only or args.check,
            chunked_config_path=args.chunked_export_config)
    except (ValueError, TypeError, AttributeError, OSError) as error:
        if exports is not None:
            exports.close()
        if files is not None:
            files.close()
        code = getattr(error, 'code', 'configuration_invalid')
        if not isinstance(code, str) or not re.fullmatch(r'[a-z0-9_]{1,80}', code):
            code = 'configuration_invalid'
        print(json.dumps({'event': 'startup_check', 'time': datetime.now(timezone.utc).isoformat(),
                          'startup_id': startup_id, 'stage': getattr(error, 'startup_stage', stage),
                          'status': 'failed', 'error_code': code}), file=sys.stderr)
        parser.error("Invalid configuration; check Access settings and project roots. "
                     f"stage={getattr(error, 'startup_stage', stage)} code={code} startup_id={startup_id}")
    if args.check:
        if exports is not None:
            exports.close()
        if files is not None:
            files.close()
        print("Access configuration valid. No server or tunnel started.")
        return
    audit_dir = resolved_work_dir
    if not explicit_work_dir:
        audit_dir.mkdir(exist_ok=True)
    audit = logging.getLogger("peters.remote.audit")
    audit.propagate = False
    audit.setLevel(logging.INFO)
    handler = RotatingFileHandler(audit_dir / "remote-audit.jsonl", maxBytes=1048576,
                                  backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    audit.addHandler(handler)
    import uvicorn
    from .http_transport import (
        UVICORN_LIMIT_CONCURRENCY,
        UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN,
        UVICORN_TIMEOUT_KEEP_ALIVE,
    )
    try:
        uvicorn.run(build_app(catalog, settings, audit, history, files=files,
                             file_inspection_only=args.file_inspection_only or
                             bool(getattr(files, 'inspection_only', False)), exports=exports,
                             agent_policy=agent_policy), host="127.0.0.1", port=args.port,
                    proxy_headers=False, access_log=False, log_level="warning",
                    limit_concurrency=UVICORN_LIMIT_CONCURRENCY,
                    timeout_keep_alive=UVICORN_TIMEOUT_KEEP_ALIVE,
                    timeout_graceful_shutdown=UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN)
    finally:
        export_stop = exports.close() if exports is not None else None
        if files is not None:
            files.close()
        handler.close()
        audit.removeHandler(handler)
        if export_stop is not None and export_stop['state'] != 'stopped':
            raise SystemExit('Original export shutdown_pending; wait for actual process exit before restart.')


if __name__ == "__main__":
    main()
