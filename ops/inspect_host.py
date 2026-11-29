"""Fast, read-only unified v1/v2 live host inspector.

Design invariants:
- Reads live runtime state from the actual LaunchAgent plist, live launchctl/ps process,
  runtime/manifest.json, and the host's own runtime/ code in an isolated `-B` subprocess.
- Never modifies runtime/, active policies, or serving-v2/scratch.
- Default mode is lightweight (~1s) and performs NO full history-database scan.
- Optional --probe-coverage runs strictly informational MCP coverage counts in an isolated
  0700 temp scratch directory and NEVER claims 0 MCP hits means no native sample exists.
- Refuses to write snapshots into any state_dir that overlaps an authorized project root.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
from typing import Any

from . import ACCEPTANCE_CONTRACT_VERSION, SCHEMA_VERSION
from .common import (
    atomic_write_json,
    paths_overlap,
    read_json_strict,
    sha256_canonical,
    utc_iso,
    validate_host_id,
    verify_runtime_payload,
    with_self_sha256,
)

CANONICAL_SOURCES = ("codex", "antigravity", "codeg", "deepseek")

# Executed in an isolated `-B` subprocess importing the host's actual runtime/.
_RUNTIME_PROBE_SCRIPT = r"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

def canonical_sha(obj):
    raw = json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def extract_server_args(argv):
    # Locate run_release.py or cloudflare/peters_mcp invocation and slice arguments after it.
    idx = 0
    for i, tok in enumerate(argv):
        base = os.path.basename(tok)
        if base == "run_release.py" or tok in ("peters_mcp.cloudflare", "peters_mcp"):
            idx = i + 1
            break
    else:
        # Allow passing server flags directly (e.g. unit tests)
        idx = 0
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--access-config", type=Path)
    p.add_argument("--config", type=Path)
    p.add_argument("--history-config", type=Path)
    p.add_argument("--agent-history-config", type=Path)
    p.add_argument("--history-policy-mode", choices=("v1", "v2"), default="v1")
    p.add_argument("--file-config", type=Path)
    p.add_argument("--file-export-config", type=Path)
    p.add_argument("--chunked-export-config", type=Path)
    p.add_argument("--file-inspection-only", action="store_true")
    p.add_argument("--port", type=int, default=8766)
    ns, unknown = p.parse_known_args(argv[idx:])
    return ns, unknown

def main():
    runtime_dir = Path(sys.argv[1]).resolve()
    probe_coverage = sys.argv[2] == "1"
    server_argv = json.loads(sys.argv[3])
    sys.path.insert(0, str(runtime_dir))

    ns, unknown = extract_server_args(server_argv)
    warnings = []
    if unknown:
        warnings.append(f"unrecognized_server_args:{','.join(unknown[:6])}")

    try:
        from peters_mcp._file_release_mode import INSPECTION_ONLY as BUNDLE_INSPECTION_ONLY
    except Exception:
        BUNDLE_INSPECTION_ONLY = False
    effective_inspection_only = bool(ns.file_inspection_only or BUNDLE_INSPECTION_ONLY)

    # Access settings boundary digest (strictly non-secret; avoids importing ASGI deps)
    access_boundary = {"configured": False, "digest": None}
    if ns.access_config:
        acc_data = json.loads(Path(ns.access_config).read_text(encoding="utf-8"))
        if set(acc_data) != {"team_domain", "audience", "public_hostname", "allowed_emails"}:
            raise ValueError("Unexpected Access configuration fields.")
        emails = sorted(e.casefold() for e in acc_data["allowed_emails"])
        access_boundary = {
            "configured": True,
            "digest": canonical_sha({
                "public_hostname": acc_data["public_hostname"],
                "team_domain": acc_data["team_domain"],
                "allowed_emails_count": len(emails),
                "allowed_emails_sha256": canonical_sha(emails),
            }),
        }

    from peters_mcp.agent_history_policy import AgentPolicy
    from peters_mcp.catalog import Catalog
    from peters_mcp.history import HistoryAccess

    mode = ns.history_policy_mode
    lint_findings = []
    policy_doc = None
    full_policy_digest = None
    sources_out = {}
    project_sources_out = {}

    if mode == "v2":
        if not ns.agent_history_config:
            raise ValueError("v2 mode missing --agent-history-config")
        agent_policy = AgentPolicy(ns.agent_history_config, mode="v2")
        policy_doc, full_policy_digest = agent_policy.snapshot()
        try:
            from peters_mcp.agent_history_admin import lint_policy
            lint_findings = lint_policy(policy_doc)
        except Exception as exc:
            lint_findings = [{"code": "lint_error", "message": str(exc)}]
        catalog = Catalog.from_policy(agent_policy)
        catalog.set_agent_history_policy(agent_policy)
        raw_projects_by_id = {p["id"]: p for p in policy_doc["projects"]}
        raw_sources = policy_doc["sources"]

        for sid in ("codex", "antigravity", "codeg", "deepseek"):
            s = raw_sources.get(sid)
            if not s:
                sources_out[sid] = {
                    "enabled": False,
                    "adapter": sid,
                    "grant_mode": "disabled",
                    "explicit_thread_count": 0,
                    "denied_count": 0,
                    "path_alias_count": 0,
                    "source_scope_digest": canonical_sha({"source_id": sid, "enabled": False, "mode": "v2"}),
                }
                continue
            enabled = bool(s.get("enabled"))
            denied = sorted(s.get("denied_threads") or [])
            aliases = s.get("path_aliases") or []
            exceptions = s.get("exceptions") or {}
            sources_out[sid] = {
                "enabled": enabled,
                "adapter": s.get("adapter"),
                "grant_mode": "unified_v2" if enabled else "disabled",
                "explicit_thread_count": len(exceptions),
                "denied_count": len(denied),
                "path_alias_count": len(aliases),
                "source_scope_digest": canonical_sha({
                    "mode": "v2",
                    "source_id": sid,
                    "adapter": s.get("adapter"),
                    "enabled": enabled,
                    "format": s.get("format"),
                    "instance_id": s.get("instance_id"),
                    "root_identity": s.get("root_identity"),
                    "links": s.get("links") or {},
                    "denied_sha256": canonical_sha(denied),
                    "aliases_sha256": canonical_sha(aliases),
                    "exceptions_sha256": canonical_sha(sorted(exceptions.keys())),
                }),
            }
    else:
        if not ns.config:
            raise ValueError("v1 mode missing --config")
        catalog = Catalog.from_config(ns.config)
        raw_projects_doc = json.loads(Path(ns.config).read_text(encoding="utf-8"))
        raw_projects_by_id = {p["id"]: p for p in raw_projects_doc.get("projects", [])}
        # Codex v1 history config
        default_hist = runtime_dir / "history-access.json"
        hist_path = ns.history_config
        if hist_path is None and (default_hist.exists() or default_hist.is_symlink()):
            hist_path = default_hist
        codex_raw = None
        if hist_path is not None:
            codex_raw = json.loads(Path(hist_path).read_text(encoding="utf-8"))
        # Agent v1 policy (antigravity/codeg/deepseek)
        agent_v1_sources = {}
        agent_v1_digest = None
        agent_policy = AgentPolicy(ns.agent_history_config, mode="v1")
        if ns.agent_history_config is not None:
            loaded_sources, agent_v1_digest = agent_policy.config()
            agent_v1_sources = loaded_sources
            catalog.set_agent_history_policy(agent_policy)

        # Codex source summary (v1)
        if codex_raw is None:
            sources_out["codex"] = {
                "enabled": False,
                "adapter": "codex",
                "grant_mode": "disabled",
                "explicit_thread_count": 0,
                "denied_count": 0,
                "path_alias_count": 0,
                "source_scope_digest": canonical_sha({"mode": "v1", "source_id": "codex", "enabled": False}),
            }
            codex_inherit = False
            codex_explicit_by_proj = {}
            codex_unscoped_threads = 0
        else:
            codex_inherit = bool(codex_raw.get("inherit_projects", False))
            codex_threads = codex_raw.get("threads") or []
            codex_denied = sorted(codex_raw.get("denied_threads") or [])
            codex_explicit_by_proj = {}
            codex_unscoped_threads = 0
            for item in codex_threads:
                if isinstance(item, dict):
                    pid = item.get("project_id")
                    if pid:
                        codex_explicit_by_proj[pid] = codex_explicit_by_proj.get(pid, 0) + 1
                    else:
                        codex_unscoped_threads += 1
            codex_enabled = bool(codex_inherit or codex_threads)
            grant_mode = (
                "v1_inherit_projects" if codex_inherit
                else ("v1_explicit_threads_only" if codex_threads else "disabled")
            )
            sources_out["codex"] = {
                "enabled": codex_enabled,
                "adapter": "codex",
                "grant_mode": grant_mode,
                "explicit_thread_count": len(codex_threads),
                "denied_count": len(codex_denied),
                "path_alias_count": 0,
                "source_scope_digest": canonical_sha({
                    "mode": "v1",
                    "source_id": "codex",
                    "enabled": codex_enabled,
                    "inherit_projects": codex_inherit,
                    "codex_home_sha256": canonical_sha(str(codex_raw.get("codex_home") or "")),
                    "state_db": codex_raw.get("state_db"),
                    "threads_sha256": canonical_sha(codex_threads),
                    "denied_sha256": canonical_sha(codex_denied),
                }),
            }

        # Other 3 sources (v1)
        for sid in ("antigravity", "codeg", "deepseek"):
            sp = agent_v1_sources.get(sid)
            if sp is None:
                sources_out[sid] = {
                    "enabled": False,
                    "adapter": sid,
                    "grant_mode": "disabled",
                    "explicit_thread_count": 0,
                    "denied_count": 0,
                    "path_alias_count": 0,
                    "source_scope_digest": canonical_sha({"mode": "v1", "source_id": sid, "enabled": False}),
                }
                continue
            actor_projects = sorted({p for ps in sp.actors.values() for p in ps})
            # Hash actor keys without exposing principal digests
            actors_summary = sorted((canonical_sha(actor), sorted(ps)) for actor, ps in sp.actors.items())
            grant_mode = (
                "disabled" if not sp.enabled
                else ("v1_inherit_projects" if sp.inherit else "v1_explicit_threads_only")
            )
            sources_out[sid] = {
                "enabled": bool(sp.enabled and bool(actor_projects)),
                "adapter": sp.adapter,
                "grant_mode": grant_mode if (sp.enabled and bool(actor_projects)) else "disabled",
                "explicit_thread_count": len(sp.threads),
                "denied_count": len(sp.denied),
                "path_alias_count": 0,
                "v1_actor_projects": actor_projects,
                "v1_explicit_by_project": {
                    pid: sum(1 for v in sp.threads.values() if v == pid)
                    for pid in sorted(set(sp.threads.values()))
                },
                "source_scope_digest": canonical_sha({
                    "mode": "v1",
                    "source_id": sid,
                    "adapter": sp.adapter,
                    "enabled": bool(sp.enabled),
                    "inherit": bool(sp.inherit),
                    "format": sp.format,
                    "root_sha256": canonical_sha(str(sp.root)),
                    "links": sp.links,
                    "actors_sha256": canonical_sha(actors_summary),
                    "threads_sha256": canonical_sha(sorted(sp.threads.items())),
                    "denied_sha256": canonical_sha(sorted(sp.denied)),
                }),
            }

        full_policy_digest = canonical_sha({
            "mode": "v1",
            "projects_sha256": canonical_sha(raw_projects_doc),
            "codex_sha256": canonical_sha(codex_raw) if codex_raw is not None else None,
            "agent_v1_digest": agent_v1_digest,
        })

    # Discover live worktrees via runtime's own catalog.repositories
    discovered = catalog.repositories.discover_all()
    projects_out = []
    project_scope_digests = {}
    for pid in sorted(catalog.projects):
        proj = catalog.projects[pid]
        raw_p = raw_projects_by_id.get(pid, {})
        info = discovered.get(pid, {})
        wt_list = info.get("worktrees") or []
        valid_wts = [w for w in wt_list if w.get("state") == "valid"]
        invalid_wts = [w for w in wt_list if w.get("state") != "valid"]
        auth_kind = "repository" if proj.repository_id is not None else "directory"
        cand_dir = proj.candidate_directory or "docs/candidates/chatgpt"
        scope_payload = {
            "id": proj.id,
            "root": str(proj.root),
            "auth_kind": auth_kind,
            "repository_id": proj.repository_id,
            "directory_identity": proj.directory_identity,
            "exclude": list(proj.exclude),
            "allow_hidden": list(proj.allow_hidden),
            "candidate_directory": cand_dir,
            "mode": mode,
        }
        p_digest = canonical_sha(scope_payload)
        project_scope_digests[pid] = p_digest
        projects_out.append({
            "id": proj.id,
            "name": proj.name,
            "root": str(proj.root),
            "auth_kind": auth_kind,
            "exclude": list(proj.exclude),
            "allow_hidden": list(proj.allow_hidden),
            "candidate_directory": cand_dir,
            "worktree_count": len(wt_list),
            "valid_worktree_count": len(valid_wts),
            "invalid_worktree_states": sorted({w.get("state") for w in invalid_wts if w.get("state")}),
            "project_scope_digest": p_digest,
        })

    # File capabilities (read-only)
    all_pids = [p["id"] for p in projects_out]
    file_save_cfg = None
    file_save_error = None
    if ns.file_config:
        try:
            from peters_mcp.file_config import read_file_config
            file_save_cfg = read_file_config(ns.file_config)
        except Exception as exc:
            file_save_error = str(exc)

    export_cfg = None
    export_error = None
    if ns.file_export_config:
        try:
            from peters_mcp.file_export import read_export_config
            export_cfg = read_export_config(ns.file_export_config)
        except Exception as exc:
            export_error = str(exc)

    chunked_cfg = None
    chunked_error = None
    if ns.chunked_export_config:
        try:
            from peters_mcp.chunked_export_config import read_chunked_export_config
            chunked_cfg = read_chunked_export_config(ns.chunked_export_config)
        except Exception as exc:
            chunked_error = str(exc)

    native_save_enabled = bool(file_save_cfg and file_save_cfg.enabled and not effective_inspection_only)
    native_save_mode = (
        "enabled" if native_save_enabled
        else ("inspection_only" if (effective_inspection_only and ns.file_config) else "disabled")
    )
    orig_export_enabled = bool(export_cfg and export_cfg.enabled and not effective_inspection_only)
    orig_export_mode = (
        "enabled" if orig_export_enabled
        else ("inspection_only" if (effective_inspection_only and ns.file_export_config) else "disabled")
    )
    chunked_enabled = bool(orig_export_enabled and chunked_cfg and chunked_cfg.enabled and not effective_inspection_only)
    chunked_mode = (
        "enabled" if chunked_enabled
        else ("inspection_only" if (effective_inspection_only and ns.chunked_export_config) else "disabled")
    )

    shared_security_digest = canonical_sha({
        "policy_mode": mode,
        "access_boundary_digest": access_boundary["digest"],
        "file_inspection_only": effective_inspection_only,
        "private_protection_configured": bool(ns.file_config),
    })

    enabled_sources = [sid for sid in ("codex", "antigravity", "codeg", "deepseek") if sources_out[sid]["enabled"]]
    capabilities_out = {
        "project_files_read": {
            "enabled": bool(all_pids),
            "mode": "enabled" if all_pids else "disabled",
            "authorized_project_ids": all_pids,
            "detail": f"UTF-8 文本读取/搜索与 Worktree 发现，开放 {len(all_pids)} 个项目",
            "capability_scope_digest": canonical_sha({
                "cap": "project_files_read",
                "projects": {pid: project_scope_digests[pid] for pid in all_pids},
                "shared": shared_security_digest,
            }),
        },
        "candidate_markdown": {
            "enabled": bool(all_pids),
            "mode": "enabled" if all_pids else "disabled",
            "authorized_project_ids": all_pids,
            "candidate_directories": {p["id"]: p["candidate_directory"] for p in projects_out},
            "detail": f"新建候选 Markdown（需客户端写确认、不覆盖），开放 {len(all_pids)} 个项目",
            "capability_scope_digest": canonical_sha({
                "cap": "candidate_markdown",
                "dirs": {p["id"]: p["candidate_directory"] for p in projects_out},
                "projects": {pid: project_scope_digests[pid] for pid in all_pids},
                "shared": shared_security_digest,
            }),
        },
        "agent_history": {
            "enabled": bool(enabled_sources and all_pids),
            "mode": mode if enabled_sources else "disabled",
            "authorized_project_ids": all_pids if enabled_sources else [],
            "enabled_sources": enabled_sources,
            "detail": f"{mode} 模式，已启用 {len(enabled_sources)} 个来源: {', '.join(enabled_sources) or '无'}",
            "capability_scope_digest": canonical_sha({
                "cap": "agent_history",
                "mode": mode,
                "sources": {sid: sources_out[sid]["source_scope_digest"] for sid in ("codex", "antigravity", "codeg", "deepseek")},
                "shared": shared_security_digest,
            }),
        },
        "native_file_save": {
            "enabled": native_save_enabled,
            "mode": native_save_mode,
            "authorized_project_ids": all_pids if native_save_enabled else [],
            "allowed_source_hosts_count": len(file_save_cfg.sources_map) if file_save_cfg else 0,
            "special_exceptions_count": len(file_save_cfg.special_exceptions) if file_save_cfg else 0,
            "config_error": file_save_error,
            "detail": (
                f"已启用原生文件保存（开放 {len(all_pids)} 个项目，{len(file_save_cfg.sources_map)} 个受信任来源域名）"
                if native_save_enabled else (
                    "只读检视态（--file-inspection-only 或 enabled=false，禁止新写入）"
                    if native_save_mode == "inspection_only" else "未启用"
                )
            ),
            "capability_scope_digest": canonical_sha({
                "cap": "native_file_save",
                "enabled": native_save_enabled,
                "mode": native_save_mode,
                "sources_hosts": sorted(file_save_cfg.sources_map.keys()) if file_save_cfg else [],
                "exceptions": list(file_save_cfg.special_exceptions) if file_save_cfg else [],
                "shared": shared_security_digest,
            }),
        },
        "original_file_export": {
            "enabled": orig_export_enabled,
            "mode": orig_export_mode,
            "authorized_project_ids": all_pids if orig_export_enabled else [],
            "max_file_bytes": export_cfg.max_file_bytes if export_cfg else 0,
            "config_error": export_error,
            "detail": (
                f"已启用单次原件导出（上限 {export_cfg.max_file_bytes:,} 字节，开放 {len(all_pids)} 个项目）"
                if orig_export_enabled else "未启用"
            ),
            "capability_scope_digest": canonical_sha({
                "cap": "original_file_export",
                "enabled": orig_export_enabled,
                "mode": orig_export_mode,
                "max_file_bytes": export_cfg.max_file_bytes if export_cfg else 0,
                "profile_id": export_cfg.profile_id if export_cfg else None,
                "shared": shared_security_digest,
            }),
        },
        "chunked_file_export": {
            "enabled": chunked_enabled,
            "mode": chunked_mode,
            "authorized_project_ids": all_pids if chunked_enabled else [],
            "max_file_bytes": chunked_cfg.max_file_bytes if chunked_cfg else 0,
            "protocol_version": chunked_cfg.protocol_version if chunked_cfg else None,
            "config_error": chunked_error,
            "detail": (
                f"已启用分片原件导出 {chunked_cfg.protocol_version}（上限 {chunked_cfg.max_file_bytes:,} 字节）"
                if chunked_enabled else "未启用"
            ),
            "capability_scope_digest": canonical_sha({
                "cap": "chunked_file_export",
                "enabled": chunked_enabled,
                "mode": chunked_mode,
                "max_file_bytes": chunked_cfg.max_file_bytes if chunked_cfg else 0,
                "protocol_version": chunked_cfg.protocol_version if chunked_cfg else None,
                "shared": shared_security_digest,
            }),
        },
    }

    # Build Project x Source authorization matrix & per-cell scope digests
    for pid in all_pids:
        project_sources_out[pid] = {}
        for sid in ("codex", "antigravity", "codeg", "deepseek"):
            src = sources_out[sid]
            if mode == "v2":
                authorized = bool(src["enabled"])
                cell_grant = "unified_v2" if authorized else "disabled"
                explicit_n = 0
            elif sid == "codex":
                if codex_raw is None:
                    authorized = False
                    cell_grant = "disabled"
                    explicit_n = 0
                elif codex_inherit:
                    authorized = True
                    cell_grant = "v1_inherit_projects"
                    explicit_n = codex_explicit_by_proj.get(pid, 0)
                else:
                    explicit_n = codex_explicit_by_proj.get(pid, 0)
                    authorized = bool(explicit_n > 0 or codex_unscoped_threads > 0)
                    cell_grant = (
                        "v1_explicit_threads_only" if explicit_n > 0
                        else ("v1_explicit_threads_unscoped" if codex_unscoped_threads > 0 else "disabled")
                    )
            else:
                actor_projs = set(src.get("v1_actor_projects") or [])
                explicit_n = (src.get("v1_explicit_by_project") or {}).get(pid, 0)
                if not src["enabled"] or pid not in actor_projs:
                    authorized = False
                    cell_grant = "disabled"
                elif src["grant_mode"] == "v1_inherit_projects":
                    authorized = True
                    cell_grant = "v1_inherit_projects"
                else:
                    authorized = bool(explicit_n > 0)
                    cell_grant = "v1_explicit_threads_only" if authorized else "disabled"

            item_digest = canonical_sha({
                "project_id": pid,
                "source_id": sid,
                "authorized": authorized,
                "grant_mode": cell_grant,
                "project_scope_digest": project_scope_digests[pid],
                "source_scope_digest": src["source_scope_digest"],
                "shared_security_digest": shared_security_digest,
            })
            project_sources_out[pid][sid] = {
                "authorized": authorized,
                "grant_mode": cell_grant,
                "explicit_thread_count": explicit_n,
                "item_scope_digest": item_digest,
                "mcp_probe": None,
            }

    # Optional coverage probe (OFF by default; strictly read-only & isolated temp scratch)
    if probe_coverage and mode == "v2":
        from peters_mcp.agent_history_admin import preview_coverage
        cov = preview_coverage(ns.agent_history_config)
        for pid, src_map in (cov.get("projects") or {}).items():
            if pid not in project_sources_out:
                continue
            for sid, rep in src_map.items():
                if sid not in project_sources_out[pid]:
                    continue
                project_sources_out[pid][sid]["mcp_probe"] = {
                    "mcp_thread_count": rep.get("thread_count", 0),
                    "coverage_complete": bool(rep.get("coverage_complete")),
                    "state": rep.get("state"),
                    "warnings": list(rep.get("warnings") or []),
                    "unverified_project_candidates": rep.get("unverified_project_candidates", 0),
                    "unsupported_agent_types": list(rep.get("unsupported_agent_types") or []),
                }

    # Strip internal v1 helper maps from top-level sources_out before serializing
    clean_sources = {}
    for sid, s in sources_out.items():
        clean_sources[sid] = {k: v for k, v in s.items() if not k.startswith("v1_")}

    print(json.dumps({
        "ok": True,
        "port": ns.port,
        "policy": {
            "mode": mode,
            "full_policy_digest": full_policy_digest,
            "lint_findings": lint_findings,
            "access_boundary_digest": access_boundary["digest"],
            "file_inspection_only": effective_inspection_only,
            "bundle_inspection_only": bool(BUNDLE_INSPECTION_ONLY),
        },
        "projects": projects_out,
        "sources": clean_sources,
        "project_sources": project_sources_out,
        "capabilities": capabilities_out,
        "warnings": warnings,
    }, ensure_ascii=False))

if __name__ == "__main__":
    main()
"""


def _launchctl_pid(label: str) -> int | None:
    domain = f"gui/{os.getuid()}"
    try:
        res = subprocess.run(
            ["/bin/launchctl", "print", f"{domain}/{label}"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    m = re.search(r"^\s*pid = (\d+)$", res.stdout, re.MULTILINE)
    return int(m[1]) if m else None


def _ps_process_info(pid: int) -> tuple[str | None, str | None]:
    try:
        started = subprocess.run(
            ["/bin/ps", "-ww", "-o", "lstart=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
        )
        args = subprocess.run(
            ["/bin/ps", "-ww", "-o", "args=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None, None
    if started.returncode != 0 or args.returncode != 0:
        return None, None
    return started.stdout.strip() or None, args.stdout.strip() or None


def _http_probe(host: str, port: int) -> int | None:
    try:
        conn = http.client.HTTPConnection(host, port, timeout=2)
        try:
            conn.request("POST", "/mcp", b"{}", headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            return resp.status
        finally:
            conn.close()
    except OSError:
        return None


def load_host_profile(path: Path) -> dict[str, Any]:
    doc = read_json_strict(path)
    required = {"host_id", "display_name", "runtime_dir", "python_bin", "state_dir"}
    missing = required - set(doc)
    if missing:
        raise ValueError(f"host-profile missing required fields: {sorted(missing)}")
    validate_host_id(doc["host_id"])
    return doc


def _next_snapshot_seq(snapshot_path: Path) -> int:
    if not snapshot_path.is_file() or snapshot_path.is_symlink():
        return 1
    try:
        existing = read_json_strict(snapshot_path)
        seq = existing.get("snapshot_seq")
        if isinstance(seq, int) and seq >= 0:
            return seq + 1
    except Exception:
        pass
    return 1


def inspect_host(
    profile: dict[str, Any],
    *,
    probe_coverage: bool = False,
    direct_argv: list[str] | None = None,
    skip_live_service_checks: bool = False,
    write_snapshot: bool = True,
) -> dict[str, Any]:
    """Inspect a host's live runtime, effective permissions, capabilities, and health."""
    host_id = validate_host_id(profile["host_id"])
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()
    # Preserve .venv/bin/python symlink (never .resolve() a venv python binary!)
    python_bin = Path(os.path.abspath(os.path.expanduser(str(profile["python_bin"]))))
    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    output_dir = Path(profile["output_dir"]).expanduser().resolve() if profile.get("output_dir") else None

    issues: list[str] = []

    # 1. Verify runtime payload byte-for-byte
    runtime_manifest: dict[str, Any] = {}
    verified_clean = False
    runtime_error = None
    try:
        runtime_manifest = verify_runtime_payload(runtime_dir, ignore_top=("work",))
        verified_clean = True
    except Exception as exc:
        runtime_error = str(exc)
        issues.append("runtime_payload_unverified")

    # 2. Read LaunchAgent plist (or direct_argv for isolated testing)
    plist_argv: list[str] = []
    launch_label = profile.get("origin_label")
    process_type = None
    if direct_argv is not None:
        plist_argv = list(direct_argv)
    elif profile.get("origin_plist"):
        plist_path = Path(profile["origin_plist"]).expanduser().resolve()
        if not plist_path.is_file() or plist_path.is_symlink():
            issues.append("origin_plist_missing")
        else:
            plist_doc = plistlib.loads(plist_path.read_bytes())
            plist_argv = list(plist_doc.get("ProgramArguments") or [])
            launch_label = launch_label or plist_doc.get("Label")
            process_type = plist_doc.get("ProcessType")
            if "-B" not in plist_argv:
                issues.append("plist_missing_dash_B")
    else:
        issues.append("origin_plist_not_configured")

    # 3. Check live process, plist-vs-live parity, tunnel, and HTTP 401 gate
    pid = None
    started_at = None
    live_args_str = None
    plist_matches_live = None
    tunnel_label = profile.get("tunnel_label")
    tunnel_pid = None
    tunnel_alive = None
    http_status = None

    if not skip_live_service_checks and launch_label:
        pid = _launchctl_pid(launch_label)
        if pid is None:
            issues.append("origin_service_down")
            plist_matches_live = False
        else:
            started_at, live_args_str = _ps_process_info(pid)
            if plist_argv and live_args_str is not None:
                expected_str = " ".join(plist_argv).strip()
                plist_matches_live = (live_args_str == expected_str)
                if not plist_matches_live:
                    issues.append("plist_live_args_drift")
    if not skip_live_service_checks and tunnel_label:
        tunnel_pid = _launchctl_pid(tunnel_label)
        tunnel_alive = bool(tunnel_pid is not None and tunnel_pid > 0)
        if not tunnel_alive:
            issues.append("tunnel_service_down")

    # 4. Run isolated read-only `-B` subprocess against host's live runtime/
    probe_result: dict[str, Any] = {}
    if plist_argv:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [
                str(python_bin),
                "-B",
                "-c",
                _RUNTIME_PROBE_SCRIPT,
                str(runtime_dir),
                "1" if probe_coverage else "0",
                json.dumps(plist_argv),
            ],
            cwd=str(runtime_dir),
            capture_output=True,
            text=True,
            env=env,
            timeout=90 if probe_coverage else 25,
        )
        if proc.returncode != 0:
            issues.append("runtime_policy_probe_failed")
            probe_result = {"error": (proc.stderr or proc.stdout).strip()[:800]}
        else:
            probe_result = json.loads(proc.stdout)
    else:
        issues.append("no_server_argv_to_probe")

    port = probe_result.get("port") or profile.get("origin_port") or 8766
    if not skip_live_service_checks:
        http_status = _http_probe(profile.get("origin_host", "127.0.0.1"), int(port))
        expected_http = int(profile.get("expected_http_status", 401))
        if http_status != expected_http:
            issues.append(f"http_status_unexpected:{http_status}")

    policy_info = probe_result.get("policy") or {}
    if policy_info.get("lint_findings"):
        issues.append("policy_lint_findings")
    for cap_id, cap in (probe_result.get("capabilities") or {}).items():
        if cap.get("config_error"):
            issues.append(f"capability_config_error:{cap_id}")
    for w in probe_result.get("warnings") or []:
        issues.append(w)

    projects = probe_result.get("projects") or []

    # 5. CRITICAL SECURITY CHECK: state_dir / output_dir must NEVER overlap any authorized MCP project root
    overlap_error = None
    for proj in projects:
        proot = Path(proj["root"])
        if paths_overlap(state_dir, proot):
            msg = f"state_dir_overlaps_authorized_project:{proj['id']}"
            issues.append(msg)
            overlap_error = msg
        if output_dir is not None and paths_overlap(output_dir, proot):
            # Allow local output_dir ONLY if explicitly excluded by project's own exclude rules; still warn if overlapping!
            # Better: check if inside an excluded private subdir like private/ops-view vs unexcluded!
            rel = None
            try:
                rel = output_dir.relative_to(proot).as_posix()
            except ValueError:
                rel = None
            excluded_prefixes = [e for e in proj.get("exclude") or [] if not e.startswith("!")]
            covered_by_exclude = bool(
                rel and any(rel == ex or rel.startswith(ex.rstrip("/") + "/") for ex in excluded_prefixes)
            )
            if not covered_by_exclude:
                issues.append(f"output_dir_unexcluded_overlap:{proj['id']}")

    snapshot_path = state_dir / "hosts" / host_id / "snapshot.json"
    seq = _next_snapshot_seq(snapshot_path)
    captured_at = utc_iso()

    snapshot = with_self_sha256({
        "schema_version": SCHEMA_VERSION,
        "acceptance_contract_version": ACCEPTANCE_CONTRACT_VERSION,
        "snapshot_seq": seq,
        "captured_at_utc": captured_at,
        "host_id": host_id,
        "display_name": profile["display_name"],
        "chatgpt_plugin_name": profile.get("chatgpt_plugin_name") or "",
        "runtime": {
            "snapshot_id": runtime_manifest.get("snapshot_id"),
            "bundle_mode": runtime_manifest.get("bundle_mode"),
            "content_fingerprint": runtime_manifest.get("content_fingerprint"),
            "source_content_fingerprint": runtime_manifest.get("source_content_fingerprint"),
            "file_count": len(runtime_manifest.get("files") or ()),
            "verified_clean": verified_clean,
            "runtime_error": runtime_error,
            "launch_label": launch_label,
            "process_type": process_type,
            "pid": pid,
            "process_started_at": started_at,
            "plist_matches_live_process": plist_matches_live,
            "port": port,
            "http_status": http_status,
            "tunnel_label": tunnel_label,
            "tunnel_pid": tunnel_pid,
            "tunnel_alive": tunnel_alive,
        },
        "policy": {
            "mode": policy_info.get("mode"),
            "full_policy_digest": policy_info.get("full_policy_digest"),
            "access_boundary_digest": policy_info.get("access_boundary_digest"),
            "file_inspection_only": policy_info.get("file_inspection_only"),
            "lint_findings": policy_info.get("lint_findings") or [],
        },
        "projects": projects,
        "sources": probe_result.get("sources") or {},
        "project_sources": probe_result.get("project_sources") or {},
        "capabilities": probe_result.get("capabilities") or {},
        "probe_error": probe_result.get("error"),
        "health": {
            "ok": len(issues) == 0,
            "issues": sorted(set(issues)),
        },
    })

    if write_snapshot:
        if overlap_error:
            raise RuntimeError(
                f"Refusing to write shared snapshot into state_dir {state_dir}: {overlap_error}"
            )
        snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(snapshot_path.parent, 0o700)
        atomic_write_json(snapshot_path, snapshot, mode=0o600)

    return snapshot
