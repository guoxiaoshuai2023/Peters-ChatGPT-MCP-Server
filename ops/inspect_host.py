"""Fast, read-only unified v1/v2 live host inspector with strict binding & boundary guards.

Design invariants:
- Cross-verifies live LaunchAgent plist, live process argv, live process cwd (`lsof`),
  entry script directory, and runtime/manifest.json byte-for-byte BEFORE importing any
  code from runtime_dir.
- Follows native v1 and v2 permission semantics exactly:
  - v1 candidate_markdown is enabled ONLY when candidate_directory is explicitly set and
    not excluded by catalog.path_excluded; v2 defaults to docs/candidates/chatgpt.
  - Blanket exclude (e.g. `exclude: ["*"]`) marks `files_all_excluded=True` and separates
    registered projects from file-accessible projects.
  - v1 Codex & Agent explicit grants subtract `denied_threads` before authorization check
    and expose per-actor partial grant metadata cleanly.
- Covers all effective scope dependencies (project scopes, allowed file source addresses,
  Access audience/emails, v2 legacy_history projection rules, v2 exceptions values, and
  host_security_boundary_digest) while staying invariant under normal git commits / chats.
- Enforces write-boundary non-overlap against ALL discovered valid worktrees and real
  catalog.path_excluded rules, refusing to write snapshots or local outputs to exposed
  paths and keeping raw diagnostic errors strictly local (never pushed to shared iCloud).
"""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
from typing import Any

from . import ACCEPTANCE_CONTRACT_VERSION, SCHEMA_VERSION
from .common import (
    DEFAULT_OUTPUT_FILENAMES,
    atomic_write_bytes,
    atomic_write_json,
    check_target_boundary,
    compute_ops_tool_provenance,
    paths_overlap,
    read_json_strict,
    utc_iso,
    validate_host_id,
    verify_runtime_payload,
    verify_self_sha256,
    with_self_sha256,
)

CANONICAL_SOURCES = ("codex", "antigravity", "codeg", "deepseek")

# Executed in an isolated `-B` subprocess ONLY AFTER runtime payload & binding are verified.
_RUNTIME_PROBE_SCRIPT = r"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

def canonical_sha(obj):
    raw = json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def extract_server_args(argv):
    idx = 0
    for i, tok in enumerate(argv):
        base = os.path.basename(tok)
        if base == "run_release.py" or tok in ("peters_mcp.cloudflare", "peters_mcp"):
            idx = i + 1
            break
    else:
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
    unrecognized_count = len(unknown)

    try:
        from peters_mcp._file_release_mode import INSPECTION_ONLY as BUNDLE_INSPECTION_ONLY
    except Exception:
        BUNDLE_INSPECTION_ONLY = False
    effective_inspection_only = bool(ns.file_inspection_only or BUNDLE_INSPECTION_ONLY)

    # Access settings boundary digest (strictly non-secret; covers audience, team_domain, hostname, emails)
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
                "audience_sha256": canonical_sha(acc_data["audience"]),
                "allowed_emails_count": len(emails),
                "allowed_emails_sha256": canonical_sha(emails),
            }),
        }

    from peters_mcp.agent_history_policy import AgentPolicy
    from peters_mcp.catalog import Catalog, path_excluded

    mode = ns.history_policy_mode
    lint_findings = []
    raw_policy_digest = None
    v2_pointer_sha256 = None
    v2_generation_content_sha256 = None
    sources_out = {}
    project_sources_out = {}

    if mode == "v2":
        if not ns.agent_history_config:
            raise ValueError("v2 mode missing --agent-history-config")
        agent_policy = AgentPolicy(ns.agent_history_config, mode="v2")
        policy_doc, v2_pointer_sha256 = agent_policy.snapshot()
        v2_generation_content_sha256 = canonical_sha(policy_doc)
        raw_policy_digest = v2_pointer_sha256
        try:
            from peters_mcp.agent_history_admin import lint_policy
            lint_findings = lint_policy(policy_doc)
        except Exception as exc:
            lint_findings = [{"code": "lint_error", "message": type(exc).__name__}]
        catalog = Catalog.from_policy(agent_policy)
        catalog.set_agent_history_policy(agent_policy)
        raw_projects_by_id = {p["id"]: p for p in policy_doc["projects"]}
        raw_sources = policy_doc["sources"]
        legacy_history_doc = policy_doc.get("legacy_history")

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
            scope_payload = {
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
                # Hash FULL exception mappings (project_id & proofs, not only keys!)
                "exceptions_sha256": canonical_sha(exceptions),
            }
            if sid == "codex":
                # Include legacy_history public projection rules (tool_evidence / allow_tool_results / mcp_tools)
                scope_payload["legacy_history_sha256"] = canonical_sha(legacy_history_doc)
            sources_out[sid] = {
                "enabled": enabled,
                "adapter": s.get("adapter"),
                "grant_mode": "unified_v2" if enabled else "disabled",
                "explicit_thread_count": len(exceptions),
                "denied_count": len(denied),
                "path_alias_count": len(aliases),
                "source_scope_digest": canonical_sha(scope_payload),
            }
    else:
        if not ns.config:
            raise ValueError("v1 mode missing --config")
        catalog = Catalog.from_config(ns.config)
        raw_projects_doc = json.loads(Path(ns.config).read_text(encoding="utf-8"))
        raw_projects_by_id = {p["id"]: p for p in raw_projects_doc.get("projects", [])}
        default_hist = runtime_dir / "history-access.json"
        hist_path = ns.history_config
        if hist_path is None and (default_hist.exists() or default_hist.is_symlink()):
            hist_path = default_hist
        codex_raw = None
        if hist_path is not None:
            codex_raw = json.loads(Path(hist_path).read_text(encoding="utf-8"))
        agent_v1_sources = {}
        agent_v1_digest = None
        agent_policy = AgentPolicy(ns.agent_history_config, mode="v1")
        if ns.agent_history_config is not None:
            loaded_sources, agent_v1_digest = agent_policy.config()
            agent_v1_sources = loaded_sources
            catalog.set_agent_history_policy(agent_policy)

        # Codex source summary (v1): subtract denied_threads BEFORE counting effective explicit grants!
        if codex_raw is None:
            sources_out["codex"] = {
                "enabled": False,
                "adapter": "codex",
                "grant_mode": "disabled",
                "explicit_thread_count": 0,
                "unscoped_explicit_thread_count": 0,
                "host_level_unscoped_only": False,
                "denied_count": 0,
                "path_alias_count": 0,
                "source_scope_digest": canonical_sha({"mode": "v1", "source_id": "codex", "enabled": False}),
            }
            codex_inherit = False
            codex_explicit_by_proj = {}
            codex_unscoped_threads = 0
        else:
            codex_inherit = bool(codex_raw.get("inherit_projects", False))
            codex_denied = sorted(codex_raw.get("denied_threads") or [])
            codex_denied_set = set(codex_denied)
            raw_codex_threads = codex_raw.get("threads") or []
            effective_codex_threads = [
                item for item in raw_codex_threads
                if isinstance(item, dict) and item.get("id") not in codex_denied_set
            ]
            codex_explicit_by_proj = {}
            codex_unscoped_threads = 0
            for item in effective_codex_threads:
                pid = item.get("project_id")
                if pid:
                    codex_explicit_by_proj[pid] = codex_explicit_by_proj.get(pid, 0) + 1
                else:
                    codex_unscoped_threads += 1
            codex_enabled = bool(codex_inherit or effective_codex_threads)
            grant_mode = (
                "v1_inherit_projects" if codex_inherit
                else ("v1_explicit_threads_only" if effective_codex_threads else "disabled")
            )
            sources_out["codex"] = {
                "enabled": codex_enabled,
                "adapter": "codex",
                "grant_mode": grant_mode,
                "explicit_thread_count": len(effective_codex_threads),
                "unscoped_explicit_thread_count": codex_unscoped_threads,
                "host_level_unscoped_only": bool(not codex_inherit and codex_unscoped_threads > 0 and not codex_explicit_by_proj),
                "denied_count": len(codex_denied),
                "path_alias_count": 0,
                "source_scope_digest": canonical_sha({
                    "mode": "v1",
                    "source_id": "codex",
                    "enabled": codex_enabled,
                    "inherit_projects": codex_inherit,
                    "codex_home_sha256": canonical_sha(str(codex_raw.get("codex_home") or "")),
                    "state_db": codex_raw.get("state_db"),
                    "threads_sha256": canonical_sha(raw_codex_threads),
                    "effective_threads_sha256": canonical_sha(effective_codex_threads),
                    "denied_sha256": canonical_sha(codex_denied),
                }),
            }

        # Other 3 sources (v1): subtract denied threads + track per-actor uniformity without exposing actor IDs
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
                    "actor_count": 0,
                    "source_scope_digest": canonical_sha({"mode": "v1", "source_id": sid, "enabled": False}),
                }
                continue
            actor_count = len(sp.actors)
            actor_projects_counts = {}
            for ps in sp.actors.values():
                for p in ps:
                    actor_projects_counts[p] = actor_projects_counts.get(p, 0) + 1
            actor_projects = sorted(actor_projects_counts.keys())
            effective_threads = {tid: pid for tid, pid in sp.threads.items() if tid not in sp.denied}
            explicit_by_proj = {}
            for pid in effective_threads.values():
                explicit_by_proj[pid] = explicit_by_proj.get(pid, 0) + 1
            actors_summary = sorted((canonical_sha(actor), sorted(ps)) for actor, ps in sp.actors.items())
            has_any_grant = bool(
                sp.enabled
                and actor_projects
                and (sp.inherit or any(explicit_by_proj.get(pid, 0) > 0 for pid in actor_projects))
            )
            grant_mode = (
                "disabled" if not has_any_grant
                else ("v1_inherit_projects" if sp.inherit else "v1_explicit_threads_only")
            )
            sources_out[sid] = {
                "enabled": has_any_grant,
                "adapter": sp.adapter,
                "grant_mode": grant_mode,
                "explicit_thread_count": len(effective_threads),
                "denied_count": len(sp.denied),
                "path_alias_count": 0,
                "actor_count": actor_count,
                "v1_actor_projects_counts": actor_projects_counts,
                "v1_explicit_by_project": explicit_by_proj,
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
                    "effective_threads_sha256": canonical_sha(sorted(effective_threads.items())),
                    "denied_sha256": canonical_sha(sorted(sp.denied)),
                }),
            }

        raw_policy_digest = canonical_sha({
            "mode": "v1",
            "projects_sha256": canonical_sha(raw_projects_doc),
            "codex_sha256": canonical_sha(codex_raw) if codex_raw is not None else None,
            "agent_v1_digest": agent_v1_digest,
        })

    # Discover live worktrees via runtime's own catalog.repositories
    discovered = catalog.repositories.discover_all()
    projects_out = []
    project_scope_digests = {}
    worktree_scopes = []

    for pid in sorted(catalog.projects):
        proj = catalog.projects[pid]
        info = discovered.get(pid, {})
        wt_list = info.get("worktrees") or []
        valid_wts = [w for w in wt_list if w.get("state") == "valid"]
        invalid_wts = [w for w in wt_list if w.get("state") != "valid"]
        auth_kind = "repository" if proj.repository_id is not None else "directory"

        # Match candidates.py lines 53-68 EXACTLY:
        # v2 defaults None -> docs/candidates/chatgpt; v1 requires explicit candidate_directory!
        if mode == "v2":
            eff_cand_dir = proj.candidate_directory or "docs/candidates/chatgpt"
        else:
            eff_cand_dir = proj.candidate_directory
        if eff_cand_dir is not None:
            cand_parts = tuple(p for p in eff_cand_dir.strip("/").split("/") if p)
            cand_probe_files = ("example.md", "report-1.md", "a.md", "0.md")
            cand_excluded = bool(
                not cand_parts
                or path_excluded(cand_parts, proj.exclude)
                or all(path_excluded((*cand_parts, fn), proj.exclude) for fn in cand_probe_files)
            )
            candidate_enabled = not cand_excluded
        else:
            candidate_enabled = False

        # Detect blanket all-files exclude (e.g. exclude: ["*"] or ["**"] with no !allowlist exceptions)
        # using structurally diverse filenames so partial excludes like ["*.txt"] or ["_*.md"] stay accessible.
        has_allow_rule = any(p.startswith("!") for p in proj.exclude)
        all_excl_probes = (
            ("README.md",),
            ("alpha.json",),
            ("beta.py",),
            ("gamma.txt",),
            ("Makefile",),
            ("a",),
            ("0",),
            ("dir1", "file1.md"),
            ("sub", "item.bin"),
        )
        files_all_excluded = bool(
            not has_allow_rule
            and all(path_excluded(parts, proj.exclude) for parts in all_excl_probes)
        )

        # Collect ALL valid worktree roots + project root for boundary protection checks
        wt_roots = sorted({str(proj.root.resolve()), *(str(Path(w["root"]).resolve()) for w in valid_wts if w.get("root"))})
        worktree_scopes.append({
            "project_id": proj.id,
            "exclude": list(proj.exclude),
            "roots": wt_roots,
        })

        # Capture valid worktree identities without volatile HEAD/branch/mtime so normal git commits
        # remain stable while adding, deregistering, moving, or invalidating a worktree invalidates scope.
        valid_worktree_identities = sorted(
            {
                (
                    str(w.get("id") or w.get("worktree_id") or ""),
                    canonical_sha(str(Path(w["root"]).resolve())) if w.get("root") else "",
                    str(w.get("state") or ""),
                    str(w.get("repository_id") or ""),
                )
                for w in valid_wts
            }
        )
        valid_worktree_ids = sorted(
            {str(w.get("id") or w.get("worktree_id") or "") for w in valid_wts if (w.get("id") or w.get("worktree_id"))}
        )

        scope_payload = {
            "id": proj.id,
            "root": str(proj.root),
            "auth_kind": auth_kind,
            "repository_id": proj.repository_id,
            "directory_identity": proj.directory_identity,
            "exclude": list(proj.exclude),
            "allow_hidden": list(proj.allow_hidden),
            "candidate_directory": eff_cand_dir,
            "candidate_enabled": candidate_enabled,
            "files_all_excluded": files_all_excluded,
            "valid_worktrees": valid_worktree_identities,
            "workspace_fingerprint": info.get("fingerprint"),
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
            "candidate_directory": eff_cand_dir,
            "candidate_enabled": candidate_enabled,
            "files_all_excluded": files_all_excluded,
            "worktree_count": len(wt_list),
            "valid_worktree_count": len(valid_wts),
            "valid_worktree_ids": valid_worktree_ids,
            "invalid_worktree_states": sorted({w.get("state") for w in invalid_wts if w.get("state")}),
            "project_scope_digest": p_digest,
        })

    # File capabilities (read-only; strictly honor files_all_excluded & candidate_enabled!)
    all_pids = [p["id"] for p in projects_out]
    file_accessible_pids = [p["id"] for p in projects_out if not p["files_all_excluded"]]
    excluded_all_files_pids = [p["id"] for p in projects_out if p["files_all_excluded"]]
    candidate_enabled_pids = [p["id"] for p in projects_out if p["candidate_enabled"]]

    file_save_cfg = None
    file_save_error_code = None
    if ns.file_config:
        try:
            from peters_mcp.file_config import read_file_config
            file_save_cfg = read_file_config(ns.file_config)
        except Exception as exc:
            file_save_error_code = getattr(exc, "code", None) or type(exc).__name__

    export_cfg = None
    export_error_code = None
    if ns.file_export_config:
        try:
            from peters_mcp.file_export import read_export_config
            export_cfg = read_export_config(ns.file_export_config)
        except Exception as exc:
            export_error_code = getattr(exc, "code", None) or type(exc).__name__

    chunked_cfg = None
    chunked_error_code = None
    if ns.chunked_export_config:
        try:
            from peters_mcp.chunked_export_config import read_chunked_export_config
            chunked_cfg = read_chunked_export_config(ns.chunked_export_config)
        except Exception as exc:
            chunked_error_code = getattr(exc, "code", None) or type(exc).__name__

    native_save_enabled = bool(file_save_cfg and file_save_cfg.enabled and not effective_inspection_only and file_accessible_pids)
    native_save_mode = (
        "enabled" if native_save_enabled
        else ("inspection_only" if (effective_inspection_only and ns.file_config) else "disabled")
    )
    orig_export_enabled = bool(export_cfg and export_cfg.enabled and not effective_inspection_only and file_accessible_pids)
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

    # Normalized full file-save source map (hosts AND allowed address lists, never just keys!)
    normalized_save_sources = (
        {host: (list(addrs) if addrs is not None else None) for host, addrs in sorted(file_save_cfg.sources_map.items())}
        if file_save_cfg else {}
    )

    enabled_sources = [sid for sid in ("codex", "antigravity", "codeg", "deepseek") if sources_out[sid]["enabled"]]
    file_proj_digests = {pid: project_scope_digests[pid] for pid in file_accessible_pids}
    cand_proj_digests = {pid: project_scope_digests[pid] for pid in candidate_enabled_pids}

    capabilities_out = {
        "project_files_read": {
            "enabled": bool(file_accessible_pids),
            "mode": "enabled" if file_accessible_pids else "disabled",
            "registered_project_ids": all_pids,
            "authorized_project_ids": file_accessible_pids,
            "excluded_all_files_project_ids": excluded_all_files_pids,
            "detail": (
                f"UTF-8 文本读取/搜索与 Worktree 发现，文件可访问 {len(file_accessible_pids)}/{len(all_pids)} 个项目"
                + (f"（全路径排除：{', '.join(excluded_all_files_pids)}）" if excluded_all_files_pids else "")
            ),
            "capability_scope_digest": canonical_sha({
                "cap": "project_files_read",
                "projects": file_proj_digests,
                "excluded_all": excluded_all_files_pids,
                "shared": shared_security_digest,
            }),
        },
        "candidate_markdown": {
            "enabled": bool(candidate_enabled_pids),
            "mode": "enabled" if candidate_enabled_pids else "disabled",
            "registered_project_ids": all_pids,
            "authorized_project_ids": candidate_enabled_pids,
            "candidate_directories": {p["id"]: p["candidate_directory"] for p in projects_out if p["candidate_enabled"]},
            "detail": f"新建候选 Markdown（需客户端写确认、不覆盖），实际启用 {len(candidate_enabled_pids)}/{len(all_pids)} 个项目",
            "capability_scope_digest": canonical_sha({
                "cap": "candidate_markdown",
                "dirs": {p["id"]: p["candidate_directory"] for p in projects_out if p["candidate_enabled"]},
                "projects": cand_proj_digests,
                "shared": shared_security_digest,
            }),
        },
        "agent_history": {
            "enabled": bool(enabled_sources and all_pids),
            "mode": mode if enabled_sources else "disabled",
            "registered_project_ids": all_pids,
            "authorized_project_ids": all_pids if enabled_sources else [],
            "enabled_sources": enabled_sources,
            "host_level_unscoped_sources": [
                sid for sid in ("codex", "antigravity", "codeg", "deepseek")
                if (sources_out[sid].get("unscoped_explicit_thread_count") or 0) > 0
            ],
            "detail": (
                f"{mode} 模式，已启用 {len(enabled_sources)} 个来源: {', '.join(enabled_sources) or '无'}"
                + (
                    f"（含主机级未归属项目显式会话：{sources_out['codex'].get('unscoped_explicit_thread_count', 0)} 条，不摊入项目矩阵）"
                    if (sources_out.get("codex") or {}).get("unscoped_explicit_thread_count", 0) > 0
                    else ""
                )
            ),
            "capability_scope_digest": canonical_sha({
                "cap": "agent_history",
                "mode": mode,
                "projects": {pid: project_scope_digests[pid] for pid in all_pids},
                "sources": {sid: sources_out[sid]["source_scope_digest"] for sid in ("codex", "antigravity", "codeg", "deepseek")},
                "shared": shared_security_digest,
            }),
        },
        "native_file_save": {
            "enabled": native_save_enabled,
            "mode": native_save_mode,
            "registered_project_ids": all_pids,
            "authorized_project_ids": file_accessible_pids if native_save_enabled else [],
            "excluded_all_files_project_ids": excluded_all_files_pids if native_save_enabled else [],
            "allowed_source_hosts_count": len(normalized_save_sources),
            "special_exceptions_count": len(file_save_cfg.special_exceptions) if file_save_cfg else 0,
            "config_error_code": file_save_error_code,
            "detail": (
                f"已启用原生文件保存（文件可访问 {len(file_accessible_pids)}/{len(all_pids)} 个项目，{len(normalized_save_sources)} 个来源域名）"
                if native_save_enabled else (
                    "只读检视态（--file-inspection-only 或 enabled=false，禁止新写入）"
                    if native_save_mode == "inspection_only" else "未启用"
                )
            ),
            "capability_scope_digest": canonical_sha({
                "cap": "native_file_save",
                "enabled": native_save_enabled,
                "mode": native_save_mode,
                "projects": file_proj_digests if native_save_enabled else {},
                "excluded_all": excluded_all_files_pids if native_save_enabled else [],
                "sources_map_sha256": canonical_sha(normalized_save_sources),
                "exceptions": list(file_save_cfg.special_exceptions) if file_save_cfg else [],
                "min_free_bytes": file_save_cfg.min_free_bytes if file_save_cfg else 0,
                "max_workers": file_save_cfg.max_workers if file_save_cfg else 0,
                "control_sha256": canonical_sha(str(file_save_cfg.control_directory)) if file_save_cfg else None,
                "spools_sha256": canonical_sha([str(r) for r in file_save_cfg.spool_roots]) if file_save_cfg else None,
                "shared": shared_security_digest,
            }),
        },
        "original_file_export": {
            "enabled": orig_export_enabled,
            "mode": orig_export_mode,
            "registered_project_ids": all_pids,
            "authorized_project_ids": file_accessible_pids if orig_export_enabled else [],
            "excluded_all_files_project_ids": excluded_all_files_pids if orig_export_enabled else [],
            "max_file_bytes": export_cfg.max_file_bytes if export_cfg else 0,
            "config_error_code": export_error_code,
            "detail": (
                f"已启用单次原件导出（上限 {export_cfg.max_file_bytes:,} 字节，文件可访问 {len(file_accessible_pids)}/{len(all_pids)} 个项目）"
                if orig_export_enabled else "未启用"
            ),
            "capability_scope_digest": canonical_sha({
                "cap": "original_file_export",
                "enabled": orig_export_enabled,
                "mode": orig_export_mode,
                "projects": file_proj_digests if orig_export_enabled else {},
                "excluded_all": excluded_all_files_pids if orig_export_enabled else [],
                "max_file_bytes": export_cfg.max_file_bytes if export_cfg else 0,
                "min_free_bytes": export_cfg.min_free_bytes if export_cfg else 0,
                "profile_id": export_cfg.profile_id if export_cfg else None,
                "spool_sha256": canonical_sha(str(export_cfg.spool_root)) if export_cfg else None,
                "shared": shared_security_digest,
            }),
        },
        "chunked_file_export": {
            "enabled": chunked_enabled,
            "mode": chunked_mode,
            "registered_project_ids": all_pids,
            "authorized_project_ids": file_accessible_pids if chunked_enabled else [],
            "excluded_all_files_project_ids": excluded_all_files_pids if chunked_enabled else [],
            "max_file_bytes": chunked_cfg.max_file_bytes if chunked_cfg else 0,
            "protocol_version": chunked_cfg.protocol_version if chunked_cfg else None,
            "config_error_code": chunked_error_code,
            "detail": (
                f"已启用分片原件导出 {chunked_cfg.protocol_version}（上限 {chunked_cfg.max_file_bytes:,} 字节，文件可访问 {len(file_accessible_pids)}/{len(all_pids)} 个项目）"
                if chunked_enabled else "未启用"
            ),
            "capability_scope_digest": canonical_sha({
                "cap": "chunked_file_export",
                "enabled": chunked_enabled,
                "mode": chunked_mode,
                "projects": file_proj_digests if chunked_enabled else {},
                "excluded_all": excluded_all_files_pids if chunked_enabled else [],
                "max_file_bytes": chunked_cfg.max_file_bytes if chunked_cfg else 0,
                "min_free_bytes": chunked_cfg.min_free_bytes if chunked_cfg else 0,
                "protocol_version": chunked_cfg.protocol_version if chunked_cfg else None,
                "orig_export_digest": canonical_sha(export_cfg.max_file_bytes if export_cfg else 0),
                "shared": shared_security_digest,
            }),
        },
    }

    # Comprehensive host security boundary digest (bound by negative_security checks!)
    host_security_boundary_digest = canonical_sha({
        "mode": mode,
        "raw_policy_digest": raw_policy_digest,
        "v2_generation_content_sha256": v2_generation_content_sha256,
        "access_boundary_digest": access_boundary["digest"],
        "file_inspection_only": effective_inspection_only,
        "capabilities": {cid: capabilities_out[cid]["capability_scope_digest"] for cid in sorted(capabilities_out)},
    })

    # Build Project x Source authorization matrix & per-cell scope digests
    for pid in all_pids:
        project_sources_out[pid] = {}
        for sid in ("codex", "antigravity", "codeg", "deepseek"):
            src = sources_out[sid]
            actor_count = 0
            auth_actor_count = 0
            actor_uniform = True
            grant_detail = ""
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
                    # Host-level unscoped explicit threads (project_id=None) are NEVER returned when
                    # querying a specific project_id in native v0.5.8; track them at source level only!
                    explicit_n = codex_explicit_by_proj.get(pid, 0)
                    authorized = bool(explicit_n > 0)
                    cell_grant = "v1_explicit_threads_only" if authorized else "disabled"
            else:
                actor_count = src.get("actor_count", 0)
                auth_actor_count = (src.get("v1_actor_projects_counts") or {}).get(pid, 0)
                actor_uniform = (actor_count <= 1 or auth_actor_count in (0, actor_count))
                explicit_n = (src.get("v1_explicit_by_project") or {}).get(pid, 0)
                if not src["enabled"] or auth_actor_count == 0:
                    authorized = False
                    cell_grant = "disabled"
                elif src["grant_mode"] == "v1_inherit_projects":
                    authorized = True
                    cell_grant = "v1_inherit_projects"
                else:
                    authorized = bool(explicit_n > 0)
                    cell_grant = "v1_explicit_threads_only" if authorized else "disabled"
                if authorized and not actor_uniform:
                    grant_detail = f"v1_partial_actors:{auth_actor_count}/{actor_count}"

            item_digest = canonical_sha({
                "project_id": pid,
                "source_id": sid,
                "authorized": authorized,
                "grant_mode": cell_grant,
                "grant_detail": grant_detail,
                "authorized_actor_count": auth_actor_count,
                "actor_count": actor_count,
                "project_scope_digest": project_scope_digests[pid],
                "source_scope_digest": src["source_scope_digest"],
                "shared_security_digest": shared_security_digest,
            })
            project_sources_out[pid][sid] = {
                "authorized": authorized,
                "grant_mode": cell_grant,
                "grant_detail": grant_detail,
                "explicit_thread_count": explicit_n,
                "actor_count": actor_count,
                "authorized_actor_count": auth_actor_count,
                "actor_scope_uniform": actor_uniform,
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

    clean_sources = {}
    for sid, s in sources_out.items():
        clean_sources[sid] = {k: v for k, v in s.items() if not k.startswith("v1_")}

    print(json.dumps({
        "ok": True,
        "port": ns.port,
        "unrecognized_server_args_count": unrecognized_count,
        "policy": {
            "mode": mode,
            "full_policy_digest": raw_policy_digest,
            "v2_pointer_sha256": v2_pointer_sha256,
            "v2_generation_content_sha256": v2_generation_content_sha256,
            "host_security_boundary_digest": host_security_boundary_digest,
            "access_boundary_digest": access_boundary["digest"],
            "file_inspection_only": effective_inspection_only,
            "bundle_inspection_only": bool(BUNDLE_INSPECTION_ONLY),
            "lint_findings": lint_findings,
        },
        "projects": projects_out,
        "worktree_scopes": worktree_scopes,
        "sources": clean_sources,
        "project_sources": project_sources_out,
        "capabilities": capabilities_out,
    }, ensure_ascii=False))

if __name__ == "__main__":
    main()
"""


def _same_dir_identity(a: Path, b: Path) -> bool:
    try:
        ra = a.expanduser().resolve()
        rb = b.expanduser().resolve()
        if ra != rb:
            return False
        sa = ra.stat()
        sb = rb.stat()
        return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)
    except OSError:
        return False


def _extract_entry_runtime_dir(argv: list[str], workdir: str | None = None) -> Path | None:
    """Locate the actual runtime directory bound by ProgramArguments (e.g. parent of run_release.py)."""
    for tok in argv:
        if os.path.basename(tok) == "run_release.py":
            return Path(tok).expanduser().resolve().parent
    if workdir:
        return Path(workdir).expanduser().resolve()
    return None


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


def _live_process_cwd(pid: int) -> Path | None:
    """Inspect live process CWD on macOS via lsof (same-UID read-only)."""
    lsof_bin = "/usr/sbin/lsof" if Path("/usr/sbin/lsof").is_file() else "lsof"
    try:
        res = subprocess.run(
            [lsof_bin, "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        if line.startswith("n") and len(line) > 1:
            return Path(line[1:]).resolve()
    return None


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


def _best_effort_git_worktrees(repo_root: Path) -> list[str]:
    """Best-effort read-only git worktree list for offline boundary checks."""
    if not repo_root.is_dir():
        return []
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_root), "worktree", "list", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0:
            return []
        roots: list[str] = []
        for line in res.stdout.splitlines():
            if line.startswith("worktree "):
                raw = line[len("worktree ") :].strip()
                if raw:
                    roots.append(str(Path(raw).expanduser().resolve()))
        return roots
    except (OSError, subprocess.SubprocessError):
        return []


def _collect_offline_scopes(state_dir: Path, output_dir: Path | None = None) -> list[dict[str, Any]]:
    """Collect known project/worktree scopes from existing snapshots & verified local status."""
    by_pid: dict[str, dict[str, Any]] = {}

    def _merge(pid: str, exclude: list[str], roots: list[str]) -> None:
        entry = by_pid.setdefault(pid, {"project_id": pid, "exclude": list(exclude), "roots": set()})
        if exclude and not entry["exclude"]:
            entry["exclude"] = list(exclude)
        for r in roots:
            if r:
                entry["roots"].add(str(Path(r).expanduser().resolve()))

    # 1. Previously verified local worktree scopes (if present and intact)
    if output_dir is not None:
        local_st = output_dir / ".local-inspect-status.json"
        if local_st.is_file() and not local_st.is_symlink():
            try:
                doc = read_json_strict(local_st)
                if verify_self_sha256(doc) and isinstance(doc.get("worktree_scopes"), list):
                    for sc in doc["worktree_scopes"]:
                        if isinstance(sc, dict) and sc.get("project_id"):
                            _merge(str(sc["project_id"]), list(sc.get("exclude") or []), list(sc.get("roots") or []))
            except Exception:
                pass

    # 2. All valid host snapshots present in state_dir (plus best-effort linked git worktrees on this host)
    hosts_root = state_dir / "hosts"
    if hosts_root.is_dir() and not hosts_root.is_symlink():
        for entry in sorted(hosts_root.iterdir()):
            if entry.name.startswith(".") or not entry.is_dir() or entry.is_symlink():
                continue
            snap_path = entry / "snapshot.json"
            if not snap_path.is_file() or snap_path.is_symlink():
                continue
            try:
                snap = read_json_strict(snap_path)
                if not verify_self_sha256(snap):
                    continue
                for p in snap.get("projects") or []:
                    if not isinstance(p, dict) or not p.get("id") or not p.get("root"):
                        continue
                    proot = Path(str(p["root"])).expanduser().resolve()
                    roots = [str(proot), *_best_effort_git_worktrees(proot)]
                    _merge(str(p["id"]), list(p.get("exclude") or []), roots)
            except Exception:
                continue

    return [
        {"project_id": pid, "exclude": info["exclude"], "roots": sorted(info["roots"])}
        for pid, info in sorted(by_pid.items())
    ]


def verify_offline_write_boundaries(
    state_dir: Path,
    output_dir: Path | None = None,
    *,
    check_state_dir: bool = True,
    check_output_dir: bool = True,
    runtime_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify state_dir and/or output_dir when running offline/synthetic without a LaunchAgent plist."""
    state_dir = state_dir.expanduser().resolve()
    out_resolved = output_dir.expanduser().resolve() if output_dir is not None else None
    rt_resolved = runtime_dir.expanduser().resolve() if runtime_dir is not None else None

    if check_output_dir and out_resolved is not None and paths_overlap(out_resolved, state_dir):
        raise RuntimeError(f"Refusing write: output_dir {out_resolved} overlaps shared state_dir {state_dir}")
    if rt_resolved is not None:
        if check_state_dir and paths_overlap(state_dir, rt_resolved):
            raise RuntimeError(f"Refusing write: state_dir {state_dir} overlaps runtime_dir {rt_resolved}")
        if check_output_dir and out_resolved is not None and paths_overlap(out_resolved, rt_resolved):
            raise RuntimeError(f"Refusing write: output_dir {out_resolved} overlaps runtime_dir {rt_resolved}")

    scopes = _collect_offline_scopes(state_dir, out_resolved)
    if check_state_dir:
        ok_s, iss_s = check_target_boundary(
            state_dir,
            scopes,
            allow_excluded_subdir=False,
            probe_filenames=DEFAULT_OUTPUT_FILENAMES,
        )
        if not ok_s:
            raise RuntimeError(f"Refusing write to state_dir: {', '.join(iss_s)}")
    if check_output_dir and out_resolved is not None:
        ok_o, iss_o = check_target_boundary(
            out_resolved,
            scopes,
            allow_excluded_subdir=True,
            forbid_overlap_with=state_dir,
            probe_filenames=DEFAULT_OUTPUT_FILENAMES,
        )
        if not ok_o:
            raise RuntimeError(f"Refusing write to output_dir: {', '.join(iss_o)}")
    return {"snapshot": None, "worktree_scopes": scopes}


def _try_write_local_inspect_status(
    *,
    output_dir: Path | None,
    state_dir: Path,
    runtime_dir: Path,
    host_id: str,
    captured_at: str,
    attempt_ok: bool,
    error_codes: list[str],
    probe_error_code: str | None,
    runtime_error_code: str | None,
    published_seq: int | None,
    scope_verified: bool,
    output_boundary_ok: bool | None,
    worktree_scopes: list[dict[str, Any]],
) -> None:
    """Persist strictly local inspect outcome (0600) ONLY into a provably safe output_dir.

    When live scope verification failed, NEVER creates files in an unverified directory;
    only updates an already-verified `.local-inspect-status.json` for the same (host_id, output_dir)
    after re-checking against previously verified worktree scopes and state_dir snapshots.
    """
    if output_dir is None:
        return
    if paths_overlap(output_dir, state_dir) or paths_overlap(output_dir, runtime_dir):
        return

    status_path = output_dir / ".local-inspect-status.json"
    prev_doc: dict[str, Any] | None = None
    if status_path.is_file() and not status_path.is_symlink():
        try:
            loaded = read_json_strict(status_path)
            if (
                verify_self_sha256(loaded)
                and loaded.get("host_id") == host_id
                and loaded.get("verified_output_dir") == str(output_dir)
            ):
                prev_doc = loaded
        except Exception:
            prev_doc = None

    if scope_verified and output_boundary_ok is True:
        retained_scopes = worktree_scopes
    else:
        # Unverified current scope: ONLY update an existing previously-verified local status file
        if prev_doc is None:
            return
        prior_scopes = _collect_offline_scopes(state_dir, output_dir)
        ok_o, _ = check_target_boundary(
            output_dir,
            prior_scopes,
            allow_excluded_subdir=True,
            forbid_overlap_with=state_dir,
            probe_filenames=DEFAULT_OUTPUT_FILENAMES,
        )
        if not ok_o:
            return
        retained_scopes = list(prev_doc.get("worktree_scopes") or [])

    doc = with_self_sha256({
        "schema_version": 1,
        "host_id": host_id,
        "verified_output_dir": str(output_dir),
        "last_attempt_at_utc": captured_at,
        "last_attempt_ok": attempt_ok,
        "last_error_codes": sorted(set(error_codes)),
        "last_probe_error_code": probe_error_code,
        "last_runtime_error_code": runtime_error_code,
        "last_published_snapshot_seq": (
            published_seq if published_seq is not None else (prev_doc.get("last_published_snapshot_seq") if prev_doc else None)
        ),
        "worktree_scopes": retained_scopes,
    })
    try:
        atomic_write_json(status_path, doc, mode=0o600)
    except OSError:
        pass


def inspect_host(
    profile: dict[str, Any],
    *,
    probe_coverage: bool = False,
    direct_argv: list[str] | None = None,
    skip_live_service_checks: bool = False,
    write_snapshot: bool = True,
    state_dir_override: Path | None = None,
    output_dir_override: Path | None = None,
    return_worktree_scopes: bool = False,
) -> dict[str, Any]:
    """Inspect a host's live runtime, effective permissions, capabilities, and health."""
    host_id = validate_host_id(profile["host_id"])
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()
    # Preserve .venv/bin/python symlink (never .resolve() a venv python binary!)
    python_bin = Path(os.path.abspath(os.path.expanduser(str(profile["python_bin"]))))
    raw_state = state_dir_override if state_dir_override is not None else profile["state_dir"]
    state_dir = Path(raw_state).expanduser().resolve()
    raw_out = output_dir_override if output_dir_override is not None else profile.get("output_dir")
    output_dir = Path(raw_out).expanduser().resolve() if raw_out else None

    issues: list[str] = []

    # 1. Verify runtime payload byte-for-byte BEFORE importing any code from runtime_dir
    runtime_manifest: dict[str, Any] = {}
    verified_clean = False
    runtime_error_code = None
    try:
        runtime_manifest = verify_runtime_payload(runtime_dir, ignore_top=("work",))
        verified_clean = True
    except Exception:
        runtime_error_code = "runtime_payload_unverified"
        issues.append("runtime_payload_unverified")

    # 2. Read LaunchAgent plist (or direct_argv for isolated testing)
    plist_argv: list[str] = []
    plist_workdir: str | None = None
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
            plist_workdir = plist_doc.get("WorkingDirectory")
            launch_label = launch_label or plist_doc.get("Label")
            process_type = plist_doc.get("ProcessType")
            if "-B" not in plist_argv:
                issues.append("plist_missing_dash_B")
    else:
        issues.append("origin_plist_not_configured")

    # 3. Cross-verify entry script runtime_dir & plist WorkingDirectory against profile.runtime_dir
    entry_runtime_dir = _extract_entry_runtime_dir(plist_argv, plist_workdir)
    entry_matches_profile = bool(entry_runtime_dir is not None and _same_dir_identity(entry_runtime_dir, runtime_dir))
    if plist_argv and not entry_matches_profile:
        issues.append("runtime_dir_entry_mismatch")
    workdir_matches_profile = True
    if plist_workdir is not None and not _same_dir_identity(Path(plist_workdir), runtime_dir):
        workdir_matches_profile = False
        issues.append("plist_workdir_runtime_mismatch")

    # 4. Check live process, plist-vs-live parity, live CWD, tunnel, and HTTP 401 gate
    pid = None
    started_at = None
    live_args_str = None
    plist_matches_live = None
    live_cwd_matches = None
    tunnel_label = profile.get("tunnel_label")
    tunnel_pid = None
    tunnel_alive = None
    http_status = None

    if not skip_live_service_checks:
        if not launch_label:
            issues.append("origin_label_not_configured")
            plist_matches_live = False
            live_cwd_matches = False
        else:
            pid = _launchctl_pid(launch_label)
            if pid is None:
                issues.append("origin_service_down")
                plist_matches_live = False
                live_cwd_matches = False
            else:
                started_at, live_args_str = _ps_process_info(pid)
                if not plist_argv:
                    plist_matches_live = False
                elif live_args_str is None:
                    plist_matches_live = False
                    issues.append("live_ps_args_unverified")
                else:
                    expected_str = " ".join(plist_argv).strip()
                    plist_matches_live = (live_args_str == expected_str)
                    if not plist_matches_live:
                        issues.append("plist_live_args_drift")
                live_cwd = _live_process_cwd(pid)
                if live_cwd is None:
                    live_cwd_matches = False
                    issues.append("live_cwd_unverified")
                else:
                    live_cwd_matches = _same_dir_identity(live_cwd, runtime_dir)
                    if not live_cwd_matches:
                        issues.append("live_cwd_runtime_mismatch")
    if not skip_live_service_checks and tunnel_label:
        tunnel_pid = _launchctl_pid(tunnel_label)
        tunnel_alive = bool(tunnel_pid is not None and tunnel_pid > 0)
        if not tunnel_alive:
            issues.append("tunnel_service_down")

    runtime_binding_verified = bool(
        verified_clean
        and entry_matches_profile
        and workdir_matches_profile
        and (skip_live_service_checks or (plist_matches_live is True and live_cwd_matches is True))
    )
    if not runtime_binding_verified and not issues:
        issues.append("runtime_binding_unverified")

    # 5. Run isolated read-only `-B` subprocess ONLY when FULL runtime_binding_verified is True!
    probe_result: dict[str, Any] = {}
    probe_error_code = None
    local_probe_stderr = None
    if not plist_argv:
        issues.append("no_server_argv_to_probe")
        probe_error_code = "no_server_argv_to_probe"
    elif not runtime_binding_verified:
        probe_error_code = "runtime_untrusted_for_probe"
        issues.append("runtime_probe_skipped_unverified")
    else:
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
            probe_error_code = "runtime_policy_probe_failed"
            issues.append("runtime_policy_probe_failed")
            local_probe_stderr = (proc.stderr or proc.stdout).strip()[:2000]
        else:
            probe_result = json.loads(proc.stdout)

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
        if cap.get("config_error_code"):
            issues.append(f"capability_config_error:{cap_id}")
    if probe_result.get("unrecognized_server_args_count", 0) > 0:
        issues.append(f"unrecognized_server_args_count:{probe_result['unrecognized_server_args_count']}")

    projects = probe_result.get("projects") or []
    worktree_scopes = probe_result.get("worktree_scopes") or []
    scope_verified = bool(runtime_binding_verified and probe_result.get("ok") is True)

    # 6. CRITICAL SECURITY CHECK: verify state_dir & output_dir against ALL projects + valid worktrees + runtime_dir!
    state_boundary_ok = False
    state_boundary_issues: list[str] = []
    output_boundary_ok = None
    output_boundary_issues: list[str] = []

    if scope_verified:
        state_boundary_ok, state_boundary_issues = check_target_boundary(
            state_dir,
            worktree_scopes,
            allow_excluded_subdir=False,
            forbid_overlap_with=runtime_dir,
            probe_filenames=DEFAULT_OUTPUT_FILENAMES,
        )
        for code in state_boundary_issues:
            issues.append(f"state_dir_{code}")
        if output_dir is not None:
            output_boundary_ok, output_boundary_issues = check_target_boundary(
                output_dir,
                worktree_scopes,
                allow_excluded_subdir=True,
                forbid_overlap_with=state_dir,
                probe_filenames=DEFAULT_OUTPUT_FILENAMES,
            )
            if paths_overlap(output_dir, runtime_dir):
                output_boundary_ok = False
                output_boundary_issues = sorted(set([*output_boundary_issues, "target_overlaps_runtime_dir"]))
            for code in output_boundary_issues:
                issues.append(f"output_dir_{code}")
    else:
        state_boundary_issues = ["scope_unavailable_cannot_verify_boundary"]
        if output_dir is not None:
            output_boundary_ok = False
            output_boundary_issues = ["scope_unavailable_cannot_verify_boundary"]

    total_wt_roots = sum(len(s.get("roots") or []) for s in worktree_scopes)
    snapshot_path = state_dir / "hosts" / host_id / "snapshot.json"
    seq = _next_snapshot_seq(snapshot_path)
    captured_at = utc_iso()
    ops_tool = compute_ops_tool_provenance()

    # Keep shared snapshot strictly minimal: opaque error codes only (zero raw stderr text!)
    snapshot = with_self_sha256({
        "schema_version": SCHEMA_VERSION,
        "acceptance_contract_version": ACCEPTANCE_CONTRACT_VERSION,
        "snapshot_seq": seq,
        "captured_at_utc": captured_at,
        "host_id": host_id,
        "display_name": profile["display_name"],
        "chatgpt_plugin_name": profile.get("chatgpt_plugin_name") or "",
        "ops_tool": ops_tool,
        "runtime": {
            "snapshot_id": runtime_manifest.get("snapshot_id"),
            "bundle_mode": runtime_manifest.get("bundle_mode"),
            "content_fingerprint": runtime_manifest.get("content_fingerprint"),
            "source_content_fingerprint": runtime_manifest.get("source_content_fingerprint"),
            "file_count": len(runtime_manifest.get("files") or ()),
            "verified_clean": verified_clean,
            "runtime_error_code": runtime_error_code,
            "entry_runtime_dir_matches_profile": entry_matches_profile,
            "plist_workdir_matches_profile": workdir_matches_profile,
            "live_cwd_matches_runtime_dir": live_cwd_matches,
            "runtime_binding_verified": runtime_binding_verified,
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
            "v2_pointer_sha256": policy_info.get("v2_pointer_sha256"),
            "v2_generation_content_sha256": policy_info.get("v2_generation_content_sha256"),
            "host_security_boundary_digest": policy_info.get("host_security_boundary_digest"),
            "access_boundary_digest": policy_info.get("access_boundary_digest"),
            "file_inspection_only": policy_info.get("file_inspection_only"),
            "lint_findings": policy_info.get("lint_findings") or [],
        },
        "boundary_check": {
            "scope_verified": scope_verified,
            "checked_project_roots_count": len(worktree_scopes),
            "checked_worktree_roots_count": total_wt_roots,
            "state_dir_outside_all_worktrees": state_boundary_ok,
            "output_dir_protected_from_mcp": output_boundary_ok,
            "output_dir_issues": output_boundary_issues,
        },
        "projects": projects,
        "sources": probe_result.get("sources") or {},
        "project_sources": probe_result.get("project_sources") or {},
        "capabilities": probe_result.get("capabilities") or {},
        "probe_error_code": probe_error_code,
        "health": {
            "ok": len(issues) == 0,
            "issues": sorted(set(issues)),
        },
    })

    # Write local diagnostic error ONLY to safe local output_dir (never shared iCloud)
    if local_probe_stderr and output_dir is not None and output_boundary_ok:
        try:
            atomic_write_bytes(output_dir / "last-inspect-error.local.txt", local_probe_stderr.encode("utf-8"), mode=0o600)
        except OSError:
            pass

    if write_snapshot:
        if not scope_verified:
            _try_write_local_inspect_status(
                output_dir=output_dir,
                state_dir=state_dir,
                runtime_dir=runtime_dir,
                host_id=host_id,
                captured_at=captured_at,
                attempt_ok=False,
                error_codes=issues,
                probe_error_code=probe_error_code,
                runtime_error_code=runtime_error_code,
                published_seq=None,
                scope_verified=False,
                output_boundary_ok=output_boundary_ok,
                worktree_scopes=worktree_scopes,
            )
            raise RuntimeError(
                f"Refusing to publish snapshot to {state_dir}: unable to verify authorized project/worktree boundary "
                f"(probe_error_code={probe_error_code or 'unknown'})"
            )
        if not state_boundary_ok:
            _try_write_local_inspect_status(
                output_dir=output_dir,
                state_dir=state_dir,
                runtime_dir=runtime_dir,
                host_id=host_id,
                captured_at=captured_at,
                attempt_ok=False,
                error_codes=issues,
                probe_error_code=probe_error_code,
                runtime_error_code=runtime_error_code,
                published_seq=None,
                scope_verified=scope_verified,
                output_boundary_ok=output_boundary_ok,
                worktree_scopes=worktree_scopes,
            )
            raise RuntimeError(
                f"Refusing to write shared snapshot into state_dir {state_dir}: {', '.join(state_boundary_issues)}"
            )
        snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(snapshot_path.parent, 0o700)
        atomic_write_json(snapshot_path, snapshot, mode=0o600)
        _try_write_local_inspect_status(
            output_dir=output_dir,
            state_dir=state_dir,
            runtime_dir=runtime_dir,
            host_id=host_id,
            captured_at=captured_at,
            attempt_ok=bool(len(issues) == 0),
            error_codes=issues,
            probe_error_code=probe_error_code,
            runtime_error_code=runtime_error_code,
            published_seq=seq,
            scope_verified=scope_verified,
            output_boundary_ok=output_boundary_ok,
            worktree_scopes=worktree_scopes,
        )

    if return_worktree_scopes:
        return {"snapshot": snapshot, "worktree_scopes": worktree_scopes}
    return snapshot


def verify_profile_write_boundaries(
    profile: dict[str, Any],
    *,
    state_dir_override: Path | None = None,
    output_dir_override: Path | None = None,
    check_state_dir: bool = True,
    check_output_dir: bool = True,
    direct_argv: list[str] | None = None,
    skip_live_service_checks: bool = False,
) -> dict[str, Any]:
    """Verify ACTUAL resolved state_dir and/or output_dir against live host boundaries BEFORE writing."""
    raw_state = state_dir_override if state_dir_override is not None else profile["state_dir"]
    state_dir = Path(raw_state).expanduser().resolve()
    raw_out = output_dir_override if output_dir_override is not None else profile.get("output_dir")
    output_dir = Path(raw_out).expanduser().resolve() if raw_out else None
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()

    if check_output_dir and output_dir is not None and paths_overlap(output_dir, state_dir):
        raise RuntimeError(f"Refusing write: output_dir {output_dir} overlaps shared state_dir {state_dir}")
    if check_state_dir and paths_overlap(state_dir, runtime_dir):
        raise RuntimeError(f"Refusing write: state_dir {state_dir} overlaps runtime_dir {runtime_dir}")
    if check_output_dir and output_dir is not None and paths_overlap(output_dir, runtime_dir):
        raise RuntimeError(f"Refusing write: output_dir {output_dir} overlaps runtime_dir {runtime_dir}")

    # On any real host with origin_plist (or direct_argv), live runtime & process binding verification is mandatory!
    if direct_argv is None and not profile.get("origin_plist"):
        return verify_offline_write_boundaries(
            state_dir,
            output_dir,
            check_state_dir=check_state_dir,
            check_output_dir=check_output_dir,
            runtime_dir=runtime_dir,
        )

    res = inspect_host(
        profile,
        probe_coverage=False,
        direct_argv=direct_argv,
        skip_live_service_checks=skip_live_service_checks,
        write_snapshot=False,
        state_dir_override=state_dir,
        output_dir_override=output_dir,
        return_worktree_scopes=True,
    )
    snap = res["snapshot"]
    bchk = snap["boundary_check"]
    if not snap["runtime"]["runtime_binding_verified"] or not bchk["scope_verified"]:
        raise RuntimeError(
            f"Refusing write: cannot verify live runtime binding and authorized project/worktree scope "
            f"(probe_error_code={snap.get('probe_error_code') or 'unknown'}, issues={snap['health']['issues']})"
        )
    if check_state_dir and not bchk["state_dir_outside_all_worktrees"]:
        raise RuntimeError(
            f"Refusing write to state_dir: overlaps an authorized project or valid worktree ({snap['health']['issues']})"
        )
    if check_output_dir and bchk["output_dir_protected_from_mcp"] is False:
        raise RuntimeError(
            f"Refusing write to output_dir: exposed to MCP or overlaps state_dir/runtime_dir ({bchk['output_dir_issues']})"
        )
    return res
