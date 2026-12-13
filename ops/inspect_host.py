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

import argparse
from datetime import datetime, timezone
import http.client
import json
import math
import os
from pathlib import Path
import plistlib
import re
import subprocess
import time
from typing import Any

from . import ACCEPTANCE_CONTRACT_VERSION, SCHEMA_VERSION
from .common import (
    CANONICAL_MANIFEST_DOMAINS_SET,
    DEFAULT_OUTPUT_FILENAMES,
    HOST_ROLES,
    LEGACY_TO_SEMANTIC_TIER,
    REQUIRED_TOOL_SCHEMA_TIERS,
    SEMANTIC_TOOL_SCHEMA_TIERS,
    SHA256_RE,
    atomic_write_bytes,
    atomic_write_json,
    catalog_path_excluded,
    check_target_boundary,
    compute_ops_tool_provenance,
    is_valid_tool_schema_digests,
    normalize_path_preserving_symlink,
    normalize_tool_tier_for_schema,
    parse_utc,
    paths_overlap,
    read_json_strict,
    sha256_bytes,
    sha256_canonical,
    utc_iso,
    validate_host_id,
    verify_runtime_payload,
    verify_self_sha256,
    with_self_sha256,
)
from .releases import compute_unmapped_code_digests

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
    verify_tool_schemas = len(sys.argv) > 4 and sys.argv[4] == "1"
    schema_key_mode = sys.argv[5] if len(sys.argv) > 5 else "legacy"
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
    from peters_mcp.catalog import Catalog
    try:
        from peters_mcp.catalog import path_excluded
    except ImportError:
        from fnmatch import fnmatchcase as _fnmatchcase
        def path_excluded(parts, patterns, *, positive_only=False):
            if not parts or not patterns:
                return False
            folded = tuple(part.casefold() for part in parts)
            length = len(folded)
            for depth in range(1, length + 1):
                prefix = "/".join(folded[:depth])
                name = folded[depth - 1]
                matched = []
                for pattern in patterns:
                    if pattern.startswith("!"):
                        if positive_only:
                            continue
                        allow = tuple(part.casefold() for part in pattern[1:].split("/") if part)
                        allow_len = len(allow)
                        if allow_len and length >= allow_len and folded[:allow_len] == allow:
                            allow_prefix = "/".join(allow)
                            matched = [pf for pf in matched if not (depth <= allow_len or _fnmatchcase(allow_prefix, pf))]
                    else:
                        pf = pattern.casefold()
                        if _fnmatchcase(prefix, pf) or _fnmatchcase(name, pf):
                            matched.append(pf)
                if matched:
                    return True
            return False

    # Collect mtime metadata for startup-frozen config files (never hot-reloaded without restart!)
    startup_config_mtimes = {}
    for cfg_key, cfg_path in (
        ("access_config", ns.access_config),
        ("file_config", ns.file_config),
        ("file_export_config", ns.file_export_config),
        ("chunked_export_config", ns.chunked_export_config),
    ):
        if cfg_path is not None:
            try:
                st = Path(cfg_path).stat()
                startup_config_mtimes[cfg_key] = float(st.st_mtime)
            except OSError:
                startup_config_mtimes[cfg_key] = None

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

        # Match candidates.py lines 53-76 and catalog.py path_excluded semantics EXACTLY:
        # v2 defaults None -> docs/candidates/chatgpt; v1 requires explicit candidate_directory!
        if mode == "v2":
            eff_cand_dir = proj.candidate_directory or "docs/candidates/chatgpt"
        else:
            eff_cand_dir = proj.candidate_directory

        def _is_valid_candidate_filename(fname):
            return bool(
                fname.endswith(".md")
                and len(fname.encode("utf-8")) <= 160
                and len(fname) > 3
                and all(c.isalnum() or c in "-_" for c in fname[:-3])
                and fname.casefold() not in {"agents.md", "claude.md", "skill.md"}
            )

        def _pattern_matches_all_nonempty(pat):
            # Under catalog.py fnmatchcase(name, pat.casefold()), a single-segment pattern
            # consisting solely of '*' and at most one '?' (with at least one '*') matches
            # EVERY nonempty path segment (len >= 1): "*", "**", "?*", "*?", "*?*", etc.
            if not pat or pat.startswith("!") or "/" in pat:
                return False
            return set(pat) <= {"*", "?"} and ("*" in pat) and pat.count("?") <= 1

        def _pattern_matches_all_candidate_md(pat, cand_prefix):
            if not pat or pat.startswith("!"):
                return False
            pf = pat.casefold()
            if pf.startswith(cand_prefix + "/"):
                leaf = pf[len(cand_prefix) + 1:]
            elif "/" not in pf:
                leaf = pf
            else:
                return False
            if "/" in leaf:
                return False
            if _pattern_matches_all_nonempty(leaf):
                return True
            if set(leaf) <= {"*", "?"} and ("*" in leaf) and leaf.count("?") <= 4:
                return True
            if leaf.endswith(".md") and _pattern_matches_all_nonempty(leaf[:-3]):
                return True
            if leaf.endswith(".*") and _pattern_matches_all_nonempty(leaf[:-2]):
                return True
            return False

        candidate_scope_mode = "disabled"
        if eff_cand_dir is not None:
            cand_parts = tuple(p for p in eff_cand_dir.strip("/").split("/") if p)
            if not cand_parts or path_excluded(cand_parts, proj.exclude):
                candidate_enabled = False
                candidate_scope_mode = "excluded_directory"
            else:
                cand_folded = tuple(p.casefold() for p in cand_parts)
                cand_prefix = "/".join(cand_folded)
                # Extract every concrete valid .md filename carved out via !allowlist directly under cand_parts
                # Honor native catalog.py casefold matching (e.g. !.../Approved.MD allows lowercase approved.md!)
                allowlist_cand_files = []
                for pat in proj.exclude:
                    if not pat.startswith("!"):
                        continue
                    aparts = tuple(p for p in pat[1:].strip("/").split("/") if p)
                    if len(aparts) == len(cand_parts) + 1 and tuple(p.casefold() for p in aparts[:-1]) == cand_folded:
                        raw_leaf = aparts[-1]
                        if len(raw_leaf) > 3 and raw_leaf.casefold().endswith(".md"):
                            for cand_fn in (raw_leaf[:-3] + ".md", raw_leaf.casefold()):
                                if _is_valid_candidate_filename(cand_fn):
                                    allowlist_cand_files.append(cand_fn)
                base_cand_probes = ("example.md", "report-1.md", "a.md", "0.md", "_draft.md", "-draft.md", "z9.md")
                all_cand_probes = tuple(dict.fromkeys([*allowlist_cand_files, *base_cand_probes]))
                allowed_probes = [fn for fn in all_cand_probes if not path_excluded((*cand_parts, fn), proj.exclude)]
                if allowed_probes:
                    candidate_enabled = True
                    if all(path_excluded((*cand_parts, fn), proj.exclude) for fn in base_cand_probes):
                        candidate_scope_mode = "restricted_allowlist"
                    elif any(path_excluded((*cand_parts, fn), proj.exclude) for fn in base_cand_probes):
                        candidate_scope_mode = "partial_exclude"
                    else:
                        candidate_scope_mode = "full"
                else:
                    # Only declare candidate_markdown provably disabled if a blanket pattern excludes ALL .md files
                    # under cand_parts (and zero !allowlist carve-outs survived above). Otherwise mark
                    # partial_exclude_unverified so complex partial/union globs are never overclaimed as fully open!
                    has_blanket_md = any(_pattern_matches_all_candidate_md(pat, cand_prefix) for pat in proj.exclude)
                    if has_blanket_md:
                        candidate_enabled = False
                        candidate_scope_mode = "excluded_all_markdown"
                    else:
                        candidate_enabled = True
                        candidate_scope_mode = "partial_exclude_unverified"
        else:
            candidate_enabled = False
            candidate_scope_mode = "not_configured"

        # Exact mathematical test for files_all_excluded under catalog.py path_excluded:
        # Single-segment universal patterns ("*", "**", "?*", "*?", ...) match every nonempty path segment.
        # Even then, any surviving !allowlist carve-out keeps files accessible!
        has_universal_nonempty = any(_pattern_matches_all_nonempty(p) for p in proj.exclude)
        surviving_allowlist = False
        for pat in proj.exclude:
            if not pat.startswith("!"):
                continue
            aparts = tuple(p for p in pat[1:].strip("/").split("/") if p)
            if aparts and (
                not path_excluded(aparts, proj.exclude)
                or not path_excluded((*aparts, "probe.md"), proj.exclude)
            ):
                surviving_allowlist = True
                break
        files_all_excluded = bool(has_universal_nonempty and not surviving_allowlist)
        if files_all_excluded:
            files_scope_mode = "all_excluded"
        elif proj.exclude:
            common_file_probes = (
                ("README.md",), ("notes.txt",), ("_shared.md",), ("-note.md",),
                ("Makefile",), ("0",), ("a",), ("\u4e2d\u6587.md",),
            )
            allowed_file_probes = [parts for parts in common_file_probes if not path_excluded(parts, proj.exclude)]
            if has_universal_nonempty and surviving_allowlist:
                files_scope_mode = "restricted_allowlist"
            elif allowed_file_probes or surviving_allowlist:
                if len(allowed_file_probes) < len(common_file_probes):
                    files_scope_mode = "partial_exclude_restricted"
                else:
                    files_scope_mode = "partial_exclude"
            else:
                # Zero probes survived under complex non-trivial positive rules (e.g. union globs like ["[a-z]*", "[!a-z]*"] or ["?", "??*"]):
                # explicitly flag as unverified rather than claiming full effective file scope!
                files_scope_mode = "exclude_rules_unverified"
        else:
            files_scope_mode = "full"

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
            "candidate_scope_mode": candidate_scope_mode,
            "files_all_excluded": files_all_excluded,
            "files_scope_mode": files_scope_mode,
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
            "candidate_scope_mode": candidate_scope_mode,
            "files_all_excluded": files_all_excluded,
            "files_scope_mode": files_scope_mode,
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
    unverified_exclude_files_pids = [p["id"] for p in projects_out if p["files_scope_mode"] == "exclude_rules_unverified"]
    candidate_enabled_pids = [p["id"] for p in projects_out if p["candidate_enabled"]]
    unverified_exclude_cand_pids = [p["id"] for p in projects_out if p["candidate_scope_mode"] == "partial_exclude_unverified"]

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
            "unverified_exclude_project_ids": unverified_exclude_files_pids,
            "detail": (
                f"UTF-8 文本读取/搜索与 Worktree 发现，文件可访问 {len(file_accessible_pids)}/{len(all_pids)} 个项目"
                + (f"（全路径排除：{', '.join(excluded_all_files_pids)}）" if excluded_all_files_pids else "")
                + (f"（复杂排除待核实：{', '.join(unverified_exclude_files_pids)}）" if unverified_exclude_files_pids else "")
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
            "unverified_exclude_project_ids": unverified_exclude_cand_pids,
            "candidate_directories": {p["id"]: p["candidate_directory"] for p in projects_out if p["candidate_enabled"]},
            "detail": (
                f"新建候选 Markdown（需客户端写确认、不覆盖），实际启用 {len(candidate_enabled_pids)}/{len(all_pids)} 个项目"
                + (f"（复杂排除待核实：{', '.join(unverified_exclude_cand_pids)}）" if unverified_exclude_cand_pids else "")
            ),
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
            "unverified_exclude_project_ids": unverified_exclude_files_pids if native_save_enabled else [],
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
            "unverified_exclude_project_ids": unverified_exclude_files_pids if orig_export_enabled else [],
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
            "unverified_exclude_project_ids": unverified_exclude_files_pids if chunked_enabled else [],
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

    save_tools_active = bool(file_save_cfg and file_save_cfg.enabled and not effective_inspection_only)
    export_tools_active = bool(export_cfg and export_cfg.enabled and not effective_inspection_only)
    if save_tools_active and export_tools_active:
        active_tool_tier = "full" if schema_key_mode == "semantic" else "27"
    elif save_tools_active:
        active_tool_tier = "save" if schema_key_mode == "semantic" else "18"
    elif not export_tools_active:
        active_tool_tier = "core" if schema_key_mode == "semantic" else "14"
    else:
        active_tool_tier = None

    computed_tool_schema_digests = None
    tool_schema_probe_error = None
    if verify_tool_schemas:
        try:
            import asyncio
            import tempfile
            from types import SimpleNamespace
            from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
            from peters_mcp.agent_history_generation import initialize_store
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

            with tempfile.TemporaryDirectory(prefix="peters-ops-schema-sandbox-") as stmp:
                sroot = Path(stmp).resolve()
                sproj = sroot / "project"
                sproj.mkdir()
                sctrl = sroot / "control"
                sctrl.mkdir(mode=0o700)
                sdoc = {
                    "version": 2,
                    "projects": [{
                        "id": "synthetic",
                        "name": "Synthetic",
                        "root": str(sproj),
                        "directory_identity": persistent_identity(sproj),
                    }],
                    "sources": {},
                    "legacy_history": None,
                }
                sstore = initialize_store(sctrl / "generations")
                spv, sdg = preview_activation(sdoc)
                activate_preview(sstore, spv, sdg, initial=True)
                sdesc = sctrl / "policy.json"
                write_descriptor(sdesc, sstore)
                spolicy = AgentPolicy(sdesc, mode="v2", read_only=True)
                try:
                    scatalog = Catalog.from_policy(spolicy)
                    scatalog.set_agent_history_policy(spolicy)
                    files_stub = SimpleNamespace(close=lambda: None, inspection_only=False)
                    exports_stub = SimpleNamespace(
                        protocol=None,
                        close=lambda: {"state": "stopped"},
                        start_lifespan=None,
                        close_lifespan=None,
                    )
                    if schema_key_mode == "semantic":
                        tiers = (
                            ("core", dict(agent_policy=spolicy, files=files_stub, file_inspection_only=True, exports=None), None),
                            ("save", dict(agent_policy=spolicy, files=files_stub, file_inspection_only=False, exports=None), None),
                            ("full", dict(agent_policy=spolicy, files=files_stub, file_inspection_only=False, exports=exports_stub), EXPORT_PROTOCOL),
                        )
                    else:
                        tiers = (
                            ("14", dict(agent_policy=spolicy, files=files_stub, file_inspection_only=True, exports=None), None),
                            ("18", dict(agent_policy=spolicy, files=files_stub, file_inspection_only=False, exports=None), None),
                            ("27", dict(agent_policy=spolicy, files=files_stub, file_inspection_only=False, exports=exports_stub), EXPORT_PROTOCOL),
                        )
                    out_schemas = {}
                    counts_seen = {}
                    for label, kwargs, proto in tiers:
                        srv = create_server(scatalog, **kwargs)
                        tools = asyncio.run(srv.list_tools())
                        counts_seen[label] = len(tools)
                        if schema_key_mode != "semantic" and str(len(tools)) != label:
                            raise RuntimeError(f"tier_count_mismatch:{label}:{len(tools)}")
                        out_schemas[label] = _digest_tier(srv.instructions, proto, tools)
                    if schema_key_mode == "semantic":
                        if (counts_seen["core"] < 16
                                or counts_seen["save"] != counts_seen["core"] + 4
                                or counts_seen["full"] != counts_seen["save"] + 9):
                            raise RuntimeError(f"semantic_tier_count_mismatch:{counts_seen}")
                    computed_tool_schema_digests = out_schemas
                finally:
                    spolicy.store.locations.close()
        except Exception as exc:
            tool_schema_probe_error = type(exc).__name__
            computed_tool_schema_digests = None

    print(json.dumps({
        "ok": True,
        "port": ns.port,
        "active_tool_tier": active_tool_tier,
        "computed_tool_schema_digests": computed_tool_schema_digests,
        "tool_schema_probe_error": tool_schema_probe_error,
        "unrecognized_server_args_count": unrecognized_count,
        "startup_config_mtimes": startup_config_mtimes,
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
    ps_env = dict(os.environ)
    ps_env["LC_ALL"] = "C"
    ps_env["LANG"] = "C"
    try:
        started = subprocess.run(
            ["/bin/ps", "-ww", "-o", "lstart=", "-p", str(pid)],
            capture_output=True,
            text=True,
            env=ps_env,
            timeout=5,
        )
        args = subprocess.run(
            ["/bin/ps", "-ww", "-o", "args=", "-p", str(pid)],
            capture_output=True,
            text=True,
            env=ps_env,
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


_ORIGIN_CONCURRENCY_LIMIT = 16
_ORIGIN_CONCURRENCY_WARN_THRESHOLD = 12
_HTTP_503_RECHECK_ATTEMPTS = 2
_HTTP_503_RECHECK_INTERVAL_S = 0.25
_ATTESTATION_FRESH_HOURS = 24.0


def _probe_http_loopback_state(
    host: str,
    port: int,
    expected_http: int,
    *,
    recheck_attempts: int = _HTTP_503_RECHECK_ATTEMPTS,
    recheck_interval_s: float = _HTTP_503_RECHECK_INTERVAL_S,
) -> dict[str, Any]:
    """Probe loopback HTTP once, doing a bounded recheck ONLY on HTTP 503 to separate
    momentary burst (transient_busy) from sustained saturation (persistent_saturated).
    """
    statuses: list[int | None] = []
    first = _http_probe(host, port)
    statuses.append(first)
    if first == expected_http:
        return {
            "http_status": first,
            "statuses": statuses,
            "state": "ready",
            "ready": True,
            "saturated": False,
            "transient_busy": False,
        }
    if first == 503:
        for _ in range(max(0, recheck_attempts)):
            if recheck_interval_s > 0:
                time.sleep(recheck_interval_s)
            nxt = _http_probe(host, port)
            statuses.append(nxt)
            if nxt == expected_http:
                return {
                    "http_status": nxt,
                    "statuses": statuses,
                    "state": "transient_busy",
                    "ready": True,
                    "saturated": False,
                    "transient_busy": True,
                }
            if nxt != 503:
                return {
                    "http_status": nxt,
                    "statuses": statuses,
                    "state": "unreachable" if nxt is None else "unexpected_status",
                    "ready": False,
                    "saturated": False,
                    "transient_busy": False,
                }
        return {
            "http_status": 503,
            "statuses": statuses,
            "state": "persistent_saturated",
            "ready": False,
            "saturated": True,
            "transient_busy": False,
        }
    return {
        "http_status": first,
        "statuses": statuses,
        "state": "unreachable" if first is None else "unexpected_status",
        "ready": False,
        "saturated": False,
        "transient_busy": False,
    }


def _count_established_tcp_connections(pid: int | None, port: int) -> int | None:
    """Count inbound ESTABLISHED TCP sockets bound to local `:<port>` for `pid` (read-only via lsof)."""
    if pid is None or pid <= 0 or not (1 <= int(port) <= 65535):
        return None
    lsof_bin = "/usr/sbin/lsof" if Path("/usr/sbin/lsof").is_file() else "lsof"
    try:
        res = subprocess.run(
            [lsof_bin, "-nP", "-a", "-p", str(pid), f"-iTCP:{int(port)}", "-FnT"],
            capture_output=True,
            text=True,
            timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    count = 0
    current_name: str | None = None
    suffix = f":{int(port)}"
    for line in res.stdout.splitlines():
        if line.startswith("n"):
            current_name = line[1:]
        elif line == "TST=ESTABLISHED" and current_name and "->" in current_name:
            local_part = current_name.split("->", 1)[0]
            if local_part.endswith(suffix):
                count += 1
    return count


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


def profile_host_role(profile: dict[str, Any] | None) -> str:
    """Return validated host_role ('producer' | 'consumer'), failing closed to 'producer' when omitted."""
    if not isinstance(profile, dict):
        return "producer"
    raw = profile.get("host_role")
    if raw is None or raw == "":
        return "producer"
    if raw not in HOST_ROLES:
        raise ValueError(f"Invalid host_role {raw!r}; expected one of {sorted(HOST_ROLES)}")
    return str(raw)


def load_host_profile(path: Path) -> dict[str, Any]:
    doc = read_json_strict(path)
    required = {"host_id", "display_name", "runtime_dir", "python_bin", "state_dir"}
    missing = required - set(doc)
    if missing:
        raise ValueError(f"host-profile missing required fields: {sorted(missing)}")
    validate_host_id(doc["host_id"])
    profile_host_role(doc)
    return doc


_VALID_UPGRADE_TIERS = frozenset({"tier0_patch", "tier1_core", "tier2_major"})
_VALID_TOOL_TIERS = frozenset({"14", "18", "27", "core", "save", "full"})
_MIN_SEMANTIC_TOOL_COUNTS = {"core": 16, "save": 20, "full": 29}
_VALID_SAMPLE_STATES = frozenset({"inspected", "absent", "unavailable", "timed_out"})
_VALID_NEGATIVE_CHECK_IDS = frozenset({
    "unauthorized_project_isolation",
    "private_exclude_isolation",
    "revocation_and_denied_threads",
    "non_public_content_redaction",
})


def validate_host_probe_attestation(
    att: Any,
    *,
    host_id: str,
    live_rt_fp: str | None,
    live_pid: int | None,
    live_security_fp: str | None,
    live_tool_schema_digests: dict[str, str] | None = None,
    live_active_tool_tier: str | None = None,
    require_self_sha256: bool = True,
) -> dict[str, Any] | None:
    """Strictly validate a signed Layer B host-probe attestation against the live bound runtime.

    Returns a clean whitelisted copy ONLY when cryptographic signature, host_id, exact live PID,
    runtime_fingerprint, host_security_boundary_digest, and tool_schema_digest all match.
    Returns None (fail-closed) on any stale, tampered, missing, or mismatched attestation.
    """
    if not isinstance(att, dict):
        return None
    if require_self_sha256 and not verify_self_sha256(att):
        return None
    if att.get("schema_version") != 1:
        return None
    if att.get("host_id") != host_id:
        return None
    if not isinstance(live_rt_fp, str) or not SHA256_RE.fullmatch(live_rt_fp):
        return None
    if not isinstance(live_security_fp, str) or not SHA256_RE.fullmatch(live_security_fp):
        return None
    if att.get("runtime_fingerprint") != live_rt_fp:
        return None
    if att.get("host_security_boundary_digest") != live_security_fp:
        return None

    att_pid = att.get("pid")
    if live_pid is not None:
        if type(att_pid) is not int or att_pid != live_pid:
            return None
    else:
        if att_pid is not None:
            return None

    captured_raw = att.get("captured_at_utc")
    try:
        captured_dt = parse_utc(captured_raw)
    except (ValueError, TypeError):
        return None

    upgrade_tier = att.get("upgrade_tier")
    if upgrade_tier not in _VALID_UPGRADE_TIERS:
        return None

    bool_fields = (
        "probe_b1_ok",
        "probe_b2_ok",
        "external_https_401_ok",
        "tunnel_pid_preserved",
        "policy_preserved_untouched",
        "all_passed",
    )
    for bf in bool_fields:
        if type(att.get(bf)) is not bool:
            return None

    tool_tier = str(att.get("tool_tier") or "")
    if tool_tier not in _VALID_TOOL_TIERS:
        return None
    obs_count = att.get("observed_tool_count")
    if type(obs_count) is not int or obs_count < 0:
        return None
    if att["probe_b2_ok"]:
        if tool_tier in REQUIRED_TOOL_SCHEMA_TIERS:
            if obs_count != int(tool_tier):
                return None
        elif obs_count < _MIN_SEMANTIC_TOOL_COUNTS[tool_tier]:
            return None
    obs_schema = att.get("observed_tool_schema_digest")
    if obs_schema is not None and (not isinstance(obs_schema, str) or not SHA256_RE.fullmatch(obs_schema)):
        return None
    if att["probe_b2_ok"] and not obs_schema:
        return None

    if isinstance(live_tool_schema_digests, dict) and live_tool_schema_digests:
        # P1-01: Require exact legacy {"14","18","27"} OR semantic {"core","save","full"} key set.
        if not is_valid_tool_schema_digests(live_tool_schema_digests):
            return None
        canon_att_tier = LEGACY_TO_SEMANTIC_TIER.get(tool_tier, tool_tier)
        if live_active_tool_tier in _VALID_TOOL_TIERS:
            canon_live_tier = LEGACY_TO_SEMANTIC_TIER.get(live_active_tool_tier, live_active_tool_tier)
            if canon_att_tier != canon_live_tier:
                return None
        mapped_tier = normalize_tool_tier_for_schema(tool_tier, live_tool_schema_digests.keys())
        expected_schema = live_tool_schema_digests.get(mapped_tier) if mapped_tier else None
        if not isinstance(expected_schema, str) or not SHA256_RE.fullmatch(expected_schema) or obs_schema != expected_schema:
            return None

    proj_checked = att.get("projects_checked")
    if type(proj_checked) is not int or proj_checked < 0:
        return None
    leaks = att.get("redaction_leaks_found")
    if type(leaks) is not int or leaks < 0:
        return None

    sources_checked = att.get("sources_checked")
    if not isinstance(sources_checked, list) or any(s not in CANONICAL_SOURCES for s in sources_checked):
        return None
    neg_passed = att.get("negative_checks_passed")
    if not isinstance(neg_passed, list) or any(c not in _VALID_NEGATIVE_CHECK_IDS for c in neg_passed):
        return None

    # P1-04 + P2-04 optional attestation fields (preserved end-to-end; malformed values fail closed -> None).
    has_sample_states = "source_sample_states" in att and att["source_sample_states"] is not None
    source_sample_states: dict[str, str] | None = None
    if has_sample_states:
        raw_states = att["source_sample_states"]
        if (
            not isinstance(raw_states, dict)
            or any(
                not isinstance(k, str)
                or k not in CANONICAL_SOURCES
                or not isinstance(v, str)
                or v not in _VALID_SAMPLE_STATES
                for k, v in raw_states.items()
            )
        ):
            return None
        source_sample_states = {k: raw_states[k] for k in sorted(raw_states)}

    has_scanned_bodies = "scanned_message_bodies" in att and att["scanned_message_bodies"] is not None
    scanned_bodies: int | None = None
    if has_scanned_bodies:
        raw_bodies = att["scanned_message_bodies"]
        if type(raw_bodies) is not int or raw_bodies < 0:
            return None
        scanned_bodies = raw_bodies

    if (
        source_sample_states is not None
        and scanned_bodies == 0
        and any(v == "inspected" for v in source_sample_states.values())
    ):
        return None

    has_ext_mcp = "external_mcp_401_ok" in att
    ext_mcp_401_ok = att.get("external_mcp_401_ok")
    if ext_mcp_401_ok is not None and type(ext_mcp_401_ok) is not bool:
        return None

    has_ext_oauth = "external_oauth_discovery_ok" in att
    ext_oauth_ok = att.get("external_oauth_discovery_ok")
    if ext_oauth_ok is not None and type(ext_oauth_ok) is not bool:
        return None

    has_http_contract = "http_transport_contract_ok" in att
    http_contract_ok = att.get("http_transport_contract_ok")
    if http_contract_ok is not None and type(http_contract_ok) is not bool:
        return None

    has_stateless_get = "stateless_get_rejected_405" in att
    stateless_get_ok = att.get("stateless_get_rejected_405")
    if stateless_get_ok is not None and type(stateless_get_ok) is not bool:
        return None

    neg_set = set(neg_passed)
    effective_all_passed = bool(
        att["all_passed"] is True
        and att["probe_b1_ok"] is True
        and att["probe_b2_ok"] is True
        and (http_contract_ok is not False)
        and (stateless_get_ok is not False)
        and att["external_https_401_ok"] is True
        and ext_mcp_401_ok is True
        and ext_oauth_ok is True
        and att["tunnel_pid_preserved"] is True
        and att["policy_preserved_untouched"] is True
        and leaks == 0
        and {
            "unauthorized_project_isolation",
            "private_exclude_isolation",
            "revocation_and_denied_threads",
        }.issubset(neg_set)
        and not any(
            st in {"unavailable", "timed_out"}
            for st in (source_sample_states or {}).values()
        )
        and set(sources_checked).issubset(set((source_sample_states or {}).keys()))
    )

    out: dict[str, Any] = {
        "schema_version": 1,
        "host_id": host_id,
        "captured_at_utc": utc_iso(captured_dt, subsecond=True),
        "pid": att_pid,
        "runtime_fingerprint": live_rt_fp,
        "host_security_boundary_digest": live_security_fp,
        "upgrade_tier": upgrade_tier,
        "probe_b1_ok": att["probe_b1_ok"],
        "probe_b2_ok": att["probe_b2_ok"],
        "external_https_401_ok": att["external_https_401_ok"],
        "tunnel_pid_preserved": att["tunnel_pid_preserved"],
        "policy_preserved_untouched": att["policy_preserved_untouched"],
        "tool_tier": tool_tier,
        "observed_tool_count": obs_count,
        "observed_tool_schema_digest": obs_schema,
        "projects_checked": proj_checked,
        "sources_checked": sorted(set(sources_checked)),
        "redaction_leaks_found": leaks,
        "negative_checks_passed": sorted(neg_set),
        "all_passed": effective_all_passed,
    }
    if source_sample_states is not None:
        out["source_sample_states"] = source_sample_states
    if scanned_bodies is not None:
        out["scanned_message_bodies"] = scanned_bodies
    if has_ext_mcp:
        out["external_mcp_401_ok"] = ext_mcp_401_ok
    if has_ext_oauth:
        out["external_oauth_discovery_ok"] = ext_oauth_ok
    if has_http_contract:
        out["http_transport_contract_ok"] = http_contract_ok
    if has_stateless_get:
        out["stateless_get_rejected_405"] = stateless_get_ok
    return out


def _load_validated_local_host_probe(
    *,
    output_dir: Path | None,
    host_id: str,
    live_rt_fp: str | None,
    live_pid: int | None,
    live_security_fp: str | None,
    live_tool_schema_digests: dict[str, str] | None,
    live_active_tool_tier: str | None,
) -> dict[str, Any] | None:
    if output_dir is None:
        return None
    probe_path = output_dir / ".local-host-probe.json"
    if not os.path.lexists(probe_path):
        return None
    try:
        raw = read_json_strict(probe_path)
    except Exception:
        return None
    return validate_host_probe_attestation(
        raw,
        host_id=host_id,
        live_rt_fp=live_rt_fp,
        live_pid=live_pid,
        live_security_fp=live_security_fp,
        live_tool_schema_digests=live_tool_schema_digests,
        live_active_tool_tier=live_active_tool_tier,
        require_self_sha256=True,
    )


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


def _parse_process_started_epoch(started_at: str | None) -> tuple[float | None, bool]:
    """Parse macOS `ps -o lstart=` (1s precision) or ISO-8601 UTC timestamp -> (epoch, has_subsecond)."""
    if not isinstance(started_at, str) or not started_at.strip():
        return None, False
    raw = started_at.strip()
    # 1. Try ISO-8601 UTC (supports subsecond precision in tests/automation)
    try:
        dt = parse_utc(raw)
        has_sub = "." in raw
        return dt.timestamp(), has_sub
    except ValueError:
        pass
    # 2. Try standard macOS `ps -ww -o lstart=` ctime format: "Sun Nov 29 04:36:11 2026"
    try:
        dt_local = datetime.strptime(raw, "%a %b %d %H:%M:%S %Y").astimezone()
        return dt_local.timestamp(), False
    except ValueError:
        return None, False


def _compare_config_mtime_to_process_start(cfg_mtime: float | None, proc_start: float, has_subsecond: bool) -> str:
    """Compare startup-frozen config mtime to process start time conservatively.

    macOS `ps -o lstart=` truncates process start time down to whole seconds (`S = floor(start)`),
    so any config edit within `[S, S+1)` has indeterminate ordering relative to startup and MUST
    be treated as `same_second_ambiguous` rather than `predates`.
    """
    if cfg_mtime is None:
        return "unreadable"
    if has_subsecond:
        if cfg_mtime < proc_start:
            return "predates"
        if cfg_mtime > proc_start:
            return "after"
        return "same_second_ambiguous"
    cfg_sec = math.floor(cfg_mtime)
    proc_sec = math.floor(proc_start)
    if cfg_sec < proc_sec:
        return "predates"
    if cfg_sec > proc_sec:
        return "after"
    return "same_second_ambiguous"


def _collect_offline_scopes(state_dir: Path, output_dir: Path | None = None) -> dict[str, Any]:
    """Collect isolated per-(host, project) scopes AND local-host attribution evidence.

    - Never merges different hosts' projects by project_id (preserving each host's exact exclude rules).
    - Records explicit errors on missing, corrupt, symlinked, or unverified snapshots so offline boundary
      checks fail closed.
    - Tracks explicit local-machine scope attribution (verified local `.local-inspect-status.json` for
      `output_dir`, signed `local_host_id` in `.observed-watermarks.json`, and valid `state_dir` host IDs)
      so peer-only snapshots can never authorize unattributed writes on a different machine.
    """
    scopes: list[dict[str, Any]] = []
    errors: list[str] = []
    valid_snapshot_hosts: set[str] = set()
    local_status_host_id: str | None = None
    local_status_corrupt = False
    watermark_local_host_id: str | None = None

    # 1. Previously verified strictly-local worktree scopes & watermark host attribution
    if output_dir is not None:
        out_resolved = output_dir.expanduser().resolve()
        local_st = out_resolved / ".local-inspect-status.json"
        if os.path.lexists(local_st):
            try:
                if not local_st.is_file() or local_st.is_symlink():
                    raise ValueError("not a regular file")
                doc = read_json_strict(local_st)
                if not verify_self_sha256(doc):
                    raise ValueError("failed self_sha256")
                if doc.get("verified_output_dir") != str(out_resolved):
                    raise ValueError("verified_output_dir mismatch")
                lhid = validate_host_id(str(doc.get("host_id") or ""))
                raw_ws = doc.get("worktree_scopes")
                if not isinstance(raw_ws, list) or not raw_ws:
                    raise ValueError("empty worktree_scopes")
                loaded_local_scopes = []
                for sc in raw_ws:
                    if isinstance(sc, dict) and sc.get("project_id") and sc.get("roots"):
                        roots = sorted({str(Path(r).expanduser().resolve()) for r in sc["roots"] if r})
                        if roots:
                            loaded_local_scopes.append({
                                "project_id": f"{lhid}:{sc['project_id']}",
                                "exclude": list(sc.get("exclude") or []),
                                "roots": roots,
                            })
                if not loaded_local_scopes:
                    raise ValueError("no valid worktree_scopes")
                scopes.extend(loaded_local_scopes)
                local_status_host_id = lhid
            except Exception:
                local_status_corrupt = True

        wm_path = out_resolved / ".observed-watermarks.json"
        if wm_path.is_file() and not wm_path.is_symlink():
            try:
                wm_doc = read_json_strict(wm_path)
                if verify_self_sha256(wm_doc) and wm_doc.get("local_host_id"):
                    watermark_local_host_id = validate_host_id(str(wm_doc["local_host_id"]))
            except Exception:
                pass

    # 2. All host snapshots present in state_dir (fail closed on missing, corrupt, or unverified snapshots!)
    hosts_root = state_dir / "hosts"
    if os.path.lexists(hosts_root):
        if not hosts_root.is_dir() or hosts_root.is_symlink():
            errors.append("hosts_dir_invalid_or_symlink")
        else:
            for entry in sorted(hosts_root.iterdir()):
                if entry.name.startswith("."):
                    continue
                if not entry.is_dir() or entry.is_symlink():
                    errors.append(f"host_entry_invalid:{entry.name}")
                    continue
                hid = entry.name
                snap_path = entry / "snapshot.json"
                if not os.path.lexists(snap_path):
                    errors.append(f"missing_snapshot:{hid}")
                    continue
                try:
                    if not snap_path.is_file() or snap_path.is_symlink():
                        errors.append(f"invalid_snapshot_file:{hid}")
                        continue
                    snap = read_json_strict(snap_path)
                    if not verify_self_sha256(snap):
                        errors.append(f"corrupt_snapshot_digest:{hid}")
                        continue
                    if snap.get("host_id") != hid:
                        errors.append(f"snapshot_host_id_mismatch:{hid}")
                        continue
                    bchk = snap.get("boundary_check") or {}
                    if bchk.get("scope_verified") is not True:
                        errors.append(f"unverified_snapshot_scope:{hid}")
                        continue
                    valid_snapshot_hosts.add(hid)
                    for p in snap.get("projects") or []:
                        if not isinstance(p, dict) or not p.get("id") or not p.get("root"):
                            continue
                        proot = Path(str(p["root"])).expanduser().resolve()
                        roots = sorted({str(proot), *_best_effort_git_worktrees(proot)})
                        scopes.append({
                            "project_id": f"{hid}:{p['id']}",
                            "exclude": list(p.get("exclude") or []),
                            "roots": roots,
                        })
                except Exception:
                    errors.append(f"unreadable_snapshot:{hid}")

    return {
        "scopes": scopes,
        "errors": errors,
        "valid_snapshot_hosts": valid_snapshot_hosts,
        "local_status_host_id": local_status_host_id,
        "local_status_corrupt": local_status_corrupt,
        "watermark_local_host_id": watermark_local_host_id,
    }


_CONTAINED_REPO_SKIP_NAMES = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".next", ".nuxt",
    ".turbo", ".cache", ".parcel-cache", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".tox", ".nox", ".gradle", ".cargo", "pods",
    "deriveddata", ".npm", ".yarn", ".pnpm-store", ".trash",
    ".spotlight-v100", ".fseventsd",
})
_MAX_LIVE_TOPOLOGY_DEPTH = 32
_MAX_LIVE_TOPOLOGY_DIRS = 4096


def _exclude_carveout_children(prefix_parts: tuple[str, ...], patterns: list[str]) -> tuple[str, ...]:
    """Return exact next child names explicitly carved out under prefix_parts (mirrors catalog.py)."""
    if not patterns:
        return ()
    folded = tuple(part.casefold() for part in prefix_parts)
    depth = len(folded)
    children: list[str] = []
    seen: set[str] = set()
    for pattern in patterns:
        if not isinstance(pattern, str) or not pattern.startswith("!"):
            continue
        raw_parts = [p for p in pattern[1:].strip("/").split("/") if p]
        if len(raw_parts) <= depth:
            continue
        if tuple(part.casefold() for part in raw_parts[:depth]) != folded:
            continue
        child = raw_parts[depth]
        key = child.casefold()
        if key not in seen:
            seen.add(key)
            children.append(child)
    return tuple(children)


def _git_worktree_roots_strict(repo_dir: Path, *, timeout_s: float = 10.0) -> list[str] | None:
    """Return all resolved worktree roots for repo_dir via `git worktree list --porcelain`, or None on error/timeout."""
    git_bin = "/usr/bin/git" if os.path.isfile("/usr/bin/git") else "git"
    try:
        res = subprocess.run(
            [git_bin, "-C", str(repo_dir), "worktree", "list", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    roots: set[str] = set()
    for line in res.stdout.splitlines():
        if line.startswith("worktree "):
            wt_raw = line[len("worktree "):].strip()
            if wt_raw:
                try:
                    roots.add(str(Path(wt_raw).expanduser().resolve()))
                except OSError:
                    return None
    return sorted(roots)


def _discover_project_effective_roots(proot: Path, exclude: list[str]) -> list[str] | None:
    """Discover project root + ALL direct and nested-directory git repository worktrees (fail-closed -> None).

    Matches workspaces.py discovery for both repository projects (including `git worktree move`)
    and authorized directory projects containing nested git repos with linked worktrees (honoring
    `exclude` and `!allowlist` carveouts).
    """
    try:
        resolved_root = proot.expanduser().resolve()
        if not resolved_root.is_dir():
            return None
    except OSError:
        return None

    roots: set[str] = {str(resolved_root)}
    seen_repo_dirs: set[Path] = set()

    def _collect_repo(repo_path: Path) -> bool:
        try:
            r_res = repo_path.resolve()
        except OSError:
            return False
        if r_res in seen_repo_dirs:
            return True
        seen_repo_dirs.add(r_res)
        wt_roots = _git_worktree_roots_strict(r_res)
        if wt_roots is None:
            return False
        roots.add(str(r_res))
        roots.update(wt_roots)
        return True

    if os.path.lexists(resolved_root / ".git"):
        if not _collect_repo(resolved_root):
            return None

    # Walk non-symlink subdirectories to find nested git repositories inside directory projects
    # (honoring exclude + !allowlist carveouts, bounded depth & dir count).
    queue: list[tuple[Path, tuple[str, ...]]] = [(resolved_root, ())]
    scanned_dirs = 0
    while queue:
        cur_dir, rel_parts = queue.pop(0)
        if len(rel_parts) >= _MAX_LIVE_TOPOLOGY_DEPTH:
            continue
        scanned_dirs += 1
        if scanned_dirs > _MAX_LIVE_TOPOLOGY_DIRS:
            return None

        rel_posix = "/".join(rel_parts)
        cur_excluded = bool(rel_parts and catalog_path_excluded(rel_posix, exclude))
        if cur_excluded:
            carveouts = _exclude_carveout_children(rel_parts, exclude)
            for cname in carveouts:
                child_path = cur_dir / cname
                try:
                    if child_path.is_symlink() or not child_path.is_dir():
                        continue
                except OSError:
                    return None
                child_parts = (*rel_parts, cname)
                if os.path.lexists(child_path / ".git"):
                    if not _collect_repo(child_path):
                        return None
                queue.append((child_path, child_parts))
            continue

        try:
            with os.scandir(cur_dir) as scan:
                entries = sorted(scan, key=lambda e: e.name)
        except OSError:
            return None
        for entry in entries:
            name = entry.name
            if name.casefold() in _CONTAINED_REPO_SKIP_NAMES:
                continue
            try:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                return None
            child_parts = (*rel_parts, name)
            child_posix = "/".join(child_parts)
            child_excl = catalog_path_excluded(child_posix, exclude)
            carveouts = _exclude_carveout_children(child_parts, exclude)
            if child_excl and not carveouts:
                continue
            child_path = Path(entry.path)
            if not child_excl and os.path.lexists(child_path / ".git"):
                if not _collect_repo(child_path):
                    return None
            queue.append((child_path, child_parts))

    return sorted(roots)


def discover_live_effective_worktree_topology(
    profile: dict[str, Any],
    *,
    direct_argv: list[str] | None = None,
) -> tuple[str | None, list[dict[str, Any]] | None]:
    """Re-establish complete live policy + direct/nested git worktree topology from disk (R3-P1-2).

    Returns `(topology_sha256, live_worktree_scopes)` or `(None, None)` fail-closed whenever live
    argv/plist, policy files, directory walk, or `git worktree list` cannot be cleanly established.
    """
    try:
        if direct_argv is not None:
            argv = list(direct_argv)
        elif profile.get("origin_plist"):
            plist_path = Path(profile["origin_plist"]).expanduser().resolve()
            if not plist_path.is_file() or plist_path.is_symlink():
                return None, None
            plist_doc = plistlib.loads(plist_path.read_bytes())
            argv = list(plist_doc.get("ProgramArguments") or [])
        else:
            return None, None
        if not argv:
            return None, None

        idx = 0
        for i, tok in enumerate(argv):
            if os.path.basename(str(tok)) == "run_release.py":
                idx = i + 1
                break
            if str(tok) == "peters_mcp.cloudflare":
                idx = i + 1
                break
        parser = argparse.ArgumentParser(add_help=False)
        parser.add_argument("--config")
        parser.add_argument("--agent-history-config")
        parser.add_argument("--history-policy-mode", choices=("v1", "v2"), default="v1")
        ns, _ = parser.parse_known_args([str(x) for x in argv[idx:]])
        mode = ns.history_policy_mode

        project_entries: list[dict[str, Any]] = []
        if mode == "v2":
            if not ns.agent_history_config:
                return None, None
            desc_path = Path(ns.agent_history_config).expanduser().resolve()
            if desc_path.is_symlink() or not desc_path.is_file():
                return None, None
            desc_raw = desc_path.read_bytes()
            desc_doc = json.loads(desc_raw.decode("utf-8"))
            gen_dir_raw = desc_doc.get("generation_directory")
            if not isinstance(gen_dir_raw, str) or not gen_dir_raw:
                return None, None
            gen_dir = Path(gen_dir_raw).expanduser().resolve()
            active_path = gen_dir / "active.json"
            if active_path.is_symlink() or not active_path.is_file():
                return None, None
            active_raw = active_path.read_bytes()
            active_doc = json.loads(active_raw.decode("utf-8"))
            gen_digest = active_doc.get("sha256")
            if not isinstance(gen_digest, str) or not SHA256_RE.fullmatch(gen_digest):
                return None, None
            anchor_path = gen_dir.parent / f".{gen_dir.name}.active.json"
            anchor_sha = None
            if os.path.lexists(anchor_path):
                if anchor_path.is_symlink() or not anchor_path.is_file():
                    return None, None
                anchor_sha = sha256_bytes(anchor_path.read_bytes())
            gen_file = gen_dir / "generations" / f"{gen_digest}.json"
            if gen_file.is_symlink() or not gen_file.is_file():
                return None, None
            gen_raw = gen_file.read_bytes()
            gen_doc = json.loads(gen_raw.decode("utf-8"))
            project_entries = list(gen_doc.get("projects") or [])
            policy_payload: dict[str, Any] = {
                "mode": "v2",
                "desc_path_sha256": sha256_canonical(str(desc_path)),
                "desc_sha256": sha256_bytes(desc_raw),
                "active_sha256": sha256_bytes(active_raw),
                "anchor_sha256": anchor_sha,
                "gen_sha256": sha256_bytes(gen_raw),
            }
        else:
            if not ns.config:
                return None, None
            cfg_path = Path(ns.config).expanduser().resolve()
            if cfg_path.is_symlink() or not cfg_path.is_file():
                return None, None
            cfg_raw = cfg_path.read_bytes()
            cfg_doc = json.loads(cfg_raw.decode("utf-8"))
            project_entries = list(cfg_doc.get("projects") or [])
            policy_payload = {
                "mode": "v1",
                "config_path_sha256": sha256_canonical(str(cfg_path)),
                "config_sha256": sha256_bytes(cfg_raw),
            }

        live_scopes: list[dict[str, Any]] = []
        root_identities: list[dict[str, Any]] = []
        for proj in sorted(
            (p for p in project_entries if isinstance(p, dict) and isinstance(p.get("root"), str)),
            key=lambda p: (str(p.get("id") or ""), str(p.get("root") or "")),
        ):
            pid = str(proj.get("id") or "")
            exclude = list(proj.get("exclude") or [])
            proot = Path(proj["root"]).expanduser().resolve()
            st = proot.stat()
            eff_roots = _discover_project_effective_roots(proot, exclude)
            if eff_roots is None:
                return None, None
            live_scopes.append({
                "project_id": pid,
                "exclude": exclude,
                "roots": eff_roots,
            })
            root_identities.append({
                "id": pid,
                "stat": [st.st_dev, st.st_ino],
                "roots_sha256": sha256_canonical(eff_roots),
            })

        topology_sha = sha256_canonical({
            "policy": policy_payload,
            "root_identities": root_identities,
        })
        return topology_sha, live_scopes
    except Exception:
        return None, None


def compute_live_policy_inputs_sha256(
    profile: dict[str, Any],
    *,
    direct_argv: list[str] | None = None,
) -> str | None:
    """Privacy-safe SHA-256 of live on-disk policy files and complete effective worktree topology."""
    topology_sha, _ = discover_live_effective_worktree_topology(profile, direct_argv=direct_argv)
    return topology_sha


def verify_offline_write_boundaries(
    state_dir: Path,
    output_dir: Path | None = None,
    *,
    check_state_dir: bool = True,
    check_output_dir: bool = True,
    runtime_dir: Path | None = None,
    allow_unverified_bootstrap: bool = False,
    local_host_id: str | None = None,
) -> dict[str, Any]:
    """Verify state_dir and/or output_dir when running offline/synthetic without a LaunchAgent plist.

    Fails closed when:
    - Any snapshot in state_dir is missing, corrupt, symlinked, or unverified (`scope_verified != True`).
    - No verified LOCAL host scope evidence covers the writing machine (peer-only snapshots cannot
      prove local machine project/worktree boundaries unless `allow_unverified_bootstrap=True` is
      explicitly requested inside an isolated synthetic workspace).
    """
    state_dir = state_dir.expanduser().resolve()
    out_resolved = output_dir.expanduser().resolve() if output_dir is not None else None
    rt_resolved = runtime_dir.expanduser().resolve() if runtime_dir is not None else None
    clean_local_hid = validate_host_id(local_host_id) if local_host_id else None

    if check_output_dir and out_resolved is not None and paths_overlap(out_resolved, state_dir):
        raise RuntimeError(f"Refusing write: output_dir {out_resolved} overlaps shared state_dir {state_dir}")
    if rt_resolved is not None:
        if check_state_dir and paths_overlap(state_dir, rt_resolved):
            raise RuntimeError(f"Refusing write: state_dir {state_dir} overlaps runtime_dir {rt_resolved}")
        if check_output_dir and out_resolved is not None and paths_overlap(out_resolved, rt_resolved):
            raise RuntimeError(f"Refusing write: output_dir {out_resolved} overlaps runtime_dir {rt_resolved}")

    info = _collect_offline_scopes(state_dir, out_resolved)
    scopes = info["scopes"]
    scope_errors = info["errors"]
    valid_hosts = info["valid_snapshot_hosts"]
    local_st_hid = info["local_status_host_id"]
    local_st_corrupt = info["local_status_corrupt"]
    wm_local_hid = info["watermark_local_host_id"]

    if scope_errors:
        raise RuntimeError(
            f"Refusing offline write: cannot trust host scope boundary in {state_dir} ({', '.join(scope_errors)})"
        )

    if not allow_unverified_bootstrap:
        if clean_local_hid is not None:
            if local_st_hid is not None and local_st_hid != clean_local_hid:
                raise RuntimeError(
                    f"Refusing offline write: local status host_id={local_st_hid!r} does not match requested host {clean_local_hid!r}"
                )
            has_local_evidence = (clean_local_hid in valid_hosts) or (local_st_hid == clean_local_hid)
            if not has_local_evidence:
                if local_st_corrupt:
                    raise RuntimeError(
                        f"Refusing offline write for {clean_local_hid!r}: local status file is corrupt and no verified snapshot for {clean_local_hid!r} exists in {state_dir}"
                    )
                raise RuntimeError(
                    f"Refusing offline write: no verified local scope found for host {clean_local_hid!r} in {state_dir} "
                    "(peer-only snapshots cannot prove local machine boundaries). Pass --profile with origin_plist, "
                    "refresh this host first, or pass --allow-unverified-offline-bootstrap only in an isolated synthetic workspace."
                )
        else:
            # Unattributed offline call (no --profile and no --host-id): require direct local-directory attribution!
            has_direct_local_status = local_st_hid is not None
            has_degraded_local_view = bool(
                out_resolved is not None
                and (out_resolved / "dashboard.html").is_file()
                and not (out_resolved / "dashboard.html").is_symlink()
                and wm_local_hid is not None
                and wm_local_hid in valid_hosts
            )
            if not has_direct_local_status and not has_degraded_local_view:
                if local_st_corrupt:
                    raise RuntimeError(
                        f"Refusing offline write: local status in {out_resolved} is corrupt and no signed local watermark/snapshot attribution exists"
                    )
                raise RuntimeError(
                    f"Refusing offline write without verified local writer-host evidence in {state_dir}: "
                    "a remote target or peer-only snapshot cannot prove this writing machine's project/worktree boundaries. "
                    "Pass --profile <host-profile.local.json> for the local writing host, target an already-verified local output_dir, "
                    "or pass --allow-unverified-offline-bootstrap only inside an isolated synthetic workspace."
                )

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


def is_local_output_verified_for_degraded_redraw(
    output_dir: Path | None,
    state_dir: Path,
    runtime_dir: Path,
    host_id: str,
) -> bool:
    """Return True ONLY when output_dir already holds a previously verified local view for (host_id, output_dir).

    Allows `refresh` to update an existing local dashboard/targets file into a degraded warning view
    after a live inspect failure, while still strictly refusing to create files in unverified or
    exposed directories.
    """
    if output_dir is None:
        return False
    out_resolved = output_dir.expanduser().resolve()
    st_resolved = state_dir.expanduser().resolve()
    rt_resolved = runtime_dir.expanduser().resolve()
    if paths_overlap(out_resolved, st_resolved) or paths_overlap(out_resolved, rt_resolved):
        return False
    status_path = out_resolved / ".local-inspect-status.json"
    html_path = out_resolved / "dashboard.html"
    if not status_path.is_file() or status_path.is_symlink():
        return False
    if not html_path.is_file() or html_path.is_symlink():
        return False
    info = _collect_offline_scopes(st_resolved, out_resolved)
    if info["errors"] or info["local_status_corrupt"] or info["local_status_host_id"] != host_id:
        return False
    prior_scopes = info["scopes"]
    if not prior_scopes:
        return False
    ok_o, _ = check_target_boundary(
        out_resolved,
        prior_scopes,
        allow_excluded_subdir=True,
        forbid_overlap_with=st_resolved,
        probe_filenames=DEFAULT_OUTPUT_FILENAMES,
    )
    return ok_o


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
        info = _collect_offline_scopes(state_dir, output_dir)
        prior_scopes = info["scopes"]
        if info["errors"] or info["local_status_corrupt"] or info["local_status_host_id"] != host_id or not prior_scopes:
            return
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


def _authenticate_manifest_v2_against_repo(
    runtime_manifest: dict[str, Any],
    repo_dir_raw: str | Path | None,
) -> str | None:
    """Cross-check manifest v2 metadata (especially tool_schema_digests) against authoritative repo specs/RELEASES.json.

    Returns an opaque error code string if a matching candidate/rollback fingerprint carries
    contradictory v2 metadata; returns None when consistent or when no matching repo spec exists.
    """
    if runtime_manifest.get("manifest_schema_version") is None:
        return None
    if int(runtime_manifest.get("manifest_schema_version") or 0) < 2:
        return None
    rt_fp = runtime_manifest.get("content_fingerprint")
    bundle_mode = runtime_manifest.get("bundle_mode")
    if not isinstance(rt_fp, str) or not SHA256_RE.fullmatch(rt_fp):
        return "runtime_manifest_metadata_mismatch"

    candidate_roots: list[Path] = []
    if repo_dir_raw:
        try:
            candidate_roots.append(Path(repo_dir_raw).expanduser().resolve())
        except OSError:
            pass
    default_root = Path(__file__).resolve().parent.parent
    if default_root not in candidate_roots:
        candidate_roots.append(default_root)

    common_v2_fields = (
        "requirements_sha256",
        "server_wiring_digest",
        "history_core_digest",
        "export_protocol_digest",
        "tool_schema_digests",
    )
    candidate_only_fields = (
        "code_fingerprint",
        "domain_code_digests",
        "domain_code_modules",
    )

    def _compare_spec(spec_doc: dict[str, Any], *, is_candidate_match: bool) -> bool:
        for key in common_v2_fields:
            if key in spec_doc and runtime_manifest.get(key) != spec_doc[key]:
                return False
        if is_candidate_match:
            for key in candidate_only_fields:
                if key in spec_doc and runtime_manifest.get(key) != spec_doc[key]:
                    return False
        return True

    rel_ver = runtime_manifest.get("release_version")
    for repo_root in candidate_roots:
        if not repo_root.is_dir():
            continue
        # 1. Check authoritative RELEASES.json when matching candidate_fingerprint or rollback_fingerprint
        releases_path = repo_root / "RELEASES.json"
        if releases_path.is_file() and not releases_path.is_symlink():
            try:
                rel_doc = read_json_strict(releases_path)
                for entry in (rel_doc.get("releases") or {}).values():
                    if not isinstance(entry, dict):
                        continue
                    if bundle_mode == "candidate" and entry.get("candidate_fingerprint") == rt_fp:
                        if not _compare_spec(entry, is_candidate_match=True):
                            return "runtime_manifest_metadata_mismatch"
                    elif bundle_mode == "rollback" and entry.get("rollback_fingerprint") == rt_fp:
                        if not _compare_spec(entry, is_candidate_match=False):
                            return "runtime_manifest_metadata_mismatch"
            except Exception:
                pass
        # 2. Scan ALL versions/*/BUILD_SPEC.json (never trust manifest release_version alone for lookup!)
        versions_dir = repo_root / "versions"
        if versions_dir.is_dir() and not versions_dir.is_symlink():
            for spec_path in sorted(versions_dir.glob("*/BUILD_SPEC.json")):
                if not spec_path.is_file() or spec_path.is_symlink():
                    continue
                try:
                    spec_doc = read_json_strict(spec_path)
                    if bundle_mode == "candidate" and spec_doc.get("candidate_fingerprint") == rt_fp:
                        if not _compare_spec(spec_doc, is_candidate_match=True):
                            return "runtime_manifest_metadata_mismatch"
                        if rel_ver is not None and rel_ver != spec_path.parent.name:
                            return "runtime_manifest_metadata_mismatch"
                    elif bundle_mode == "rollback" and spec_doc.get("rollback_fingerprint") == rt_fp:
                        if not _compare_spec(spec_doc, is_candidate_match=False):
                            return "runtime_manifest_metadata_mismatch"
                        if rel_ver is not None and rel_ver != spec_path.parent.name:
                            return "runtime_manifest_metadata_mismatch"
                except Exception:
                    pass
    return None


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
    host_probe_attestation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Inspect a host's live runtime, effective permissions, capabilities, and health."""
    host_id = validate_host_id(profile["host_id"])
    host_role = profile_host_role(profile)
    # Dynamically resolve runtime_dir at inspection time while preserving symlink metadata
    # (catches stale PIDs immediately when runtime/current symlink moves without restart).
    runtime_dir_configured = normalize_path_preserving_symlink(profile["runtime_dir"])
    runtime_dir_is_symlink = runtime_dir_configured.is_symlink()
    runtime_dir = runtime_dir_configured.resolve()
    # Preserve .venv/bin/python symlink (never .resolve() a venv python binary!)
    python_bin = normalize_path_preserving_symlink(profile["python_bin"])
    raw_state = state_dir_override if state_dir_override is not None else profile["state_dir"]
    state_dir = Path(raw_state).expanduser().resolve()
    raw_out = output_dir_override if output_dir_override is not None else profile.get("output_dir")
    output_dir = Path(raw_out).expanduser().resolve() if raw_out else None

    issues: list[str] = []

    # 1. Verify runtime payload byte-for-byte & authenticate manifest v2 metadata BEFORE importing any code!
    runtime_manifest: dict[str, Any] = {}
    verified_clean = False
    runtime_error_code = None
    try:
        runtime_manifest = verify_runtime_payload(runtime_dir, ignore_top=("work",))
        auth_err = _authenticate_manifest_v2_against_repo(runtime_manifest, profile.get("repo_dir"))
        if auth_err is not None:
            runtime_error_code = auth_err
            issues.append(auth_err)
        else:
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
        verify_v2_schemas = bool(
            verified_clean
            and isinstance(runtime_manifest.get("manifest_schema_version"), int)
            and runtime_manifest["manifest_schema_version"] >= 2
        )
        manifest_tsd = runtime_manifest.get("tool_schema_digests")
        schema_key_mode = (
            "semantic"
            if isinstance(manifest_tsd, dict) and set(manifest_tsd.keys()) == SEMANTIC_TOOL_SCHEMA_TIERS
            else "legacy"
        )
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
                "1" if verify_v2_schemas else "0",
                schema_key_mode,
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
            if verify_v2_schemas:
                computed_schemas = probe_result.get("computed_tool_schema_digests")
                if not isinstance(computed_schemas, dict) or computed_schemas != runtime_manifest.get("tool_schema_digests"):
                    verified_clean = False
                    runtime_binding_verified = False
                    runtime_error_code = "runtime_manifest_metadata_mismatch"
                    issues.append("runtime_manifest_metadata_mismatch")

    port = probe_result.get("port") or profile.get("origin_port") or 8766
    expected_http = int(profile.get("expected_http_status", 401))
    warnings: list[str] = []
    origin_established_connections: int | None = None
    origin_headroom: int | None = None
    origin_pressure: str | None = None
    http_probe_info: dict[str, Any] = {
        "http_status": None,
        "statuses": None,
        "state": None,
        "ready": None,
        "saturated": None,
        "transient_busy": None,
    }
    if not skip_live_service_checks:
        http_probe_info = _probe_http_loopback_state(
            profile.get("origin_host", "127.0.0.1"),
            int(port),
            expected_http,
        )
        http_status = http_probe_info["http_status"]
        if http_probe_info["saturated"]:
            issues.append("http_status_unexpected:503")
            issues.append("origin_concurrency_saturated")
        elif http_probe_info["transient_busy"]:
            warnings.append("origin_transient_503_recovered")
        elif not http_probe_info["ready"]:
            issues.append(f"http_status_unexpected:{http_status}")

        origin_established_connections = _count_established_tcp_connections(pid, int(port))
        if origin_established_connections is not None:
            origin_headroom = max(0, _ORIGIN_CONCURRENCY_LIMIT - origin_established_connections)
            if origin_established_connections >= _ORIGIN_CONCURRENCY_WARN_THRESHOLD:
                warnings.append(f"origin_connections_elevated:{origin_established_connections}")

        if http_probe_info["saturated"]:
            origin_pressure = "saturated"
        elif http_probe_info["transient_busy"]:
            origin_pressure = "transient_busy"
        elif (
            origin_established_connections is not None
            and origin_established_connections >= _ORIGIN_CONCURRENCY_WARN_THRESHOLD
        ):
            origin_pressure = "elevated"
        elif http_probe_info["ready"]:
            origin_pressure = "normal"
        else:
            origin_pressure = "unhealthy"

    policy_info = probe_result.get("policy") or {}
    if policy_info.get("lint_findings"):
        issues.append("policy_lint_findings")
    capabilities_map = probe_result.get("capabilities") or {}
    for cap_id, cap in capabilities_map.items():
        if cap.get("config_error_code"):
            issues.append(f"capability_config_error:{cap_id}")
    if probe_result.get("unrecognized_server_args_count", 0) > 0:
        issues.append(f"unrecognized_server_args_count:{probe_result['unrecognized_server_args_count']}")

    # Annotate hot-reloaded vs startup-frozen capabilities & detect post-startup / same-second disk config drift!
    proc_start_epoch, proc_start_has_subsec = _parse_process_started_epoch(started_at)
    startup_mtimes = probe_result.get("startup_config_mtimes") or {}
    startup_config_checks: dict[str, dict[str, Any]] = {}
    for cfg_key, mtime_val in sorted(startup_mtimes.items()):
        mtime_utc = (
            utc_iso(datetime.fromtimestamp(mtime_val, tz=timezone.utc), subsecond=True)
            if isinstance(mtime_val, (int, float))
            else None
        )
        if skip_live_service_checks:
            predates = None
            status_label = "offline_disk_config"
        elif proc_start_epoch is None:
            predates = None
            status_label = "process_start_time_unverified"
        else:
            cmp_res = _compare_config_mtime_to_process_start(mtime_val, proc_start_epoch, proc_start_has_subsec)
            if cmp_res == "unreadable":
                predates = False
                status_label = "config_mtime_unreadable"
                issues.append(f"startup_config_mtime_unreadable:{cfg_key}")
            elif cmp_res == "after":
                predates = False
                status_label = "modified_after_process_start"
                issues.append(f"startup_config_modified_after_process_start:{cfg_key}")
            elif cmp_res == "same_second_ambiguous":
                predates = None
                status_label = "same_second_ambiguous_with_process_start"
                issues.append(f"startup_config_same_second_ambiguous:{cfg_key}")
            else:
                predates = True
                status_label = "predates_process_start"
        startup_config_checks[cfg_key] = {
            "mtime_utc": mtime_utc,
            "predates_process_start": predates,
            "status": status_label,
        }

    projects = probe_result.get("projects") or []
    base_file_accessible_pids = [p["id"] for p in projects if not p.get("files_all_excluded")]

    for cap_id in ("project_files_read", "candidate_markdown", "agent_history"):
        cap = capabilities_map.get(cap_id)
        if isinstance(cap, dict):
            cap["activation_model"] = "hot_reloaded"
            cap["disk_configured_enabled"] = bool(cap.get("enabled"))
            cap["live_activation_status"] = "hot_reloaded_active" if cap.get("enabled") else "disabled"
            cap["tool_registration_status"] = "always_registered_core"
            cap["runtime_request_policy"] = "hot_reloaded_policy"

    startup_cap_keys = {
        "native_file_save": ("file_config",),
        "original_file_export": ("file_export_config",),
        "chunked_file_export": ("file_export_config", "chunked_export_config"),
    }
    any_startup_digest_resealed = False
    for cap_id, req_keys in startup_cap_keys.items():
        cap = capabilities_map.get(cap_id)
        if not isinstance(cap, dict):
            continue
        disk_enabled = bool(cap.get("enabled"))
        disk_mode = cap.get("mode") or "disabled"
        cap["activation_model"] = "startup_frozen"
        cap["disk_configured_enabled"] = disk_enabled
        cap["live_tool_registration_verified"] = False
        cap["runtime_request_policy"] = (
            "runtime_rereads_disk_policy_write_not_enabled"
            if cap_id == "native_file_save"
            else "runtime_rereads_disk_policy_export_disabled"
        )
        relevant = [startup_config_checks[k] for k in req_keys if k in startup_config_checks]
        any_modified_after = any(c["status"] == "modified_after_process_start" for c in relevant)
        any_same_second = any(c["status"] == "same_second_ambiguous_with_process_start" for c in relevant)
        any_unreadable = any(c["status"] == "config_mtime_unreadable" for c in relevant)
        any_unverified_start = any(c["status"] == "process_start_time_unverified" for c in relevant)
        denial_note = (
            "；新保存请求按磁盘策略即时拒绝 write_not_enabled"
            if cap_id == "native_file_save"
            else "；运行期导出能力查询按磁盘策略即时拒绝 export_disabled"
        )
        if skip_live_service_checks:
            cap["live_activation_status"] = "offline_disk_config" if disk_enabled else "disabled_on_disk"
            cap["tool_registration_status"] = "offline_not_checked"
        elif not relevant:
            cap["live_activation_status"] = "not_configured_in_launch_args"
            cap["tool_registration_status"] = "not_registered_not_configured"
        elif any_modified_after or any_same_second or any_unreadable:
            # Never claim verified live open OR silently drop as not_authorized when startup state is unknown!
            cap["enabled"] = False
            cap["authorized_project_ids"] = []
            cap["pending_project_ids"] = list(base_file_accessible_pids)
            if any_modified_after or any_unreadable:
                cap["live_activation_status"] = "pending_restart_config_modified_after_start"
                cap["tool_registration_status"] = "unverified_pending_restart"
                if disk_mode == "enabled":
                    cap["mode"] = "disk_enabled_pending_restart"
                    cap["detail"] = (cap.get("detail") or "") + " ⚠️ 磁盘配置修改晚于活进程启动时间，工具注册与生效状态待重启后核实"
                elif disk_mode == "inspection_only":
                    cap["mode"] = "inspection_only_pending_restart"
                    cap["detail"] = (cap.get("detail") or "") + f" ⚠️ 磁盘配置修改晚于活进程启动时间（工具注册待重启核实{denial_note}）"
                else:
                    cap["mode"] = "disk_disabled_pending_restart"
                    cap["detail"] = (cap.get("detail") or "") + f" ⚠️ 磁盘配置修改晚于活进程启动时间（工具注册与旧元数据待重启核实{denial_note}）"
            else:
                cap["live_activation_status"] = "ambiguous_same_second_config_mtime"
                cap["tool_registration_status"] = "unverified_same_second_startup"
                if disk_mode == "enabled":
                    cap["mode"] = "disk_enabled_startup_order_ambiguous"
                    cap["detail"] = (cap.get("detail") or "") + " ⚠️ 磁盘配置修改与进程秒级启动时间处于同一秒，先后顺序无法判定，需重启后核实"
                elif disk_mode == "inspection_only":
                    cap["mode"] = "inspection_only_startup_order_ambiguous"
                    cap["detail"] = (cap.get("detail") or "") + f" ⚠️ 磁盘配置修改与进程秒级启动时间处于同一秒（工具注册待核实{denial_note}）"
                else:
                    cap["mode"] = "disk_disabled_startup_order_ambiguous"
                    cap["detail"] = (cap.get("detail") or "") + f" ⚠️ 磁盘配置修改与进程秒级启动时间处于同一秒（工具注册与旧元数据待核实{denial_note}）"
            cap["capability_scope_digest"] = sha256_canonical({
                "base_scope_digest": cap.get("capability_scope_digest"),
                "enabled": cap["enabled"],
                "mode": cap["mode"],
                "live_activation_status": cap["live_activation_status"],
            })
            any_startup_digest_resealed = True
        elif any_unverified_start:
            # Startup time could not be verified: keep BOTH enabled and disabled configured capabilities
            # conservatively in unverified_capabilities instead of claiming confirmed open OR confirmed closed!
            cap["enabled"] = False
            cap["authorized_project_ids"] = []
            cap["pending_project_ids"] = list(base_file_accessible_pids)
            cap["tool_registration_status"] = "unverified_startup_time"
            if disk_enabled:
                cap["mode"] = "disk_configured_unverified"
                cap["live_activation_status"] = "disk_configured_unverified_startup_time"
                cap["detail"] = (cap.get("detail") or "") + "（仅磁盘配置启用，未能解析进程启动时间或直连核验工具注册）"
            else:
                cap["mode"] = (
                    "inspection_only_unverified_startup_time"
                    if disk_mode == "inspection_only"
                    else "disk_disabled_unverified_startup_time"
                )
                cap["live_activation_status"] = "disk_disabled_unverified_startup_time"
                cap["detail"] = (cap.get("detail") or "") + f"（未能解析进程启动时间，工具注册与旧元数据待核实{denial_note}）"
            cap["capability_scope_digest"] = sha256_canonical({
                "base_scope_digest": cap.get("capability_scope_digest"),
                "enabled": cap["enabled"],
                "mode": cap["mode"],
                "live_activation_status": cap["live_activation_status"],
            })
            any_startup_digest_resealed = True
        else:
            if disk_enabled:
                cap["live_activation_status"] = "disk_configured_predates_process_start"
                cap["tool_registration_status"] = "inferred_from_pre_start_config"
                cap["detail"] = (cap.get("detail") or "") + "（磁盘启动配置早于进程启动，未直连核验工具注册）"
            else:
                cap["live_activation_status"] = "disabled_on_disk"
                cap["tool_registration_status"] = "not_registered_pre_start_disabled"

    if any_startup_digest_resealed and isinstance(policy_info, dict) and policy_info.get("host_security_boundary_digest"):
        policy_info["host_security_boundary_digest"] = sha256_canonical({
            "base_security_digest": policy_info["host_security_boundary_digest"],
            "startup_capability_states": {
                cid: {
                    "mode": (capabilities_map.get(cid) or {}).get("mode"),
                    "live_activation_status": (capabilities_map.get(cid) or {}).get("live_activation_status"),
                    "capability_scope_digest": (capabilities_map.get(cid) or {}).get("capability_scope_digest"),
                }
                for cid in sorted(startup_cap_keys)
            },
        })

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

    # Extract optional manifest.json v2 fields ONLY when runtime payload is clean AND exact key sets hold.
    raw_tool_schemas = runtime_manifest.get("tool_schema_digests") if verified_clean else None
    tool_schema_digests = (
        {str(k): str(v) for k, v in raw_tool_schemas.items()}
        if is_valid_tool_schema_digests(raw_tool_schemas)
        else None
    )
    raw_domain_digests = runtime_manifest.get("domain_code_digests") if verified_clean else None
    domain_code_digests = (
        {str(k): str(v) for k, v in raw_domain_digests.items()}
        if (
            isinstance(raw_domain_digests, dict)
            and set(raw_domain_digests.keys()) == CANONICAL_MANIFEST_DOMAINS_SET
            and all(isinstance(v, str) and SHA256_RE.fullmatch(v) for v in raw_domain_digests.values())
        )
        else None
    )
    active_tool_tier = probe_result.get("active_tool_tier")
    active_tool_schema_digest = None
    if tool_schema_digests is not None and isinstance(active_tool_tier, str) and active_tool_tier in tool_schema_digests:
        active_tool_schema_digest = tool_schema_digests[active_tool_tier]

    live_rt_fp_for_att = (
        runtime_manifest.get("content_fingerprint")
        if (runtime_binding_verified and verified_clean)
        else None
    )
    live_sec_fp_for_att = (
        policy_info.get("host_security_boundary_digest")
        or policy_info.get("full_policy_digest")
    )
    validated_attestation = None
    if runtime_binding_verified and verified_clean:
        if host_probe_attestation is not None:
            validated_attestation = validate_host_probe_attestation(
                host_probe_attestation,
                host_id=host_id,
                live_rt_fp=live_rt_fp_for_att,
                live_pid=pid,
                live_security_fp=live_sec_fp_for_att,
                live_tool_schema_digests=tool_schema_digests,
                live_active_tool_tier=active_tool_tier,
                require_self_sha256=True,
            )
        else:
            validated_attestation = _load_validated_local_host_probe(
                output_dir=output_dir,
                host_id=host_id,
                live_rt_fp=live_rt_fp_for_att,
                live_pid=pid,
                live_security_fp=live_sec_fp_for_att,
                live_tool_schema_digests=tool_schema_digests,
                live_active_tool_tier=active_tool_tier,
            )

    runtime_section: dict[str, Any] = {
        "snapshot_id": runtime_manifest.get("snapshot_id"),
        "bundle_mode": runtime_manifest.get("bundle_mode"),
        "content_fingerprint": runtime_manifest.get("content_fingerprint"),
        "source_content_fingerprint": runtime_manifest.get("source_content_fingerprint"),
        "file_count": len(runtime_manifest.get("files") or ()),
        "verified_clean": verified_clean,
        "runtime_error_code": runtime_error_code,
        "runtime_dir_is_symlink": runtime_dir_is_symlink,
        "entry_runtime_dir_matches_profile": entry_matches_profile,
        "plist_workdir_matches_profile": workdir_matches_profile,
        "live_cwd_matches_runtime_dir": live_cwd_matches,
        "runtime_binding_verified": runtime_binding_verified,
        "launch_label": launch_label,
        "process_type": process_type,
        "pid": pid,
        "process_started_at": started_at,
        "process_started_at_utc": (
            utc_iso(datetime.fromtimestamp(proc_start_epoch, tz=timezone.utc), subsecond=proc_start_has_subsec)
            if proc_start_epoch is not None
            else None
        ),
        "startup_config_checks": startup_config_checks,
        "plist_matches_live_process": plist_matches_live,
        "port": port,
        "http_status": http_status,
        "origin_established_connections": origin_established_connections,
        "tunnel_label": tunnel_label,
        "tunnel_pid": tunnel_pid,
        "tunnel_alive": tunnel_alive,
        "active_tool_tier": active_tool_tier,
    }
    if verified_clean and runtime_manifest.get("manifest_schema_version") is not None:
        runtime_section["manifest_schema_version"] = runtime_manifest.get("manifest_schema_version")
    if verified_clean and runtime_manifest.get("release_version") is not None:
        runtime_section["release_version"] = runtime_manifest.get("release_version")
    if verified_clean and runtime_manifest.get("code_fingerprint") is not None:
        runtime_section["code_fingerprint"] = runtime_manifest.get("code_fingerprint")
    if verified_clean and runtime_manifest.get("requirements_sha256") is not None:
        runtime_section["requirements_sha256"] = runtime_manifest.get("requirements_sha256")
    if verified_clean and runtime_manifest.get("server_wiring_digest") is not None:
        runtime_section["server_wiring_digest"] = runtime_manifest.get("server_wiring_digest")
    if verified_clean and runtime_manifest.get("history_core_digest") is not None:
        runtime_section["history_core_digest"] = runtime_manifest.get("history_core_digest")
    if verified_clean and runtime_manifest.get("export_protocol_digest") is not None:
        runtime_section["export_protocol_digest"] = runtime_manifest.get("export_protocol_digest")
    if (
        verified_clean
        and isinstance(runtime_manifest.get("manifest_schema_version"), int)
        and runtime_manifest["manifest_schema_version"] >= 2
    ):
        unmapped_ep_sha, unmapped_other_sha = compute_unmapped_code_digests(runtime_manifest)
        if unmapped_ep_sha is not None and unmapped_other_sha is not None:
            runtime_section["unmapped_entrypoints_digest"] = unmapped_ep_sha
            runtime_section["unmapped_other_code_digest"] = unmapped_other_sha
    if tool_schema_digests is not None:
        runtime_section["tool_schema_digests"] = tool_schema_digests
        runtime_section["active_tool_schema_digest"] = active_tool_schema_digest
    if domain_code_digests is not None:
        runtime_section["domain_code_digests"] = domain_code_digests

    live_policy_inputs_sha256 = (
        compute_live_policy_inputs_sha256(profile, direct_argv=direct_argv)
        if scope_verified
        else None
    )

    att_captured_at: str | None = None
    att_age_hours: float | None = None
    att_fresh: bool | None = None
    if validated_attestation is not None:
        att_captured_at = validated_attestation.get("captured_at_utc")
        if isinstance(att_captured_at, str):
            try:
                att_age_hours = round(
                    (parse_utc(captured_at) - parse_utc(att_captured_at)).total_seconds() / 3600.0,
                    4,
                )
                att_fresh = bool(0.0 <= att_age_hours <= _ATTESTATION_FRESH_HOURS)
            except (ValueError, TypeError):
                att_age_hours = None
                att_fresh = None

    # Keep shared snapshot strictly minimal: opaque error codes only (zero raw stderr text!)
    snapshot_body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "acceptance_contract_version": ACCEPTANCE_CONTRACT_VERSION,
        "snapshot_seq": seq,
        "captured_at_utc": captured_at,
        "host_id": host_id,
        "host_role": host_role,
        "display_name": profile["display_name"],
        "chatgpt_plugin_name": profile.get("chatgpt_plugin_name") or "",
        "ops_tool": ops_tool,
        "runtime": runtime_section,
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
            "verified_state_dir_sha256": sha256_canonical(str(state_dir)),
            "verified_output_dir_sha256": sha256_canonical(str(output_dir)) if output_dir is not None else None,
            "verified_runtime_dir_sha256": sha256_canonical(str(runtime_dir)),
            "worktree_scopes_sha256": sha256_canonical(worktree_scopes) if scope_verified else None,
            "policy_inputs_sha256": live_policy_inputs_sha256,
        },
        "projects": projects,
        "sources": probe_result.get("sources") or {},
        "project_sources": probe_result.get("project_sources") or {},
        "capabilities": probe_result.get("capabilities") or {},
        "probe_error_code": probe_error_code,
        "health": {
            "ok": len(issues) == 0,
            "health_scope": (
                "offline_config_and_binding_only"
                if skip_live_service_checks
                else "runtime_binding_and_loopback_liveness_only"
            ),
            "issues": sorted(set(issues)),
            "warnings": sorted(set(warnings)),
            "availability": {
                "current_live": {
                    "checked": not skip_live_service_checks,
                    "captured_at_utc": captured_at,
                    "process_alive": None if skip_live_service_checks else (pid is not None),
                    "origin_loopback_ready": http_probe_info["ready"],
                    "origin_loopback_state": http_probe_info["state"],
                    "origin_http_status": http_status,
                    "origin_http_probe_statuses": http_probe_info["statuses"],
                    "origin_saturated": http_probe_info["saturated"],
                    "origin_transient_busy": http_probe_info["transient_busy"],
                    "origin_established_connections": origin_established_connections,
                    "origin_concurrency_limit": _ORIGIN_CONCURRENCY_LIMIT,
                    "origin_headroom": origin_headroom,
                    "origin_pressure": origin_pressure,
                    "live_external_edge_checked": False,
                    "live_business_rpc_checked": False,
                    "live_business_status": "not_probed_live",
                },
                "last_probe_attestation": {
                    "present": validated_attestation is not None,
                    "captured_at_utc": att_captured_at,
                    "age_hours": att_age_hours,
                    "fresh_within_24h": att_fresh,
                    "represents_current_live_state": False,
                    "edge_reachability_verified_at_probe": (
                        bool(
                            validated_attestation.get("external_mcp_401_ok")
                            and validated_attestation.get("external_oauth_discovery_ok")
                        )
                        if validated_attestation is not None
                        else None
                    ),
                    "http_transport_contract_verified_at_probe": (
                        validated_attestation.get("http_transport_contract_ok")
                        if validated_attestation is not None
                        else None
                    ),
                    "stateless_get_rejected_405_at_probe": (
                        validated_attestation.get("stateless_get_rejected_405")
                        if validated_attestation is not None
                        else None
                    ),
                },
            },
        },
    }
    if validated_attestation is not None:
        snapshot_body["host_probe_attestation"] = validated_attestation
    snapshot = with_self_sha256(snapshot_body)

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
    allow_unverified_bootstrap: bool = False,
    verified_snapshot: dict[str, Any] | None = None,
    verified_worktree_scopes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify ACTUAL resolved state_dir and/or output_dir against live host boundaries BEFORE writing.

    When `verified_snapshot` and `verified_worktree_scopes` are supplied by an in-process caller that
    just ran `inspect_host(..., return_worktree_scopes=True)`, validates the snapshot digest & binding
    and rechecks `state_dir`/`output_dir` against those scopes WITHOUT spawning a redundant 65-git
    `discover_all()` subprocess.
    """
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

    if verified_snapshot is not None and verified_worktree_scopes is not None:
        if not verify_self_sha256(verified_snapshot):
            raise RuntimeError("Refusing cached boundary reuse: verified_snapshot failed self_sha256")
        if verified_snapshot.get("host_id") != profile.get("host_id"):
            raise RuntimeError("Refusing cached boundary reuse: verified_snapshot host_id mismatch")
        rt_sec = verified_snapshot.get("runtime") or {}
        bchk = verified_snapshot.get("boundary_check") or {}
        if rt_sec.get("runtime_binding_verified") is not True or bchk.get("scope_verified") is not True:
            raise RuntimeError("Refusing cached boundary reuse: snapshot binding or scope not verified")
        if not isinstance(verified_worktree_scopes, list):
            raise RuntimeError("Refusing cached boundary reuse: verified_worktree_scopes must be a list")
        expected_wt_sha = bchk.get("worktree_scopes_sha256")
        if expected_wt_sha is not None and sha256_canonical(verified_worktree_scopes) != expected_wt_sha:
            raise RuntimeError("Refusing cached boundary reuse: verified_worktree_scopes digest mismatch")
        snap_pids = {
            p["id"] for p in (verified_snapshot.get("projects") or [])
            if isinstance(p, dict) and isinstance(p.get("id"), str) and p["id"]
        }
        scope_pids = {
            s.get("project_id") for s in verified_worktree_scopes
            if isinstance(s, dict) and isinstance(s.get("project_id"), str) and s.get("roots")
        }
        if not snap_pids.issubset(scope_pids):
            raise RuntimeError("Refusing cached boundary reuse: verified_worktree_scopes missing snapshot projects")
        # R2-P1-3 & R3-P1-2: Re-establish complete live policy + direct/nested git worktree topology from disk
        # immediately before reusing cached scopes! Any exclusion removal, `git worktree move`, nested-repo linked
        # worktree addition, or unreadable/timed-out git topology invalidates cached reuse and falls through to
        # full live inspection below.
        expected_pol_inputs = bchk.get("policy_inputs_sha256")
        current_pol_inputs, live_scopes = discover_live_effective_worktree_topology(profile, direct_argv=direct_argv)
        if (
            expected_pol_inputs is not None
            and live_scopes is not None
            and current_pol_inputs == expected_pol_inputs
            and sha256_canonical(live_scopes) == sha256_canonical(verified_worktree_scopes)
        ):
            if check_state_dir:
                ok_s, iss_s = check_target_boundary(
                    state_dir,
                    live_scopes,
                    allow_excluded_subdir=False,
                    forbid_overlap_with=runtime_dir,
                    probe_filenames=DEFAULT_OUTPUT_FILENAMES,
                )
                if not ok_s:
                    raise RuntimeError(f"Refusing write to state_dir: {', '.join(iss_s)}")
            if check_output_dir and output_dir is not None:
                ok_o, iss_o = check_target_boundary(
                    output_dir,
                    live_scopes,
                    allow_excluded_subdir=True,
                    forbid_overlap_with=state_dir,
                    probe_filenames=DEFAULT_OUTPUT_FILENAMES,
                )
                if not ok_o:
                    raise RuntimeError(f"Refusing write to output_dir: {', '.join(iss_o)}")
            return {"snapshot": verified_snapshot, "worktree_scopes": list(live_scopes)}

    # On any real host with origin_plist (or direct_argv), live runtime & process binding verification is mandatory!
    if direct_argv is None and not profile.get("origin_plist"):
        return verify_offline_write_boundaries(
            state_dir,
            output_dir,
            check_state_dir=check_state_dir,
            check_output_dir=check_output_dir,
            runtime_dir=runtime_dir,
            allow_unverified_bootstrap=allow_unverified_bootstrap,
            local_host_id=profile.get("host_id"),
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
    if check_output_dir and output_dir is not None and bchk["output_dir_protected_from_mcp"] is not True:
        raise RuntimeError(
            f"Refusing write to output_dir: exposed to MCP or overlaps state_dir/runtime_dir ({bchk['output_dir_issues']})"
        )
    return res
