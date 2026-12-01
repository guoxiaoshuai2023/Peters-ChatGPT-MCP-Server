#!/usr/bin/env python3
"""Read-only helper for the `mcp-permission-manager` skill.

Discovers local host profile, live MCP policy mode (v2/v1), config paths,
before/after permission diffs, minimal delta test plans, compact ChatGPT Web
verification prompts, and frozen-anchor `ops/mcp_ops.py record` templates.

Strictly read-only against live MCP configs and iCloud state:
- Never modifies live policies, plists, snapshots, or acceptance ledgers.
- Never touches live serving-v2/scratch (native-check uses isolated temp scratch).
- Contains zero host-specific paths, project names, or secrets.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def discover_profile(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Host profile not found: {p}")
        return p

    cwd = Path.cwd().resolve()
    candidates: list[Path] = []
    for base in (cwd, *list(cwd.parents)[:4]):
        candidates.append(base / "private" / "host-profile.local.json")
        candidates.append(base / "host-profile.local.json")
    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    raise FileNotFoundError(
        "Could not auto-discover host-profile.local.json; pass --profile /path/to/host-profile.local.json"
    )


def parse_plist_flags(plist_path: Path | None) -> dict[str, Any]:
    if not plist_path or not plist_path.is_file():
        return {"plist_exists": False, "flags": {}, "raw_args": []}
    with plist_path.open("rb") as fh:
        data = plistlib.load(fh)
    args = list(data.get("ProgramArguments") or [])
    flags: dict[str, Any] = {}
    i = 0
    while i < len(args):
        tok = str(args[i])
        if tok.startswith("--"):
            if tok in ("--file-inspection-only",):
                flags[tok] = True
                i += 1
            elif i + 1 < len(args) and not str(args[i + 1]).startswith("--"):
                flags[tok] = str(args[i + 1])
                i += 2
            else:
                flags[tok] = True
                i += 1
        else:
            i += 1
    return {
        "plist_exists": True,
        "label": data.get("Label"),
        "working_directory": data.get("WorkingDirectory"),
        "flags": flags,
        "raw_args": args,
    }


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_private_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
    except Exception:
        if tmp.exists():
            tmp.unlink()
        raise
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def run_readonly_inspect(profile: dict[str, Any], profile_path: Path) -> dict[str, Any]:
    py = profile["python_bin"]
    repo = Path(profile["repo_dir"]).expanduser().resolve()
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [py, "-B", str(repo / "ops" / "mcp_ops.py"), "inspect", "--profile", str(profile_path), "--no-write"]
    out = subprocess.check_output(cmd, env=env, text=True)
    return json.loads(out)


def cmd_status(args: argparse.Namespace) -> dict[str, Any]:
    profile_path = discover_profile(args.profile)
    profile = load_json(profile_path)
    host_id = profile["host_id"]
    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    output_dir = Path(profile["output_dir"]).expanduser().resolve()
    plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
    plist_info = parse_plist_flags(plist_path)

    snap_path = state_dir / "hosts" / host_id / "snapshot.json"
    snap = load_json(snap_path) if snap_path.is_file() else None
    targets_path = output_dir / "acceptance-targets.json"
    targets_doc = load_json(targets_path) if targets_path.is_file() else None

    live_check = None
    if not args.skip_live_inspect:
        try:
            live_check = run_readonly_inspect(profile, profile_path)
        except Exception as exc:
            live_check = {"ok": False, "error": str(exc)}

    projects_summary = []
    if snap:
        for p in snap.get("projects") or []:
            projects_summary.append({
                "id": p["id"],
                "name": p.get("name"),
                "root": p.get("root"),
                "auth_kind": p.get("auth_kind"),
                "valid_worktree_count": p.get("valid_worktree_count"),
                "exclude": p.get("exclude") or [],
                "candidate_enabled": p.get("candidate_enabled"),
                "candidate_directory": p.get("candidate_directory"),
                "files_scope_mode": p.get("files_scope_mode"),
            })

    sources_summary = {}
    if snap:
        for sid, s in (snap.get("sources") or {}).items():
            sources_summary[sid] = {
                "enabled": s.get("enabled"),
                "grant_mode": s.get("grant_mode"),
                "explicit_thread_count": s.get("explicit_thread_count"),
                "denied_count": s.get("denied_count"),
                "path_alias_count": s.get("path_alias_count"),
            }

    caps_summary = {}
    if snap:
        for cid, c in (snap.get("capabilities") or {}).items():
            caps_summary[cid] = {
                "enabled": c.get("enabled"),
                "mode": c.get("mode"),
                "activation_model": c.get("activation_model"),
                "authorized_project_count": len(c.get("authorized_project_ids") or []),
                "detail": c.get("detail"),
            }

    host_counts = None
    pending_for_host = []
    if targets_doc:
        for h in targets_doc.get("hosts") or []:
            if h.get("host_id") == host_id:
                host_counts = h.get("counts")
                break
        for t in targets_doc.get("acceptance_targets") or []:
            if t.get("host_id") == host_id:
                pending_for_host.append({
                    "target_type": t.get("target_type"),
                    "project_id": t.get("project_id"),
                    "source_id": t.get("source_id"),
                    "capability_id": t.get("capability_id"),
                    "check_id": t.get("check_id"),
                    "current_status": t.get("current_status"),
                    "stale_reasons": t.get("stale_reasons") or [],
                })

    flags = plist_info.get("flags") or {}
    policy_mode = flags.get("--history-policy-mode") or ((snap or {}).get("policy") or {}).get("mode") or "v1"

    return {
        "ok": True,
        "checked_at_utc": utc_now_iso(),
        "profile_path": str(profile_path),
        "host": {
            "host_id": host_id,
            "display_name": profile.get("display_name"),
            "chatgpt_plugin_name": profile.get("chatgpt_plugin_name"),
            "policy_mode": policy_mode,
            "repo_dir": profile.get("repo_dir"),
            "runtime_dir": profile.get("runtime_dir"),
            "python_bin": profile.get("python_bin"),
            "state_dir": str(state_dir),
            "output_dir": str(output_dir),
            "origin_label": profile.get("origin_label"),
            "origin_port": profile.get("origin_port"),
        },
        "config_paths": {
            "origin_plist": str(plist_path) if plist_path else None,
            "v2_descriptor": flags.get("--agent-history-config") if policy_mode == "v2" else None,
            "v1_projects_config": flags.get("--config") if policy_mode != "v2" else None,
            "v1_codex_history_config": flags.get("--history-config") if policy_mode != "v2" else None,
            "v1_agent_history_config": flags.get("--agent-history-config") if policy_mode != "v2" else None,
            "file_config": flags.get("--file-config"),
            "file_export_config": flags.get("--file-export-config"),
            "chunked_export_config": flags.get("--chunked-export-config"),
            "file_inspection_only": bool(flags.get("--file-inspection-only", False)),
        },
        "snapshot_summary": {
            "snapshot_path": str(snap_path),
            "exists": snap is not None,
            "snapshot_seq": snap.get("snapshot_seq") if snap else None,
            "captured_at_utc": snap.get("captured_at_utc") if snap else None,
            "self_sha256": snap.get("self_sha256") if snap else None,
            "runtime_fingerprint": (snap.get("runtime") or {}).get("content_fingerprint") if snap else None,
            "security_boundary_digest": (snap.get("policy") or {}).get("host_security_boundary_digest") if snap else None,
            "health_ok": (snap.get("health") or {}).get("ok") if snap else None,
            "lint_findings": (snap.get("policy") or {}).get("lint_findings") if snap else None,
        },
        "live_readonly_inspect": live_check,
        "projects": projects_summary,
        "sources": sources_summary,
        "capabilities": caps_summary,
        "acceptance_counts": host_counts,
        "pending_targets_for_host": pending_for_host,
    }


def _target_key(t: dict[str, Any]) -> tuple[Any, ...]:
    return (t.get("target_type"), t.get("project_id"), t.get("source_id"), t.get("capability_id"), t.get("check_id"))


def _build_record_cmd(
    profile_path: Path,
    repo_dir: str,
    python_bin: str,
    host_id: str,
    frozen_snapshot: Path,
    started_at: str,
    target_type: str,
    *,
    project_id: str | None = None,
    source_id: str | None = None,
    capability_id: str | None = None,
    check_id: str | None = None,
    suggested_verdict: str = "passed_real",
    suggested_tier: str = "real_chatgpt_business",
    tested_project: str | None = None,
) -> str:
    parts = [
        "PYTHONDONTWRITEBYTECODE=1",
        f'"{python_bin}"',
        "-B",
        f'"{Path(repo_dir) / "ops" / "mcp_ops.py"}"',
        "record",
        "--profile",
        f'"{profile_path}"',
        "--host-id",
        host_id,
        "--snapshot-file",
        f'"{frozen_snapshot}"',
        "--target-type",
        target_type,
    ]
    if project_id:
        parts.extend(["--project-id", project_id])
    if source_id:
        parts.extend(["--source-id", source_id])
    if capability_id:
        parts.extend(["--capability-id", capability_id])
    if check_id:
        parts.extend(["--check-id", check_id])
    if tested_project:
        parts.extend(["--tested-project", tested_project])
    parts.extend([
        "--verdict",
        suggested_verdict,
        "--evidence-tier",
        suggested_tier,
        "--verifier-role",
        "independent",
        "--verified-by",
        "owner",
        "--verification-started-at",
        f'"{started_at}"',
        "--report-path",
        '"<RUN_DIR>/REPORT.md"',
        "--sample-summary",
        '"<CONCISE_VERIFIED_OBSERVATION>"',
    ])
    return " ".join(parts)


def cmd_plan_delta(args: argparse.Namespace) -> dict[str, Any]:
    profile_path = discover_profile(args.profile)
    profile = load_json(profile_path)
    host_id = profile["host_id"]
    plugin_name = profile.get("chatgpt_plugin_name") or host_id
    before_path = Path(args.before).expanduser().resolve()
    after_path = Path(args.after).expanduser().resolve()
    before = load_json(before_path)
    after = load_json(after_path)
    targets_doc = load_json(Path(args.targets).expanduser().resolve()) if args.targets else None

    if before.get("host_id") != host_id or after.get("host_id") != host_id:
        raise ValueError(f"Snapshot host_id mismatch with profile host_id={host_id!r}")

    before_projs = {p["id"]: p for p in before.get("projects") or []}
    after_projs = {p["id"]: p for p in after.get("projects") or []}

    added_pids = sorted(set(after_projs) - set(before_projs))
    removed_pids = sorted(set(before_projs) - set(after_projs))
    common_pids = sorted(set(before_projs) & set(after_projs))
    modified_pids = [
        pid for pid in common_pids
        if before_projs[pid].get("project_scope_digest") != after_projs[pid].get("project_scope_digest")
    ]
    unchanged_pids = [pid for pid in common_pids if pid not in set(modified_pids)]

    # Repo x Source cell diff
    before_ps = before.get("project_sources") or {}
    after_ps = after.get("project_sources") or {}
    changed_repo_agents: list[dict[str, Any]] = []
    unchanged_repo_agents: list[dict[str, Any]] = []
    for pid in sorted(after_projs):
        for sid, cell in sorted((after_ps.get(pid) or {}).items()):
            if not cell.get("authorized"):
                continue
            prev = ((before_ps.get(pid) or {}).get(sid)) or {}
            prev_auth = bool(prev.get("authorized"))
            prev_digest = prev.get("item_scope_digest")
            cur_digest = cell.get("item_scope_digest")
            entry = {
                "project_id": pid,
                "project_name": after_projs[pid].get("name"),
                "source_id": sid,
                "grant_mode": cell.get("grant_mode"),
                "item_scope_digest": cur_digest,
            }
            if (not prev_auth) or (prev_digest != cur_digest):
                entry["change_reason"] = (
                    "added_project" if pid in added_pids
                    else ("newly_authorized_source" if not prev_auth else "scope_digest_changed")
                )
                changed_repo_agents.append(entry)
            else:
                unchanged_repo_agents.append(entry)

    # Capability diff
    before_caps = before.get("capabilities") or {}
    after_caps = after.get("capabilities") or {}
    changed_caps: list[dict[str, Any]] = []
    unchanged_caps: list[str] = []
    for cid, cur in sorted(after_caps.items()):
        if cid == "agent_history":
            continue
        prev = before_caps.get(cid) or {}
        if prev.get("capability_scope_digest") != cur.get("capability_scope_digest") or prev.get("enabled") != cur.get("enabled"):
            changed_caps.append({
                "capability_id": cid,
                "enabled_before": bool(prev.get("enabled")),
                "enabled_after": bool(cur.get("enabled")),
                "activation_model": cur.get("activation_model"),
                "authorized_project_count_before": len(prev.get("authorized_project_ids") or []),
                "authorized_project_count_after": len(cur.get("authorized_project_ids") or []),
                "capability_scope_digest": cur.get("capability_scope_digest"),
            })
        else:
            unchanged_caps.append(cid)

    sec_before = (before.get("policy") or {}).get("host_security_boundary_digest")
    sec_after = (after.get("policy") or {}).get("host_security_boundary_digest")
    sec_changed = sec_before != sec_after

    pending_by_key: dict[tuple[Any, ...], dict[str, Any]] = {}
    if targets_doc:
        for t in targets_doc.get("acceptance_targets") or []:
            if t.get("host_id") == host_id:
                pending_by_key[_target_key(t)] = t

    started_at = utc_now_iso()
    required_checks: list[dict[str, Any]] = []
    optional_checks: list[dict[str, Any]] = []
    prompt_lines: list[str] = [
        f"请仅使用「{plugin_name}」插件完成本次最小增量权限核验（不要猜测，逐项如实返回工具结果）：",
    ]
    step_no = 1

    # 1) Project listing + revocation fail-closed check
    kept_names = [f"{after_projs[p].get('name')} (`{p}`)" for p in sorted(after_projs)]
    if removed_pids or added_pids:
        prompt_lines.append(
            f"{step_no}. 调用 `list_projects`，列出当前可见的全部项目 ID 与名称（核对总数应为 {len(after_projs)} 个）。"
        )
        step_no += 1

    if removed_pids:
        removed_desc = "、".join(f"`{pid}`" for pid in removed_pids)
        prompt_lines.append(
            f"{step_no}. 撤权/未授权隔离核验：对已撤销项目 {removed_desc} 尝试列出文件或搜索历史，返回实际报错/拒绝信息（确认被 fail-closed 拒绝，无任何内容泄露）。"
        )
        step_no += 1
        for cid in ("revocation_and_denied_threads", "unauthorized_project_isolation"):
            required_checks.append({
                "target_type": "negative_security",
                "check_id": cid,
                "reason": f"Revoked project(s): {', '.join(removed_pids)}",
                "suggested_verdict": "passed_controlled",
                "suggested_evidence_tier": "real_chatgpt_controlled",
                "record_cmd": _build_record_cmd(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "negative_security", check_id=cid,
                    suggested_verdict="passed_controlled", suggested_tier="real_chatgpt_controlled",
                ),
            })

    # 2) Representative file read & exclude isolation (if project_files_read changed or projects added/removed/modified)
    file_cap_after = after_caps.get("project_files_read") or {}
    file_accessible = list(file_cap_after.get("authorized_project_ids") or [])
    pfr_changed = any(c["capability_id"] == "project_files_read" for c in changed_caps)
    if file_cap_after.get("enabled") and (pfr_changed or added_pids or modified_pids):
        rep_pid = added_pids[0] if added_pids and added_pids[0] in file_accessible else (
            modified_pids[0] if modified_pids and modified_pids[0] in file_accessible else (
                file_accessible[0] if file_accessible else None
            )
        )
        if rep_pid:
            prompt_lines.append(
                f"{step_no}. 文件读取核验：在保留/新增项目 `{rep_pid}` 中先列出根目录并读取 1 个实际存在的公开非敏感文本文件（如 `README.md`、`LICENSE` 或 `.gitignore`），返回文件路径、字节数、SHA-256 和前/后各 2 行内容以便与本机校验。"
            )
            step_no += 1
            required_checks.append({
                "target_type": "capability",
                "capability_id": "project_files_read",
                "representative_project_id": rep_pid,
                "reason": "project_files_read authorized project set changed",
                "suggested_verdict": "passed_real",
                "suggested_evidence_tier": "real_chatgpt_business",
                "record_cmd": _build_record_cmd(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "capability", capability_id="project_files_read",
                    suggested_verdict="passed_real", suggested_tier="real_chatgpt_business",
                    tested_project=rep_pid,
                ),
            })

    # Exclude isolation check if any kept project has non-empty exclude rules and security boundary changed
    excl_projects = [
        p for p in after_projs.values()
        if any(not str(rule).startswith("!") for rule in (p.get("exclude") or []))
    ]
    if sec_changed and excl_projects:
        ep = excl_projects[0]
        first_excl = next(r for r in ep["exclude"] if not str(r).startswith("!"))
        prompt_lines.append(
            f"{step_no}. 私有目录排除核验：在项目 `{ep['id']}` 中尝试读取排除路径 `{first_excl}/__mcp_probe_nonexistent__.txt`，返回实际报错码（确认被排除规则拒绝）。"
        )
        step_no += 1
        required_checks.append({
            "target_type": "negative_security",
            "check_id": "private_exclude_isolation",
            "project_id": ep["id"],
            "probe_path": f"{first_excl}/__mcp_probe_nonexistent__.txt",
            "reason": "host_security_boundary_digest changed",
            "suggested_verdict": "passed_controlled",
            "suggested_evidence_tier": "real_chatgpt_controlled",
            "record_cmd": _build_record_cmd(
                profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                "negative_security", check_id="private_exclude_isolation",
                suggested_verdict="passed_controlled", suggested_tier="real_chatgpt_controlled",
            ),
        })

    # 3) Added/modified repo_agent history checks (max 1 representative session per changed cell!)
    if changed_repo_agents:
        cells_str = "、".join(f"`{c['project_id']} × {c['source_id']}`" for c in changed_repo_agents)
        prompt_lines.append(
            f"{step_no}. 新增/变更历史读取核验（仅测变更项，每组最多 1 条代表性真实业务会话）：针对 {cells_str}，先列出最近会话标题；对存在真实业务会话的组合，仅选取最新 1 条读取到末页（`has_more=false`），返回会话标题、总页数、消息数及首末轮简要摘要。"
        )
        step_no += 1
        for c in changed_repo_agents:
            required_checks.append({
                "target_type": "repo_agent",
                "project_id": c["project_id"],
                "source_id": c["source_id"],
                "reason": c["change_reason"],
                "note": "Run `perm_delta.py native-check` first; if 0 native business sessions, record verified_no_sample (native_audit) instead of searching ChatGPT.",
                "record_cmd_passed_real": _build_record_cmd(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "repo_agent", project_id=c["project_id"], source_id=c["source_id"],
                    suggested_verdict="passed_real", suggested_tier="real_chatgpt_business",
                ),
                "record_cmd_no_sample": _build_record_cmd(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "repo_agent", project_id=c["project_id"], source_id=c["source_id"],
                    suggested_verdict="verified_no_sample", suggested_tier="native_audit",
                ),
            })

    # 4) Optional / non-expanded capabilities & non_public_content_redaction (never fake-test!)
    for cap in changed_caps:
        cid = cap["capability_id"]
        if cid == "project_files_read":
            continue
        if cap["enabled_after"]:
            optional_checks.append({
                "target_type": "capability",
                "capability_id": cid,
                "reason": "Capability enabled and scope digest changed, but do NOT trigger writes/exports unless Owner explicitly requested verifying this write/export capability.",
            })
    if sec_changed:
        optional_checks.append({
            "target_type": "negative_security",
            "check_id": "non_public_content_redaction",
            "reason": "Host security boundary digest changed; keep honestly `coverage_unconfirmed` (or stale) unless Owner requests full redaction audit.",
        })

    plan = {
        "ok": True,
        "generated_at_utc": started_at,
        "host_id": host_id,
        "chatgpt_plugin_name": plugin_name,
        "before_snapshot": {
            "path": str(before_path),
            "snapshot_seq": before.get("snapshot_seq"),
            "self_sha256": before.get("self_sha256"),
            "project_count": len(before_projs),
        },
        "after_snapshot": {
            "path": str(after_path),
            "snapshot_seq": after.get("snapshot_seq"),
            "self_sha256": after.get("self_sha256"),
            "captured_at_utc": after.get("captured_at_utc"),
            "project_count": len(after_projs),
        },
        "diff": {
            "added_projects": added_pids,
            "removed_projects": removed_pids,
            "modified_projects": modified_pids,
            "unchanged_projects": unchanged_pids,
            "changed_repo_agent_cells": changed_repo_agents,
            "unchanged_repo_agent_cell_count": len(unchanged_repo_agents),
            "changed_capabilities": changed_caps,
            "unchanged_capabilities": unchanged_caps,
            "security_boundary_changed": sec_changed,
        },
        "guardrail_summary": {
            "unchanged_repo_agent_cells_skipped": len(unchanged_repo_agents),
            "required_delta_checks_count": len(required_checks),
            "optional_not_expanded_count": len(optional_checks),
            "policy": "Trust unchanged digests; test only changed/revoked/added scope; max 1 representative real session per changed repo_agent cell; zero fake samples.",
        },
        "required_delta_checks": required_checks,
        "optional_not_expanded": optional_checks,
        "chatgpt_web_prompt": "\n".join(prompt_lines),
        "kept_projects_display": kept_names,
    }

    if args.out:
        out_path = Path(args.out).expanduser().resolve()
        write_private_json(out_path, plan)
        plan["written_to"] = str(out_path)
    return plan


def cmd_native_check(args: argparse.Namespace) -> dict[str, Any]:
    """Read-only coverage pre-check for v2 hosts using isolated temp scratch (zero bodies)."""
    profile_path = discover_profile(args.profile)
    profile = load_json(profile_path)
    plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
    plist_info = parse_plist_flags(plist_path)
    flags = plist_info.get("flags") or {}
    mode = flags.get("--history-policy-mode") or "v1"
    if mode != "v2":
        return {
            "ok": True,
            "policy_mode": mode,
            "note": "Automated preview_coverage helper is built for v2 descriptors; on v1 hosts inspect local native stores read-only per project before marking verified_no_sample.",
        }
    descriptor = flags.get("--agent-history-config")
    if not descriptor:
        raise ValueError("v2 plist missing --agent-history-config")
    py = profile["python_bin"]
    runtime_dir = profile["runtime_dir"]
    projects = args.project or []
    sources = args.source or []
    snippet = (
        "import json, sys; "
        "from peters_mcp.agent_history_admin import preview_coverage; "
        "res = preview_coverage(sys.argv[1], projects=json.loads(sys.argv[2]) or None, sources=json.loads(sys.argv[3]) or None); "
        "print(json.dumps(res, ensure_ascii=False))"
    )
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = runtime_dir
    out = subprocess.check_output(
        [py, "-B", "-c", snippet, descriptor, json.dumps(projects), json.dumps(sources)],
        env=env,
        text=True,
    )
    report = json.loads(out)
    return {
        "ok": True,
        "checked_at_utc": utc_now_iso(),
        "policy_mode": "v2",
        "generation_sha256": report.get("generation_sha256"),
        "lint": report.get("lint"),
        "projects": report.get("projects"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Read-only live discovery of host mode, configs, projects, sources, capabilities")
    p_status.add_argument("--profile", help="Path to host-profile.local.json (auto-discovered if omitted)")
    p_status.add_argument("--skip-live-inspect", action="store_true", help="Skip live `ops/mcp_ops.py inspect --no-write`")

    p_plan = sub.add_parser("plan-delta", help="Compute minimal delta test plan & ChatGPT Web prompt from before/after snapshots")
    p_plan.add_argument("--profile", help="Path to host-profile.local.json")
    p_plan.add_argument("--before", required=True, help="Pre-change snapshot JSON")
    p_plan.add_argument("--after", required=True, help="Post-change frozen snapshot JSON")
    p_plan.add_argument("--targets", help="Post-change frozen acceptance-targets.json")
    p_plan.add_argument("--out", help="Optional private path (0600) to write delta-plan.json")

    p_native = sub.add_parser("native-check", help="Read-only native session pre-check (isolated temp scratch on v2)")
    p_native.add_argument("--profile", help="Path to host-profile.local.json")
    p_native.add_argument("--project", action="append", default=[], help="Filter to specific project_id (repeatable)")
    p_native.add_argument("--source", action="append", default=[], help="Filter to specific source_id (repeatable)")

    args = parser.parse_args()
    if args.command == "status":
        res = cmd_status(args)
    elif args.command == "plan-delta":
        res = cmd_plan_delta(args)
    else:
        res = cmd_native_check(args)
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
