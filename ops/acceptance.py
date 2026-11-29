"""Append-only immutable acceptance ledger, iCloud fault detector, and deterministic 8-state engine.

Concurrency & iCloud safety:
- Every acceptance verdict is written as a brand-new immutable JSON file:
    state_dir/acceptance/<host_id>/<YYYYMMDDTHHMMSSZ>_<8hex>.json
  So Codex on Mac mini can write verdicts for BOTH mac-mini and macbook-pro without ever
  colliding with writes from MacBook Pro.
- Any evicted `.icloud` placeholder, iCloud conflict copy, or corrupt/tampered JSON is surfaced
  explicitly as a sync warning and prevents false green lights.

Anti-fake-green invariants:
- Only `verifier_role == "independent"` (e.g. codex, owner) can produce passed_real,
  passed_controlled, or verified_no_sample. Developer self-checks are segregated as dev notes.
- `passed_real` requires `evidence_tier == "real_chatgpt_business"`, non-empty `report_path` &
  `sample_summary`, matching `runtime_fingerprint`, matching `item_scope_digest`, matching
  `acceptance_contract_version`, healthy host, fresh snapshot, and clean sync state.
- Zero MCP search hits NEVER automatically creates `verified_no_sample`; native confirmation by
  an independent verifier is required.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
from typing import Any

from . import ACCEPTANCE_CONTRACT_VERSION, SCHEMA_VERSION
from .common import (
    ICLOUD_CONFLICT_RE,
    SAFE_ID_RE,
    SHA256_RE,
    atomic_write_json,
    icloud_placeholder_real_name,
    is_icloud_placeholder,
    parse_utc,
    read_json_strict,
    try_materialize_icloud,
    utc_iso,
    utc_now,
    validate_host_id,
    verify_self_sha256,
    with_self_sha256,
)
from .releases import check_host_release

CANONICAL_SOURCES = ("codex", "antigravity", "codeg", "deepseek")
CANONICAL_CAPABILITIES = (
    "project_files_read",
    "candidate_markdown",
    "agent_history",
    "native_file_save",
    "original_file_export",
    "chunked_file_export",
)
NEGATIVE_SECURITY_CHECKS = (
    ("unauthorized_project_isolation", "未授权项目隔离（拒绝跨项目发现与读取）"),
    ("private_exclude_isolation", "私有排除目录隔离（exclude 规则与自托管策略目录不可见）"),
    ("revocation_and_denied_threads", "撤权与 denied_threads 即时阻断（含翻页中途撤权）"),
    ("non_public_content_redaction", "非公开信息与隐藏推理/高敏感内容隔离脱敏"),
)

VALID_TARGET_TYPES = frozenset({"repo_agent", "capability", "negative_security"})
VALID_VERDICTS = frozenset({
    "passed_real",
    "passed_controlled",
    "verified_no_sample",
    "coverage_unconfirmed",
    "failed",
})
VALID_EVIDENCE_TIERS = frozenset({
    "real_chatgpt_business",
    "real_chatgpt_controlled",
    "native_audit",
    "l4_isolated",
})
VALID_VERIFIER_ROLES = frozenset({"independent", "developer_self_check"})
VALID_FAILURE_REASONS = frozenset({
    "mcp_missing_native_session",
    "incomplete_read_or_pagination",
    "wrong_content_or_last_turn",
    "capability_failure",
    "security_boundary_violation",
    "service_or_auth_failure",
    "other",
})


def validate_acceptance_record(record: dict[str, Any]) -> dict[str, Any]:
    """Strict schema and provenance validation for an acceptance event."""
    if not isinstance(record, dict):
        raise ValueError("Acceptance record must be a JSON object")
    host_id = validate_host_id(record.get("host_id", ""))
    target_type = record.get("target_type")
    if target_type not in VALID_TARGET_TYPES:
        raise ValueError(f"Invalid target_type: {target_type!r}")
    verdict = record.get("verdict")
    if verdict not in VALID_VERDICTS:
        raise ValueError(f"Invalid verdict: {verdict!r}")
    evidence_tier = record.get("evidence_tier")
    if evidence_tier not in VALID_EVIDENCE_TIERS:
        raise ValueError(f"Invalid evidence_tier: {evidence_tier!r}")
    verifier_role = record.get("verifier_role")
    if verifier_role not in VALID_VERIFIER_ROLES:
        raise ValueError(f"Invalid verifier_role: {verifier_role!r}")
    verified_by = record.get("verified_by")
    if not isinstance(verified_by, str) or not SAFE_ID_RE.fullmatch(verified_by):
        raise ValueError(f"Invalid verified_by: {verified_by!r}")
    parse_utc(record.get("verified_at_utc", ""))

    # Target-specific fields
    project_id = record.get("project_id")
    source_id = record.get("source_id")
    capability_id = record.get("capability_id")
    check_id = record.get("check_id")

    if target_type == "repo_agent":
        if not isinstance(project_id, str) or not SAFE_ID_RE.fullmatch(project_id):
            raise ValueError("repo_agent requires valid project_id")
        if source_id not in CANONICAL_SOURCES:
            raise ValueError(f"repo_agent requires source_id in {CANONICAL_SOURCES}")
    elif target_type == "capability":
        if capability_id not in CANONICAL_CAPABILITIES:
            raise ValueError(f"capability requires capability_id in {CANONICAL_CAPABILITIES}")
    else:
        valid_checks = {cid for cid, _ in NEGATIVE_SECURITY_CHECKS}
        if check_id not in valid_checks:
            raise ValueError(f"negative_security requires check_id in {sorted(valid_checks)}")

    # Cryptographic bindings
    rt_fp = record.get("verified_runtime_fingerprint")
    pol_fp = record.get("verified_policy_digest")
    scope_fp = record.get("verified_item_scope_digest")
    if not isinstance(rt_fp, str) or not SHA256_RE.fullmatch(rt_fp):
        raise ValueError("verified_runtime_fingerprint must be a 64-hex SHA-256")
    if not isinstance(pol_fp, str) or not SHA256_RE.fullmatch(pol_fp):
        raise ValueError("verified_policy_digest must be a 64-hex SHA-256")
    if target_type != "negative_security":
        if not isinstance(scope_fp, str) or not SHA256_RE.fullmatch(scope_fp):
            raise ValueError("verified_item_scope_digest must be a 64-hex SHA-256")

    # Anti-fake-green semantic constraints
    if verdict == "passed_real":
        if evidence_tier != "real_chatgpt_business":
            raise ValueError("passed_real strictly requires evidence_tier='real_chatgpt_business'")
        if not (isinstance(record.get("report_path"), str) and record["report_path"].strip()):
            raise ValueError("passed_real requires non-empty report_path")
        if not (isinstance(record.get("sample_summary"), str) and record["sample_summary"].strip()):
            raise ValueError("passed_real requires non-empty sample_summary")
    elif verdict == "passed_controlled":
        if evidence_tier != "real_chatgpt_controlled":
            raise ValueError("passed_controlled strictly requires evidence_tier='real_chatgpt_controlled'")
        if not (isinstance(record.get("report_path"), str) and record["report_path"].strip()):
            raise ValueError("passed_controlled requires non-empty report_path")
    elif verdict == "verified_no_sample":
        if evidence_tier not in {"native_audit", "real_chatgpt_business"}:
            raise ValueError("verified_no_sample requires native_audit or real_chatgpt_business confirmation")
    elif verdict == "failed":
        reason = record.get("failure_reason")
        if reason is not None and reason not in VALID_FAILURE_REASONS:
            raise ValueError(f"Invalid failure_reason: {reason!r}")

    tested_projects = record.get("tested_projects")
    if tested_projects is None:
        tested_projects = [project_id] if project_id else []
    if not isinstance(tested_projects, list) or any(not isinstance(p, str) or not p for p in tested_projects):
        raise ValueError("tested_projects must be a list of project IDs")

    normalized = {
        "schema_version": SCHEMA_VERSION,
        "record_id": record.get("record_id") or "",
        "host_id": host_id,
        "target_type": target_type,
        "project_id": project_id if target_type == "repo_agent" else None,
        "source_id": source_id if target_type == "repo_agent" else None,
        "capability_id": capability_id if target_type == "capability" else None,
        "check_id": check_id if target_type == "negative_security" else None,
        "verdict": verdict,
        "failure_reason": record.get("failure_reason") if verdict == "failed" else None,
        "evidence_tier": evidence_tier,
        "verifier_role": verifier_role,
        "verified_by": verified_by,
        "verified_at_utc": utc_iso(parse_utc(record["verified_at_utc"])),
        "acceptance_contract_version": record.get("acceptance_contract_version") or ACCEPTANCE_CONTRACT_VERSION,
        "verified_runtime_fingerprint": rt_fp,
        "verified_policy_digest": pol_fp,
        "verified_item_scope_digest": scope_fp if target_type != "negative_security" else pol_fp,
        "tested_projects": tested_projects,
        "sample_summary": (record.get("sample_summary") or "").strip(),
        "report_path": (record.get("report_path") or "").strip(),
        "evidence_ref": (record.get("evidence_ref") or "").strip(),
        "notes": (record.get("notes") or "").strip(),
    }
    return normalized


def write_acceptance_record(state_dir: Path, record: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    """Append a brand-new immutable acceptance event file (conflict-free under iCloud Drive)."""
    state_dir = state_dir.expanduser().resolve()
    normalized = validate_acceptance_record(record)
    dt = parse_utc(normalized["verified_at_utc"])
    ts_slug = dt.strftime("%Y%m%dT%H%M%SZ")
    if not normalized["record_id"]:
        normalized["record_id"] = f"{ts_slug}_{secrets.token_hex(4)}"
    signed = with_self_sha256(normalized)
    host_dir = state_dir / "acceptance" / normalized["host_id"]
    host_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(host_dir, 0o700)
    dst = host_dir / f"{normalized['record_id']}.json"
    if dst.exists():
        # Never overwrite an immutable acceptance event
        normalized["record_id"] = f"{ts_slug}_{secrets.token_hex(6)}"
        signed = with_self_sha256(normalized)
        dst = host_dir / f"{normalized['record_id']}.json"
    atomic_write_json(dst, signed, mode=0o600)
    return dst, signed


def load_state_bundle(state_dir: Path, *, materialize_icloud: bool = True) -> dict[str, Any]:
    """Read all host snapshots, acceptance records, sync probes, and detect iCloud/corruption faults."""
    state_dir = state_dir.expanduser().resolve()
    global_warnings: list[dict[str, str]] = []
    host_warnings: dict[str, list[dict[str, str]]] = {}
    snapshots: dict[str, dict[str, Any]] = {}
    records_by_host: dict[str, list[dict[str, Any]]] = {}
    sync_probes: dict[str, dict[str, Any]] = {}

    def add_warn(host_id: str | None, code: str, detail: str) -> None:
        item = {"code": code, "detail": detail}
        if host_id:
            host_warnings.setdefault(host_id, []).append(item)
        else:
            global_warnings.append(item)

    if not state_dir.is_dir():
        add_warn(None, "state_dir_missing", f"Shared state directory does not exist: {state_dir}")
        return {
            "state_dir": str(state_dir),
            "snapshots": snapshots,
            "records_by_host": records_by_host,
            "sync_probes": sync_probes,
            "host_warnings": host_warnings,
            "global_warnings": global_warnings,
        }

    # 1. Load hosts/<host_id>/snapshot.json
    hosts_root = state_dir / "hosts"
    if hosts_root.is_dir():
        for entry in sorted(hosts_root.iterdir()):
            if entry.name.startswith("."):
                continue
            if not entry.is_dir() or entry.is_symlink():
                add_warn(None, "unexpected_hosts_entry", f"hosts/{entry.name}")
                continue
            hid = entry.name
            try:
                validate_host_id(hid)
            except ValueError:
                add_warn(None, "invalid_host_dir", f"hosts/{hid}")
                continue
            # Scan all entries inside hosts/<hid> to detect placeholders or iCloud conflict copies
            for child in sorted(entry.iterdir()):
                cname = child.name
                if cname.startswith(".ops-tmp-"):
                    continue
                if is_icloud_placeholder(cname):
                    if materialize_icloud and try_materialize_icloud(child):
                        continue
                    add_warn(hid, "icloud_placeholder_not_downloaded", f"hosts/{hid}/{icloud_placeholder_real_name(cname)}")
                    continue
                if cname != "snapshot.json":
                    if ICLOUD_CONFLICT_RE.search(cname):
                        add_warn(hid, "icloud_conflict_copy", f"hosts/{hid}/{cname}")
                    else:
                        add_warn(hid, "unexpected_host_file", f"hosts/{hid}/{cname}")
            snap_path = entry / "snapshot.json"
            if snap_path.is_file():
                try:
                    snap = read_json_strict(snap_path)
                    if not verify_self_sha256(snap):
                        add_warn(hid, "corrupt_snapshot_digest", f"hosts/{hid}/snapshot.json failed self_sha256 check")
                    elif snap.get("host_id") != hid:
                        add_warn(hid, "snapshot_host_id_mismatch", f"Expected {hid}, got {snap.get('host_id')!r}")
                    else:
                        snapshots[hid] = snap
                except Exception as exc:
                    add_warn(hid, "corrupt_snapshot_file", f"hosts/{hid}/snapshot.json: {exc}")
            elif not any(w["code"] == "icloud_placeholder_not_downloaded" for w in host_warnings.get(hid, [])):
                add_warn(hid, "missing_snapshot_file", f"hosts/{hid}/snapshot.json missing")

    # 2. Load acceptance/<host_id>/*.json
    acc_root = state_dir / "acceptance"
    if acc_root.is_dir():
        for entry in sorted(acc_root.iterdir()):
            if entry.name.startswith("."):
                continue
            if not entry.is_dir() or entry.is_symlink():
                add_warn(None, "unexpected_acceptance_entry", f"acceptance/{entry.name}")
                continue
            hid = entry.name
            try:
                validate_host_id(hid)
            except ValueError:
                add_warn(None, "invalid_acceptance_host_dir", f"acceptance/{hid}")
                continue
            records_by_host.setdefault(hid, [])
            for child in sorted(entry.iterdir()):
                cname = child.name
                if cname.startswith(".ops-tmp-"):
                    continue
                if is_icloud_placeholder(cname):
                    if materialize_icloud and try_materialize_icloud(child):
                        child = child.parent / icloud_placeholder_real_name(cname)
                        cname = child.name
                    else:
                        add_warn(hid, "icloud_placeholder_not_downloaded", f"acceptance/{hid}/{icloud_placeholder_real_name(cname)}")
                        continue
                if ICLOUD_CONFLICT_RE.search(cname):
                    add_warn(hid, "icloud_conflict_copy", f"acceptance/{hid}/{cname}")
                    continue
                if not cname.endswith(".json"):
                    add_warn(hid, "unexpected_acceptance_file", f"acceptance/{hid}/{cname}")
                    continue
                try:
                    raw = read_json_strict(child)
                    if not verify_self_sha256(raw):
                        add_warn(hid, "corrupt_acceptance_digest", f"acceptance/{hid}/{cname} failed self_sha256")
                        continue
                    validated = validate_acceptance_record(raw)
                    if validated["host_id"] != hid:
                        add_warn(hid, "acceptance_host_id_mismatch", f"acceptance/{hid}/{cname}")
                        continue
                    records_by_host[hid].append(validated)
                except Exception as exc:
                    add_warn(hid, "corrupt_acceptance_file", f"acceptance/{hid}/{cname}: {exc}")

    # 3. Load sync-probes/<host_id>.json
    probes_root = state_dir / "sync-probes"
    if probes_root.is_dir():
        for child in sorted(probes_root.iterdir()):
            cname = child.name
            if cname.startswith(".probe-") or cname.startswith(".ops-tmp-"):
                continue
            if is_icloud_placeholder(cname):
                if materialize_icloud and try_materialize_icloud(child):
                    child = child.parent / icloud_placeholder_real_name(cname)
                    cname = child.name
                else:
                    add_warn(None, "icloud_placeholder_not_downloaded", f"sync-probes/{icloud_placeholder_real_name(cname)}")
                    continue
            if cname.endswith(".json") and not ICLOUD_CONFLICT_RE.search(cname):
                try:
                    probe = read_json_strict(child)
                    phid = probe.get("host_id")
                    if isinstance(phid, str):
                        sync_probes[phid] = probe
                except Exception as exc:
                    add_warn(None, "corrupt_sync_probe", f"sync-probes/{cname}: {exc}")

    return {
        "state_dir": str(state_dir),
        "snapshots": snapshots,
        "records_by_host": records_by_host,
        "sync_probes": sync_probes,
        "host_warnings": host_warnings,
        "global_warnings": global_warnings,
    }


def _record_sort_key(rec: dict[str, Any]) -> tuple[str, str]:
    return (rec["verified_at_utc"], rec.get("record_id") or "")


def _evaluate_target_status(
    *,
    authorized: bool,
    live_rt_fp: str | None,
    live_scope_fp: str | None,
    live_policy_fp: str | None,
    host_health_ok: bool,
    host_health_issues: list[str],
    snapshot_expired: bool,
    snapshot_age_hours: float,
    host_sync_degraded: bool,
    host_sync_codes: list[str],
    records: list[dict[str, Any]],
    mcp_probe: dict[str, Any] | None = None,
    is_negative_security: bool = False,
) -> dict[str, Any]:
    """Pure-function 8-state evaluator with strict anti-fake-green enforcement."""
    if not authorized:
        return {
            "status": "not_authorized",
            "stale_reasons": [],
            "latest_evidence": None,
            "developer_notes": [],
            "mcp_probe": mcp_probe,
        }

    indep = sorted((r for r in records if r["verifier_role"] == "independent"), key=_record_sort_key)
    dev_notes = sorted((r for r in records if r["verifier_role"] == "developer_self_check"), key=_record_sort_key)
    latest = indep[-1] if indep else None

    if latest is None:
        # Check whether optional MCP probe reported incomplete coverage or unverified candidates
        if mcp_probe and (
            not mcp_probe.get("coverage_complete", True)
            or (mcp_probe.get("unverified_project_candidates") or 0) > 0
            or bool(mcp_probe.get("warnings"))
        ):
            return {
                "status": "coverage_unconfirmed",
                "stale_reasons": [],
                "latest_evidence": None,
                "developer_notes": dev_notes[-3:],
                "mcp_probe": mcp_probe,
            }
        # NEVER promote 0 MCP hits into verified_no_sample! Stay unverified until independently confirmed.
        return {
            "status": "unverified",
            "stale_reasons": [],
            "latest_evidence": None,
            "developer_notes": dev_notes[-3:],
            "mcp_probe": mcp_probe,
        }

    verdict = latest["verdict"]
    # Evaluate match against current runtime & scope
    mismatch_reasons: list[str] = []
    if not live_rt_fp or latest["verified_runtime_fingerprint"] != live_rt_fp:
        mismatch_reasons.append(
            f"runtime_version_changed:verified={latest['verified_runtime_fingerprint'][:12]},live={(live_rt_fp or 'missing')[:12]}"
        )
    if is_negative_security:
        if not live_policy_fp or latest["verified_policy_digest"] != live_policy_fp:
            mismatch_reasons.append("host_policy_changed")
    else:
        if not live_scope_fp or latest["verified_item_scope_digest"] != live_scope_fp:
            mismatch_reasons.append("item_permission_or_scope_changed")
    if latest.get("acceptance_contract_version") != ACCEPTANCE_CONTRACT_VERSION:
        mismatch_reasons.append(
            f"acceptance_contract_changed:{latest.get('acceptance_contract_version')}->{ACCEPTANCE_CONTRACT_VERSION}"
        )

    # A current failure ALWAYS stays failed (even if host health/snapshot is degraded)
    if verdict == "failed":
        if not mismatch_reasons:
            return {
                "status": "failed",
                "failure_reason": latest.get("failure_reason"),
                "stale_reasons": [],
                "latest_evidence": latest,
                "developer_notes": dev_notes[-3:],
                "mcp_probe": mcp_probe,
            }
        # Failure was on an OLD version/scope -> needs re-verification on current version/scope
        return {
            "status": "stale",
            "stale_reasons": ["previous_failure_on_old_version_or_scope", *mismatch_reasons],
            "latest_evidence": latest,
            "developer_notes": dev_notes[-3:],
            "mcp_probe": mcp_probe,
        }

    if verdict == "coverage_unconfirmed":
        if mismatch_reasons:
            return {
                "status": "stale",
                "stale_reasons": ["coverage_unconfirmed_on_old_scope", *mismatch_reasons],
                "latest_evidence": latest,
                "developer_notes": dev_notes[-3:],
                "mcp_probe": mcp_probe,
            }
        return {
            "status": "coverage_unconfirmed",
            "stale_reasons": [],
            "latest_evidence": latest,
            "developer_notes": dev_notes[-3:],
            "mcp_probe": mcp_probe,
        }

    # For positive verdicts (passed_real, passed_controlled, verified_no_sample):
    # Check ALL staleness & degradation guards — ZERO fake green lights!
    if not host_health_ok:
        mismatch_reasons.append(f"host_health_degraded:{','.join(host_health_issues[:4])}")
    if snapshot_expired:
        mismatch_reasons.append(f"host_snapshot_stale:{snapshot_age_hours:.1f}h")
    if host_sync_degraded:
        mismatch_reasons.append(f"icloud_sync_degraded:{','.join(sorted(set(host_sync_codes))[:4])}")

    if mismatch_reasons:
        return {
            "status": "stale",
            "stale_reasons": mismatch_reasons,
            "latest_evidence": latest,
            "developer_notes": dev_notes[-3:],
            "mcp_probe": mcp_probe,
        }

    return {
        "status": verdict,
        "stale_reasons": [],
        "latest_evidence": latest,
        "developer_notes": dev_notes[-3:],
        "mcp_probe": mcp_probe,
    }


def compute_dashboard_model(
    state_bundle: dict[str, Any],
    releases_doc: dict[str, Any],
    *,
    now_utc: datetime | None = None,
    snapshot_stale_hours: float = 24.0,
) -> dict[str, Any]:
    """Pure function combining live host snapshots + acceptance events + RELEASES.json."""
    now = (now_utc or utc_now()).astimezone(timezone.utc)
    now_str = utc_iso(now)
    snapshots = state_bundle["snapshots"]
    records_by_host = state_bundle["records_by_host"]
    host_warnings = state_bundle["host_warnings"]
    global_warnings = list(state_bundle["global_warnings"])

    all_host_ids = sorted(set(snapshots) | set(records_by_host) | set(host_warnings))
    hosts_out: list[dict[str, Any]] = []
    targets_out: list[dict[str, Any]] = []

    live_fingerprints: dict[str, str | None] = {}

    for hid in all_host_ids:
        snap = snapshots.get(hid)
        h_warns = list(host_warnings.get(hid) or [])
        sync_codes = [w["code"] for w in h_warns]
        sync_degraded = bool(sync_codes)
        h_records = records_by_host.get(hid) or []

        if snap is None:
            hosts_out.append({
                "host_id": hid,
                "display_name": hid,
                "snapshot_missing": True,
                "sync_warnings": h_warns,
                "sync_degraded": True,
                "release_check": None,
                "counts": {},
                "matrix": {},
                "capabilities": {},
                "negative_security": [],
            })
            continue

        captured_dt = parse_utc(snap["captured_at_utc"])
        age_hours = max(0.0, (now - captured_dt).total_seconds() / 3600.0)
        snapshot_expired = age_hours > snapshot_stale_hours
        rt = snap.get("runtime") or {}
        pol = snap.get("policy") or {}
        health = snap.get("health") or {"ok": False, "issues": ["missing_health"]}
        live_rt_fp = rt.get("content_fingerprint")
        live_pol_fp = pol.get("full_policy_digest")
        live_fingerprints[hid] = live_rt_fp
        rel_check = check_host_release(releases_doc, snap)

        # Group records by target key
        repo_agent_recs: dict[tuple[str, str], list[dict[str, Any]]] = {}
        cap_recs: dict[str, list[dict[str, Any]]] = {}
        sec_recs: dict[str, list[dict[str, Any]]] = {}
        for r in h_records:
            tt = r["target_type"]
            if tt == "repo_agent":
                repo_agent_recs.setdefault((r["project_id"], r["source_id"]), []).append(r)
            elif tt == "capability":
                cap_recs.setdefault(r["capability_id"], []).append(r)
            elif tt == "negative_security":
                sec_recs.setdefault(r["check_id"], []).append(r)

        # 1. Evaluate Project x Agent matrix
        matrix_out: dict[str, dict[str, Any]] = {}
        counts = {
            "passed_real": 0,
            "passed_controlled": 0,
            "verified_no_sample": 0,
            "coverage_unconfirmed": 0,
            "failed": 0,
            "stale": 0,
            "unverified": 0,
            "not_authorized": 0,
        }
        ps_map = snap.get("project_sources") or {}
        projects = snap.get("projects") or []
        for proj in projects:
            pid = proj["id"]
            matrix_out[pid] = {}
            for sid in CANONICAL_SOURCES:
                cell_live = (ps_map.get(pid) or {}).get(sid) or {"authorized": False, "grant_mode": "disabled"}
                ev = _evaluate_target_status(
                    authorized=bool(cell_live.get("authorized")),
                    live_rt_fp=live_rt_fp,
                    live_scope_fp=cell_live.get("item_scope_digest"),
                    live_policy_fp=live_pol_fp,
                    host_health_ok=bool(health.get("ok")),
                    host_health_issues=list(health.get("issues") or []),
                    snapshot_expired=snapshot_expired,
                    snapshot_age_hours=age_hours,
                    host_sync_degraded=sync_degraded,
                    host_sync_codes=sync_codes,
                    records=repo_agent_recs.get((pid, sid), []),
                    mcp_probe=cell_live.get("mcp_probe"),
                )
                ev["grant_mode"] = cell_live.get("grant_mode")
                ev["explicit_thread_count"] = cell_live.get("explicit_thread_count", 0)
                ev["item_scope_digest"] = cell_live.get("item_scope_digest")
                matrix_out[pid][sid] = ev
                counts[ev["status"]] = counts.get(ev["status"], 0) + 1
                if ev["status"] in {"failed", "unverified", "stale", "coverage_unconfirmed"}:
                    targets_out.append({
                        "host_id": hid,
                        "display_name": snap.get("display_name") or hid,
                        "chatgpt_plugin_name": snap.get("chatgpt_plugin_name") or "",
                        "target_type": "repo_agent",
                        "project_id": pid,
                        "project_name": proj.get("name") or pid,
                        "source_id": sid,
                        "current_status": ev["status"],
                        "stale_reasons": ev["stale_reasons"],
                        "expected_runtime_fingerprint": live_rt_fp,
                        "expected_policy_digest": live_pol_fp,
                        "expected_item_scope_digest": cell_live.get("item_scope_digest"),
                        "grant_mode": cell_live.get("grant_mode"),
                    })

        # 2. Evaluate Host-level Capabilities (explicit authorized scope + explicit tested scope)
        caps_out: dict[str, Any] = {}
        snap_caps = snap.get("capabilities") or {}
        for cid in CANONICAL_CAPABILITIES:
            cap_live = snap_caps.get(cid) or {"enabled": False, "mode": "disabled", "authorized_project_ids": []}
            ev = _evaluate_target_status(
                authorized=bool(cap_live.get("enabled")),
                live_rt_fp=live_rt_fp,
                live_scope_fp=cap_live.get("capability_scope_digest"),
                live_policy_fp=live_pol_fp,
                host_health_ok=bool(health.get("ok")),
                host_health_issues=list(health.get("issues") or []),
                snapshot_expired=snapshot_expired,
                snapshot_age_hours=age_hours,
                host_sync_degraded=sync_degraded,
                host_sync_codes=sync_codes,
                records=cap_recs.get(cid, []),
            )
            latest_ev = ev.get("latest_evidence")
            tested_projects = list(latest_ev.get("tested_projects") or []) if latest_ev else []
            caps_out[cid] = {
                "enabled": bool(cap_live.get("enabled")),
                "mode": cap_live.get("mode"),
                "detail": cap_live.get("detail") or "",
                "authorized_project_ids": list(cap_live.get("authorized_project_ids") or []),
                "capability_scope_digest": cap_live.get("capability_scope_digest"),
                "acceptance_status": ev["status"],
                "stale_reasons": ev["stale_reasons"],
                "tested_projects": tested_projects,
                "latest_evidence": latest_ev,
                "developer_notes": ev["developer_notes"],
            }
            if cid != "agent_history" and cap_live.get("enabled") and ev["status"] in {"failed", "unverified", "stale", "coverage_unconfirmed"}:
                targets_out.append({
                    "host_id": hid,
                    "display_name": snap.get("display_name") or hid,
                    "chatgpt_plugin_name": snap.get("chatgpt_plugin_name") or "",
                    "target_type": "capability",
                    "capability_id": cid,
                    "authorized_project_ids": list(cap_live.get("authorized_project_ids") or []),
                    "current_status": ev["status"],
                    "stale_reasons": ev["stale_reasons"],
                    "expected_runtime_fingerprint": live_rt_fp,
                    "expected_policy_digest": live_pol_fp,
                    "expected_item_scope_digest": cap_live.get("capability_scope_digest"),
                })

        # 3. Evaluate Negative Security Baseline (bound to runtime_fp + full_policy_digest)
        sec_out: list[dict[str, Any]] = []
        for check_id, label in NEGATIVE_SECURITY_CHECKS:
            ev = _evaluate_target_status(
                authorized=True,
                live_rt_fp=live_rt_fp,
                live_scope_fp=live_pol_fp,
                live_policy_fp=live_pol_fp,
                host_health_ok=bool(health.get("ok")),
                host_health_issues=list(health.get("issues") or []),
                snapshot_expired=snapshot_expired,
                snapshot_age_hours=age_hours,
                host_sync_degraded=sync_degraded,
                host_sync_codes=sync_codes,
                records=sec_recs.get(check_id, []),
                is_negative_security=True,
            )
            sec_out.append({
                "check_id": check_id,
                "label": label,
                "status": ev["status"],
                "stale_reasons": ev["stale_reasons"],
                "latest_evidence": ev["latest_evidence"],
            })
            if ev["status"] in {"failed", "unverified", "stale", "coverage_unconfirmed"}:
                targets_out.append({
                    "host_id": hid,
                    "display_name": snap.get("display_name") or hid,
                    "chatgpt_plugin_name": snap.get("chatgpt_plugin_name") or "",
                    "target_type": "negative_security",
                    "check_id": check_id,
                    "label": label,
                    "current_status": ev["status"],
                    "stale_reasons": ev["stale_reasons"],
                    "expected_runtime_fingerprint": live_rt_fp,
                    "expected_policy_digest": live_pol_fp,
                    "expected_item_scope_digest": live_pol_fp,
                })

        hosts_out.append({
            "host_id": hid,
            "display_name": snap.get("display_name") or hid,
            "chatgpt_plugin_name": snap.get("chatgpt_plugin_name") or "",
            "snapshot_missing": False,
            "snapshot_seq": snap.get("snapshot_seq"),
            "captured_at_utc": snap["captured_at_utc"],
            "snapshot_age_hours": round(age_hours, 2),
            "snapshot_expired": snapshot_expired,
            "snapshot_stale_threshold_hours": snapshot_stale_hours,
            "runtime": rt,
            "policy": pol,
            "health": health,
            "sync_warnings": h_warns,
            "sync_degraded": sync_degraded,
            "release_check": rel_check,
            "projects": projects,
            "sources": snap.get("sources") or {},
            "counts": counts,
            "matrix": matrix_out,
            "capabilities": caps_out,
            "negative_security": sec_out,
        })

    # Dual-host parity summary
    present_fps = [fp for fp in live_fingerprints.values() if fp]
    target_ver = releases_doc["current_stable"]
    target_fp = releases_doc["releases"][target_ver]["candidate_fingerprint"]
    hosts_version_parity = len(set(present_fps)) <= 1 and len(present_fps) == len(live_fingerprints) and bool(present_fps)
    all_hosts_match_stable = bool(present_fps) and all(fp == target_fp for fp in present_fps)

    # Sort acceptance targets by priority: failed > unverified > coverage_unconfirmed > stale
    prio = {"failed": 0, "unverified": 1, "coverage_unconfirmed": 2, "stale": 3}
    targets_out.sort(key=lambda t: (prio.get(t["current_status"], 9), t["host_id"], t["target_type"], t.get("project_id") or t.get("capability_id") or t.get("check_id") or ""))

    return {
        "schema_version": SCHEMA_VERSION,
        "acceptance_contract_version": ACCEPTANCE_CONTRACT_VERSION,
        "rendered_at_utc": now_str,
        "snapshot_stale_hours": snapshot_stale_hours,
        "current_stable": releases_doc["releases"][target_ver],
        "summary": {
            "host_count": len(hosts_out),
            "hosts_version_parity": hosts_version_parity,
            "all_hosts_match_stable": all_hosts_match_stable,
            "pending_target_count": len(targets_out),
            "global_warning_count": len(global_warnings),
        },
        "global_warnings": global_warnings,
        "sync_probes": state_bundle["sync_probes"],
        "hosts": hosts_out,
        "acceptance_targets": targets_out,
    }
