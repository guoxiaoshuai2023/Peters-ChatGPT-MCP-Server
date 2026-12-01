"""Append-only immutable acceptance ledger, iCloud fault & rollback detector, and deterministic 8-state engine.

Concurrency & iCloud safety:
- Every acceptance verdict is written as a brand-new immutable JSON file:
    state_dir/acceptance/<host_id>/<YYYYMMDDTHHMMSSffffffZ>_<8hex>.json
  preserving microsecond precision and preventing write collisions across hosts.
- Local per-viewer high-watermark tracking (`output_dir/.observed-watermarks.json`, 0600)
  detects iCloud snapshot rollback (`seq` regression / `captured_at` regression) or same-seq
  digest conflicts and degrades the affected host to `sync_degraded`, preventing old green
  lights from ever reappearing silently.
- Any evicted `.icloud` placeholder, iCloud conflict copy (including in `sync-probes/`), or
  corrupt/tampered JSON is surfaced explicitly and prevents false green lights.

Anti-fake-green invariants:
- Only `verifier_role == "independent"` can produce passed_real, passed_controlled, or
  verified_no_sample. Developer self-checks are strictly segregated as dev notes.
- File capabilities (`target_type == "capability"`) require non-empty `tested_projects`,
  and every `tested_project` MUST remain in `live.capability.authorized_project_ids`.
- Mandatory negative security checks reject `verified_no_sample` and bind to
  `host_security_boundary_digest` (covering policy, Access audience/emails, and file capabilities).
- Same-timestamp ordering uses conservative severity tie-breaking so `failed` ALWAYS overrides
  a same-microsecond `passed_real` / `passed_controlled`.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import re
import secrets
from typing import Any

from . import ACCEPTANCE_CONTRACT_VERSION, SCHEMA_VERSION
from .common import (
    HOST_ID_RE,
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

# Higher rank wins when two independent events share the exact same microsecond timestamp!
_CONSERVATIVE_VERDICT_RANK = {
    "passed_real": 0,
    "passed_controlled": 1,
    "verified_no_sample": 2,
    "coverage_unconfirmed": 3,
    "failed": 4,
}


def effective_security_digest(snapshot: dict[str, Any]) -> str | None:
    pol = snapshot.get("policy") or {}
    return pol.get("host_security_boundary_digest") or pol.get("full_policy_digest")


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
    verified_dt = parse_utc(record.get("verified_at_utc", ""))

    # Target-specific fields & verdict restrictions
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
        if verdict == "verified_no_sample":
            raise ValueError("enabled capability targets are directly testable and cannot use verdict='verified_no_sample'")
    else:
        valid_checks = {cid for cid, _ in NEGATIVE_SECURITY_CHECKS}
        if check_id not in valid_checks:
            raise ValueError(f"negative_security requires check_id in {sorted(valid_checks)}")
        if verdict == "verified_no_sample":
            raise ValueError("negative_security checks are mandatory and cannot use verdict='verified_no_sample'")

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
        if not (isinstance(record.get("sample_summary"), str) and record["sample_summary"].strip()):
            raise ValueError("passed_controlled requires non-empty sample_summary")
    elif verdict == "verified_no_sample":
        if evidence_tier not in {"native_audit", "real_chatgpt_business"}:
            raise ValueError("verified_no_sample requires native_audit or real_chatgpt_business confirmation")
        if not (isinstance(record.get("report_path"), str) and record["report_path"].strip()):
            raise ValueError("verified_no_sample requires non-empty report_path tracing the independent native audit")
        if not (isinstance(record.get("sample_summary"), str) and record["sample_summary"].strip()):
            raise ValueError("verified_no_sample requires non-empty sample_summary documenting the native store check")
    elif verdict == "failed":
        reason = record.get("failure_reason")
        if reason is not None and reason not in VALID_FAILURE_REASONS:
            raise ValueError(f"Invalid failure_reason: {reason!r}")

    tested_projects = record.get("tested_projects")
    if tested_projects is None:
        tested_projects = [project_id] if project_id else []
    if not isinstance(tested_projects, list) or any(
        not isinstance(p, str) or not SAFE_ID_RE.fullmatch(p) for p in tested_projects
    ):
        raise ValueError("tested_projects must be a list of valid project IDs")
    tested_projects = sorted(set(tested_projects))

    # File capabilities with positive verdict MUST explicitly name at least one tested project!
    if target_type == "capability" and verdict in {"passed_real", "passed_controlled"} and not tested_projects:
        raise ValueError(
            "capability records with passed_real or passed_controlled strictly require at least one tested_projects entry"
        )

    contract_ver = record.get("acceptance_contract_version")
    if contract_ver is None:
        contract_ver = ACCEPTANCE_CONTRACT_VERSION
    elif not isinstance(contract_ver, str) or not SAFE_ID_RE.fullmatch(contract_ver):
        raise ValueError(f"Invalid acceptance_contract_version: {contract_ver!r}")

    bound_seq = record.get("bound_snapshot_seq")
    if bound_seq is not None and (type(bound_seq) is not int or bound_seq < 1):
        raise ValueError("bound_snapshot_seq must be a positive integer when provided")
    bound_sha = record.get("bound_snapshot_sha256")
    if bound_sha is not None and (not isinstance(bound_sha, str) or not SHA256_RE.fullmatch(bound_sha)):
        raise ValueError("bound_snapshot_sha256 must be a 64-hex SHA-256 when provided")

    bound_cap_raw = record.get("bound_snapshot_captured_at_utc")
    bound_cap_dt = None
    if bound_cap_raw is not None:
        bound_cap_dt = parse_utc(bound_cap_raw)
        if verified_dt < bound_cap_dt:
            raise ValueError(
                f"verified_at_utc ({utc_iso(verified_dt)}) precedes bound_snapshot_captured_at_utc ({utc_iso(bound_cap_dt)})"
            )

    started_raw = record.get("verification_started_at_utc")
    started_dt = None
    if started_raw is not None:
        started_dt = parse_utc(started_raw)
        if started_dt > verified_dt:
            raise ValueError("verification_started_at_utc cannot be later than verified_at_utc")
        if bound_cap_dt is not None and started_dt < bound_cap_dt:
            raise ValueError("verification_started_at_utc cannot precede bound_snapshot_captured_at_utc")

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
        "verified_at_utc": utc_iso(verified_dt, subsecond=True),
        "acceptance_contract_version": contract_ver,
        "verified_runtime_fingerprint": rt_fp,
        "verified_policy_digest": pol_fp,
        "verified_item_scope_digest": scope_fp if target_type != "negative_security" else pol_fp,
        "bound_snapshot_seq": bound_seq,
        "bound_snapshot_sha256": bound_sha,
        "tested_projects": tested_projects,
        "sample_summary": (record.get("sample_summary") or "").strip(),
        "report_path": (record.get("report_path") or "").strip(),
        "evidence_ref": (record.get("evidence_ref") or "").strip(),
        "notes": (record.get("notes") or "").strip(),
    }
    if bound_cap_dt is not None:
        normalized["bound_snapshot_captured_at_utc"] = utc_iso(bound_cap_dt, subsecond=True)
    if started_dt is not None:
        normalized["verification_started_at_utc"] = utc_iso(started_dt, subsecond=True)
    return normalized


def write_acceptance_record(state_dir: Path, record: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    """Append a brand-new immutable acceptance event file (microsecond precision, conflict-free)."""
    state_dir = state_dir.expanduser().resolve()
    normalized = validate_acceptance_record(record)
    dt = parse_utc(normalized["verified_at_utc"])
    ts_slug = dt.strftime("%Y%m%dT%H%M%S%fZ")
    if not normalized["record_id"]:
        normalized["record_id"] = f"{ts_slug}_{secrets.token_hex(4)}"
    signed = with_self_sha256(normalized)
    host_dir = state_dir / "acceptance" / normalized["host_id"]
    host_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(host_dir, 0o700)
    dst = host_dir / f"{normalized['record_id']}.json"
    if dst.exists():
        normalized["record_id"] = f"{ts_slug}_{secrets.token_hex(6)}"
        signed = with_self_sha256(normalized)
        dst = host_dir / f"{normalized['record_id']}.json"
    atomic_write_json(dst, signed, mode=0o600)
    return dst, signed


def _validate_watermark_doc(doc: dict[str, Any]) -> dict[str, Any]:
    if doc.get("schema_version") != 1:
        raise ValueError(f"Unsupported watermark schema_version: {doc.get('schema_version')!r}")
    if "self_sha256" in doc and not verify_self_sha256(doc):
        raise ValueError("Watermark file failed self_sha256 verification")
    local_host_id = doc.get("local_host_id")
    if local_host_id is not None:
        local_host_id = validate_host_id(str(local_host_id))
    hosts = doc.get("hosts")
    if not isinstance(hosts, dict):
        raise ValueError("Watermark hosts field must be a JSON object")
    clean_hosts: dict[str, Any] = {}
    for hid, rec in hosts.items():
        validate_host_id(hid)
        if not isinstance(rec, dict):
            raise ValueError(f"Invalid watermark entry for {hid}")
        max_seq = rec.get("max_seq")
        max_utc = rec.get("max_captured_at_utc")
        seq_digests = rec.get("seq_digests")
        if type(max_seq) is not int or max_seq < 1:
            raise ValueError(f"Invalid max_seq for {hid}")
        if not isinstance(max_utc, str):
            raise ValueError(f"Missing max_captured_at_utc for {hid}")
        parse_utc(max_utc)
        if not isinstance(seq_digests, dict) or not seq_digests:
            raise ValueError(f"Invalid seq_digests for {hid}")
        for k, v in seq_digests.items():
            if not isinstance(k, str) or not k.isdigit() or not isinstance(v, str) or not SHA256_RE.fullmatch(v):
                raise ValueError(f"Invalid seq_digests item for {hid}")
        entry: dict[str, Any] = {
            "max_seq": max_seq,
            "max_captured_at_utc": max_utc,
            "seq_digests": dict(seq_digests),
        }
        peer_max = rec.get("peer_observed_max_seq")
        if peer_max is not None:
            if type(peer_max) is not int or peer_max < 1:
                raise ValueError(f"Invalid peer_observed_max_seq for {hid}")
            entry["peer_observed_max_seq"] = peer_max
        raw_conflicts = rec.get("unresolved_conflicts")
        if raw_conflicts is not None:
            if not isinstance(raw_conflicts, dict):
                raise ValueError(f"Invalid unresolved_conflicts for {hid}")
            clean_conflicts: dict[str, list[str]] = {}
            for ck, cv in raw_conflicts.items():
                if not isinstance(ck, str) or not ck.isdigit() or not isinstance(cv, list):
                    raise ValueError(f"Invalid unresolved_conflicts entry for {hid}")
                digests = sorted({d for d in cv if isinstance(d, str) and SHA256_RE.fullmatch(d)})
                if len(digests) != len(cv) or len(digests) < 2:
                    raise ValueError(f"Invalid unresolved_conflicts digests for {hid}")
                clean_conflicts[ck] = digests
            if clean_conflicts:
                entry["unresolved_conflicts"] = clean_conflicts
        clean_hosts[hid] = entry
    out: dict[str, Any] = {"schema_version": 1, "hosts": clean_hosts}
    if local_host_id is not None:
        out["local_host_id"] = local_host_id
    return out


def update_and_check_watermarks(
    watermark_path: Path,
    snapshots: dict[str, dict[str, Any]],
    *,
    peer_observations: dict[str, list[dict[str, Any]]] | None = None,
    persist: bool = True,
    local_host_id: str | None = None,
) -> dict[str, Any]:
    """Track locally observed AND peer-receipted per-host snapshot high-watermarks & unresolved conflicts.

    - Never silently swallows corrupt/tampered watermark files: returns explicit corrupt_detail
      without overwriting the damaged file so callers degrade all hosts conservatively.
    - Persists verified peer-probe receipts AND unresolved same-sequence digest conflicts into
      the local watermark so temporarily missing or older peer probes can never let a conflicted
      or superseded local snapshot flip back green until an authoritative higher sequence arrives.
    """
    warnings_by_host: dict[str, list[dict[str, str]]] = {}
    state: dict[str, Any] = {"schema_version": 1, "hosts": {}}
    had_existing_unsigned = False

    if os.path.lexists(watermark_path):
        try:
            loaded = read_json_strict(watermark_path)
            had_existing_unsigned = "self_sha256" not in loaded
            state = _validate_watermark_doc(loaded)
        except Exception as exc:
            return {
                "warnings_by_host": warnings_by_host,
                "known_host_ids": [],
                "corrupt_detail": f"{watermark_path.name}: {exc}",
            }

    hosts_wm = state.setdefault("hosts", {})
    changed = had_existing_unsigned
    if local_host_id is not None:
        clean_lhid = validate_host_id(local_host_id)
        if state.get("local_host_id") != clean_lhid:
            state["local_host_id"] = clean_lhid
            changed = True

    def _record_conflict(rec: dict[str, Any], seq_num: int, *digests: str) -> None:
        nonlocal changed
        key = str(seq_num)
        uc = dict(rec.get("unresolved_conflicts") or {})
        merged = sorted({*(uc.get(key) or ()), *(d for d in digests if isinstance(d, str) and SHA256_RE.fullmatch(d))})
        if len(merged) >= 2 and uc.get(key) != merged:
            uc[key] = merged
            rec["unresolved_conflicts"] = uc
            changed = True

    # 1. Check & update from locally visible snapshots
    for hid, snap in snapshots.items():
        seq = snap.get("snapshot_seq")
        cap_utc = snap.get("captured_at_utc")
        sha = snap.get("self_sha256")
        if not isinstance(seq, int) or not isinstance(cap_utc, str) or not isinstance(sha, str):
            continue
        rec = hosts_wm.get(hid)
        if not isinstance(rec, dict):
            hosts_wm[hid] = {
                "max_seq": seq,
                "max_captured_at_utc": cap_utc,
                "seq_digests": {str(seq): sha},
            }
            changed = True
            continue

        prev_max_seq = int(rec.get("max_seq", 0))
        prev_max_utc = rec.get("max_captured_at_utc") or ""
        prev_peer_max = int(rec.get("peer_observed_max_seq") or 0)
        seq_digests = dict(rec.get("seq_digests") or {})
        unresolved = dict(rec.get("unresolved_conflicts") or {})
        regressed = False

        if seq < prev_max_seq:
            if prev_peer_max >= prev_max_seq:
                warnings_by_host.setdefault(hid, []).append({
                    "code": "remembered_peer_receipt_ahead_of_local_snapshot",
                    "detail": f"Locally visible snapshot seq #{seq} lags previously remembered peer-receipted seq #{prev_max_seq}",
                })
            else:
                warnings_by_host.setdefault(hid, []).append({
                    "code": "snapshot_sequence_regression",
                    "detail": f"Observed snapshot seq #{seq} after previously seeing seq #{prev_max_seq} (possible iCloud rollback)",
                })
            regressed = True
        elif seq == prev_max_seq and str(seq) in seq_digests and seq_digests[str(seq)] != sha:
            _record_conflict(rec, seq, seq_digests[str(seq)], sha)
            unresolved = dict(rec.get("unresolved_conflicts") or {})
            warnings_by_host.setdefault(hid, []).append({
                "code": "snapshot_same_seq_conflict",
                "detail": f"Snapshot seq #{seq} digest changed from {seq_digests[str(seq)][:12]} to {sha[:12]}",
            })
            regressed = True

        # Any remembered same-sequence conflict at or above local seq keeps host degraded
        # until an authoritative strictly higher snapshot sequence arrives!
        blocking_conflict_seqs = sorted(int(k) for k in unresolved if int(k) >= seq)
        if blocking_conflict_seqs:
            highest_c = blocking_conflict_seqs[-1]
            warnings_by_host.setdefault(hid, []).append({
                "code": "remembered_same_seq_digest_conflict",
                "detail": (
                    f"Previously observed conflicting digests at seq #{highest_c} for {hid} remain unresolved; "
                    f"waiting for authoritative snapshot seq > #{highest_c}"
                ),
            })
            regressed = True

        if prev_max_utc:
            try:
                if parse_utc(cap_utc) < parse_utc(prev_max_utc):
                    warnings_by_host.setdefault(hid, []).append({
                        "code": "snapshot_timestamp_regression",
                        "detail": f"Observed captured_at {cap_utc} earlier than previous watermark {prev_max_utc}",
                    })
                    regressed = True
            except ValueError:
                pass

        if not regressed and (seq > prev_max_seq or str(seq) not in seq_digests):
            rec["max_seq"] = max(prev_max_seq, seq)
            if not prev_max_utc or parse_utc(cap_utc) > parse_utc(prev_max_utc):
                rec["max_captured_at_utc"] = cap_utc
            seq_digests[str(seq)] = sha
            if len(seq_digests) > 32:
                keep = sorted(seq_digests.keys(), key=lambda x: int(x))[-32:]
                seq_digests = {k: seq_digests[k] for k in keep}
            rec["seq_digests"] = seq_digests
            # Advancing to a strictly higher sequence resolves older same-seq conflicts!
            if unresolved:
                remaining = {k: v for k, v in unresolved.items() if int(k) >= seq}
                if remaining:
                    rec["unresolved_conflicts"] = remaining
                else:
                    rec.pop("unresolved_conflicts", None)
            changed = True

    # 2. Persist verified peer-probe receipts AND same-sequence digest conflicts!
    for hid, obs_list in sorted((peer_observations or {}).items()):
        for obs in obs_list:
            obs_seq = obs.get("snapshot_seq")
            obs_cap = obs.get("captured_at_utc")
            obs_sha = obs.get("self_sha256")
            if type(obs_seq) is not int or obs_seq < 1 or not isinstance(obs_cap, str) or not isinstance(obs_sha, str) or not SHA256_RE.fullmatch(obs_sha):
                continue
            try:
                obs_dt = parse_utc(obs_cap)
            except ValueError:
                continue
            rec = hosts_wm.get(hid)
            if not isinstance(rec, dict):
                hosts_wm[hid] = {
                    "max_seq": obs_seq,
                    "max_captured_at_utc": obs_cap,
                    "seq_digests": {str(obs_seq): obs_sha},
                    "peer_observed_max_seq": obs_seq,
                }
                changed = True
                continue
            prev_max_seq = int(rec.get("max_seq", 0))
            prev_max_utc = rec.get("max_captured_at_utc") or ""
            seq_digests = dict(rec.get("seq_digests") or {})
            if str(obs_seq) in seq_digests and seq_digests[str(obs_seq)] != obs_sha:
                # Ignore stale probes referencing an already-superseded sequence strictly below max_seq
                if obs_seq >= prev_max_seq:
                    _record_conflict(rec, obs_seq, seq_digests[str(obs_seq)], obs_sha)
                    warnings_by_host.setdefault(hid, []).append({
                        "code": "peer_receipt_digest_conflict",
                        "detail": f"Peer probe observed digest {obs_sha[:12]} for {hid} seq #{obs_seq}, conflicting with watermark {seq_digests[str(obs_seq)][:12]}",
                    })
                continue
            prev_dt = parse_utc(prev_max_utc) if prev_max_utc else None
            if obs_seq > prev_max_seq or (obs_seq == prev_max_seq and prev_dt is not None and obs_dt > prev_dt):
                rec["max_seq"] = max(prev_max_seq, obs_seq)
                if prev_dt is None or obs_dt > prev_dt:
                    rec["max_captured_at_utc"] = obs_cap
                seq_digests[str(obs_seq)] = obs_sha
                if len(seq_digests) > 32:
                    keep = sorted(seq_digests.keys(), key=lambda x: int(x))[-32:]
                    seq_digests = {k: seq_digests[k] for k in keep}
                rec["seq_digests"] = seq_digests
                rec["peer_observed_max_seq"] = max(int(rec.get("peer_observed_max_seq") or 0), obs_seq)
                changed = True

    if persist and changed:
        atomic_write_json(watermark_path, with_self_sha256(state), mode=0o600)
    return {
        "warnings_by_host": warnings_by_host,
        "known_host_ids": sorted(hosts_wm.keys()),
        "corrupt_detail": None,
    }


def load_state_bundle(
    state_dir: Path,
    *,
    materialize_icloud: bool = True,
    watermark_path: Path | None = None,
    persist_watermarks: bool = True,
    local_status_path: Path | None = None,
    local_host_id: str | None = None,
) -> dict[str, Any]:
    """Read all host snapshots, acceptance records, sync probes, and detect iCloud/rollback/corruption faults."""
    state_dir = state_dir.expanduser().resolve()
    global_warnings: list[dict[str, str]] = []
    host_warnings: dict[str, list[dict[str, str]]] = {}
    snapshots: dict[str, dict[str, Any]] = {}
    records_by_host: dict[str, list[dict[str, Any]]] = {}
    sync_probes: dict[str, dict[str, Any]] = {}
    known_peer_hosts: set[str] = set()
    watermark_corrupt = False
    local_inspect_status_by_host: dict[str, dict[str, Any]] = {}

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
            "known_peer_hosts": [],
            "watermark_corrupt": False,
            "local_inspect_status_by_host": local_inspect_status_by_host,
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

    # 3. Load sync-probes/<host_id>.json (and flag conflict copies / corrupt probes!)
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
                    real_stem = Path(icloud_placeholder_real_name(cname)).stem
                    target_hid = real_stem if real_stem and not ICLOUD_CONFLICT_RE.search(icloud_placeholder_real_name(cname)) else None
                    add_warn(target_hid, "icloud_placeholder_not_downloaded", f"sync-probes/{icloud_placeholder_real_name(cname)}")
                    continue
            if ICLOUD_CONFLICT_RE.search(cname):
                # Attribute conflict copy to matching host prefix when identifiable
                base_hid = re.split(r"[\s(]", cname, maxsplit=1)[0]
                try:
                    validate_host_id(base_hid)
                    add_warn(base_hid, "icloud_conflict_copy", f"sync-probes/{cname}")
                except ValueError:
                    add_warn(None, "icloud_conflict_copy", f"sync-probes/{cname}")
                continue
            if cname.endswith(".json"):
                try:
                    probe = read_json_strict(child)
                    phid = probe.get("host_id")
                    if "self_sha256" in probe and not verify_self_sha256(probe):
                        target_hid = phid if isinstance(phid, str) and HOST_ID_RE.fullmatch(phid) else None
                        add_warn(target_hid, "corrupt_sync_probe", f"sync-probes/{cname}: failed self_sha256")
                        continue
                    if isinstance(phid, str):
                        validate_host_id(phid)
                        sync_probes[phid] = probe
                    else:
                        add_warn(None, "corrupt_sync_probe", f"sync-probes/{cname}: missing host_id")
                except Exception as exc:
                    add_warn(None, "corrupt_sync_probe", f"sync-probes/{cname}: {exc}")

    # 3b. Cross-check peer snapshot receipts in sync probes against locally visible snapshots
    verified_peer_observations: dict[str, list[dict[str, Any]]] = {}
    for probe_host, probe in sorted(sync_probes.items()):
        probe_verified = "self_sha256" in probe and verify_self_sha256(probe)
        obs_map = probe.get("observed_peer_snapshots")
        if not isinstance(obs_map, dict):
            continue
        for peer_id, obs in sorted(obs_map.items()):
            if not isinstance(peer_id, str) or not isinstance(obs, dict):
                continue
            try:
                validate_host_id(peer_id)
            except ValueError:
                continue
            known_peer_hosts.add(peer_id)
            obs_seq = obs.get("snapshot_seq")
            obs_cap = obs.get("captured_at_utc")
            obs_sha = obs.get("self_sha256")
            if probe_verified:
                verified_peer_observations.setdefault(peer_id, []).append({
                    "probe_host": probe_host,
                    "snapshot_seq": obs_seq,
                    "captured_at_utc": obs_cap,
                    "self_sha256": obs_sha,
                })
            local_snap = snapshots.get(peer_id)
            if local_snap is None:
                add_warn(
                    peer_id,
                    "known_peer_snapshot_missing",
                    f"Peer probe from {probe_host} observed {peer_id} snapshot #{obs_seq}, but local snapshot.json is missing",
                )
                continue
            local_seq = local_snap.get("snapshot_seq")
            local_cap = local_snap.get("captured_at_utc")
            local_sha = local_snap.get("self_sha256")
            ahead_warned = False
            if isinstance(obs_seq, int) and isinstance(local_seq, int):
                if obs_seq > local_seq:
                    add_warn(
                        peer_id,
                        "peer_receipt_ahead_of_local_snapshot",
                        f"Peer probe from {probe_host} already observed {peer_id} seq #{obs_seq}, ahead of locally visible seq #{local_seq}",
                    )
                    ahead_warned = True
                elif obs_seq == local_seq and isinstance(obs_sha, str) and isinstance(local_sha, str) and obs_sha != local_sha:
                    add_warn(
                        peer_id,
                        "peer_receipt_digest_conflict",
                        f"Peer probe from {probe_host} observed digest {obs_sha[:12]} for {peer_id} seq #{obs_seq}, conflicting with local {local_sha[:12]}",
                    )
            if not ahead_warned and isinstance(obs_cap, str) and isinstance(local_cap, str):
                try:
                    if parse_utc(obs_cap) > parse_utc(local_cap):
                        add_warn(
                            peer_id,
                            "peer_receipt_ahead_of_local_snapshot",
                            f"Peer probe from {probe_host} already observed {peer_id} captured_at {obs_cap}, ahead of local {local_cap}",
                        )
                except ValueError:
                    pass

    # 4. Local high-watermark regression check (detects iCloud rollback, vanished known peers, unresolved conflicts & corrupt watermarks)
    if watermark_path is not None:
        wm_res = update_and_check_watermarks(
            watermark_path,
            snapshots,
            peer_observations=verified_peer_observations,
            persist=persist_watermarks,
            local_host_id=local_host_id,
        )
        for hid, wlist in wm_res["warnings_by_host"].items():
            existing_codes = {w["code"] for w in host_warnings.get(hid, [])}
            for item in wlist:
                if item["code"] == "peer_receipt_digest_conflict" and "peer_receipt_digest_conflict" in existing_codes:
                    continue
                add_warn(hid, item["code"], item["detail"])
                existing_codes.add(item["code"])
        for hid in wm_res["known_host_ids"]:
            known_peer_hosts.add(hid)
            if hid not in snapshots:
                if not any(w["code"] == "known_peer_snapshot_missing" for w in host_warnings.get(hid, [])):
                    add_warn(
                        hid,
                        "known_peer_snapshot_missing",
                        f"Host {hid} was previously observed in local watermarks, but snapshot.json is currently missing",
                    )
        if wm_res["corrupt_detail"]:
            watermark_corrupt = True
            add_warn(
                None,
                "corrupt_watermark_file",
                f"Local high-watermark file is corrupt or tampered ({wm_res['corrupt_detail']}); degrading all hosts until repaired",
            )

    # 5. Strictly local inspect status check (surfaces recent local inspect failures even when shared snapshot is older & green)
    effective_local_status_path = local_status_path
    if effective_local_status_path is None and watermark_path is not None:
        cand_status = watermark_path.parent / ".local-inspect-status.json"
        if os.path.lexists(cand_status):
            effective_local_status_path = cand_status

    if effective_local_status_path is not None and os.path.lexists(effective_local_status_path):
        try:
            st_doc = read_json_strict(effective_local_status_path)
            if not verify_self_sha256(st_doc):
                raise ValueError("failed self_sha256 verification")
            lhid = validate_host_id(st_doc.get("host_id", ""))
            attempt_at = st_doc.get("last_attempt_at_utc")
            attempt_dt = parse_utc(attempt_at)
            attempt_ok = bool(st_doc.get("last_attempt_ok"))
            err_codes = list(st_doc.get("last_error_codes") or [])
            local_summary = {
                "host_id": lhid,
                "last_attempt_at_utc": utc_iso(attempt_dt, subsecond=True),
                "last_attempt_ok": attempt_ok,
                "last_error_codes": err_codes,
                "last_probe_error_code": st_doc.get("last_probe_error_code"),
                "last_runtime_error_code": st_doc.get("last_runtime_error_code"),
                "last_published_snapshot_seq": st_doc.get("last_published_snapshot_seq"),
            }
            local_inspect_status_by_host[lhid] = local_summary
            if not attempt_ok:
                snap_for_lhid = snapshots.get(lhid)
                is_newer_than_snapshot = snap_for_lhid is None
                if snap_for_lhid is not None:
                    try:
                        is_newer_than_snapshot = attempt_dt > parse_utc(snap_for_lhid["captured_at_utc"])
                    except ValueError:
                        is_newer_than_snapshot = True
                if is_newer_than_snapshot:
                    add_warn(
                        lhid,
                        "recent_local_inspect_failed",
                        f"Most recent local inspect at {local_summary['last_attempt_at_utc']} failed "
                        f"({','.join(err_codes[:4]) or 'unknown'}); shared snapshot reflects only the last successful capture",
                    )
        except Exception as exc:
            watermark_corrupt = True
            add_warn(
                None,
                "corrupt_local_inspect_status",
                f"Local inspect status file is corrupt or tampered ({effective_local_status_path.name}: {exc})",
            )

    return {
        "state_dir": str(state_dir),
        "snapshots": snapshots,
        "records_by_host": records_by_host,
        "sync_probes": sync_probes,
        "known_peer_hosts": sorted(known_peer_hosts),
        "watermark_corrupt": watermark_corrupt,
        "local_inspect_status_by_host": local_inspect_status_by_host,
        "host_warnings": host_warnings,
        "global_warnings": global_warnings,
    }


def _record_sort_key(rec: dict[str, Any]) -> tuple[datetime, int, str]:
    """Chronological UTC (microsecond precision), then conservative verdict rank so failed wins ties."""
    return (
        parse_utc(rec["verified_at_utc"]),
        _CONSERVATIVE_VERDICT_RANK.get(rec.get("verdict", ""), 99),
        rec.get("record_id") or "",
    )


def _binding_mismatch_reasons(
    rec: dict[str, Any],
    *,
    live_rt_fp: str | None,
    live_scope_fp: str | None,
    live_security_fp: str | None,
    is_negative_security: bool,
    capability_authorized_projects: list[str] | None,
) -> list[str]:
    """Return binding mismatch reasons for a single independent record against the live target."""
    reasons: list[str] = []
    if not live_rt_fp or rec["verified_runtime_fingerprint"] != live_rt_fp:
        reasons.append(
            f"runtime_version_changed:verified={rec['verified_runtime_fingerprint'][:12]},live={(live_rt_fp or 'missing')[:12]}"
        )
    if is_negative_security:
        if not live_security_fp or rec["verified_policy_digest"] != live_security_fp:
            reasons.append("host_security_boundary_changed")
    else:
        if not live_scope_fp or rec["verified_item_scope_digest"] != live_scope_fp:
            reasons.append("item_permission_or_scope_changed")
    if rec.get("acceptance_contract_version") != ACCEPTANCE_CONTRACT_VERSION:
        reasons.append(
            f"acceptance_contract_changed:{rec.get('acceptance_contract_version')}->{ACCEPTANCE_CONTRACT_VERSION}"
        )
    if capability_authorized_projects is not None and rec.get("verdict") in {"passed_real", "passed_controlled"}:
        tested = list(rec.get("tested_projects") or [])
        auth_set = set(capability_authorized_projects)
        if not tested:
            reasons.append("missing_tested_projects")
        else:
            revoked_tested = sorted(p for p in tested if p not in auth_set)
            if revoked_tested:
                reasons.append(f"tested_project_no_longer_authorized:{','.join(revoked_tested)}")
    return reasons


def _evaluate_target_status(
    *,
    authorized: bool,
    live_rt_fp: str | None,
    live_scope_fp: str | None,
    live_security_fp: str | None,
    host_health_ok: bool,
    host_health_issues: list[str],
    snapshot_expired: bool,
    snapshot_age_hours: float,
    host_sync_degraded: bool,
    host_sync_codes: list[str],
    records: list[dict[str, Any]],
    mcp_probe: dict[str, Any] | None = None,
    is_negative_security: bool = False,
    capability_authorized_projects: list[str] | None = None,
    extra_stale_reasons: list[str] | None = None,
    scope_unverified_reason: str | None = None,
) -> dict[str, Any]:
    """Pure-function 8-state evaluator with current-scope-first precedence and anti-fake-green rules.

    Records bound to the CURRENT live runtime/scope/contract ALWAYS govern the current state
    so an older-scope test finishing later can never mask a current-scope failure (or pass);
    all historical-scope records remain preserved in `historical_evidence` for auditability.
    When `scope_unverified_reason` is set (e.g. startup-frozen config pending restart or same-second
    ambiguous), the capability is explicitly surfaced as `coverage_unconfirmed` (no prior history)
    or `stale` (with prior history) rather than falsely open OR silently `not_authorized`.
    """
    indep = sorted((r for r in records if r["verifier_role"] == "independent"), key=_record_sort_key)
    dev_notes = sorted((r for r in records if r["verifier_role"] == "developer_self_check"), key=_record_sort_key)

    if scope_unverified_reason:
        if not indep:
            return {
                "status": "coverage_unconfirmed",
                "stale_reasons": [scope_unverified_reason],
                "latest_evidence": None,
                "historical_evidence": [],
                "developer_notes": dev_notes[-3:],
                "mcp_probe": mcp_probe,
            }
        extra_stale_reasons = [*(extra_stale_reasons or ()), scope_unverified_reason]
    elif not authorized:
        return {
            "status": "not_authorized",
            "stale_reasons": [],
            "latest_evidence": None,
            "historical_evidence": [],
            "developer_notes": [],
            "mcp_probe": mcp_probe,
        }

    if not indep:
        if mcp_probe and (
            not mcp_probe.get("coverage_complete", True)
            or (mcp_probe.get("unverified_project_candidates") or 0) > 0
            or bool(mcp_probe.get("warnings"))
        ):
            return {
                "status": "coverage_unconfirmed",
                "stale_reasons": [],
                "latest_evidence": None,
                "historical_evidence": [],
                "developer_notes": dev_notes[-3:],
                "mcp_probe": mcp_probe,
            }
        return {
            "status": "unverified",
            "stale_reasons": [],
            "latest_evidence": None,
            "historical_evidence": [],
            "developer_notes": dev_notes[-3:],
            "mcp_probe": mcp_probe,
        }

    current_records: list[dict[str, Any]] = []
    historical_records: list[tuple[dict[str, Any], list[str]]] = []
    for rec in indep:
        mismatches = _binding_mismatch_reasons(
            rec,
            live_rt_fp=live_rt_fp,
            live_scope_fp=live_scope_fp,
            live_security_fp=live_security_fp,
            is_negative_security=is_negative_security,
            capability_authorized_projects=capability_authorized_projects,
        )
        if not mismatches:
            current_records.append(rec)
        else:
            historical_records.append((rec, mismatches))

    if current_records:
        latest = current_records[-1]
        mismatch_reasons: list[str] = []
        hist_trail = [r for r, _ in historical_records[-3:]]
    else:
        latest, mismatch_reasons = historical_records[-1]
        mismatch_reasons = list(mismatch_reasons)
        hist_trail = [r for r, _ in historical_records[:-1][-3:]]

    verdict = latest["verdict"]

    if verdict == "failed":
        if not mismatch_reasons:
            return {
                "status": "failed",
                "failure_reason": latest.get("failure_reason"),
                "stale_reasons": [],
                "latest_evidence": latest,
                "historical_evidence": hist_trail,
                "developer_notes": dev_notes[-3:],
                "mcp_probe": mcp_probe,
            }
        return {
            "status": "stale",
            "stale_reasons": ["previous_failure_on_old_version_or_scope", *mismatch_reasons],
            "latest_evidence": latest,
            "historical_evidence": hist_trail,
            "developer_notes": dev_notes[-3:],
            "mcp_probe": mcp_probe,
        }

    if verdict == "coverage_unconfirmed":
        if mismatch_reasons:
            return {
                "status": "stale",
                "stale_reasons": ["coverage_unconfirmed_on_old_scope", *mismatch_reasons],
                "latest_evidence": latest,
                "historical_evidence": hist_trail,
                "developer_notes": dev_notes[-3:],
                "mcp_probe": mcp_probe,
            }
        return {
            "status": "coverage_unconfirmed",
            "stale_reasons": [],
            "latest_evidence": latest,
            "historical_evidence": hist_trail,
            "developer_notes": dev_notes[-3:],
            "mcp_probe": mcp_probe,
        }

    if not host_health_ok:
        mismatch_reasons.append(f"host_health_degraded:{','.join(host_health_issues[:4])}")
    if snapshot_expired:
        mismatch_reasons.append(f"host_snapshot_stale:{snapshot_age_hours:.1f}h")
    if host_sync_degraded:
        mismatch_reasons.append(f"icloud_sync_degraded:{','.join(sorted(set(host_sync_codes))[:4])}")
    for reason in extra_stale_reasons or ():
        if reason and reason not in mismatch_reasons:
            mismatch_reasons.append(reason)

    if mismatch_reasons:
        return {
            "status": "stale",
            "stale_reasons": mismatch_reasons,
            "latest_evidence": latest,
            "historical_evidence": hist_trail,
            "developer_notes": dev_notes[-3:],
            "mcp_probe": mcp_probe,
        }

    return {
        "status": verdict,
        "stale_reasons": [],
        "latest_evidence": latest,
        "historical_evidence": hist_trail,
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
    """Pure function combining live host snapshots + acceptance events + sync probes + RELEASES.json."""
    now = (now_utc or utc_now()).astimezone(timezone.utc)
    now_str = utc_iso(now, subsecond=True)
    snapshots = state_bundle["snapshots"]
    records_by_host = state_bundle["records_by_host"]
    host_warnings = state_bundle["host_warnings"]
    sync_probes = state_bundle["sync_probes"]
    known_peer_hosts = set(state_bundle.get("known_peer_hosts") or ())
    watermark_corrupt = bool(state_bundle.get("watermark_corrupt"))
    local_status_map = state_bundle.get("local_inspect_status_by_host") or {}
    global_warnings = list(state_bundle["global_warnings"])

    # Include sync_probes AND previously observed / peer-referenced hosts so vanished peers NEVER drop silently!
    all_host_ids = sorted(
        set(snapshots) | set(records_by_host) | set(host_warnings) | set(sync_probes) | known_peer_hosts
    )
    hosts_out: list[dict[str, Any]] = []
    targets_out: list[dict[str, Any]] = []
    unverified_caps_out: list[dict[str, Any]] = []

    live_fingerprints: dict[str, str | None] = {}
    any_host_missing_or_degraded = watermark_corrupt

    for hid in all_host_ids:
        snap = snapshots.get(hid)
        h_warns = list(host_warnings.get(hid) or [])
        if watermark_corrupt and not any(w["code"] == "corrupt_watermark_file" for w in h_warns):
            h_warns.append({
                "code": "corrupt_watermark_file",
                "detail": "Local watermark or inspect-status file is corrupt; rollback/freshness cannot be ruled out",
            })
        sync_codes = [w["code"] for w in h_warns]
        sync_degraded = bool(sync_codes)
        h_records = records_by_host.get(hid) or []
        local_status = local_status_map.get(hid)

        if snap is None:
            any_host_missing_or_degraded = True
            if not any(w["code"] in {"missing_snapshot_file", "known_peer_snapshot_missing"} for w in h_warns):
                h_warns.append({"code": "missing_snapshot_file", "detail": f"Host {hid} known via probe/records/watermarks but snapshot.json missing"})
            if not any(w["code"] == "known_peer_missing" and hid in w["detail"] for w in global_warnings):
                global_warnings.append({
                    "code": "known_peer_missing",
                    "detail": f"Known host {hid} snapshot.json is missing or not yet synced locally",
                })
            hosts_out.append({
                "host_id": hid,
                "display_name": hid,
                "snapshot_missing": True,
                "sync_warnings": h_warns,
                "sync_degraded": True,
                "local_inspect_status": local_status,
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
        live_rt_fp = rt.get("content_fingerprint") if (rt.get("runtime_binding_verified") is True and rt.get("verified_clean") is True) else None
        live_security_fp = effective_security_digest(snap)
        snap_seq = snap.get("snapshot_seq")
        snap_sha = snap.get("self_sha256")
        snap_contract = snap.get("acceptance_contract_version") or ACCEPTANCE_CONTRACT_VERSION
        live_fingerprints[hid] = live_rt_fp
        if sync_degraded or snapshot_expired or not health.get("ok") or not live_rt_fp:
            any_host_missing_or_degraded = True
        recent_local_failed = any(w["code"] == "recent_local_inspect_failed" for w in h_warns)
        rel_check = check_host_release(
            releases_doc,
            snap,
            now_utc=now,
            snapshot_stale_hours=snapshot_stale_hours,
            recent_local_inspect_failed=recent_local_failed,
            recent_local_inspect_error_codes=(local_status.get("last_error_codes") if isinstance(local_status, dict) else None),
        )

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
                    live_security_fp=live_security_fp,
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
                ev["grant_detail"] = cell_live.get("grant_detail") or ""
                ev["explicit_thread_count"] = cell_live.get("explicit_thread_count", 0)
                ev["actor_count"] = cell_live.get("actor_count", 0)
                ev["authorized_actor_count"] = cell_live.get("authorized_actor_count", 0)
                ev["actor_scope_uniform"] = cell_live.get("actor_scope_uniform", True)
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
                        "snapshot_seq": snap_seq,
                        "snapshot_self_sha256": snap_sha,
                        "snapshot_captured_at_utc": snap["captured_at_utc"],
                        "acceptance_contract_version": snap_contract,
                        "expected_runtime_fingerprint": live_rt_fp,
                        "expected_policy_digest": live_security_fp,
                        "expected_item_scope_digest": cell_live.get("item_scope_digest"),
                        "grant_mode": cell_live.get("grant_mode"),
                    })

        # 2. Evaluate Host-level Capabilities (explicit authorized scope + explicit tested scope)
        caps_out: dict[str, Any] = {}
        host_unverified_caps: list[dict[str, Any]] = []
        snap_caps = snap.get("capabilities") or {}
        for cid in CANONICAL_CAPABILITIES:
            cap_live = snap_caps.get(cid) or {"enabled": False, "mode": "disabled", "authorized_project_ids": []}
            cap_auth_pids = list(cap_live.get("authorized_project_ids") or [])
            cap_pending_pids = list(cap_live.get("pending_project_ids") or [])
            cap_unverified_excl_pids = list(cap_live.get("unverified_exclude_project_ids") or [])
            cap_extra_stale: list[str] = []
            live_act = cap_live.get("live_activation_status")
            is_startup_unverified = live_act in {
                "pending_restart_config_modified_after_start",
                "ambiguous_same_second_config_mtime",
                "disk_configured_unverified_startup_time",
                "disk_disabled_unverified_startup_time",
            }
            scope_unverified_reason = f"startup_frozen_config:{live_act}" if is_startup_unverified else None
            if cap_unverified_excl_pids:
                cap_extra_stale.append(f"exclude_rules_unverified:{','.join(cap_unverified_excl_pids)}")
            ev = _evaluate_target_status(
                authorized=bool(cap_live.get("enabled")),
                live_rt_fp=live_rt_fp,
                live_scope_fp=cap_live.get("capability_scope_digest"),
                live_security_fp=live_security_fp,
                host_health_ok=bool(health.get("ok")),
                host_health_issues=list(health.get("issues") or []),
                snapshot_expired=snapshot_expired,
                snapshot_age_hours=age_hours,
                host_sync_degraded=sync_degraded,
                host_sync_codes=sync_codes,
                records=cap_recs.get(cid, []),
                capability_authorized_projects=cap_auth_pids,
                extra_stale_reasons=cap_extra_stale,
                scope_unverified_reason=scope_unverified_reason,
            )
            latest_ev = ev.get("latest_evidence")
            tested_projects = list(latest_ev.get("tested_projects") or []) if latest_ev else []
            caps_out[cid] = {
                "enabled": bool(cap_live.get("enabled")),
                "disk_configured_enabled": bool(cap_live.get("disk_configured_enabled", cap_live.get("enabled"))),
                "mode": cap_live.get("mode"),
                "activation_model": cap_live.get("activation_model"),
                "live_activation_status": live_act,
                "tool_registration_status": cap_live.get("tool_registration_status"),
                "runtime_request_policy": cap_live.get("runtime_request_policy"),
                "live_tool_registration_verified": cap_live.get("live_tool_registration_verified"),
                "detail": cap_live.get("detail") or "",
                "registered_project_ids": list(cap_live.get("registered_project_ids") or cap_auth_pids),
                "authorized_project_ids": cap_auth_pids,
                "pending_project_ids": cap_pending_pids,
                "excluded_all_files_project_ids": list(cap_live.get("excluded_all_files_project_ids") or []),
                "unverified_exclude_project_ids": cap_unverified_excl_pids,
                "capability_scope_digest": cap_live.get("capability_scope_digest"),
                "acceptance_status": ev["status"],
                "stale_reasons": ev["stale_reasons"],
                "tested_projects": tested_projects,
                "latest_evidence": latest_ev,
                "historical_evidence": ev.get("historical_evidence") or [],
                "developer_notes": ev["developer_notes"],
            }
            if is_startup_unverified:
                unverified_entry = {
                    "host_id": hid,
                    "display_name": snap.get("display_name") or hid,
                    "capability_id": cid,
                    "mode": cap_live.get("mode"),
                    "disk_configured_enabled": bool(cap_live.get("disk_configured_enabled")),
                    "live_activation_status": live_act,
                    "tool_registration_status": cap_live.get("tool_registration_status"),
                    "runtime_request_policy": cap_live.get("runtime_request_policy"),
                    "pending_project_ids": cap_pending_pids,
                    "acceptance_status": ev["status"],
                    "stale_reasons": ev["stale_reasons"],
                    "action_required": (
                        "restart_origin_service_and_refresh"
                        if live_act in {"pending_restart_config_modified_after_start", "ambiguous_same_second_config_mtime"}
                        else "verify_process_start_time_or_restart"
                    ),
                }
                host_unverified_caps.append(unverified_entry)
                unverified_caps_out.append(unverified_entry)
            elif cid != "agent_history" and cap_live.get("enabled") and ev["status"] in {"failed", "unverified", "stale", "coverage_unconfirmed"}:
                targets_out.append({
                    "host_id": hid,
                    "display_name": snap.get("display_name") or hid,
                    "chatgpt_plugin_name": snap.get("chatgpt_plugin_name") or "",
                    "target_type": "capability",
                    "capability_id": cid,
                    "authorized_project_ids": cap_auth_pids,
                    "current_status": ev["status"],
                    "stale_reasons": ev["stale_reasons"],
                    "snapshot_seq": snap_seq,
                    "snapshot_self_sha256": snap_sha,
                    "snapshot_captured_at_utc": snap["captured_at_utc"],
                    "acceptance_contract_version": snap_contract,
                    "expected_runtime_fingerprint": live_rt_fp,
                    "expected_policy_digest": live_security_fp,
                    "expected_item_scope_digest": cap_live.get("capability_scope_digest"),
                })

        # 3. Evaluate Negative Security Baseline (bound to runtime_fp + host_security_boundary_digest)
        sec_out: list[dict[str, Any]] = []
        for check_id, label in NEGATIVE_SECURITY_CHECKS:
            ev = _evaluate_target_status(
                authorized=True,
                live_rt_fp=live_rt_fp,
                live_scope_fp=live_security_fp,
                live_security_fp=live_security_fp,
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
                "historical_evidence": ev.get("historical_evidence") or [],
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
                    "snapshot_seq": snap_seq,
                    "snapshot_self_sha256": snap_sha,
                    "snapshot_captured_at_utc": snap["captured_at_utc"],
                    "acceptance_contract_version": snap_contract,
                    "expected_runtime_fingerprint": live_rt_fp,
                    "expected_policy_digest": live_security_fp,
                    "expected_item_scope_digest": live_security_fp,
                })

        host_level_unscoped_grants = [
            {
                "source_id": sid,
                "unscoped_explicit_thread_count": int((snap.get("sources") or {}).get(sid, {}).get("unscoped_explicit_thread_count") or 0),
                "source_scope_digest": (snap.get("sources") or {}).get(sid, {}).get("source_scope_digest"),
            }
            for sid in CANONICAL_SOURCES
            if int((snap.get("sources") or {}).get(sid, {}).get("unscoped_explicit_thread_count") or 0) > 0
        ]

        hosts_out.append({
            "host_id": hid,
            "display_name": snap.get("display_name") or hid,
            "chatgpt_plugin_name": snap.get("chatgpt_plugin_name") or "",
            "ops_tool": snap.get("ops_tool"),
            "snapshot_missing": False,
            "snapshot_seq": snap_seq,
            "snapshot_self_sha256": snap_sha,
            "captured_at_utc": snap["captured_at_utc"],
            "snapshot_age_hours": round(age_hours, 2),
            "snapshot_expired": snapshot_expired,
            "snapshot_stale_threshold_hours": snapshot_stale_hours,
            "local_inspect_status": local_status,
            "host_level_unscoped_grants": host_level_unscoped_grants,
            "runtime": rt,
            "policy": pol,
            "boundary_check": snap.get("boundary_check") or {},
            "health": health,
            "sync_warnings": h_warns,
            "sync_degraded": sync_degraded,
            "release_check": rel_check,
            "projects": projects,
            "sources": snap.get("sources") or {},
            "counts": counts,
            "matrix": matrix_out,
            "capabilities": caps_out,
            "unverified_capabilities": host_unverified_caps,
            "negative_security": sec_out,
        })

    # Dual-host parity summary: MUST be False if ANY known host is missing, degraded, expired, or unbound!
    target_ver = releases_doc["current_stable"]
    target_fp = releases_doc["releases"][target_ver]["candidate_fingerprint"]
    present_fps = [fp for fp in live_fingerprints.values() if fp]
    all_known_present = (len(all_host_ids) > 0 and len(present_fps) == len(all_host_ids) and not any_host_missing_or_degraded)
    hosts_version_parity = bool(all_known_present and len(set(present_fps)) == 1)
    all_hosts_match_stable = bool(all_known_present and all(fp == target_fp for fp in present_fps))

    prio = {"failed": 0, "unverified": 1, "coverage_unconfirmed": 2, "stale": 3}
    targets_out.sort(
        key=lambda t: (
            prio.get(t["current_status"], 9),
            t["host_id"],
            t["target_type"],
            t.get("project_id") or t.get("capability_id") or t.get("check_id") or "",
        )
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "acceptance_contract_version": ACCEPTANCE_CONTRACT_VERSION,
        "rendered_at_utc": now_str,
        "snapshot_stale_hours": snapshot_stale_hours,
        "current_stable": releases_doc["releases"][target_ver],
        "summary": {
            "host_count": len(hosts_out),
            "known_healthy_host_count": sum(
                1 for h in hosts_out
                if not h.get("snapshot_missing")
                and not h.get("sync_degraded")
                and (h.get("health") or {}).get("ok")
                and (h.get("runtime") or {}).get("runtime_binding_verified") is True
                and not h.get("snapshot_expired")
            ),
            "hosts_version_parity": hosts_version_parity,
            "all_hosts_match_stable": all_hosts_match_stable,
            "pending_target_count": len(targets_out),
            "unverified_capability_count": len(unverified_caps_out),
            "global_warning_count": len(global_warnings),
        },
        "global_warnings": global_warnings,
        "sync_probes": sync_probes,
        "hosts": hosts_out,
        "acceptance_targets": targets_out,
        "unverified_capabilities": unverified_caps_out,
    }
