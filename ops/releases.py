"""Authoritative RELEASES.json validator and lightweight host-vs-release comparator."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from .common import SHA256_RE, parse_utc, read_json_strict, utc_now


def load_releases(path: Path) -> dict[str, Any]:
    doc = read_json_strict(path)
    if doc.get("schema_version") != 1:
        raise ValueError(f"Unsupported RELEASES.json schema_version: {doc.get('schema_version')!r}")
    releases = doc.get("releases")
    current = doc.get("current_stable")
    if not isinstance(releases, dict) or not isinstance(current, str) or current not in releases:
        raise ValueError("RELEASES.json missing valid current_stable entry")
    for ver, entry in releases.items():
        if not isinstance(entry, dict) or entry.get("version") != ver:
            raise ValueError(f"Mismatched version entry for {ver!r}")
        for key in ("source_content_fingerprint", "candidate_fingerprint", "rollback_fingerprint"):
            val = entry.get(key)
            if not isinstance(val, str) or not SHA256_RE.fullmatch(val):
                raise ValueError(f"Invalid {key} in RELEASES.json for {ver!r}")
        if not isinstance(entry.get("version_dir"), str) or not entry["version_dir"].startswith("versions/"):
            raise ValueError(f"Invalid version_dir in RELEASES.json for {ver!r}")
    return doc


def validate_releases_against_repo(repo_root: Path) -> list[str]:
    """Verify every RELEASES.json entry matches its frozen versions/<ver>/BUILD_SPEC.json."""
    errors: list[str] = []
    releases_path = repo_root / "RELEASES.json"
    doc = load_releases(releases_path)
    for ver, entry in doc["releases"].items():
        spec_path = repo_root / entry["version_dir"] / "BUILD_SPEC.json"
        if not spec_path.is_file():
            errors.append(f"{ver}: missing {spec_path}")
            continue
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        for field in ("snapshot_id", "source_content_fingerprint", "candidate_fingerprint", "rollback_fingerprint"):
            if entry.get(field) != spec.get(field):
                errors.append(f"{ver}: {field} mismatch between RELEASES.json and {spec_path}")
        if entry.get("payload_file_count") != len(spec.get("include", [])) + 2:
            errors.append(f"{ver}: payload_file_count mismatch")
    return errors


def match_release_by_fingerprint(releases_doc: dict[str, Any], fingerprint: str | None) -> dict[str, Any] | None:
    if not fingerprint:
        return None
    for entry in (releases_doc.get("releases") or {}).values():
        if entry.get("candidate_fingerprint") == fingerprint:
            return entry
    return None


def check_host_release(
    releases_doc: dict[str, Any],
    snapshot: dict[str, Any],
    *,
    now_utc: datetime | None = None,
    snapshot_stale_hours: float = 24.0,
    is_live_check: bool = False,
    recent_local_inspect_failed: bool = False,
    recent_local_inspect_error_codes: list[str] | None = None,
) -> dict[str, Any]:
    """Compare a host snapshot against RELEASES.json current_stable.

    Refuses to declare up_to_date or recommend upgrade when runtime_binding_verified is False,
    and refuses to declare cached expired or locally-failed snapshots up_to_date.
    """
    current_ver = releases_doc["current_stable"]
    target = releases_doc["releases"][current_ver]
    runtime = snapshot.get("runtime") or {}
    health = snapshot.get("health") or {}
    binding_ok = runtime.get("runtime_binding_verified") is True
    verified_clean = runtime.get("verified_clean") is True
    live_fp = runtime.get("content_fingerprint") if (binding_ok and verified_clean) else None
    live_match = match_release_by_fingerprint(releases_doc, live_fp)
    live_version = (
        live_match["version"]
        if live_match
        else ("unverified_binding" if not binding_ok else "unknown_or_custom")
    )

    now = (now_utc or utc_now()).astimezone(timezone.utc)
    captured_at = snapshot.get("captured_at_utc")
    age_hours: float | None = None
    snapshot_expired = False
    if is_live_check:
        age_hours = 0.0
    else:
        if not isinstance(captured_at, str) or not captured_at:
            snapshot_expired = True
        else:
            try:
                cap_dt = parse_utc(captured_at)
                age_hours = max(0.0, (now - cap_dt).total_seconds() / 3600.0)
                snapshot_expired = age_hours > snapshot_stale_hours
            except ValueError:
                snapshot_expired = True

    fp_matches_stable = bool(
        binding_ok
        and verified_clean
        and live_fp == target["candidate_fingerprint"]
        and runtime.get("bundle_mode") == "candidate"
    )
    up_to_date = bool(fp_matches_stable and not snapshot_expired and not recent_local_inspect_failed)
    rollback_ver = target.get("recommended_rollback_version")
    rollback_entry = releases_doc["releases"].get(rollback_ver) if rollback_ver else None

    if not binding_ok or not verified_clean:
        action = "investigate_runtime_binding"
    elif recent_local_inspect_failed:
        action = "investigate_recent_local_inspect_failure"
    elif snapshot_expired:
        action = "refresh_stale_snapshot_or_run_live"
    elif up_to_date and health.get("ok"):
        action = "none"
    elif up_to_date:
        action = "investigate_health_issues"
    else:
        action = "upgrade_to_current_stable"

    return {
        "host_id": snapshot.get("host_id"),
        "display_name": snapshot.get("display_name"),
        "policy_mode": (snapshot.get("policy") or {}).get("mode"),
        "source": "live_inspect" if is_live_check else "cached_snapshot",
        "snapshot_seq": snapshot.get("snapshot_seq"),
        "snapshot_captured_at_utc": captured_at,
        "snapshot_age_hours": round(age_hours, 2) if age_hours is not None else None,
        "snapshot_expired": snapshot_expired,
        "snapshot_stale_threshold_hours": snapshot_stale_hours,
        "recent_local_inspect_failed": recent_local_inspect_failed,
        "recent_local_inspect_error_codes": list(recent_local_inspect_error_codes or []),
        "runtime_binding_verified": binding_ok,
        "live_version": live_version,
        "live_fingerprint": runtime.get("content_fingerprint"),
        "live_verified_clean": verified_clean,
        "live_health_ok": bool(health.get("ok")),
        "live_health_issues": list(health.get("issues") or []),
        "target_stable_version": target["version"],
        "target_tag": target.get("tag"),
        "target_git_main_commit": target.get("git_main_commit"),
        "target_version_dir": target["version_dir"],
        "target_source_content_fingerprint": target["source_content_fingerprint"],
        "target_candidate_fingerprint": target["candidate_fingerprint"],
        "recommended_rollback_version": rollback_ver,
        "recommended_rollback_fingerprint": rollback_entry["candidate_fingerprint"] if rollback_entry else None,
        "up_to_date": up_to_date,
        "action_required": action,
        "runbook_ref": "MAINTAINING.md",
    }
