"""Authoritative RELEASES.json validator and lightweight host-vs-release comparator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .common import SHA256_RE, read_json_strict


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


def check_host_release(releases_doc: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
    """Compare a live host snapshot against RELEASES.json current_stable."""
    current_ver = releases_doc["current_stable"]
    target = releases_doc["releases"][current_ver]
    runtime = snapshot.get("runtime") or {}
    live_fp = runtime.get("content_fingerprint")
    live_match = match_release_by_fingerprint(releases_doc, live_fp)
    live_version = live_match["version"] if live_match else "unknown_or_custom"
    up_to_date = bool(
        live_fp == target["candidate_fingerprint"]
        and runtime.get("verified_clean") is True
        and runtime.get("bundle_mode") == "candidate"
    )
    rollback_ver = target.get("recommended_rollback_version")
    rollback_entry = releases_doc["releases"].get(rollback_ver) if rollback_ver else None
    health = snapshot.get("health") or {}
    return {
        "host_id": snapshot.get("host_id"),
        "display_name": snapshot.get("display_name"),
        "policy_mode": (snapshot.get("policy") or {}).get("mode"),
        "live_version": live_version,
        "live_fingerprint": live_fp,
        "live_verified_clean": bool(runtime.get("verified_clean")),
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
        "action_required": "none" if (up_to_date and health.get("ok")) else (
            "investigate_health_issues" if up_to_date else "upgrade_to_current_stable"
        ),
        "runbook_ref": "MAINTAINING.md",
    }
