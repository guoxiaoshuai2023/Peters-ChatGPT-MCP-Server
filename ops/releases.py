"""Authoritative RELEASES.json validator, upgrade tier classifier, and lightweight host comparator."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from .common import (
    CANONICAL_MANIFEST_DOMAINS,
    CANONICAL_MANIFEST_DOMAINS_SET,
    COMMIT_SHA_RE,
    EXPORT_PROTOCOL_PATHS,
    REQUIRED_TOOL_SCHEMA_TIERS,
    SEMANTIC_TOOL_SCHEMA_TIERS,
    VALID_TOOL_SCHEMA_TIER_SETS,
    SHA256_RE,
    is_valid_tool_schema_digests,
    _manifest_json_nl,
    parse_utc,
    read_json_strict,
    sha256_bytes,
    utc_now,
)

TIER2_DOMAINS = frozenset({
    "core_auth",
})
TIER1_DOMAINS = frozenset({
    "project_files_read",
    "candidate_markdown",
    "native_file_save",
    "original_file_export",
    "chunked_file_export",
    "unauthorized_project_isolation",
    "private_exclude_isolation",
    "revocation_and_denied_threads",
})
TIER2_UNMAPPED_ENTRYPOINTS = frozenset({
    "peters_mcp/cloudflare.py",
    "peters_mcp/http_transport.py",
    "peters_mcp/_file_release_mode.py",
    "run_release.py",
})
UPGRADE_TIER_RANK = {
    "tier0_patch": 0,
    "tier1_core": 1,
    "tier2_major": 2,
}
OPTIONAL_V2_SHA_FIELDS = (
    "code_fingerprint",
    "requirements_sha256",
    "server_wiring_digest",
    "history_core_digest",
    "export_protocol_digest",
)
OPTIONAL_UNMAPPED_SHA_FIELDS = (
    "unmapped_entrypoints_digest",
    "unmapped_other_code_digest",
)


def compute_unmapped_code_digests(manifest: dict[str, Any] | None) -> tuple[str | None, str | None]:
    """Compute or read (unmapped_entrypoints_digest, unmapped_other_code_digest) for fail-closed summary tiering.

    When full `files` + `domain_code_modules` are present, computes canonical SHA-256 digests directly from
    verified file rows (`TIER2_UNMAPPED_ENTRYPOINTS`, and remaining unmapped `.py` files excluding
    `peters_mcp/_version.py` and `peters_mcp/server.py`). Otherwise returns precomputed valid SHA-256 fields
    if BOTH are present, else `(None, None)`.
    """
    if not isinstance(manifest, dict):
        return None, None
    files = manifest.get("files")
    dom_mods = manifest.get("domain_code_modules")
    if isinstance(files, list) and isinstance(dom_mods, dict):
        row_by_path = {
            r["path"]: r
            for r in files
            if isinstance(r, dict) and isinstance(r.get("path"), str)
        }
        mapped_paths: set[str] = {"peters_mcp/_version.py", "peters_mcp/server.py"}
        for plist in dom_mods.values():
            if isinstance(plist, list):
                mapped_paths.update(p for p in plist if isinstance(p, str))
        ep_rows = [row_by_path[p] for p in sorted(TIER2_UNMAPPED_ENTRYPOINTS) if p in row_by_path]
        other_rows = [
            row_by_path[p]
            for p in sorted(row_by_path)
            if p.endswith(".py") and p not in mapped_paths and p not in TIER2_UNMAPPED_ENTRYPOINTS
        ]
        return (
            sha256_bytes(_manifest_json_nl(ep_rows)),
            sha256_bytes(_manifest_json_nl(other_rows)),
        )
    ep_sha = manifest.get("unmapped_entrypoints_digest")
    other_sha = manifest.get("unmapped_other_code_digest")
    if (
        isinstance(ep_sha, str)
        and SHA256_RE.fullmatch(ep_sha)
        and isinstance(other_sha, str)
        and SHA256_RE.fullmatch(other_sha)
    ):
        return ep_sha, other_sha
    return None, None


def max_upgrade_tier(a: str, b: str) -> str:
    """Return the more conservative (higher-risk) upgrade tier."""
    ra = UPGRADE_TIER_RANK.get(a, 2)
    rb = UPGRADE_TIER_RANK.get(b, 2)
    return a if ra >= rb else b


def _validate_optional_v2_manifest_fields(entry: dict[str, Any], label: str) -> None:
    msv = entry.get("manifest_schema_version")
    if msv is not None and (type(msv) is not int or msv < 1):
        raise ValueError(f"Invalid manifest_schema_version in {label}: {msv!r}")
    for key in (*OPTIONAL_V2_SHA_FIELDS, *OPTIONAL_UNMAPPED_SHA_FIELDS):
        val = entry.get(key)
        if val is not None and (not isinstance(val, str) or not SHA256_RE.fullmatch(val)):
            raise ValueError(f"Invalid {key} in {label}")
    for map_key in ("tool_schema_digests", "domain_code_digests"):
        val = entry.get(map_key)
        if val is not None:
            if not isinstance(val, dict) or not val or any(
                not isinstance(k, str) or not k or not isinstance(v, str) or not SHA256_RE.fullmatch(v)
                for k, v in val.items()
            ):
                raise ValueError(f"Invalid {map_key} in {label}")
            if map_key == "tool_schema_digests" and set(val.keys()) not in VALID_TOOL_SCHEMA_TIER_SETS:
                raise ValueError(
                    f"tool_schema_digests in {label} must contain exact legacy {sorted(REQUIRED_TOOL_SCHEMA_TIERS)} "
                    f"or semantic {sorted(SEMANTIC_TOOL_SCHEMA_TIERS)} tiers, got {sorted(val.keys())}"
                )
            if map_key == "domain_code_digests" and set(val.keys()) != CANONICAL_MANIFEST_DOMAINS_SET:
                raise ValueError(
                    f"domain_code_digests in {label} must contain exact 11 canonical domains, got {sorted(val.keys())}"
                )
    dom_mods = entry.get("domain_code_modules")
    if dom_mods is not None:
        if not isinstance(dom_mods, dict) or set(dom_mods.keys()) != CANONICAL_MANIFEST_DOMAINS_SET or any(
            not isinstance(v, list) or any(not isinstance(p, str) for p in v)
            for v in dom_mods.values()
        ):
            raise ValueError(f"Invalid domain_code_modules in {label}")
    if msv is not None and msv >= 2:
        if not has_complete_v2_digests(entry):
            raise ValueError(f"Incomplete manifest_schema_version={msv} metadata in {label}")


def has_complete_v2_digests(manifest: dict[str, Any] | None) -> bool:
    """Return True iff manifest/runtime dict carries ALL required v2 digests with exact canonical key sets (P1-01)."""
    if not isinstance(manifest, dict):
        return False
    for key in OPTIONAL_V2_SHA_FIELDS:
        val = manifest.get(key)
        if not isinstance(val, str) or not SHA256_RE.fullmatch(val):
            return False
    schemas = manifest.get("tool_schema_digests")
    if not is_valid_tool_schema_digests(schemas):
        return False
    domains = manifest.get("domain_code_digests")
    if (
        not isinstance(domains, dict)
        or set(domains.keys()) != CANONICAL_MANIFEST_DOMAINS_SET
        or any(not isinstance(v, str) or not SHA256_RE.fullmatch(v) for v in domains.values())
    ):
        return False
    return True


def classify_upgrade_tier(
    prev_manifest: dict[str, Any] | None,
    next_manifest: dict[str, Any] | None,
    *,
    plist_changed: bool = False,
) -> dict[str, Any]:
    """Pure cryptographic classifier returning tier0_patch / tier1_core / tier2_major, changed domains, and reasons.

    Fail-closed rules (ACCEPTANCE_SPEC v2):
    - tier2_major: plist_changed OR missing v2 digests OR requirements_sha256 changed OR
      tool_schema_digests changed OR core_auth changed OR original_file_export/chunked_file_export changed
      OR unmapped core transport/launcher .py changed.
    - tier1_core: not Tier 2, AND (server_wiring_digest changed OR project_files_read changed OR
      candidate_markdown changed OR native_file_save changed OR history_core_digest changed OR
      unauthorized_project_isolation/private_exclude_isolation/revocation_and_denied_threads changed
      OR unmapped non-isolated .py changed).
    - tier0_patch: only isolated internal module(s) such as non_public_content_redaction (or docs/version) changed.
    """
    tier2_reasons: list[str] = []
    tier1_reasons: list[str] = []
    tier0_reasons: list[str] = []
    changed_domains: list[str] = []

    if plist_changed:
        tier2_reasons.append("plist_changed")

    if not has_complete_v2_digests(prev_manifest) or not has_complete_v2_digests(next_manifest):
        tier2_reasons.append("missing_v2_manifest_digests")
        return {
            "tier": "tier2_major",
            "changed_domains": changed_domains,
            "reasons": tier2_reasons,
        }

    assert isinstance(prev_manifest, dict) and isinstance(next_manifest, dict)
    prev_dom = prev_manifest["domain_code_digests"]
    next_dom = next_manifest["domain_code_digests"]

    for dom in CANONICAL_MANIFEST_DOMAINS:
        if prev_dom[dom] != next_dom[dom]:
            changed_domains.append(dom)

    if prev_manifest["requirements_sha256"] != next_manifest["requirements_sha256"]:
        tier2_reasons.append("requirements_sha256_changed")
    if prev_manifest["tool_schema_digests"] != next_manifest["tool_schema_digests"]:
        tier2_reasons.append("tool_schema_digests_changed")
    for dom in sorted(TIER2_DOMAINS):
        if dom in changed_domains:
            tier2_reasons.append(f"domain_changed:{dom}")

    # Export wire protocol Tier 2 check: escalate on export_protocol_digest change (NOT merely
    # because shared catalog.py/workspaces.py/file_config.py changed in export AST closure).
    prev_exp = prev_manifest.get("export_protocol_digest")
    next_exp = next_manifest.get("export_protocol_digest")
    has_exp_digests = (
        isinstance(prev_exp, str)
        and bool(SHA256_RE.fullmatch(prev_exp))
        and isinstance(next_exp, str)
        and bool(SHA256_RE.fullmatch(next_exp))
    )
    prev_files = prev_manifest.get("files")
    next_files = next_manifest.get("files")
    if has_exp_digests:
        if prev_exp != next_exp:
            tier2_reasons.append("export_protocol_digest_changed")
    elif "original_file_export" in changed_domains or "chunked_file_export" in changed_domains:
        # Fallback when export_protocol_digest is absent: inspect exact export wire files if present,
        # else fail closed to tier2_major.
        if isinstance(prev_files, list) and isinstance(next_files, list):
            p_map_exp = {r["path"]: r.get("sha256") for r in prev_files if isinstance(r, dict) and isinstance(r.get("path"), str)}
            n_map_exp = {r["path"]: r.get("sha256") for r in next_files if isinstance(r, dict) and isinstance(r.get("path"), str)}
            if any(p_map_exp.get(p) != n_map_exp.get(p) for p in EXPORT_PROTOCOL_PATHS):
                tier2_reasons.append("export_protocol_file_changed")
        else:
            tier2_reasons.append("export_domain_changed_without_protocol_digest")

    if prev_manifest["server_wiring_digest"] != next_manifest["server_wiring_digest"]:
        tier1_reasons.append("server_wiring_digest_changed")
    if prev_manifest["history_core_digest"] != next_manifest["history_core_digest"]:
        tier1_reasons.append("history_core_digest_changed")
    for dom in sorted(TIER1_DOMAINS):
        if dom in changed_domains:
            tier1_reasons.append(f"domain_changed:{dom}")

    # Fail-closed guard against unmapped .py modifications (both full manifests and summary records, R2-P1-1).
    prev_mods = prev_manifest.get("domain_code_modules")
    next_mods = next_manifest.get("domain_code_modules")
    if isinstance(prev_files, list) and isinstance(next_files, list) and isinstance(prev_mods, dict) and isinstance(next_mods, dict):
        p_map = {r["path"]: r.get("sha256") for r in prev_files if isinstance(r, dict) and isinstance(r.get("path"), str)}
        n_map = {r["path"]: r.get("sha256") for r in next_files if isinstance(r, dict) and isinstance(r.get("path"), str)}
        mapped_paths: set[str] = {"peters_mcp/_version.py", "peters_mcp/server.py"}
        for mod_map in (prev_mods, next_mods):
            for plist in mod_map.values():
                if isinstance(plist, list):
                    mapped_paths.update(p for p in plist if isinstance(p, str))
        for rel in sorted(set(p_map) | set(n_map)):
            if not rel.endswith(".py") or rel in mapped_paths:
                continue
            if p_map.get(rel) != n_map.get(rel):
                if rel in TIER2_UNMAPPED_ENTRYPOINTS:
                    tier2_reasons.append(f"unmapped_entrypoint_changed:{rel}")
                else:
                    tier1_reasons.append(f"unmapped_code_changed:{rel}")
    else:
        prev_ep, prev_other = compute_unmapped_code_digests(prev_manifest)
        next_ep, next_other = compute_unmapped_code_digests(next_manifest)
        if prev_ep is not None and next_ep is not None and prev_other is not None and next_other is not None:
            if prev_ep != next_ep:
                tier2_reasons.append("unmapped_entrypoint_digest_changed")
            if prev_other != next_other:
                tier1_reasons.append("unmapped_other_code_digest_changed")
        elif prev_manifest["code_fingerprint"] != next_manifest["code_fingerprint"]:
            # Fail closed: summary manifests without unmapped code digests cannot prove unmapped
            # transport/launcher entrypoints (e.g. cloudflare.py) did not change!
            tier2_reasons.append("unmapped_entrypoints_unverifiable_from_summary")

    if tier2_reasons:
        return {
            "tier": "tier2_major",
            "changed_domains": sorted(changed_domains),
            "reasons": [*tier2_reasons, *tier1_reasons],
        }
    if tier1_reasons:
        return {
            "tier": "tier1_core",
            "changed_domains": sorted(changed_domains),
            "reasons": tier1_reasons,
        }

    for dom in sorted(changed_domains):
        tier0_reasons.append(f"domain_changed:{dom}")
    if not tier0_reasons:
        if prev_manifest.get("content_fingerprint") == next_manifest.get("content_fingerprint"):
            tier0_reasons.append("no_change")
        else:
            tier0_reasons.append("docs_or_version_only")
    return {
        "tier": "tier0_patch",
        "changed_domains": sorted(changed_domains),
        "reasons": tier0_reasons,
    }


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
        # Single-PR promotion: git_main_commit is OPTIONAL (validated if provided, never blocks single-PR merge).
        commit = entry.get("git_main_commit")
        if commit is not None and (not isinstance(commit, str) or not COMMIT_SHA_RE.fullmatch(commit)):
            raise ValueError(f"Invalid git_main_commit in RELEASES.json for {ver!r}")
        tag = entry.get("tag")
        if tag is not None and (not isinstance(tag, str) or not tag.strip()):
            raise ValueError(f"Invalid tag in RELEASES.json for {ver!r}")
        _validate_optional_v2_manifest_fields(entry, f"RELEASES.json[{ver}]")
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
        # Cross-check optional manifest v2 fields whenever declared in RELEASES.json and BUILD_SPEC.json.
        for v2_field in (
            "manifest_schema_version",
            "code_fingerprint",
            "requirements_sha256",
            "server_wiring_digest",
            "history_core_digest",
            "export_protocol_digest",
            "unmapped_entrypoints_digest",
            "unmapped_other_code_digest",
            "tool_schema_digests",
            "domain_code_digests",
        ):
            if v2_field in entry and v2_field in spec and entry[v2_field] != spec[v2_field]:
                errors.append(f"{ver}: {v2_field} mismatch between RELEASES.json and {spec_path}")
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
    if live_match is not None and has_complete_v2_digests(live_match):
        if any(
            runtime.get(field) != live_match.get(field)
            for field in (
                "manifest_schema_version",
                "code_fingerprint",
                "requirements_sha256",
                "server_wiring_digest",
                "history_core_digest",
                "export_protocol_digest",
                "tool_schema_digests",
                "domain_code_digests",
            )
        ) or any(
            field in live_match and runtime.get(field) != live_match.get(field)
            for field in OPTIONAL_UNMAPPED_SHA_FIELDS
        ):
            binding_ok = False
            verified_clean = False
            live_fp = None
            live_match = None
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

    upgrade_classification = None
    if binding_ok and verified_clean and not fp_matches_stable:
        upgrade_classification = classify_upgrade_tier(runtime, target)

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

    age_rounded = round(age_hours, 2) if age_hours is not None else None
    return {
        "host_id": snapshot.get("host_id"),
        "display_name": snapshot.get("display_name"),
        "host_role": snapshot.get("host_role") or "producer",
        "policy_mode": (snapshot.get("policy") or {}).get("mode"),
        "source": "live_inspect" if is_live_check else "cached_snapshot",
        "snapshot_seq": snapshot.get("snapshot_seq"),
        "snapshot_captured_at_utc": captured_at,
        "snapshot_age_hours": age_rounded,
        "snapshot_expired": snapshot_expired,
        "snapshot_stale_threshold_hours": snapshot_stale_hours,
        "telemetry_freshness": {
            "stale": snapshot_expired,
            "age_hours": age_rounded,
            "threshold_hours": snapshot_stale_hours,
        },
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
        "target_manifest_schema_version": target.get("manifest_schema_version"),
        "upgrade_classification": upgrade_classification,
        "recommended_rollback_version": rollback_ver,
        "recommended_rollback_fingerprint": rollback_entry["candidate_fingerprint"] if rollback_entry else None,
        "up_to_date": up_to_date,
        "action_required": action,
        "runbook_ref": "MAINTAINING.md",
    }
