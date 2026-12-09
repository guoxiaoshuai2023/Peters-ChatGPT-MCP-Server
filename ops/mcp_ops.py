#!/usr/bin/env python3
"""Unified read-only CLI for Peters ChatGPT MCP Server multi-host visibility & ops.

STRICT GOVERNANCE INVARIANT (AGENTS.md:41, MAINTAINING.md:9):
This module is 100% READ-ONLY toward runtime payloads, LaunchAgents, and host policies.
Mutating lifecycle commands (install/upgrade/rollback/migrate-layout) live strictly in
tools/mcp_lifecycle.py.

Commands:
  init-profile       Create local host-profile.local.json (0600, never commit to Git).
  probe-sync         Write & read tiny iCloud Drive sync probes (with peer snapshot receipts).
  inspect            Inspect live host runtime/permissions/capabilities -> hosts/<host>/snapshot.json.
  record             Append an immutable acceptance event -> acceptance/<host>/<ts>_<id>.json.
  record-batch       Validate & append a batch of acceptance events with ONE boundary check & ONE render.
  render             Compute acceptance matrix & render local offline dashboard.html + acceptance-targets.json.
  refresh            Run `inspect` + `render` in one fast command with unified boundary guards.
  check-release      Compare live host snapshot against authoritative RELEASES.json.
  validate-releases  Verify RELEASES.json matches every frozen versions/*/BUILD_SPEC.json.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ops import ACCEPTANCE_CONTRACT_VERSION
from ops.acceptance import (
    compute_dashboard_model,
    effective_security_digest,
    live_tool_schema_digest,
    load_state_bundle,
    target_domain_key,
    validate_acceptance_record,
    write_acceptance_record,
)
from ops.common import (
    DEFAULT_OUTPUT_FILENAMES,
    HOST_ROLES,
    MAX_STATE_JSON_BYTES,
    atomic_write_json,
    check_target_boundary,
    compute_ops_tool_provenance,
    normalize_path_preserving_symlink,
    parse_utc,
    paths_overlap,
    read_json_strict,
    sha256_canonical,
    utc_iso,
    validate_host_id,
    verify_self_sha256,
    with_self_sha256,
)
from ops.inspect_host import (
    discover_live_effective_worktree_topology,
    inspect_host,
    is_local_output_verified_for_degraded_redraw,
    load_host_profile,
    verify_offline_write_boundaries,
    verify_profile_write_boundaries,
)
from ops.releases import check_host_release, load_releases, validate_releases_against_repo
from ops.render_dashboard import write_dashboard_outputs

REPO_ROOT = Path(__file__).resolve().parent.parent


def _resolve_releases_path(args: argparse.Namespace) -> Path:
    if getattr(args, "releases", None):
        return Path(args.releases).expanduser().resolve()
    return REPO_ROOT / "RELEASES.json"


def _cmd_init_profile(args: argparse.Namespace) -> dict[str, Any]:
    host_id = validate_host_id(args.host_id)
    out_path = Path(args.output).expanduser().resolve()
    if out_path.exists() and not args.overwrite:
        raise FileExistsError(f"Profile already exists (pass --overwrite to replace): {out_path}")
    state_dir = Path(args.state_dir).expanduser().resolve()
    output_dir = Path(args.output_dir).expanduser().resolve()
    # Preserve runtime_dir symlink (e.g. $BASE/runtime/current) instead of dereferencing!
    runtime_dir_configured = normalize_path_preserving_symlink(args.runtime_dir)
    if paths_overlap(state_dir, output_dir):
        raise ValueError("Refusing init-profile: output_dir must not overlap shared state_dir")
    if paths_overlap(out_path, state_dir):
        raise ValueError("Refusing init-profile: profile destination must not be inside shared state_dir")
    if (
        paths_overlap(out_path, runtime_dir_configured)
        or paths_overlap(state_dir, runtime_dir_configured)
        or paths_overlap(output_dir, runtime_dir_configured)
    ):
        raise ValueError("Refusing init-profile: profile/state_dir/output_dir must not overlap runtime_dir")
    host_role = getattr(args, "host_role", None)
    if host_role is not None and host_role not in HOST_ROLES:
        raise ValueError(f"Invalid --host-role {host_role!r}; expected one of {sorted(HOST_ROLES)}")

    profile: dict[str, Any] = {
        "schema_version": 1,
        "host_id": host_id,
        "display_name": args.display_name,
        "chatgpt_plugin_name": args.chatgpt_plugin_name or "",
        "repo_dir": str(Path(args.repo_dir).expanduser().resolve()),
        "runtime_dir": str(runtime_dir_configured),
        "python_bin": str(normalize_path_preserving_symlink(args.python_bin)),
        "origin_plist": str(Path(args.origin_plist).expanduser().resolve()) if args.origin_plist else None,
        "origin_label": args.origin_label,
        "tunnel_label": args.tunnel_label,
        "origin_host": args.origin_host,
        "origin_port": args.origin_port,
        "expected_http_status": 401,
        "state_dir": str(state_dir),
        "output_dir": str(output_dir),
        "rollback_dir": str(Path(args.rollback_dir).expanduser().resolve()) if args.rollback_dir else None,
    }
    if host_role is not None:
        profile["host_role"] = host_role

    if profile["origin_plist"] and not args.skip_live_check:
        res = verify_profile_write_boundaries(
            profile,
            check_state_dir=True,
            check_output_dir=True,
            skip_live_service_checks=False,
        )
        ok_p, iss_p = check_target_boundary(
            out_path.parent,
            res["worktree_scopes"],
            allow_excluded_subdir=True,
            probe_filenames=(out_path.name,),
        )
        if not ok_p:
            raise RuntimeError(f"Refusing init-profile at exposed path {out_path}: {', '.join(iss_p)}")
    else:
        res = verify_offline_write_boundaries(
            state_dir,
            output_dir,
            check_state_dir=True,
            check_output_dir=True,
            runtime_dir=runtime_dir_configured,
            allow_unverified_bootstrap=bool(args.allow_unverified_offline_bootstrap),
            local_host_id=host_id,
        )
        if res["worktree_scopes"]:
            ok_p, iss_p = check_target_boundary(
                out_path.parent,
                res["worktree_scopes"],
                allow_excluded_subdir=True,
                probe_filenames=(out_path.name,),
            )
            if not ok_p:
                raise RuntimeError(f"Refusing init-profile at exposed path {out_path}: {', '.join(iss_p)}")
    atomic_write_json(out_path, profile, mode=0o600)
    return {
        "ok": True,
        "profile_path": str(out_path),
        "host_id": host_id,
        "host_role": host_role or "producer",
        "runtime_dir": str(runtime_dir_configured),
    }


def _write_sync_probe_unchecked(
    state_dir: Path,
    host_id: str,
    bundle: dict[str, Any],
    *,
    note: str | None = None,
) -> dict[str, Any]:
    observed_peers: dict[str, dict[str, Any]] = {}
    for peer_id, snap in sorted(bundle["snapshots"].items()):
        if peer_id == host_id:
            continue
        peer_tool = snap.get("ops_tool") or {}
        peer_entry: dict[str, Any] = {
            "snapshot_seq": snap.get("snapshot_seq"),
            "captured_at_utc": snap.get("captured_at_utc"),
            "self_sha256": snap.get("self_sha256"),
        }
        if peer_tool.get("ops_files_sha256"):
            peer_entry["ops_files_sha256"] = peer_tool["ops_files_sha256"]
        if peer_tool.get("git_commit"):
            peer_entry["git_commit"] = peer_tool["git_commit"]
        observed_peers[peer_id] = peer_entry
    ops_tool = compute_ops_tool_provenance()
    probe_path = state_dir / "sync-probes" / f"{host_id}.json"
    written = with_self_sha256({
        "schema_version": 1,
        "host_id": host_id,
        "probe_purpose": "icloud_drive_connectivity_check",
        "written_at_utc": utc_iso(),
        "ops_tool": ops_tool,
        "observed_peer_snapshots": observed_peers,
        "note": note or "Dual-host iCloud Drive sync probe",
    })
    atomic_write_json(probe_path, written, mode=0o600)
    return {"ops_tool": ops_tool, "observed_peer_snapshots": observed_peers, "probe": written}


def _cmd_probe_sync(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile)) if args.profile else None
    raw_state = args.state_dir or (profile["state_dir"] if profile else None)
    if not raw_state:
        raise ValueError("probe-sync requires --profile or --state-dir")
    state_dir = Path(raw_state).expanduser().resolve()
    host_id = validate_host_id(args.host_id or (profile["host_id"] if profile else ""))

    # Read current state first (NEVER mkdir in --read-only mode!)
    bundle = load_state_bundle(state_dir, materialize_icloud=not args.no_materialize)
    observed_peers: dict[str, dict[str, Any]] = {}
    for peer_id, snap in sorted(bundle["snapshots"].items()):
        if peer_id == host_id:
            continue
        peer_tool = snap.get("ops_tool") or {}
        peer_entry: dict[str, Any] = {
            "snapshot_seq": snap.get("snapshot_seq"),
            "captured_at_utc": snap.get("captured_at_utc"),
            "self_sha256": snap.get("self_sha256"),
        }
        if peer_tool.get("ops_files_sha256"):
            peer_entry["ops_files_sha256"] = peer_tool["ops_files_sha256"]
        if peer_tool.get("git_commit"):
            peer_entry["git_commit"] = peer_tool["git_commit"]
        observed_peers[peer_id] = peer_entry

    ops_tool = compute_ops_tool_provenance()
    if not args.read_only:
        if profile is not None:
            verify_profile_write_boundaries(
                profile,
                state_dir_override=state_dir,
                check_state_dir=True,
                check_output_dir=False,
                skip_live_service_checks=False,
                allow_unverified_bootstrap=bool(args.allow_unverified_offline_bootstrap),
            )
        else:
            verify_offline_write_boundaries(
                state_dir,
                None,
                check_state_dir=True,
                check_output_dir=False,
                allow_unverified_bootstrap=bool(args.allow_unverified_offline_bootstrap),
                local_host_id=host_id,
            )
        res = _write_sync_probe_unchecked(state_dir, host_id, bundle, note=args.note)
        ops_tool = res["ops_tool"]
        observed_peers = res["observed_peer_snapshots"]
        bundle = load_state_bundle(state_dir, materialize_icloud=not args.no_materialize)

    return {
        "ok": True,
        "state_dir": str(state_dir),
        "local_host_id": host_id,
        "ops_tool": ops_tool,
        "observed_peer_snapshots": observed_peers,
        "visible_probes": bundle["sync_probes"],
        "visible_host_snapshots": sorted(bundle["snapshots"].keys()),
        "global_warnings": bundle["global_warnings"],
        "host_warnings": bundle["host_warnings"],
    }


def _cmd_inspect(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile))
    snap = inspect_host(
        profile,
        probe_coverage=args.probe_coverage,
        write_snapshot=not args.no_write,
    )
    return {
        "ok": snap["health"]["ok"],
        "host_id": snap["host_id"],
        "host_role": snap.get("host_role", "producer"),
        "snapshot_seq": snap["snapshot_seq"],
        "captured_at_utc": snap["captured_at_utc"],
        "self_sha256": snap["self_sha256"],
        "ops_tool": snap.get("ops_tool"),
        "runtime_fingerprint": snap["runtime"]["content_fingerprint"],
        "runtime_binding_verified": snap["runtime"]["runtime_binding_verified"],
        "policy_mode": snap["policy"]["mode"],
        "policy_digest": snap["policy"]["full_policy_digest"],
        "security_boundary_digest": snap["policy"]["host_security_boundary_digest"],
        "project_count": len(snap["projects"]),
        "enabled_sources": [k for k, v in snap["sources"].items() if v.get("enabled")],
        "boundary_check": snap["boundary_check"],
        "host_probe_attestation": snap.get("host_probe_attestation"),
        "health": snap["health"],
        "written": not args.no_write,
    }


def render_host_ops(
    *,
    profile: dict[str, Any] | None = None,
    state_dir: Path | None = None,
    output_dir: Path | None = None,
    local_host_id: str | None = None,
    releases_path: Path | None = None,
    stale_hours: float = 24.0,
    no_materialize: bool = False,
    no_watermarks: bool = False,
    allow_unverified_offline_bootstrap: bool = False,
    verified_snapshot: dict[str, Any] | None = None,
    verified_worktree_scopes: list[dict[str, Any]] | None = None,
    direct_argv: list[str] | None = None,
    skip_live_service_checks: bool = False,
) -> dict[str, Any]:
    """Read-only render helper supporting zero-redundancy in-process reuse of verified host scopes."""
    raw_state = state_dir if state_dir is not None else (profile["state_dir"] if profile else None)
    raw_out = output_dir if output_dir is not None else (profile.get("output_dir") if profile else None)
    if not raw_state:
        raise ValueError("render requires state_dir in profile or --state-dir")
    if not raw_out:
        raise ValueError("render requires output_dir in profile or --output-dir")
    resolved_state = Path(raw_state).expanduser().resolve()
    resolved_out = Path(raw_out).expanduser().resolve()
    eff_local_hid = validate_host_id(local_host_id) if local_host_id else (profile["host_id"] if profile else None)

    if profile is not None:
        verify_profile_write_boundaries(
            profile,
            state_dir_override=resolved_state,
            output_dir_override=resolved_out,
            check_state_dir=False,
            check_output_dir=True,
            direct_argv=direct_argv,
            skip_live_service_checks=skip_live_service_checks,
            allow_unverified_bootstrap=allow_unverified_offline_bootstrap,
            verified_snapshot=verified_snapshot,
            verified_worktree_scopes=verified_worktree_scopes,
        )
    else:
        verify_offline_write_boundaries(
            resolved_state,
            resolved_out,
            check_state_dir=False,
            check_output_dir=True,
            allow_unverified_bootstrap=allow_unverified_offline_bootstrap,
            local_host_id=eff_local_hid,
        )

    releases_doc = load_releases(Path(releases_path).expanduser().resolve() if releases_path else (REPO_ROOT / "RELEASES.json"))
    watermark_path = resolved_out / ".observed-watermarks.json"
    local_status_path = resolved_out / ".local-inspect-status.json"
    bundle = load_state_bundle(
        resolved_state,
        materialize_icloud=not no_materialize,
        watermark_path=watermark_path,
        persist_watermarks=not no_watermarks,
        local_status_path=local_status_path,
        local_host_id=eff_local_hid,
    )
    model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=stale_hours)
    outputs = write_dashboard_outputs(model, resolved_out)
    return {
        "ok": True,
        "rendered_at_utc": model["rendered_at_utc"],
        "summary": model["summary"],
        "outputs": outputs,
        "global_warnings": model["global_warnings"],
    }


def _cmd_render(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile)) if args.profile else None
    return render_host_ops(
        profile=profile,
        state_dir=Path(args.state_dir) if args.state_dir else None,
        output_dir=Path(args.output_dir) if args.output_dir else None,
        local_host_id=args.host_id,
        releases_path=_resolve_releases_path(args),
        stale_hours=args.stale_hours,
        no_materialize=bool(args.no_materialize),
        no_watermarks=bool(args.no_watermarks),
        allow_unverified_offline_bootstrap=bool(args.allow_unverified_offline_bootstrap),
    )


def refresh_host_ops(
    profile: dict[str, Any],
    *,
    releases_path: Path | None = None,
    snapshot: dict[str, Any] | None = None,
    worktree_scopes: list[dict[str, Any]] | None = None,
    output_dir_override: Path | None = None,
    probe_coverage: bool = False,
    no_materialize: bool = False,
    stale_hours: float = 24.0,
    write_sync_probe: bool = False,
    sync_probe_note: str | None = None,
    direct_argv: list[str] | None = None,
    skip_live_service_checks: bool = False,
) -> dict[str, Any]:
    """Read-only in-process ops refresh hook for CLI `refresh` and `tools/mcp_lifecycle.py`.

    When `snapshot` is already provided (freshly inspected and verified in the same process),
    validates its self_sha256 and boundary flags and skips spawning a redundant `inspect_host()`.
    """
    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    raw_out = output_dir_override if output_dir_override is not None else profile.get("output_dir")
    if not raw_out:
        raise ValueError("refresh requires output_dir in profile or output_dir_override")
    output_dir = Path(raw_out).expanduser().resolve()
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()
    eff_releases = Path(releases_path).expanduser().resolve() if releases_path else (REPO_ROOT / "RELEASES.json")

    if snapshot is None:
        # Run inspect checking BOTH state_dir and ACTUAL output_dir (including --output-dir override!).
        # If inspect fails and refuses to publish to shared state_dir, still redraw an ALREADY-VERIFIED
        # local dashboard/targets view into its degraded state so Owner never sees a stale green page!
        try:
            snap = inspect_host(
                profile,
                probe_coverage=probe_coverage,
                direct_argv=direct_argv,
                skip_live_service_checks=skip_live_service_checks,
                write_snapshot=True,
                state_dir_override=state_dir,
                output_dir_override=output_dir,
            )
        except RuntimeError as exc:
            if is_local_output_verified_for_degraded_redraw(output_dir, state_dir, runtime_dir, profile["host_id"]):
                try:
                    releases_doc = load_releases(eff_releases)
                    bundle = load_state_bundle(
                        state_dir,
                        materialize_icloud=not no_materialize,
                        watermark_path=output_dir / ".observed-watermarks.json",
                        persist_watermarks=True,
                        local_status_path=output_dir / ".local-inspect-status.json",
                        local_host_id=profile["host_id"],
                    )
                    model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=stale_hours)
                    write_dashboard_outputs(model, output_dir)
                except Exception:
                    pass
            raise exc
    else:
        if not verify_self_sha256(snapshot):
            raise RuntimeError("Refusing refresh_host_ops: supplied snapshot failed self_sha256 verification")
        if snapshot.get("host_id") != profile["host_id"]:
            raise RuntimeError(
                f"Refusing refresh_host_ops: supplied snapshot host_id={snapshot.get('host_id')!r} != {profile['host_id']!r}"
            )
        if paths_overlap(output_dir, state_dir):
            raise RuntimeError(f"Refusing refresh_host_ops: output_dir {output_dir} overlaps state_dir {state_dir}")
        if paths_overlap(state_dir, runtime_dir) or paths_overlap(output_dir, runtime_dir):
            raise RuntimeError("Refusing refresh_host_ops: state_dir/output_dir overlaps runtime_dir")

        # P1-08, R2-P1-3, R3-P1-2: Always re-establish the complete live policy + direct/nested git worktree
        # topology immediately before any cached write! Reuse cached boundary_check ONLY when current live
        # topology & scopes match the cached snapshot cryptographically AND current check_target_boundary passes.
        bchk_supplied = snapshot.get("boundary_check") or {}
        live_policy_inputs_sha256, live_scopes = discover_live_effective_worktree_topology(
            profile, direct_argv=direct_argv
        )
        live_boundary_ok = False
        if live_scopes is not None:
            ok_s, _ = check_target_boundary(
                state_dir,
                live_scopes,
                allow_excluded_subdir=False,
                forbid_overlap_with=runtime_dir,
                probe_filenames=DEFAULT_OUTPUT_FILENAMES,
            )
            ok_o, _ = check_target_boundary(
                output_dir,
                live_scopes,
                allow_excluded_subdir=True,
                forbid_overlap_with=state_dir,
                probe_filenames=DEFAULT_OUTPUT_FILENAMES,
            )
            live_boundary_ok = bool(ok_s and ok_o)
        destinations_cryptographically_bound = bool(
            (snapshot.get("runtime") or {}).get("runtime_binding_verified") is True
            and bchk_supplied.get("scope_verified") is True
            and bchk_supplied.get("state_dir_outside_all_worktrees") is True
            and bchk_supplied.get("output_dir_protected_from_mcp") is True
            and bchk_supplied.get("verified_state_dir_sha256") == sha256_canonical(str(state_dir))
            and bchk_supplied.get("verified_output_dir_sha256") == sha256_canonical(str(output_dir))
            and bchk_supplied.get("verified_runtime_dir_sha256") == sha256_canonical(str(runtime_dir))
            and bchk_supplied.get("policy_inputs_sha256") is not None
            and live_scopes is not None
            and live_policy_inputs_sha256 == bchk_supplied.get("policy_inputs_sha256")
            and sha256_canonical(live_scopes) == bchk_supplied.get("worktree_scopes_sha256")
            and live_boundary_ok
        )
        if worktree_scopes is not None:
            verify_profile_write_boundaries(
                profile,
                state_dir_override=state_dir,
                output_dir_override=output_dir,
                check_state_dir=True,
                check_output_dir=True,
                direct_argv=direct_argv,
                skip_live_service_checks=skip_live_service_checks,
                verified_snapshot=snapshot,
                verified_worktree_scopes=worktree_scopes,
            )
        elif not destinations_cryptographically_bound:
            verify_profile_write_boundaries(
                profile,
                state_dir_override=state_dir,
                output_dir_override=output_dir,
                check_state_dir=True,
                check_output_dir=True,
                direct_argv=direct_argv,
                skip_live_service_checks=skip_live_service_checks,
            )
        snap = snapshot

    bchk = snap.get("boundary_check") or {}
    if not bchk.get("scope_verified") or bchk.get("state_dir_outside_all_worktrees") is not True:
        raise RuntimeError(
            f"Refusing refresh_host_ops: snapshot boundary_check not verified for state_dir {state_dir}"
        )
    if snapshot is None and bchk.get("output_dir_protected_from_mcp") is not True:
        raise RuntimeError(
            f"Refusing to render local outputs into unverified/exposed output_dir {output_dir}: {bchk.get('output_dir_issues')}"
        )

    releases_doc = load_releases(eff_releases)
    watermark_path = output_dir / ".observed-watermarks.json"
    local_status_path = output_dir / ".local-inspect-status.json"
    bundle = load_state_bundle(
        state_dir,
        materialize_icloud=not no_materialize,
        watermark_path=watermark_path,
        persist_watermarks=True,
        local_status_path=local_status_path,
        local_host_id=profile["host_id"],
    )
    if write_sync_probe:
        _write_sync_probe_unchecked(state_dir, profile["host_id"], bundle, note=sync_probe_note)
        bundle = load_state_bundle(
            state_dir,
            materialize_icloud=not no_materialize,
            watermark_path=watermark_path,
            persist_watermarks=True,
            local_status_path=local_status_path,
            local_host_id=profile["host_id"],
        )

    model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=stale_hours)
    outputs = write_dashboard_outputs(model, output_dir)
    return {
        "ok": snap["health"]["ok"],
        "host_id": snap["host_id"],
        "host_role": snap.get("host_role", "producer"),
        "snapshot_seq": snap["snapshot_seq"],
        "captured_at_utc": snap["captured_at_utc"],
        "self_sha256": snap["self_sha256"],
        "ops_tool": snap.get("ops_tool"),
        "runtime_fingerprint": snap["runtime"]["content_fingerprint"],
        "runtime_binding_verified": snap["runtime"]["runtime_binding_verified"],
        "policy_mode": snap["policy"]["mode"],
        "boundary_check": bchk,
        "host_probe_attestation": snap.get("host_probe_attestation"),
        "health": snap["health"],
        "summary": model["summary"],
        "outputs": outputs,
    }


def _cmd_refresh(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile))
    return refresh_host_ops(
        profile,
        releases_path=_resolve_releases_path(args),
        output_dir_override=Path(args.output_dir) if args.output_dir else None,
        probe_coverage=bool(args.probe_coverage),
        no_materialize=bool(args.no_materialize),
        stale_hours=args.stale_hours,
    )


def _lookup_target_in_doc(doc: dict[str, Any], target_file: Path, spec: dict[str, Any], host_id: str) -> dict[str, Any]:
    targets = doc.get("acceptance_targets")
    if not isinstance(targets, list):
        raise ValueError(f"Invalid acceptance-targets file: {target_file}")
    ttype = spec.get("target_type")
    matches = []
    for t in targets:
        if t.get("host_id") != host_id or t.get("target_type") != ttype:
            continue
        if ttype == "repo_agent":
            if t.get("project_id") == spec.get("project_id") and t.get("source_id") == spec.get("source_id"):
                matches.append(t)
        elif ttype == "capability":
            if t.get("capability_id") == spec.get("capability_id"):
                matches.append(t)
        elif ttype == "negative_security":
            if t.get("check_id") == spec.get("check_id"):
                matches.append(t)
        elif ttype == "release_canary":
            matches.append(t)
    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly 1 matching target in {target_file} for host={host_id} type={ttype}, found {len(matches)}"
        )
    return matches[0]


def _extract_digests_from_snapshot(snap: dict[str, Any], spec: dict[str, Any]) -> dict[str, Any]:
    rt = snap.get("runtime") or {}
    rt_fp = rt.get("content_fingerprint")
    sec_fp = effective_security_digest(snap)
    ttype = spec.get("target_type")
    if ttype == "repo_agent":
        cell = ((snap.get("project_sources") or {}).get(spec.get("project_id") or "") or {}).get(spec.get("source_id") or "")
        if not cell:
            raise ValueError(f"Target ({spec.get('project_id')}, {spec.get('source_id')}) not found in snapshot")
        scope_fp = cell.get("item_scope_digest")
    elif ttype == "capability":
        cap = (snap.get("capabilities") or {}).get(spec.get("capability_id") or "")
        if not cap:
            raise ValueError(f"Capability {spec.get('capability_id')!r} not found in snapshot")
        scope_fp = cap.get("capability_scope_digest")
    else:
        scope_fp = sec_fp

    dom_digests = rt.get("domain_code_digests") if isinstance(rt.get("domain_code_digests"), dict) else {}
    dom_key = target_domain_key(
        ttype or "",
        capability_id=spec.get("capability_id"),
        check_id=spec.get("check_id"),
    )
    return {
        "runtime_fingerprint": rt_fp,
        "policy_digest": sec_fp,
        "scope_digest": scope_fp,
        "domain_code_digest": dom_digests.get(dom_key) if dom_key else None,
        "requirements_sha256": rt.get("requirements_sha256"),
        "tool_schema_digest": live_tool_schema_digest(rt),
        "server_wiring_digest": rt.get("server_wiring_digest"),
        "core_auth_digest": dom_digests.get("core_auth"),
        "export_protocol_digest": rt.get("export_protocol_digest"),
        "history_core_digest": rt.get("history_core_digest"),
    }


def _assert_binding_match(source_name: str, field: str, actual: Any, expected: Any) -> None:
    if expected is not None and actual != expected:
        raise ValueError(
            f"Refusing record: {source_name} {field}={actual!r} does not match expected {expected!r}"
        )


def _read_json_cached(path: Path, cache: dict[str, Any]) -> dict[str, Any]:
    key = str(path)
    if key not in cache:
        cache[key] = read_json_strict(path)
    return cache[key]


def _prepare_acceptance_record(
    spec: dict[str, Any],
    *,
    state_dir: Path,
    profile: dict[str, Any] | None,
    default_host_id: str | None,
    file_cache: dict[str, Any],
) -> dict[str, Any]:
    """Resolve bindings, enforce anti-misbinding & temporal guards, and validate one record (no disk writes)."""
    host_id = validate_host_id(spec.get("host_id") or default_host_id or "")
    target_type = spec.get("target_type")
    target_file = spec.get("target_file")
    snapshot_file = spec.get("snapshot_file")
    from_snapshot = bool(spec.get("from_snapshot"))

    binding_modes = sum(bool(x) for x in (target_file, snapshot_file, from_snapshot))
    if binding_modes > 1:
        raise ValueError("Refusing record: pass at most one of target_file, snapshot_file, or from_snapshot")

    verified_at_str = spec.get("verified_at_utc") or spec.get("verified_at") or utc_iso()
    verified_dt = parse_utc(verified_at_str)
    started_at_str = spec.get("verification_started_at_utc") or spec.get("verification_started_at")
    started_dt = parse_utc(started_at_str) if started_at_str else None
    if started_dt is not None and started_dt > verified_dt:
        raise ValueError("Refusing record: verification_started_at cannot be later than verified_at")

    exp_seq = spec.get("expect_snapshot_seq")
    exp_sha = spec.get("expect_snapshot_sha256")
    exp_scope = spec.get("expect_scope_digest")
    exp_rt = spec.get("expect_runtime_fingerprint")
    exp_pol = spec.get("expect_policy_digest")
    exp_contract = spec.get("expect_contract_version")

    explicit_rt = spec.get("verified_runtime_fingerprint") or spec.get("runtime_fingerprint")
    explicit_pol = spec.get("verified_policy_digest") or spec.get("policy_digest")
    explicit_scope = spec.get("verified_item_scope_digest") or spec.get("scope_digest")
    explicit_contract = spec.get("acceptance_contract_version") or spec.get("contract_version")
    explicit_dom = spec.get("verified_domain_code_digest") or spec.get("domain_code_digest")
    explicit_req = spec.get("verified_requirements_sha256") or spec.get("requirements_sha256")
    explicit_schema = spec.get("verified_tool_schema_digest") or spec.get("tool_schema_digest")
    explicit_wiring = spec.get("verified_server_wiring_digest") or spec.get("server_wiring_digest")
    explicit_auth = spec.get("verified_core_auth_digest") or spec.get("core_auth_digest")
    explicit_exp_proto = spec.get("verified_export_protocol_digest") or spec.get("export_protocol_digest")
    explicit_hist_core = spec.get("verified_history_core_digest") or spec.get("history_core_digest")

    has_sha_pin = bool(exp_sha)
    has_triple_pin = bool(exp_seq is not None and exp_rt and exp_scope)
    has_crypto_start_pin = has_sha_pin or has_triple_pin

    rt_fp: str | None = None
    pol_fp: str | None = None
    scope_fp: str | None = None
    dom_fp: str | None = None
    req_fp: str | None = None
    schema_fp: str | None = None
    wiring_fp: str | None = None
    auth_fp: str | None = None
    exp_proto_fp: str | None = None
    hist_core_fp: str | None = None
    canary_tier = spec.get("canary_tier")
    canary_domains = spec.get("canary_domains")
    bound_seq: int | None = None
    bound_sha: str | None = None
    bound_captured_at: str | None = None
    contract_ver: str | None = None

    if binding_modes == 1:
        if target_file:
            source_name = "--target-file"
            raw_target_name = Path(target_file).expanduser().name
            target_path = Path(target_file).expanduser().resolve()
            is_mutable_target = (
                raw_target_name == "acceptance-targets.json"
                or target_path.name == "acceptance-targets.json"
                or (
                    profile is not None
                    and profile.get("output_dir")
                    and target_path == (Path(profile["output_dir"]).expanduser().resolve() / "acceptance-targets.json")
                )
            )
            if is_mutable_target and not has_crypto_start_pin:
                raise ValueError(
                    f"Refusing unpinned mutable --target-file ({target_path.name}): canonical acceptance-targets.json "
                    "is overwritten in place by render/refresh. Save a frozen copy under a distinct filename before "
                    "verification starts, or pin --expect-snapshot-sha256 (or all three of --expect-snapshot-seq, "
                    "--expect-runtime-fingerprint, and --expect-scope-digest) captured at verification start."
                )
            doc = _read_json_cached(target_path, file_cache)
            t_entry = _lookup_target_in_doc(doc, target_path, spec, host_id)
            rt_fp = t_entry.get("expected_runtime_fingerprint")
            pol_fp = t_entry.get("expected_policy_digest")
            scope_fp = t_entry.get("expected_item_scope_digest")
            dom_fp = t_entry.get("expected_domain_code_digest")
            req_fp = t_entry.get("expected_requirements_sha256")
            schema_fp = t_entry.get("expected_tool_schema_digest")
            wiring_fp = t_entry.get("expected_server_wiring_digest")
            auth_fp = t_entry.get("expected_core_auth_digest")
            exp_proto_fp = t_entry.get("expected_export_protocol_digest")
            hist_core_fp = t_entry.get("expected_history_core_digest")
            if canary_tier is None:
                canary_tier = t_entry.get("canary_tier")
            if canary_domains is None:
                canary_domains = t_entry.get("canary_domains")
            bound_seq = t_entry.get("snapshot_seq")
            bound_sha = t_entry.get("snapshot_self_sha256")
            bound_captured_at = t_entry.get("snapshot_captured_at_utc")
            contract_ver = t_entry.get("acceptance_contract_version") or doc.get("acceptance_contract_version")
        elif snapshot_file:
            source_name = "--snapshot-file"
            raw_snap_name = Path(snapshot_file).expanduser().name
            snap_file_path = Path(snapshot_file).expanduser().resolve()
            live_snap_path = (state_dir / "hosts" / host_id / "snapshot.json").resolve()
            is_mutable_snap = (
                snap_file_path == live_snap_path
                or raw_snap_name == "snapshot.json"
                or snap_file_path.name == "snapshot.json"
            )
            if is_mutable_snap and not has_crypto_start_pin:
                raise ValueError(
                    f"Refusing unpinned mutable --snapshot-file ({snap_file_path.name}): canonical snapshot.json "
                    "is overwritten in place by inspect/refresh. Save a frozen copy under a distinct filename before "
                    "verification starts, or pin --expect-snapshot-sha256 (or all three of --expect-snapshot-seq, "
                    "--expect-runtime-fingerprint, and --expect-scope-digest) captured at verification start."
                )
            snap = _read_json_cached(snap_file_path, file_cache)
            if not verify_self_sha256(snap):
                raise ValueError("Pinned --snapshot-file failed self_sha256 verification")
            if snap.get("host_id") != host_id:
                raise ValueError(f"--snapshot-file host_id mismatch: expected {host_id}, got {snap.get('host_id')!r}")
            if (snap.get("runtime") or {}).get("runtime_binding_verified") is False:
                raise ValueError("Refusing --snapshot-file with runtime_binding_verified=False")
            digs = _extract_digests_from_snapshot(snap, spec)
            rt_fp = digs["runtime_fingerprint"]
            pol_fp = digs["policy_digest"]
            scope_fp = digs["scope_digest"]
            dom_fp = digs["domain_code_digest"]
            req_fp = digs["requirements_sha256"]
            schema_fp = digs["tool_schema_digest"]
            wiring_fp = digs["server_wiring_digest"]
            auth_fp = digs["core_auth_digest"]
            exp_proto_fp = digs["export_protocol_digest"]
            hist_core_fp = digs["history_core_digest"]
            bound_seq = snap.get("snapshot_seq")
            bound_sha = snap.get("self_sha256")
            bound_captured_at = snap.get("captured_at_utc")
            contract_ver = snap.get("acceptance_contract_version")
        else:
            source_name = "--from-snapshot"
            if not has_crypto_start_pin:
                raise ValueError(
                    "Refusing unpinned --from-snapshot: pass --target-file <frozen-targets.json>, "
                    "--snapshot-file <frozen-snapshot.json>, or pin --expect-snapshot-sha256 "
                    "(or all three of --expect-snapshot-seq, --expect-runtime-fingerprint, and --expect-scope-digest) "
                    "captured before verification started."
                )
            snap_path = (state_dir / "hosts" / host_id / "snapshot.json").resolve()
            snap = _read_json_cached(snap_path, file_cache)
            if not verify_self_sha256(snap):
                raise ValueError("Current snapshot.json failed self_sha256 verification")
            if snap.get("host_id") != host_id:
                raise ValueError(f"Current snapshot.json host_id mismatch: expected {host_id}, got {snap.get('host_id')!r}")
            if (snap.get("runtime") or {}).get("runtime_binding_verified") is not True:
                raise ValueError("Refusing --from-snapshot: live snapshot runtime_binding_verified is not True")
            if (snap.get("boundary_check") or {}).get("scope_verified") is not True:
                raise ValueError("Refusing --from-snapshot: live snapshot scope_verified is not True")
            digs = _extract_digests_from_snapshot(snap, spec)
            rt_fp = digs["runtime_fingerprint"]
            pol_fp = digs["policy_digest"]
            scope_fp = digs["scope_digest"]
            dom_fp = digs["domain_code_digest"]
            req_fp = digs["requirements_sha256"]
            schema_fp = digs["tool_schema_digest"]
            wiring_fp = digs["server_wiring_digest"]
            auth_fp = digs["core_auth_digest"]
            exp_proto_fp = digs["export_protocol_digest"]
            hist_core_fp = digs["history_core_digest"]
            bound_seq = snap.get("snapshot_seq")
            bound_sha = snap.get("self_sha256")
            bound_captured_at = snap.get("captured_at_utc")
            contract_ver = snap.get("acceptance_contract_version")

        # Validate EVERY expectation AND explicit override against the bound source (ZERO mixed events!)
        _assert_binding_match(source_name, "snapshot_seq", bound_seq, exp_seq)
        _assert_binding_match(source_name, "snapshot_sha256", bound_sha, exp_sha)
        _assert_binding_match(source_name, "scope_digest", scope_fp, exp_scope)
        _assert_binding_match(source_name, "runtime_fingerprint", rt_fp, exp_rt)
        _assert_binding_match(source_name, "policy_digest", pol_fp, exp_pol)
        _assert_binding_match(source_name, "acceptance_contract_version", contract_ver, exp_contract)
        _assert_binding_match(source_name, "runtime_fingerprint", rt_fp, explicit_rt)
        _assert_binding_match(source_name, "policy_digest", pol_fp, explicit_pol)
        _assert_binding_match(source_name, "scope_digest", scope_fp, explicit_scope)
        _assert_binding_match(source_name, "acceptance_contract_version", contract_ver, explicit_contract)
        _assert_binding_match(source_name, "domain_code_digest", dom_fp, explicit_dom)
        _assert_binding_match(source_name, "requirements_sha256", req_fp, explicit_req)
        _assert_binding_match(source_name, "tool_schema_digest", schema_fp, explicit_schema)
        _assert_binding_match(source_name, "server_wiring_digest", wiring_fp, explicit_wiring)
        _assert_binding_match(source_name, "core_auth_digest", auth_fp, explicit_auth)
        _assert_binding_match(source_name, "export_protocol_digest", exp_proto_fp, explicit_exp_proto)
        _assert_binding_match(source_name, "history_core_digest", hist_core_fp, explicit_hist_core)

        if bound_captured_at is not None:
            cap_dt = parse_utc(bound_captured_at)
            if verified_dt < cap_dt:
                raise ValueError(
                    f"Refusing record: verified_at ({verified_at_str}) precedes {source_name} "
                    f"snapshot captured_at ({bound_captured_at}); bind against the pre-verification snapshot/target."
                )
            if started_dt is not None and started_dt < cap_dt:
                raise ValueError(
                    f"Refusing record: verification_started_at ({started_at_str}) precedes {source_name} "
                    f"snapshot captured_at ({bound_captured_at})."
                )
        if not contract_ver:
            raise ValueError(f"Refusing record: {source_name} is missing acceptance_contract_version")
    else:
        rt_fp = explicit_rt
        pol_fp = explicit_pol
        scope_fp = (
            explicit_scope
            if target_type not in {"negative_security", "release_canary"}
            else (explicit_scope or explicit_pol)
        )
        dom_fp = explicit_dom
        req_fp = explicit_req
        schema_fp = explicit_schema
        wiring_fp = explicit_wiring
        auth_fp = explicit_auth
        exp_proto_fp = explicit_exp_proto
        hist_core_fp = explicit_hist_core
        contract_ver = explicit_contract or exp_contract or ACCEPTANCE_CONTRACT_VERSION
        _assert_binding_match("explicit args", "runtime_fingerprint", rt_fp, exp_rt)
        _assert_binding_match("explicit args", "policy_digest", pol_fp, exp_pol)
        _assert_binding_match("explicit args", "scope_digest", scope_fp, exp_scope)
        _assert_binding_match("explicit args", "acceptance_contract_version", contract_ver, exp_contract)
        bound_seq = exp_seq
        bound_sha = exp_sha

    tested_projects = spec.get("tested_projects")
    if tested_projects is None:
        tested_projects = [spec["project_id"]] if spec.get("project_id") else []

    rec: dict[str, Any] = {
        "host_id": host_id,
        "target_type": target_type,
        "project_id": spec.get("project_id"),
        "source_id": spec.get("source_id"),
        "capability_id": spec.get("capability_id"),
        "check_id": spec.get("check_id"),
        "verdict": spec.get("verdict"),
        "failure_reason": spec.get("failure_reason"),
        "evidence_tier": spec.get("evidence_tier"),
        "verifier_role": spec.get("verifier_role"),
        "verified_by": spec.get("verified_by"),
        "verified_at_utc": verified_at_str,
        "acceptance_contract_version": contract_ver,
        "verified_runtime_fingerprint": rt_fp,
        "verified_policy_digest": pol_fp,
        "verified_item_scope_digest": scope_fp,
        "bound_snapshot_seq": bound_seq,
        "bound_snapshot_sha256": bound_sha,
        "tested_projects": tested_projects,
        "sample_summary": spec.get("sample_summary") or "",
        "report_path": spec.get("report_path") or "",
        "evidence_ref": spec.get("evidence_ref") or "",
        "notes": spec.get("notes") or "",
    }
    if dom_fp is not None:
        rec["verified_domain_code_digest"] = dom_fp
    if req_fp is not None:
        rec["verified_requirements_sha256"] = req_fp
    if schema_fp is not None:
        rec["verified_tool_schema_digest"] = schema_fp
    if wiring_fp is not None:
        rec["verified_server_wiring_digest"] = wiring_fp
    if auth_fp is not None:
        rec["verified_core_auth_digest"] = auth_fp
    if exp_proto_fp is not None:
        rec["verified_export_protocol_digest"] = exp_proto_fp
    if hist_core_fp is not None:
        rec["verified_history_core_digest"] = hist_core_fp
    if canary_tier is not None:
        rec["canary_tier"] = canary_tier
    if canary_domains is not None:
        rec["canary_domains"] = canary_domains
    if bound_captured_at is not None:
        rec["bound_snapshot_captured_at_utc"] = bound_captured_at
    if started_at_str is not None:
        rec["verification_started_at_utc"] = started_at_str

    return validate_acceptance_record(rec)


def _cmd_record(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile)) if args.profile else None
    raw_state = args.state_dir or (profile["state_dir"] if profile else None)
    if not raw_state:
        raise ValueError("record requires --profile or --state-dir")
    state_dir = Path(raw_state).expanduser().resolve()
    host_id = validate_host_id(args.host_id or (profile["host_id"] if profile else ""))

    render_output_dir: Path | None = None
    if args.render:
        raw_out = args.output_dir or (profile.get("output_dir") if profile else None)
        if not raw_out:
            raise ValueError("record --render requires output_dir in profile or --output-dir")
        render_output_dir = Path(raw_out).expanduser().resolve()

    if profile is not None:
        verify_profile_write_boundaries(
            profile,
            state_dir_override=state_dir,
            output_dir_override=render_output_dir,
            check_state_dir=True,
            check_output_dir=bool(args.render),
            skip_live_service_checks=False,
            allow_unverified_bootstrap=bool(args.allow_unverified_offline_bootstrap),
        )
    else:
        verify_offline_write_boundaries(
            state_dir,
            render_output_dir,
            check_state_dir=True,
            check_output_dir=bool(args.render),
            allow_unverified_bootstrap=bool(args.allow_unverified_offline_bootstrap),
            local_host_id=None,
        )

    spec: dict[str, Any] = {
        "host_id": host_id,
        "target_type": args.target_type,
        "project_id": args.project_id,
        "source_id": args.source_id,
        "capability_id": args.capability_id,
        "check_id": args.check_id,
        "verdict": args.verdict,
        "failure_reason": args.failure_reason,
        "evidence_tier": args.evidence_tier,
        "verifier_role": args.verifier_role,
        "verified_by": args.verified_by,
        "verified_at": args.verified_at,
        "verification_started_at": args.verification_started_at,
        "target_file": args.target_file,
        "snapshot_file": args.snapshot_file,
        "from_snapshot": args.from_snapshot,
        "expect_snapshot_seq": args.expect_snapshot_seq,
        "expect_snapshot_sha256": args.expect_snapshot_sha256,
        "expect_scope_digest": args.expect_scope_digest,
        "expect_runtime_fingerprint": args.expect_runtime_fingerprint,
        "expect_policy_digest": args.expect_policy_digest,
        "expect_contract_version": args.expect_contract_version,
        "contract_version": args.contract_version,
        "runtime_fingerprint": args.runtime_fingerprint,
        "policy_digest": args.policy_digest,
        "scope_digest": args.scope_digest,
        "domain_code_digest": args.domain_code_digest,
        "requirements_sha256": args.requirements_sha256,
        "tool_schema_digest": args.tool_schema_digest,
        "server_wiring_digest": args.server_wiring_digest,
        "core_auth_digest": args.core_auth_digest,
        "export_protocol_digest": args.export_protocol_digest,
        "history_core_digest": args.history_core_digest,
        "canary_tier": args.canary_tier,
        "canary_domains": args.canary_domain,
        "tested_projects": args.tested_project,
        "sample_summary": args.sample_summary,
        "report_path": args.report_path,
        "evidence_ref": args.evidence_ref,
        "notes": args.notes,
    }
    validated = _prepare_acceptance_record(
        spec,
        state_dir=state_dir,
        profile=profile,
        default_host_id=host_id,
        file_cache={},
    )
    written_path, signed = write_acceptance_record(state_dir, validated)
    out: dict[str, Any] = {
        "ok": True,
        "record_path": str(written_path),
        "record_id": signed["record_id"],
        "verdict": signed["verdict"],
        "verifier_role": signed["verifier_role"],
        "acceptance_contract_version": signed["acceptance_contract_version"],
        "bound_snapshot_seq": signed.get("bound_snapshot_seq"),
        "bound_snapshot_sha256": signed.get("bound_snapshot_sha256"),
        "verified_item_scope_digest": signed.get("verified_item_scope_digest"),
    }
    if args.render and render_output_dir is not None:
        releases_doc = load_releases(_resolve_releases_path(args))
        bundle = load_state_bundle(
            state_dir,
            materialize_icloud=True,
            watermark_path=render_output_dir / ".observed-watermarks.json",
            persist_watermarks=True,
            local_status_path=render_output_dir / ".local-inspect-status.json",
            local_host_id=(profile["host_id"] if profile else None),
        )
        model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=args.stale_hours)
        out["outputs"] = write_dashboard_outputs(model, render_output_dir)
    return out


def record_acceptance_batch(
    payload: dict[str, Any] | list[dict[str, Any]],
    *,
    profile: dict[str, Any] | None = None,
    state_dir: Path | None = None,
    default_host_id: str | None = None,
    cli_defaults: dict[str, Any] | None = None,
    render: bool = False,
    output_dir: Path | None = None,
    releases_path: Path | None = None,
    stale_hours: float = 24.0,
    allow_unverified_offline_bootstrap: bool = False,
    verified_snapshot: dict[str, Any] | None = None,
    verified_worktree_scopes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate and write a batch of acceptance events with ONE boundary check and ONE optional render.

    Atomicity guarantee: EVERY record in the batch is bound and schema-validated in memory BEFORE
    any file is written to `state_dir/acceptance/`. Any validation failure aborts with 0 files written.
    """
    raw_state = state_dir if state_dir is not None else (profile["state_dir"] if profile else None)
    if not raw_state:
        raise ValueError("record-batch requires --profile or --state-dir")
    resolved_state = Path(raw_state).expanduser().resolve()

    render_output_dir: Path | None = None
    if render:
        raw_out = output_dir if output_dir is not None else (profile.get("output_dir") if profile else None)
        if not raw_out:
            raise ValueError("record-batch --render requires output_dir in profile or --output-dir")
        render_output_dir = Path(raw_out).expanduser().resolve()

    if isinstance(payload, list):
        batch_defaults: dict[str, Any] = {}
        raw_records = payload
    elif isinstance(payload, dict):
        raw_defaults = payload.get("defaults")
        if raw_defaults is not None and not isinstance(raw_defaults, dict):
            raise ValueError("record-batch 'defaults' must be a JSON object")
        batch_defaults = dict(raw_defaults or {})
        raw_records = payload.get("records")
    else:
        raise ValueError("record-batch input must be a JSON list or {'defaults': {...}, 'records': [...]}")

    if not isinstance(raw_records, list) or not raw_records:
        raise ValueError("record-batch requires a non-empty 'records' list")

    # 1. Execute write-boundary verification ONCE for the entire batch.
    if profile is not None:
        verify_profile_write_boundaries(
            profile,
            state_dir_override=resolved_state,
            output_dir_override=render_output_dir,
            check_state_dir=True,
            check_output_dir=render,
            skip_live_service_checks=False,
            allow_unverified_bootstrap=allow_unverified_offline_bootstrap,
            verified_snapshot=verified_snapshot,
            verified_worktree_scopes=verified_worktree_scopes,
        )
    else:
        verify_offline_write_boundaries(
            resolved_state,
            render_output_dir,
            check_state_dir=True,
            check_output_dir=render,
            allow_unverified_bootstrap=allow_unverified_offline_bootstrap,
            local_host_id=None,
        )

    eff_default_host = default_host_id or (profile["host_id"] if profile else None)
    merged_base = {k: v for k, v in (cli_defaults or {}).items() if v is not None and v is not False}
    merged_base.update(batch_defaults)

    # 2. Validate ALL records atomically in memory BEFORE writing any file to disk!
    file_cache: dict[str, Any] = {}
    validated_records: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_records):
        if not isinstance(item, dict):
            raise ValueError(f"record-batch item #{idx} must be a JSON object")
        spec = {**merged_base, **item}
        try:
            validated_records.append(
                _prepare_acceptance_record(
                    spec,
                    state_dir=resolved_state,
                    profile=profile,
                    default_host_id=eff_default_host,
                    file_cache=file_cache,
                )
            )
        except Exception as exc:
            raise ValueError(f"record-batch validation failed at index {idx}: {exc}") from exc

    # 3. Write all validated immutable event files.
    written_summaries: list[dict[str, Any]] = []
    for rec in validated_records:
        written_path, signed = write_acceptance_record(resolved_state, rec)
        written_summaries.append({
            "record_path": str(written_path),
            "record_id": signed["record_id"],
            "host_id": signed["host_id"],
            "target_type": signed["target_type"],
            "verdict": signed["verdict"],
            "verifier_role": signed["verifier_role"],
            "acceptance_contract_version": signed["acceptance_contract_version"],
            "verified_item_scope_digest": signed.get("verified_item_scope_digest"),
        })

    out: dict[str, Any] = {
        "ok": True,
        "written_count": len(written_summaries),
        "records": written_summaries,
    }
    # 4. Render ONCE for the entire batch when requested.
    if render and render_output_dir is not None:
        eff_releases = Path(releases_path).expanduser().resolve() if releases_path else (REPO_ROOT / "RELEASES.json")
        releases_doc = load_releases(eff_releases)
        bundle = load_state_bundle(
            resolved_state,
            materialize_icloud=True,
            watermark_path=render_output_dir / ".observed-watermarks.json",
            persist_watermarks=True,
            local_status_path=render_output_dir / ".local-inspect-status.json",
            local_host_id=(profile["host_id"] if profile else None),
        )
        model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=stale_hours)
        out["outputs"] = write_dashboard_outputs(model, render_output_dir)
        out["summary"] = model["summary"]
    return out


def _read_batch_input(raw_input: str) -> dict[str, Any] | list[dict[str, Any]]:
    if raw_input == "-":
        raw_bytes = sys.stdin.buffer.read(MAX_STATE_JSON_BYTES + 1)
        if len(raw_bytes) > MAX_STATE_JSON_BYTES:
            raise ValueError(f"record-batch stdin exceeds {MAX_STATE_JSON_BYTES} bytes")
        doc = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(doc, (dict, list)):
            raise ValueError("record-batch stdin must be a JSON list or object")
        return doc
    path = Path(raw_input).expanduser().resolve()
    if path.is_symlink():
        raise ValueError(f"Refusing symlink batch input file: {path}")
    info = path.lstat()
    if info.st_size > MAX_STATE_JSON_BYTES:
        raise ValueError(f"Batch input file exceeds {MAX_STATE_JSON_BYTES} bytes: {path}")
    doc = json.loads(path.read_bytes().decode("utf-8"))
    if not isinstance(doc, (dict, list)):
        raise ValueError(f"Expected JSON list or object in {path}")
    return doc


def _cmd_record_batch(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile)) if args.profile else None
    payload = _read_batch_input(args.input)
    cli_defaults = {
        "host_id": args.host_id,
        "target_file": args.target_file,
        "snapshot_file": args.snapshot_file,
        "from_snapshot": args.from_snapshot,
    }
    return record_acceptance_batch(
        payload,
        profile=profile,
        state_dir=Path(args.state_dir) if args.state_dir else None,
        default_host_id=args.host_id,
        cli_defaults=cli_defaults,
        render=bool(args.render),
        output_dir=Path(args.output_dir) if args.output_dir else None,
        releases_path=_resolve_releases_path(args),
        stale_hours=args.stale_hours,
        allow_unverified_offline_bootstrap=bool(args.allow_unverified_offline_bootstrap),
    )


def _cmd_check_release(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile))
    releases_doc = load_releases(_resolve_releases_path(args))
    if args.live:
        snap = inspect_host(profile, probe_coverage=False, write_snapshot=False)
        return check_host_release(
            releases_doc,
            snap,
            is_live_check=True,
            snapshot_stale_hours=args.stale_hours,
        )
    snap_path = Path(profile["state_dir"]).expanduser().resolve() / "hosts" / profile["host_id"] / "snapshot.json"
    snap = read_json_strict(snap_path)
    if not verify_self_sha256(snap):
        raise ValueError(f"Cached snapshot failed self_sha256 verification: {snap_path}")
    recent_failed = False
    recent_codes: list[str] = []
    out_dir_raw = profile.get("output_dir")
    if out_dir_raw:
        local_st = Path(out_dir_raw).expanduser().resolve() / ".local-inspect-status.json"
        if os.path.lexists(local_st):
            try:
                st_doc = read_json_strict(local_st)
                if not verify_self_sha256(st_doc):
                    raise ValueError("failed self_sha256 verification")
                if st_doc.get("host_id") != profile["host_id"]:
                    raise ValueError("host_id mismatch in local inspect status")
                attempt_dt = parse_utc(st_doc["last_attempt_at_utc"])
                if st_doc.get("last_attempt_ok") is False and attempt_dt > parse_utc(snap["captured_at_utc"]):
                    recent_failed = True
                    recent_codes = list(st_doc.get("last_error_codes") or [])
            except Exception:
                recent_failed = True
                recent_codes = ["corrupt_local_inspect_status"]
    return check_host_release(
        releases_doc,
        snap,
        is_live_check=False,
        snapshot_stale_hours=args.stale_hours,
        recent_local_inspect_failed=recent_failed,
        recent_local_inspect_error_codes=recent_codes,
    )


def _cmd_validate_releases(args: argparse.Namespace) -> dict[str, Any]:
    repo_root = Path(args.repo_root).expanduser().resolve() if args.repo_root else REPO_ROOT
    errors = validate_releases_against_repo(repo_root)
    if errors:
        raise RuntimeError("RELEASES.json validation failed: " + "; ".join(errors))
    doc = load_releases(repo_root / "RELEASES.json")
    return {
        "ok": True,
        "current_stable": doc["current_stable"],
        "validated_versions": sorted(doc["releases"].keys()),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Peters ChatGPT MCP Server read-only ops & visibility CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-profile", help="Write local host-profile.local.json (0600)")
    p_init.add_argument("--output", required=True)
    p_init.add_argument("--host-id", required=True)
    p_init.add_argument("--display-name", required=True)
    p_init.add_argument("--host-role", choices=("producer", "consumer"))
    p_init.add_argument("--chatgpt-plugin-name", default="")
    p_init.add_argument("--repo-dir", required=True)
    p_init.add_argument("--runtime-dir", required=True)
    p_init.add_argument("--python-bin", required=True)
    p_init.add_argument("--origin-plist")
    p_init.add_argument("--origin-label")
    p_init.add_argument("--tunnel-label")
    p_init.add_argument("--origin-host", default="127.0.0.1")
    p_init.add_argument("--origin-port", type=int, default=8766)
    p_init.add_argument("--state-dir", required=True)
    p_init.add_argument("--output-dir", required=True)
    p_init.add_argument("--rollback-dir")
    p_init.add_argument("--overwrite", action="store_true")
    p_init.add_argument("--skip-live-check", action="store_true")
    p_init.add_argument("--allow-unverified-offline-bootstrap", action="store_true")

    p_probe = sub.add_parser("probe-sync", help="Test dual-host iCloud Drive sync with peer receipts")
    p_probe.add_argument("--profile")
    p_probe.add_argument("--state-dir")
    p_probe.add_argument("--host-id")
    p_probe.add_argument("--note")
    p_probe.add_argument("--read-only", action="store_true")
    p_probe.add_argument("--no-materialize", action="store_true")
    p_probe.add_argument("--allow-unverified-offline-bootstrap", action="store_true")

    p_insp = sub.add_parser("inspect", help="Inspect live host runtime & effective permissions")
    p_insp.add_argument("--profile", required=True)
    p_insp.add_argument("--probe-coverage", action="store_true")
    p_insp.add_argument("--no-write", action="store_true")

    p_ren = sub.add_parser("render", help="Render offline dashboard.html & acceptance-targets.json")
    p_ren.add_argument("--profile")
    p_ren.add_argument("--state-dir")
    p_ren.add_argument("--output-dir")
    p_ren.add_argument("--host-id")
    p_ren.add_argument("--releases")
    p_ren.add_argument("--stale-hours", type=float, default=24.0)
    p_ren.add_argument("--no-materialize", action="store_true")
    p_ren.add_argument("--no-watermarks", action="store_true")
    p_ren.add_argument("--allow-unverified-offline-bootstrap", action="store_true")

    p_ref = sub.add_parser("refresh", help="Run inspect + render in one command")
    p_ref.add_argument("--profile", required=True)
    p_ref.add_argument("--output-dir")
    p_ref.add_argument("--releases")
    p_ref.add_argument("--probe-coverage", action="store_true")
    p_ref.add_argument("--stale-hours", type=float, default=24.0)
    p_ref.add_argument("--no-materialize", action="store_true")

    p_rec = sub.add_parser("record", help="Append immutable acceptance event record")
    p_rec.add_argument("--profile")
    p_rec.add_argument("--state-dir")
    p_rec.add_argument("--host-id")
    p_rec.add_argument(
        "--target-type",
        required=True,
        choices=("repo_agent", "capability", "negative_security", "release_canary"),
    )
    p_rec.add_argument("--project-id")
    p_rec.add_argument("--source-id")
    p_rec.add_argument("--capability-id")
    p_rec.add_argument("--check-id")
    p_rec.add_argument(
        "--verdict",
        required=True,
        choices=("passed_real", "passed_controlled", "verified_no_sample", "coverage_unconfirmed", "failed"),
    )
    p_rec.add_argument("--failure-reason")
    p_rec.add_argument(
        "--evidence-tier",
        required=True,
        choices=(
            "real_chatgpt_business",
            "real_chatgpt_controlled",
            "native_audit",
            "l4_isolated",
            "host_automated_contract_probe",
        ),
    )
    p_rec.add_argument("--verifier-role", required=True, choices=("independent", "developer_self_check"))
    p_rec.add_argument("--verified-by", required=True)
    p_rec.add_argument("--verified-at")
    p_rec.add_argument("--verification-started-at")
    p_rec.add_argument("--target-file", help="Frozen acceptance-targets copy captured before verification started")
    p_rec.add_argument("--snapshot-file", help="Frozen snapshot copy captured before verification started")
    p_rec.add_argument("--from-snapshot", action="store_true")
    p_rec.add_argument("--expect-snapshot-seq", type=int)
    p_rec.add_argument("--expect-snapshot-sha256")
    p_rec.add_argument("--expect-scope-digest")
    p_rec.add_argument("--expect-runtime-fingerprint")
    p_rec.add_argument("--expect-policy-digest")
    p_rec.add_argument("--expect-contract-version")
    p_rec.add_argument("--contract-version")
    p_rec.add_argument("--runtime-fingerprint")
    p_rec.add_argument("--policy-digest")
    p_rec.add_argument("--scope-digest")
    p_rec.add_argument("--domain-code-digest")
    p_rec.add_argument("--requirements-sha256")
    p_rec.add_argument("--tool-schema-digest")
    p_rec.add_argument("--server-wiring-digest")
    p_rec.add_argument("--core-auth-digest")
    p_rec.add_argument("--export-protocol-digest")
    p_rec.add_argument("--history-core-digest")
    p_rec.add_argument("--canary-tier", choices=("tier0_patch", "tier1_core", "tier2_major"))
    p_rec.add_argument("--canary-domain", action="append")
    p_rec.add_argument("--tested-project", action="append")
    p_rec.add_argument("--sample-summary")
    p_rec.add_argument("--report-path")
    p_rec.add_argument("--evidence-ref")
    p_rec.add_argument("--notes")
    p_rec.add_argument("--render", action="store_true")
    p_rec.add_argument("--output-dir")
    p_rec.add_argument("--releases")
    p_rec.add_argument("--stale-hours", type=float, default=24.0)
    p_rec.add_argument("--allow-unverified-offline-bootstrap", action="store_true")

    p_batch = sub.add_parser("record-batch", help="Atomically validate & append a JSON batch of acceptance records")
    p_batch.add_argument("--profile")
    p_batch.add_argument("--state-dir")
    p_batch.add_argument("--host-id")
    p_batch.add_argument("--input", required=True, help="Path to JSON batch file (or '-' for stdin)")
    p_batch.add_argument("--target-file")
    p_batch.add_argument("--snapshot-file")
    p_batch.add_argument("--from-snapshot", action="store_true")
    p_batch.add_argument("--render", action="store_true")
    p_batch.add_argument("--output-dir")
    p_batch.add_argument("--releases")
    p_batch.add_argument("--stale-hours", type=float, default=24.0)
    p_batch.add_argument("--allow-unverified-offline-bootstrap", action="store_true")

    p_chk = sub.add_parser("check-release", help="Compare host runtime against RELEASES.json")
    p_chk.add_argument("--profile", required=True)
    p_chk.add_argument("--releases")
    p_chk.add_argument("--live", action="store_true")
    p_chk.add_argument("--stale-hours", type=float, default=24.0)

    p_val = sub.add_parser("validate-releases", help="Verify RELEASES.json matches frozen BUILD_SPEC.json")
    p_val.add_argument("--repo-root")

    args = parser.parse_args(argv)
    try:
        dispatch = {
            "init-profile": _cmd_init_profile,
            "probe-sync": _cmd_probe_sync,
            "inspect": _cmd_inspect,
            "render": _cmd_render,
            "refresh": _cmd_refresh,
            "record": _cmd_record,
            "record-batch": _cmd_record_batch,
            "check-release": _cmd_check_release,
            "validate-releases": _cmd_validate_releases,
        }
        result = dispatch[args.cmd](args)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
