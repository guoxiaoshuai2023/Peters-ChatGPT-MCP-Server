#!/usr/bin/env python3
"""Unified read-only CLI for Peters ChatGPT MCP Server multi-host visibility & ops.

Commands:
  init-profile       Create local host-profile.local.json (0600, never commit to Git).
  probe-sync         Write & read tiny iCloud Drive sync probes (with peer snapshot receipts).
  inspect            Inspect live host runtime/permissions/capabilities -> hosts/<host>/snapshot.json.
  record             Append an immutable acceptance event -> acceptance/<host>/<ts>_<id>.json.
  render             Compute 8-state matrix & render local offline dashboard.html + acceptance-targets.json.
  refresh            Run `inspect` + `render` in one fast (~1s) command with unified boundary guards.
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
    load_state_bundle,
    write_acceptance_record,
)
from ops.common import (
    DEFAULT_OUTPUT_FILENAMES,
    atomic_write_json,
    check_target_boundary,
    compute_ops_tool_provenance,
    parse_utc,
    paths_overlap,
    read_json_strict,
    utc_iso,
    validate_host_id,
    verify_self_sha256,
    with_self_sha256,
)
from ops.inspect_host import (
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
    runtime_dir = Path(args.runtime_dir).expanduser().resolve()
    if paths_overlap(state_dir, output_dir):
        raise ValueError("Refusing init-profile: output_dir must not overlap shared state_dir")
    if paths_overlap(out_path, state_dir):
        raise ValueError("Refusing init-profile: profile destination must not be inside shared state_dir")
    if paths_overlap(out_path, runtime_dir) or paths_overlap(state_dir, runtime_dir) or paths_overlap(output_dir, runtime_dir):
        raise ValueError("Refusing init-profile: profile/state_dir/output_dir must not overlap runtime_dir")
    profile = {
        "schema_version": 1,
        "host_id": host_id,
        "display_name": args.display_name,
        "chatgpt_plugin_name": args.chatgpt_plugin_name or "",
        "repo_dir": str(Path(args.repo_dir).expanduser().resolve()),
        "runtime_dir": str(runtime_dir),
        "python_bin": os.path.abspath(os.path.expanduser(str(args.python_bin))),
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
            runtime_dir=runtime_dir,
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
    return {"ok": True, "profile_path": str(out_path), "host_id": host_id}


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
        probe_dir = state_dir / "sync-probes"
        probe_path = probe_dir / f"{host_id}.json"
        written = with_self_sha256({
            "schema_version": 1,
            "host_id": host_id,
            "probe_purpose": "icloud_drive_connectivity_check",
            "written_at_utc": utc_iso(),
            "ops_tool": ops_tool,
            "observed_peer_snapshots": observed_peers,
            "note": args.note or "Dual-host iCloud Drive sync probe",
        })
        atomic_write_json(probe_path, written, mode=0o600)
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
        "health": snap["health"],
        "written": not args.no_write,
    }


def _cmd_render(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile)) if args.profile else None
    raw_state = args.state_dir or (profile["state_dir"] if profile else None)
    raw_out = args.output_dir or (profile.get("output_dir") if profile else None)
    if not raw_state:
        raise ValueError("render requires state_dir in profile or --state-dir")
    if not raw_out:
        raise ValueError("render requires output_dir in profile or --output-dir")
    state_dir = Path(raw_state).expanduser().resolve()
    output_dir = Path(raw_out).expanduser().resolve()
    local_host_id = validate_host_id(args.host_id) if args.host_id else (profile["host_id"] if profile else None)

    if profile is not None:
        # Enforce LIVE runtime + worktree + exclude boundary check against ACTUAL destinations!
        verify_profile_write_boundaries(
            profile,
            state_dir_override=state_dir,
            output_dir_override=output_dir,
            check_state_dir=False,
            check_output_dir=True,
            skip_live_service_checks=False,
            allow_unverified_bootstrap=bool(args.allow_unverified_offline_bootstrap),
        )
    else:
        verify_offline_write_boundaries(
            state_dir,
            output_dir,
            check_state_dir=False,
            check_output_dir=True,
            allow_unverified_bootstrap=bool(args.allow_unverified_offline_bootstrap),
            local_host_id=local_host_id,
        )

    releases_doc = load_releases(_resolve_releases_path(args))
    watermark_path = output_dir / ".observed-watermarks.json"
    local_status_path = output_dir / ".local-inspect-status.json"
    bundle = load_state_bundle(
        state_dir,
        materialize_icloud=not args.no_materialize,
        watermark_path=watermark_path,
        persist_watermarks=not args.no_watermarks,
        local_status_path=local_status_path,
        local_host_id=local_host_id,
    )
    model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=args.stale_hours)
    outputs = write_dashboard_outputs(model, output_dir)
    return {
        "ok": True,
        "rendered_at_utc": model["rendered_at_utc"],
        "summary": model["summary"],
        "outputs": outputs,
        "global_warnings": model["global_warnings"],
    }


def _cmd_refresh(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile))
    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    output_dir = Path(args.output_dir or profile["output_dir"]).expanduser().resolve()
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()

    # Run inspect checking BOTH state_dir and ACTUAL output_dir (including --output-dir override!).
    # If inspect fails and refuses to publish to shared state_dir, still redraw an ALREADY-VERIFIED
    # local dashboard/targets view into its degraded state so Owner never sees a stale green page!
    try:
        snap = inspect_host(
            profile,
            probe_coverage=args.probe_coverage,
            write_snapshot=True,
            state_dir_override=state_dir,
            output_dir_override=output_dir,
        )
    except RuntimeError as exc:
        if is_local_output_verified_for_degraded_redraw(output_dir, state_dir, runtime_dir, profile["host_id"]):
            try:
                releases_doc = load_releases(_resolve_releases_path(args))
                bundle = load_state_bundle(
                    state_dir,
                    materialize_icloud=not args.no_materialize,
                    watermark_path=output_dir / ".observed-watermarks.json",
                    persist_watermarks=True,
                    local_status_path=output_dir / ".local-inspect-status.json",
                    local_host_id=profile["host_id"],
                )
                model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=args.stale_hours)
                write_dashboard_outputs(model, output_dir)
            except Exception:
                pass
        raise exc
    bchk = snap["boundary_check"]
    if not bchk["scope_verified"] or bchk["output_dir_protected_from_mcp"] is False:
        raise RuntimeError(
            f"Refusing to render local outputs into unverified/exposed output_dir {output_dir}: {bchk['output_dir_issues']}"
        )

    releases_doc = load_releases(_resolve_releases_path(args))
    watermark_path = output_dir / ".observed-watermarks.json"
    local_status_path = output_dir / ".local-inspect-status.json"
    bundle = load_state_bundle(
        state_dir,
        materialize_icloud=not args.no_materialize,
        watermark_path=watermark_path,
        persist_watermarks=True,
        local_status_path=local_status_path,
        local_host_id=profile["host_id"],
    )
    model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=args.stale_hours)
    outputs = write_dashboard_outputs(model, output_dir)
    return {
        "ok": snap["health"]["ok"],
        "host_id": snap["host_id"],
        "snapshot_seq": snap["snapshot_seq"],
        "captured_at_utc": snap["captured_at_utc"],
        "self_sha256": snap["self_sha256"],
        "ops_tool": snap.get("ops_tool"),
        "runtime_fingerprint": snap["runtime"]["content_fingerprint"],
        "runtime_binding_verified": snap["runtime"]["runtime_binding_verified"],
        "policy_mode": snap["policy"]["mode"],
        "boundary_check": bchk,
        "health": snap["health"],
        "summary": model["summary"],
        "outputs": outputs,
    }


def _lookup_target_in_file(target_file: Path, args: argparse.Namespace, host_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    doc = read_json_strict(target_file)
    targets = doc.get("acceptance_targets")
    if not isinstance(targets, list):
        raise ValueError(f"Invalid acceptance-targets file: {target_file}")
    matches = []
    for t in targets:
        if t.get("host_id") != host_id or t.get("target_type") != args.target_type:
            continue
        if args.target_type == "repo_agent":
            if t.get("project_id") == args.project_id and t.get("source_id") == args.source_id:
                matches.append(t)
        elif args.target_type == "capability":
            if t.get("capability_id") == args.capability_id:
                matches.append(t)
        else:
            if t.get("check_id") == args.check_id:
                matches.append(t)
    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly 1 matching target in {target_file} for host={host_id} type={args.target_type}, found {len(matches)}"
        )
    return doc, matches[0]


def _extract_digests_from_snapshot(snap: dict[str, Any], args: argparse.Namespace) -> tuple[str | None, str | None, str | None]:
    rt_fp = (snap.get("runtime") or {}).get("content_fingerprint")
    sec_fp = effective_security_digest(snap)
    if args.target_type == "repo_agent":
        cell = ((snap.get("project_sources") or {}).get(args.project_id or "") or {}).get(args.source_id or "")
        if not cell:
            raise ValueError(f"Target ({args.project_id}, {args.source_id}) not found in snapshot")
        scope_fp = cell.get("item_scope_digest")
    elif args.target_type == "capability":
        cap = (snap.get("capabilities") or {}).get(args.capability_id or "")
        if not cap:
            raise ValueError(f"Capability {args.capability_id!r} not found in snapshot")
        scope_fp = cap.get("capability_scope_digest")
    else:
        scope_fp = sec_fp
    return rt_fp, sec_fp, scope_fp


def _assert_binding_match(source_name: str, field: str, actual: Any, expected: Any) -> None:
    if expected is not None and actual != expected:
        raise ValueError(
            f"Refusing record: {source_name} {field}={actual!r} does not match expected {expected!r}"
        )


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
        # Target `--host-id` names the acceptance subject (possibly a remote peer), NEVER the writing machine!
        # Require independent writer-host evidence (pass `--profile`, target a verified local `--output-dir`,
        # or pass `--allow-unverified-offline-bootstrap` only inside an isolated synthetic workspace).
        verify_offline_write_boundaries(
            state_dir,
            render_output_dir,
            check_state_dir=True,
            check_output_dir=bool(args.render),
            allow_unverified_bootstrap=bool(args.allow_unverified_offline_bootstrap),
            local_host_id=None,
        )

    binding_modes = sum(bool(x) for x in (args.target_file, args.snapshot_file, args.from_snapshot))
    if binding_modes > 1:
        raise ValueError("Refusing record: pass at most one of --target-file, --snapshot-file, or --from-snapshot")

    verified_at_str = args.verified_at or utc_iso()
    verified_dt = parse_utc(verified_at_str)
    started_at_str = args.verification_started_at
    started_dt = parse_utc(started_at_str) if started_at_str else None
    if started_dt is not None and started_dt > verified_dt:
        raise ValueError("Refusing record: --verification-started-at cannot be later than --verified-at")

    has_sha_pin = bool(args.expect_snapshot_sha256)
    has_triple_pin = bool(
        args.expect_snapshot_seq is not None
        and args.expect_runtime_fingerprint
        and args.expect_scope_digest
    )
    has_crypto_start_pin = has_sha_pin or has_triple_pin

    rt_fp: str | None = None
    pol_fp: str | None = None
    scope_fp: str | None = None
    bound_seq: int | None = None
    bound_sha: str | None = None
    bound_captured_at: str | None = None
    contract_ver: str | None = None

    if binding_modes == 1:
        if args.target_file:
            source_name = "--target-file"
            raw_target_name = Path(args.target_file).expanduser().name
            target_path = Path(args.target_file).expanduser().resolve()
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
            doc, t_entry = _lookup_target_in_file(target_path, args, host_id)
            rt_fp = t_entry.get("expected_runtime_fingerprint")
            pol_fp = t_entry.get("expected_policy_digest")
            scope_fp = t_entry.get("expected_item_scope_digest")
            bound_seq = t_entry.get("snapshot_seq")
            bound_sha = t_entry.get("snapshot_self_sha256")
            bound_captured_at = t_entry.get("snapshot_captured_at_utc")
            contract_ver = t_entry.get("acceptance_contract_version") or doc.get("acceptance_contract_version")
        elif args.snapshot_file:
            source_name = "--snapshot-file"
            raw_snap_name = Path(args.snapshot_file).expanduser().name
            snap_file_path = Path(args.snapshot_file).expanduser().resolve()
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
            snap = read_json_strict(snap_file_path)
            if not verify_self_sha256(snap):
                raise ValueError("Pinned --snapshot-file failed self_sha256 verification")
            if snap.get("host_id") != host_id:
                raise ValueError(f"--snapshot-file host_id mismatch: expected {host_id}, got {snap.get('host_id')!r}")
            if (snap.get("runtime") or {}).get("runtime_binding_verified") is False:
                raise ValueError("Refusing --snapshot-file with runtime_binding_verified=False")
            rt_fp, pol_fp, scope_fp = _extract_digests_from_snapshot(snap, args)
            bound_seq = snap.get("snapshot_seq")
            bound_sha = snap.get("self_sha256")
            bound_captured_at = snap.get("captured_at_utc")
            contract_ver = snap.get("acceptance_contract_version")
        else:
            source_name = "--from-snapshot"
            # Require cryptographic pinning captured BEFORE verification started so mutable
            # snapshot.json can never silently misbind A's evidence onto a newer state B!
            if not has_crypto_start_pin:
                raise ValueError(
                    "Refusing unpinned --from-snapshot: pass --target-file <frozen-targets.json>, "
                    "--snapshot-file <frozen-snapshot.json>, or pin --expect-snapshot-sha256 "
                    "(or all three of --expect-snapshot-seq, --expect-runtime-fingerprint, and --expect-scope-digest) "
                    "captured before verification started."
                )
            snap_path = state_dir / "hosts" / host_id / "snapshot.json"
            snap = read_json_strict(snap_path)
            if not verify_self_sha256(snap):
                raise ValueError("Current snapshot.json failed self_sha256 verification")
            if snap.get("host_id") != host_id:
                raise ValueError(f"Current snapshot.json host_id mismatch: expected {host_id}, got {snap.get('host_id')!r}")
            if (snap.get("runtime") or {}).get("runtime_binding_verified") is not True:
                raise ValueError("Refusing --from-snapshot: live snapshot runtime_binding_verified is not True")
            if (snap.get("boundary_check") or {}).get("scope_verified") is not True:
                raise ValueError("Refusing --from-snapshot: live snapshot scope_verified is not True")
            rt_fp, pol_fp, scope_fp = _extract_digests_from_snapshot(snap, args)
            bound_seq = snap.get("snapshot_seq")
            bound_sha = snap.get("self_sha256")
            bound_captured_at = snap.get("captured_at_utc")
            contract_ver = snap.get("acceptance_contract_version")

        # Validate EVERY expectation AND explicit override against the bound source (ZERO mixed events!)
        _assert_binding_match(source_name, "snapshot_seq", bound_seq, args.expect_snapshot_seq)
        _assert_binding_match(source_name, "snapshot_sha256", bound_sha, args.expect_snapshot_sha256)
        _assert_binding_match(source_name, "scope_digest", scope_fp, args.expect_scope_digest)
        _assert_binding_match(source_name, "runtime_fingerprint", rt_fp, args.expect_runtime_fingerprint)
        _assert_binding_match(source_name, "policy_digest", pol_fp, args.expect_policy_digest)
        _assert_binding_match(source_name, "acceptance_contract_version", contract_ver, args.expect_contract_version)
        _assert_binding_match(source_name, "runtime_fingerprint", rt_fp, args.runtime_fingerprint)
        _assert_binding_match(source_name, "policy_digest", pol_fp, args.policy_digest)
        _assert_binding_match(source_name, "scope_digest", scope_fp, args.scope_digest)
        _assert_binding_match(source_name, "acceptance_contract_version", contract_ver, args.contract_version)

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
        # Explicit historical/manual digest binding (never mixes with mutable current snapshot)
        rt_fp = args.runtime_fingerprint
        pol_fp = args.policy_digest
        scope_fp = args.scope_digest if args.target_type != "negative_security" else (args.scope_digest or args.policy_digest)
        contract_ver = args.contract_version or args.expect_contract_version or ACCEPTANCE_CONTRACT_VERSION
        _assert_binding_match("explicit args", "runtime_fingerprint", rt_fp, args.expect_runtime_fingerprint)
        _assert_binding_match("explicit args", "policy_digest", pol_fp, args.expect_policy_digest)
        _assert_binding_match("explicit args", "scope_digest", scope_fp, args.expect_scope_digest)
        _assert_binding_match("explicit args", "acceptance_contract_version", contract_ver, args.expect_contract_version)
        bound_seq = args.expect_snapshot_seq
        bound_sha = args.expect_snapshot_sha256

    rec: dict[str, Any] = {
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
        "verified_at_utc": verified_at_str,
        "acceptance_contract_version": contract_ver,
        "verified_runtime_fingerprint": rt_fp,
        "verified_policy_digest": pol_fp,
        "verified_item_scope_digest": scope_fp,
        "bound_snapshot_seq": bound_seq,
        "bound_snapshot_sha256": bound_sha,
        "tested_projects": args.tested_project or ([args.project_id] if args.project_id else []),
        "sample_summary": args.sample_summary or "",
        "report_path": args.report_path or "",
        "evidence_ref": args.evidence_ref or "",
        "notes": args.notes or "",
    }
    if bound_captured_at is not None:
        rec["bound_snapshot_captured_at_utc"] = bound_captured_at
    if started_at_str is not None:
        rec["verification_started_at_utc"] = started_at_str

    written_path, signed = write_acceptance_record(state_dir, rec)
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
    p_rec.add_argument("--target-type", required=True, choices=("repo_agent", "capability", "negative_security"))
    p_rec.add_argument("--project-id")
    p_rec.add_argument("--source-id")
    p_rec.add_argument("--capability-id")
    p_rec.add_argument("--check-id")
    p_rec.add_argument("--verdict", required=True, choices=("passed_real", "passed_controlled", "verified_no_sample", "coverage_unconfirmed", "failed"))
    p_rec.add_argument("--failure-reason")
    p_rec.add_argument("--evidence-tier", required=True, choices=("real_chatgpt_business", "real_chatgpt_controlled", "native_audit", "l4_isolated"))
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
