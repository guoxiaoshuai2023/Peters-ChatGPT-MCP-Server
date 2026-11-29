#!/usr/bin/env python3
"""Unified read-only CLI for Peters ChatGPT MCP Server multi-host visibility & ops.

Commands:
  init-profile       Create local host-profile.local.json (0600, never commit to Git).
  probe-sync         Write & read tiny iCloud Drive sync probes across hosts.
  inspect            Inspect live host runtime/permissions/capabilities -> hosts/<host>/snapshot.json.
  record             Append an immutable acceptance event -> acceptance/<host>/<ts>_<id>.json.
  render             Compute 8-state matrix & render local offline dashboard.html + acceptance-targets.json.
  refresh            Run `inspect` + `render` in one fast (~1-2s) command.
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

# Support running either as `python -B ops/mcp_ops.py` or `python -B -m ops.mcp_ops`
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ops import ACCEPTANCE_CONTRACT_VERSION
from ops.acceptance import (
    compute_dashboard_model,
    load_state_bundle,
    write_acceptance_record,
)
from ops.common import atomic_write_json, read_json_strict, utc_iso, validate_host_id
from ops.inspect_host import inspect_host, load_host_profile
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
    profile = {
        "schema_version": 1,
        "host_id": host_id,
        "display_name": args.display_name,
        "chatgpt_plugin_name": args.chatgpt_plugin_name or "",
        "repo_dir": str(Path(args.repo_dir).expanduser().resolve()),
        "runtime_dir": str(Path(args.runtime_dir).expanduser().resolve()),
        "python_bin": os.path.abspath(os.path.expanduser(str(args.python_bin))),
        "origin_plist": str(Path(args.origin_plist).expanduser().resolve()) if args.origin_plist else None,
        "origin_label": args.origin_label,
        "tunnel_label": args.tunnel_label,
        "origin_host": args.origin_host,
        "origin_port": args.origin_port,
        "expected_http_status": 401,
        "state_dir": str(Path(args.state_dir).expanduser().resolve()),
        "output_dir": str(Path(args.output_dir).expanduser().resolve()),
        "rollback_dir": str(Path(args.rollback_dir).expanduser().resolve()) if args.rollback_dir else None,
    }
    atomic_write_json(out_path, profile, mode=0o600)
    return {"ok": True, "profile_path": str(out_path), "host_id": host_id}


def _cmd_probe_sync(args: argparse.Namespace) -> dict[str, Any]:
    if args.profile:
        profile = load_host_profile(Path(args.profile))
        state_dir = Path(profile["state_dir"]).expanduser().resolve()
        host_id = profile["host_id"]
    else:
        state_dir = Path(args.state_dir).expanduser().resolve()
        host_id = validate_host_id(args.host_id)
    probe_dir = state_dir / "sync-probes"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_path = probe_dir / f"{host_id}.json"
    written = {
        "schema_version": 1,
        "host_id": host_id,
        "probe_purpose": "icloud_drive_connectivity_check",
        "written_at_utc": utc_iso(),
        "note": args.note or "Dual-host iCloud Drive sync probe",
    }
    if not args.read_only:
        atomic_write_json(probe_path, written, mode=0o600)
    bundle = load_state_bundle(state_dir, materialize_icloud=not args.no_materialize)
    return {
        "ok": True,
        "state_dir": str(state_dir),
        "local_host_id": host_id,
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
        "runtime_fingerprint": snap["runtime"]["content_fingerprint"],
        "policy_mode": snap["policy"]["mode"],
        "policy_digest": snap["policy"]["full_policy_digest"],
        "project_count": len(snap["projects"]),
        "enabled_sources": [k for k, v in snap["sources"].items() if v.get("enabled")],
        "health": snap["health"],
        "written": not args.no_write,
    }


def _cmd_render(args: argparse.Namespace) -> dict[str, Any]:
    if args.profile:
        profile = load_host_profile(Path(args.profile))
        state_dir = Path(profile["state_dir"]).expanduser().resolve()
        output_dir = Path(args.output_dir or profile.get("output_dir") or ".").expanduser().resolve()
    else:
        state_dir = Path(args.state_dir).expanduser().resolve()
        output_dir = Path(args.output_dir).expanduser().resolve()
    releases_doc = load_releases(_resolve_releases_path(args))
    bundle = load_state_bundle(state_dir, materialize_icloud=not args.no_materialize)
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
    snap = inspect_host(profile, probe_coverage=args.probe_coverage, write_snapshot=True)
    releases_doc = load_releases(_resolve_releases_path(args))
    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    output_dir = Path(args.output_dir or profile["output_dir"]).expanduser().resolve()
    bundle = load_state_bundle(state_dir, materialize_icloud=not args.no_materialize)
    model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=args.stale_hours)
    outputs = write_dashboard_outputs(model, output_dir)
    return {
        "ok": snap["health"]["ok"],
        "host_id": snap["host_id"],
        "snapshot_seq": snap["snapshot_seq"],
        "runtime_fingerprint": snap["runtime"]["content_fingerprint"],
        "policy_mode": snap["policy"]["mode"],
        "health": snap["health"],
        "summary": model["summary"],
        "outputs": outputs,
    }


def _cmd_record(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile)) if args.profile else None
    state_dir = Path(args.state_dir or (profile["state_dir"] if profile else "")).expanduser().resolve()
    host_id = validate_host_id(args.host_id or (profile["host_id"] if profile else ""))

    rt_fp = args.runtime_fingerprint
    pol_fp = args.policy_digest
    scope_fp = args.scope_digest

    if args.from_snapshot:
        snap_path = state_dir / "hosts" / host_id / "snapshot.json"
        snap = read_json_strict(snap_path)
        rt_fp = rt_fp or (snap.get("runtime") or {}).get("content_fingerprint")
        pol_fp = pol_fp or (snap.get("policy") or {}).get("full_policy_digest")
        if not scope_fp:
            if args.target_type == "repo_agent":
                cell = ((snap.get("project_sources") or {}).get(args.project_id or "") or {}).get(args.source_id or "")
                if not cell:
                    raise ValueError(f"Target ({args.project_id}, {args.source_id}) not found in host snapshot")
                scope_fp = cell.get("item_scope_digest")
            elif args.target_type == "capability":
                cap = (snap.get("capabilities") or {}).get(args.capability_id or "")
                if not cap:
                    raise ValueError(f"Capability {args.capability_id!r} not found in host snapshot")
                scope_fp = cap.get("capability_scope_digest")
            else:
                scope_fp = pol_fp

    rec = {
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
        "verified_at_utc": args.verified_at or utc_iso(),
        "acceptance_contract_version": ACCEPTANCE_CONTRACT_VERSION,
        "verified_runtime_fingerprint": rt_fp,
        "verified_policy_digest": pol_fp,
        "verified_item_scope_digest": scope_fp,
        "tested_projects": args.tested_project or ([args.project_id] if args.project_id else []),
        "sample_summary": args.sample_summary or "",
        "report_path": args.report_path or "",
        "evidence_ref": args.evidence_ref or "",
        "notes": args.notes or "",
    }
    written_path, signed = write_acceptance_record(state_dir, rec)
    out: dict[str, Any] = {
        "ok": True,
        "record_path": str(written_path),
        "record_id": signed["record_id"],
        "verdict": signed["verdict"],
        "verifier_role": signed["verifier_role"],
    }
    if args.render and profile:
        releases_doc = load_releases(_resolve_releases_path(args))
        bundle = load_state_bundle(state_dir, materialize_icloud=True)
        model = compute_dashboard_model(bundle, releases_doc, snapshot_stale_hours=args.stale_hours)
        out["outputs"] = write_dashboard_outputs(model, Path(profile["output_dir"]).expanduser().resolve())
    return out


def _cmd_check_release(args: argparse.Namespace) -> dict[str, Any]:
    profile = load_host_profile(Path(args.profile))
    releases_doc = load_releases(_resolve_releases_path(args))
    if args.live:
        snap = inspect_host(profile, probe_coverage=False, write_snapshot=False)
    else:
        snap_path = Path(profile["state_dir"]).expanduser().resolve() / "hosts" / profile["host_id"] / "snapshot.json"
        snap = read_json_strict(snap_path)
    return check_host_release(releases_doc, snap)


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

    p_probe = sub.add_parser("probe-sync", help="Test dual-host iCloud Drive sync")
    p_probe.add_argument("--profile")
    p_probe.add_argument("--state-dir")
    p_probe.add_argument("--host-id")
    p_probe.add_argument("--note")
    p_probe.add_argument("--read-only", action="store_true")
    p_probe.add_argument("--no-materialize", action="store_true")

    p_insp = sub.add_parser("inspect", help="Inspect live host runtime & effective permissions")
    p_insp.add_argument("--profile", required=True)
    p_insp.add_argument("--probe-coverage", action="store_true")
    p_insp.add_argument("--no-write", action="store_true")

    p_ren = sub.add_parser("render", help="Render offline dashboard.html & acceptance-targets.json")
    p_ren.add_argument("--profile")
    p_ren.add_argument("--state-dir")
    p_ren.add_argument("--output-dir")
    p_ren.add_argument("--releases")
    p_ren.add_argument("--stale-hours", type=float, default=24.0)
    p_ren.add_argument("--no-materialize", action="store_true")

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
    p_rec.add_argument("--from-snapshot", action="store_true")
    p_rec.add_argument("--runtime-fingerprint")
    p_rec.add_argument("--policy-digest")
    p_rec.add_argument("--scope-digest")
    p_rec.add_argument("--tested-project", action="append")
    p_rec.add_argument("--sample-summary")
    p_rec.add_argument("--report-path")
    p_rec.add_argument("--evidence-ref")
    p_rec.add_argument("--notes")
    p_rec.add_argument("--render", action="store_true")
    p_rec.add_argument("--releases")
    p_rec.add_argument("--stale-hours", type=float, default=24.0)

    p_chk = sub.add_parser("check-release", help="Compare host runtime against RELEASES.json")
    p_chk.add_argument("--profile", required=True)
    p_chk.add_argument("--releases")
    p_chk.add_argument("--live", action="store_true")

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
