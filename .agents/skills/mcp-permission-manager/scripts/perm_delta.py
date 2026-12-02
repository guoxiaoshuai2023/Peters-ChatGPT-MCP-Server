#!/usr/bin/env python3
"""Helper CLI for the `mcp-permission-manager` skill.

Responsibilities:
- `status`: Live, full-detail read-only inspection via R6 `ops.inspect_host`
  (never silently falls back to stale cache; fails closed on health/binding/
  scope/host mismatch and detects same-count permission drift vs cache).
- `capture-baseline`: Writes verified live snapshot + (on v1) structural policy
  scope metadata (`v1-policy-scope.json`, zero conversation bodies) into a
  boundary-verified private run directory.
- `plan-delta`: Computes exact before/after diffs across projects, sources,
  v1 actor/explicit-thread attributions, excludes, and capabilities; produces
  direction-accurate minimal checks (positive & negative), a concise ChatGPT
  Web prompt, and placeholder-only `ops/mcp_ops.py record` templates (never
  pre-filling positive verdicts or `independent`/`owner` sign-offs).
- `native-check`: Read-only `preview_coverage` diagnostic hint (explicitly
  labeled non-independent; never authorizes `verified_no_sample` on its own).
- `v1-prepare-approval` / `v1-apply-approval`: Lightweight cryptographic
  approval binding for `v1` multi-file edits (binds host_id, plist SHA-256,
  every original file SHA-256, every candidate SHA-256, `--check` verification,
  and `restart_required`; halts before writing on any concurrent drift and
  journals partial failures for guided recovery).

Boundary & privacy guarantees:
- Reuses R6's `verify_profile_write_boundaries` + `check_target_boundary`
  BEFORE creating any directory or file.
- Refuses destinations overlapping shared `state_dir`, `runtime_dir`, public
  `repo_dir`, any unexcluded authorized project/worktree, or symlinks.
- Refuses overwriting existing files unless `--overwrite` is explicitly passed.
- Compatible with macOS system Python 3.9+ (invokes `profile["python_bin"]`
  when bridging into R6 `ops.*` or `v0.5.8` runtime).
- Contains zero host-specific paths, project names, or secrets.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
from typing import Any


CANONICAL_SOURCES = ("codex", "antigravity", "codeg", "deepseek")
SUPPORTED_NONLEGACY_ADAPTERS = ("antigravity", "codeg", "deepseek_harness")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return sha256_bytes(raw)


PROFILE_ENV_VAR = "PETERS_MCP_HOST_PROFILE"
PROFILE_POINTER_REL = Path(".agents") / "host-profile-path.local.json"


def discover_profile(explicit: str | None) -> Path:
    """Resolve host-profile.local.json deterministically without guessing on ambiguity.

    Precedence:
      1. Explicit `--profile <path>`
      2. Explicit environment variable `PETERS_MCP_HOST_PROFILE`
      3. Local workspace binding file `.agents/host-profile-path.local.json`
         (`{"profile_path": "/abs/path/to/host-profile.local.json"}`) in cwd or up to 4 parents
      4. Unique auto-discovered candidate across cwd/4 parents (`private/host-profile.local.json`,
         `host-profile.local.json`) and 1-level `~/Library/Application Support/*/` roots.
         If multiple distinct candidates exist, fails closed rather than guessing.
    """
    if explicit:
        p = Path(explicit).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Host profile not found: {p}")
        return p

    env_raw = (os.environ.get(PROFILE_ENV_VAR) or "").strip()
    if env_raw:
        p = Path(env_raw).expanduser().resolve()
        if not p.is_file():
            raise FileNotFoundError(
                f"Host profile configured via {PROFILE_ENV_VAR} not found: {p}"
            )
        return p

    cwd = Path.cwd().resolve()
    ancestors = [cwd, *list(cwd.parents)[:4]]

    # 3) Explicit workspace pointer file(s)
    pointer_targets: dict[Path, Path] = {}
    for base in ancestors:
        ptr = base / PROFILE_POINTER_REL
        if ptr.is_file():
            data = json.loads(ptr.read_text(encoding="utf-8"))
            raw_target = (data.get("profile_path") or "").strip() if isinstance(data, dict) else ""
            if not raw_target:
                raise ValueError(f"Invalid host profile binding file {ptr}: expected non-empty 'profile_path'")
            tp = Path(raw_target).expanduser()
            if not tp.is_absolute():
                tp = (ptr.parent / tp).resolve()
            else:
                tp = tp.resolve()
            if not tp.is_file():
                raise FileNotFoundError(f"Host profile bound by {ptr} not found: {tp}")
            pointer_targets[tp] = ptr
    if len(pointer_targets) == 1:
        return next(iter(pointer_targets.keys()))
    if len(pointer_targets) > 1:
        listed = ", ".join(f"{tp} (via {ptr})" for tp, ptr in sorted(pointer_targets.items()))
        raise RuntimeError(
            f"Ambiguous host profile binding files found ({listed}); pass --profile or set {PROFILE_ENV_VAR}"
        )

    # 4) Bounded safe auto-discovery (fail closed on multiple candidates)
    found_set: set[Path] = set()
    for base in ancestors:
        for cand in (base / "private" / "host-profile.local.json", base / "host-profile.local.json"):
            try:
                if cand.is_file():
                    found_set.add(cand.resolve())
            except OSError:
                continue

    app_support = Path.home() / "Library" / "Application Support"
    if app_support.is_dir():
        try:
            for entry in sorted(app_support.iterdir()):
                try:
                    if not entry.is_dir():
                        continue
                    for cand in (entry / "host-profile.local.json", entry / "private" / "host-profile.local.json"):
                        if cand.is_file():
                            found_set.add(cand.resolve())
                except OSError:
                    continue
        except OSError:
            pass

    found = sorted(found_set)
    if len(found) == 1:
        return found[0]
    if len(found) > 1:
        listed = ", ".join(str(p) for p in found)
        raise RuntimeError(
            f"Multiple host-profile.local.json candidates found ({listed}); refusing to guess. "
            f"Pass --profile <path>, set {PROFILE_ENV_VAR}, or bind {PROFILE_POINTER_REL}."
        )
    raise FileNotFoundError(
        "Could not auto-discover host-profile.local.json; pass --profile /path/to/host-profile.local.json, "
        f"set {PROFILE_ENV_VAR}, or create {PROFILE_POINTER_REL}."
    )


def _inspect_runtime_adapter_capabilities(
    runtime_dir: Path,
    python_bin: str,
) -> dict[str, dict[str, Any]]:
    """Query actual local runtime package adapter `supports_inheritance` flags (read-only)."""
    code = r"""
import importlib, json
out = {
    "codex": {"adapter": "codex", "supports_v1_inheritance": True, "source": "legacy_history_access_v1"},
}
for adapter_name, mod_name in (
    ("antigravity", "peters_mcp.agent_history_antigravity"),
    ("codeg", "peters_mcp.agent_history_codeg"),
    ("deepseek_harness", "peters_mcp.agent_history_deepseek"),
):
    try:
        mod = importlib.import_module(mod_name)
        cls = getattr(mod, "Adapter", None)
        if cls is None:
            out[adapter_name] = {"adapter": adapter_name, "supports_v1_inheritance": None, "error": "missing_Adapter"}
        else:
            out[adapter_name] = {
                "adapter": adapter_name,
                "supports_v1_inheritance": bool(getattr(cls, "supports_inheritance", True)),
                "module": mod_name,
            }
    except Exception as exc:
        out[adapter_name] = {"adapter": adapter_name, "supports_v1_inheritance": None, "error": str(exc)}
print(json.dumps(out, ensure_ascii=False))
"""
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(runtime_dir.expanduser().resolve())
    proc = subprocess.run(
        [python_bin, "-B", "-c", code],
        cwd=str(runtime_dir.expanduser().resolve()),
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to inspect local runtime adapter capabilities from {runtime_dir}: "
            f"{(proc.stderr or proc.stdout).strip()}"
        )
    return json.loads(proc.stdout)


def _adapter_supports_v1_inheritance(
    adapter_caps: dict[str, dict[str, Any]] | None,
    source_id: str,
    adapter_name: str | None = None,
) -> bool | None:
    if not adapter_caps:
        return None
    key = adapter_name or ("deepseek_harness" if source_id == "deepseek" else source_id)
    entry = adapter_caps.get(key)
    if not isinstance(entry, dict):
        return None
    val = entry.get("supports_v1_inheritance")
    return val if isinstance(val, bool) else None


def _check_v1_candidate_inheritance_compatibility(
    before_agent_doc: dict[str, Any] | None,
    after_agent_doc: dict[str, Any] | None,
    adapter_caps: dict[str, dict[str, Any]],
) -> tuple[list[str], list[str]]:
    """Block unfulfillable v1 `inherit_projects=true` transitions on adapters with `supports_inheritance=False`.

    Returns `(blocking_errors, advisory_warnings)`:
    - Blocks newly enabling `inherit_projects=true` on an unsupported adapter (or dropping explicit
      threads while relying on `inherit_projects=true`), preserving approved explicit thread grants.
    - Allows intentional pure revocation (`inherit_projects=false` or `enabled=false`).
    - Allows supported adapters (`supports_v1_inheritance == True`, e.g. codex/codeg/deepseek_harness).
    - If a host is ALREADY configured with `enabled=true, inherit_projects=true` on an unsupported
      adapter and the candidate does not remove explicit threads (e.g. editing an unrelated file),
      does not block or auto-restore/expand permissions — emits a truthful advisory warning instead.
    """
    blocking: list[str] = []
    warnings: list[str] = []
    before_sources = (before_agent_doc or {}).get("sources") if isinstance(before_agent_doc, dict) else {}
    after_sources = (after_agent_doc or {}).get("sources") if isinstance(after_agent_doc, dict) else {}
    if not isinstance(before_sources, dict):
        before_sources = {}
    if not isinstance(after_sources, dict):
        after_sources = {}

    for sid, after_src in sorted(after_sources.items()):
        if not isinstance(after_src, dict):
            continue
        adapter_name = str(after_src.get("adapter") or ("deepseek_harness" if sid == "deepseek" else sid))
        supports = _adapter_supports_v1_inheritance(adapter_caps, sid, adapter_name)
        if supports is True:
            continue
        before_src = before_sources.get(sid) if isinstance(before_sources.get(sid), dict) else None
        before_enabled = bool(before_src and before_src.get("enabled"))
        before_inherit = bool(before_src and before_src.get("inherit_projects"))
        before_threads = set(str(k) for k in ((before_src or {}).get("threads") or {}).keys())
        after_enabled = bool(after_src.get("enabled"))
        after_inherit = bool(after_src.get("inherit_projects"))
        after_threads = set(str(k) for k in (after_src.get("threads") or {}).keys())
        removed_threads = sorted(before_threads - after_threads)

        if after_enabled and after_inherit:
            if (not (before_enabled and before_inherit)) or removed_threads:
                blocking.append(
                    f"v1_unsupported_inheritance_transition:{sid} "
                    f"(local runtime adapter {adapter_name!r} declares supports_inheritance={supports!r}; "
                    "in v1 non-unified policy, threads removed from explicit `threads` cannot be read via "
                    "inherit_projects. Preserve approved explicit thread IDs, or for intentional pure "
                    f"revocation set inherit_projects=false or enabled=false; removed_explicit_threads={removed_threads})"
                )
            else:
                warnings.append(
                    f"v1_unsupported_inheritance_already_active:{sid} "
                    f"(local runtime adapter {adapter_name!r} declares supports_inheritance={supports!r}; "
                    f"v1 non-unified policy only loads explicit threads (current explicit_thread_count={len(after_threads)}). "
                    "Not auto-restoring or expanding permissions.)"
                )
    return blocking, warnings


def _inspect_acceptance_view_staleness(
    state_dir: Path,
    host_id: str,
    targets_path: Path,
    targets_doc: dict[str, Any] | None,
    cached_snap: dict[str, Any] | None,
    profile_path: Path,
    profile: dict[str, Any],
) -> dict[str, Any]:
    """Summarize provenance and potential staleness of local rendered acceptance-targets.json."""
    rendered_at = (targets_doc or {}).get("rendered_at_utc") if isinstance(targets_doc, dict) else None
    rendered_dt = _parse_utc(rendered_at)
    targets_host = None
    if isinstance(targets_doc, dict):
        for h in targets_doc.get("hosts") or []:
            if h.get("host_id") == host_id:
                targets_host = h
                break

    ledger_dir = state_dir / "acceptance" / host_id
    event_count = 0
    latest_event_dt: datetime | None = None
    latest_event_utc: str | None = None
    if ledger_dir.is_dir():
        for fp in sorted(ledger_dir.glob("*.json")):
            if not fp.is_file():
                continue
            event_count += 1
            ev_dt: datetime | None = None
            ev_utc: str | None = None
            try:
                ev = json.loads(fp.read_text(encoding="utf-8"))
                ev_utc = ev.get("recorded_at_utc") or ev.get("verified_at_utc")
                ev_dt = _parse_utc(ev_utc)
            except Exception:
                ev_dt = None
            if ev_dt is None:
                try:
                    ev_dt = datetime.fromtimestamp(fp.stat().st_mtime, tz=timezone.utc)
                    ev_utc = ev_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                except OSError:
                    pass
            if ev_dt is not None and (latest_event_dt is None or ev_dt > latest_event_dt):
                latest_event_dt = ev_dt
                latest_event_utc = ev_utc

    reasons: list[str] = []
    if targets_doc is None:
        reasons.append("local_acceptance_targets_missing")
    else:
        if latest_event_dt is not None and (rendered_dt is None or latest_event_dt > rendered_dt):
            reasons.append("ledger_has_newer_events_than_local_render")
        if cached_snap and targets_host:
            if (
                cached_snap.get("self_sha256")
                and targets_host.get("snapshot_self_sha256")
                and cached_snap.get("self_sha256") != targets_host.get("snapshot_self_sha256")
            ):
                reasons.append("local_render_snapshot_differs_from_published_snapshot")

    py = profile.get("python_bin") or "python3"
    repo = profile.get("repo_dir") or "<REPO_DIR>"
    return {
        "source": "local_rendered_cache",
        "targets_path": str(targets_path),
        "exists": targets_doc is not None,
        "rendered_at_utc": rendered_at,
        "rendered_snapshot_seq": (targets_host or {}).get("snapshot_seq"),
        "rendered_snapshot_self_sha256": (targets_host or {}).get("snapshot_self_sha256"),
        "ledger_event_count_for_host": event_count,
        "latest_ledger_event_utc": latest_event_utc,
        "may_be_stale_vs_ledger": bool(reasons),
        "staleness_reasons": reasons,
        "refresh_command": (
            f'PYTHONDONTWRITEBYTECODE=1 "{py}" -B "{repo}/ops/mcp_ops.py" render --profile "{profile_path}"'
        ),
        "note": (
            "Authorization baseline is live_verified_readonly, whereas acceptance_counts and "
            "pending_targets_for_host are sampled from local rendered acceptance-targets.json. "
            "Run `ops/mcp_ops.py render --profile <PROFILE>` (or `status --refresh-acceptance-view`) "
            "before reporting latest acceptance verdicts after recording or syncing events."
        ),
    }


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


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
        "plist_sha256": sha256_file(plist_path),
    }


def _paths_overlap(a: Path, b: Path) -> bool:
    ra = a.expanduser().resolve()
    rb = b.expanduser().resolve()
    return ra == rb or ra.is_relative_to(rb) or rb.is_relative_to(ra)


def _check_no_symlink_components(target: Path) -> None:
    """Reject symlinks on the target file itself or non-system parent directories."""
    p = target.expanduser()
    if p.is_symlink():
        raise PermissionError(f"Refusing to write to symlink destination: {p}")
    cur = p.parent
    # Check any existing directory up to root only for explicit symlinks under user paths;
    # macOS has /var -> /private/var and /tmp -> /private/tmp, so check lexical target & parents
    # relative to resolved home/workspace when they exist.
    if cur.exists() and cur.is_symlink():
        raise PermissionError(f"Refusing to write inside symlink directory: {cur}")


def _run_ops_bridge(
    profile: dict[str, Any],
    script: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Run a read-only helper snippet inside the host's Python 3.12 + R6 `ops` package."""
    py = profile["python_bin"]
    repo = str(Path(profile["repo_dir"]).expanduser().resolve())
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = repo
    proc = subprocess.run(
        [py, "-B", "-c", script],
        input=json.dumps(payload, ensure_ascii=False),
        env=env,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"bridge exited with {proc.returncode}").strip()
        raise RuntimeError(f"R6 ops bridge failed: {err}")
    return json.loads(proc.stdout)


def run_full_readonly_inspect(
    profile: dict[str, Any],
    *,
    direct_argv: list[str] | None = None,
    skip_live_service_checks: bool = False,
) -> dict[str, Any]:
    """Invoke R6 `inspect_host(..., write_snapshot=False, return_worktree_scopes=True)` read-only."""
    bridge = r"""
import json, sys
from ops.inspect_host import inspect_host
req = json.loads(sys.stdin.read())
res = inspect_host(
    req["profile"],
    probe_coverage=False,
    direct_argv=req.get("direct_argv"),
    skip_live_service_checks=bool(req.get("skip_live_service_checks")),
    write_snapshot=False,
    return_worktree_scopes=True,
)
print(json.dumps(res, ensure_ascii=False))
"""
    return _run_ops_bridge(
        profile,
        bridge,
        {
            "profile": profile,
            "direct_argv": direct_argv,
            "skip_live_service_checks": skip_live_service_checks,
        },
    )


def verify_private_write_destination(
    profile: dict[str, Any],
    dest: Path,
    *,
    is_dir: bool = False,
    overwrite: bool = False,
    direct_argv: list[str] | None = None,
    skip_live_service_checks: bool = False,
    allow_unverified_bootstrap: bool = False,
) -> Path:
    """Fail-closed destination boundary guard executed BEFORE any mkdir or file creation.

    Reuses R6's live `verify_profile_write_boundaries` + `check_target_boundary`,
    plus rejects overlaps with `state_dir`, `runtime_dir`, `repo_dir`, symlinks,
    and unintended overwrites of existing files.
    """
    _check_no_symlink_components(dest)
    resolved = dest.expanduser().resolve()
    if not is_dir and resolved.exists():
        if resolved.is_dir():
            raise ValueError(f"Destination path is a directory, expected file: {resolved}")
        if not overwrite:
            raise FileExistsError(
                f"Refusing to overwrite existing file without --overwrite: {resolved}"
            )

    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()
    repo_dir = Path(profile["repo_dir"]).expanduser().resolve()

    check_dir = resolved if is_dir else resolved.parent
    probe_names = ("delta-plan.json", "baseline.json", "v1-approval.json") if is_dir else (resolved.name,)

    if _paths_overlap(check_dir, state_dir):
        raise PermissionError(f"Refusing write: destination {resolved} overlaps shared state_dir {state_dir}")
    if _paths_overlap(check_dir, runtime_dir):
        raise PermissionError(f"Refusing write: destination {resolved} overlaps runtime_dir {runtime_dir}")
    if _paths_overlap(check_dir, repo_dir):
        raise PermissionError(f"Refusing write: destination {resolved} overlaps public repo_dir {repo_dir}")

    bridge = r"""
import json, sys
from pathlib import Path
from ops.common import check_target_boundary
from ops.inspect_host import verify_profile_write_boundaries

req = json.loads(sys.stdin.read())
profile = req["profile"]
target_dir = Path(req["check_dir"]).expanduser().resolve()
probe_names = tuple(req["probe_names"])
state_dir = Path(profile["state_dir"]).expanduser().resolve()

res = verify_profile_write_boundaries(
    profile,
    output_dir_override=target_dir,
    check_state_dir=False,
    check_output_dir=True,
    direct_argv=req.get("direct_argv"),
    skip_live_service_checks=bool(req.get("skip_live_service_checks")),
    allow_unverified_bootstrap=bool(req.get("allow_unverified_bootstrap")),
)
scopes = res.get("worktree_scopes") or []
ok, issues = check_target_boundary(
    target_dir,
    scopes,
    allow_excluded_subdir=True,
    forbid_overlap_with=state_dir,
    probe_filenames=probe_names,
)
print(json.dumps({"ok": ok, "issues": issues, "worktree_scopes": scopes}, ensure_ascii=False))
"""
    chk = _run_ops_bridge(
        profile,
        bridge,
        {
            "profile": profile,
            "check_dir": str(check_dir),
            "probe_names": list(probe_names),
            "direct_argv": direct_argv,
            "skip_live_service_checks": skip_live_service_checks,
            "allow_unverified_bootstrap": allow_unverified_bootstrap,
        },
    )
    if not chk.get("ok"):
        raise PermissionError(
            f"Refusing write to unverified or MCP-exposed destination {resolved}: {chk.get('issues')}"
        )
    sub_ok, sub_issues = _check_subtree_protected_against_scopes(
        resolved,
        chk.get("worktree_scopes") or [],
        is_dir=is_dir,
        allow_excluded_subdir=True,
        forbid_overlap_with=state_dir,
    )
    if not sub_ok:
        raise PermissionError(
            f"Refusing write to destination whose subtree is not provably closed {resolved}: {sub_issues}"
        )
    return resolved


def _write_json_atomic_preverified(resolved: Path, payload: dict[str, Any]) -> Path:
    """Write JSON (0600) to a destination ALREADY verified by `verify_private_write_destination`."""
    _check_no_symlink_components(resolved)
    if not resolved.parent.exists():
        resolved.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(resolved.parent, 0o700)
    fd, tmp_name = tempfile.mkstemp(dir=resolved.parent, prefix=".perm-tmp-")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            json.dump(payload, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, resolved)
    finally:
        if tmp.exists():
            tmp.unlink()
    return resolved


def write_private_json_verified(
    profile: dict[str, Any],
    dest: Path,
    payload: dict[str, Any],
    *,
    overwrite: bool = False,
    direct_argv: list[str] | None = None,
    skip_live_service_checks: bool = False,
) -> Path:
    resolved = verify_private_write_destination(
        profile,
        dest,
        is_dir=False,
        overwrite=overwrite,
        direct_argv=direct_argv,
        skip_live_service_checks=skip_live_service_checks,
    )
    return _write_json_atomic_preverified(resolved, payload)


def _verify_self_sha256(doc: dict[str, Any]) -> bool:
    claimed = doc.get("self_sha256")
    if not isinstance(claimed, str) or len(claimed) != 64:
        return False
    body = {k: v for k, v in doc.items() if k != "self_sha256"}
    return sha256_canonical(body) == claimed


def _parse_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(val)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _summarize_snapshot_fields(snap: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    projects_summary = [
        {
            "id": p["id"],
            "name": p.get("name"),
            "root": p.get("root"),
            "auth_kind": p.get("auth_kind"),
            "valid_worktree_count": p.get("valid_worktree_count"),
            "exclude": p.get("exclude") or [],
            "candidate_enabled": p.get("candidate_enabled"),
            "candidate_directory": p.get("candidate_directory"),
            "files_scope_mode": p.get("files_scope_mode"),
            "project_scope_digest": p.get("project_scope_digest"),
        }
        for p in (snap.get("projects") or [])
    ]
    sources_summary = {
        sid: {
            "enabled": s.get("enabled"),
            "grant_mode": s.get("grant_mode"),
            "explicit_thread_count": s.get("explicit_thread_count"),
            "denied_count": s.get("denied_count"),
            "path_alias_count": s.get("path_alias_count"),
            "source_scope_digest": s.get("source_scope_digest"),
        }
        for sid, s in (snap.get("sources") or {}).items()
    }
    caps_summary = {
        cid: {
            "enabled": c.get("enabled"),
            "mode": c.get("mode"),
            "activation_model": c.get("activation_model"),
            "authorized_project_count": len(c.get("authorized_project_ids") or []),
            "capability_scope_digest": c.get("capability_scope_digest"),
            "detail": c.get("detail"),
        }
        for cid, c in (snap.get("capabilities") or {}).items()
    }
    return projects_summary, sources_summary, caps_summary


def _compare_cache_to_live(cached: dict[str, Any] | None, live: dict[str, Any], expected_host_id: str) -> dict[str, Any]:
    if cached is None:
        return {"exists": False, "cache_matches_live": False, "issues": ["cache_missing"]}
    issues: list[str] = []
    if not _verify_self_sha256(cached):
        issues.append("cache_self_sha256_invalid")
    if cached.get("host_id") != expected_host_id:
        issues.append(f"cache_host_id_mismatch:{cached.get('host_id')}")

    drift_fields: list[str] = []
    if (cached.get("policy") or {}).get("full_policy_digest") != (live.get("policy") or {}).get("full_policy_digest"):
        drift_fields.append("full_policy_digest")
    if (cached.get("policy") or {}).get("host_security_boundary_digest") != (live.get("policy") or {}).get("host_security_boundary_digest"):
        drift_fields.append("host_security_boundary_digest")
    if (cached.get("runtime") or {}).get("content_fingerprint") != (live.get("runtime") or {}).get("content_fingerprint"):
        drift_fields.append("runtime_fingerprint")

    c_projs = {p["id"]: p.get("project_scope_digest") for p in (cached.get("projects") or [])}
    l_projs = {p["id"]: p.get("project_scope_digest") for p in (live.get("projects") or [])}
    if c_projs != l_projs:
        drift_fields.append("project_scopes")

    c_cells = {
        (pid, sid): (cell.get("authorized"), cell.get("item_scope_digest"))
        for pid, smap in (cached.get("project_sources") or {}).items()
        for sid, cell in (smap or {}).items()
    }
    l_cells = {
        (pid, sid): (cell.get("authorized"), cell.get("item_scope_digest"))
        for pid, smap in (live.get("project_sources") or {}).items()
        for sid, cell in (smap or {}).items()
    }
    if c_cells != l_cells:
        drift_fields.append("project_source_cells")

    cap_dt = _parse_utc(cached.get("captured_at_utc"))
    age_hours = round((datetime.now(timezone.utc) - cap_dt).total_seconds() / 3600.0, 3) if cap_dt else None
    if age_hours is not None and age_hours > 24.0:
        issues.append("cache_stale_over_24h")

    return {
        "exists": True,
        "snapshot_seq": cached.get("snapshot_seq"),
        "captured_at_utc": cached.get("captured_at_utc"),
        "self_sha256": cached.get("self_sha256"),
        "age_hours": age_hours,
        "project_count": len(cached.get("projects") or []),
        "cache_matches_live": (not issues and not drift_fields),
        "drift_fields": drift_fields,
        "issues": issues,
    }


def extract_v1_policy_context(
    flags: dict[str, Any],
    runtime_dir: Path,
    *,
    bound_snapshot: dict[str, Any] | None = None,
    adapter_capabilities: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    """Read-only extraction of structural v1 authorization sets (ZERO conversation bodies).

    When `bound_snapshot` is provided (always done by `capture-baseline`), binds
    host_id, full_policy_digest, snapshot self_sha256, project IDs, and per-source
    source_scope_digests so `plan-delta` can reject stale/mismatched context files.
    """
    mode = flags.get("--history-policy-mode") or "v1"
    if mode == "v2":
        return None

    projects_cfg = Path(flags["--config"]).expanduser().resolve() if flags.get("--config") else None
    if projects_cfg is None:
        default_proj = runtime_dir / "projects.json"
        if default_proj.is_file():
            projects_cfg = default_proj.resolve()
    hist_cfg = Path(flags["--history-config"]).expanduser().resolve() if flags.get("--history-config") else None
    if hist_cfg is None:
        default_hist = runtime_dir / "history-access.json"
        if default_hist.is_file():
            hist_cfg = default_hist.resolve()
    agent_cfg = Path(flags["--agent-history-config"]).expanduser().resolve() if flags.get("--agent-history-config") else None

    ctx: dict[str, Any] = {
        "schema_version": 2,
        "policy_mode": "v1",
        "sources": {},
        "projects_exclude": {},
        "registered_nonlegacy_sources": [],
        "adapter_capabilities": adapter_capabilities or {},
    }
    if bound_snapshot is not None:
        ctx["binding"] = {
            "host_id": bound_snapshot.get("host_id"),
            "snapshot_self_sha256": bound_snapshot.get("self_sha256"),
            "full_policy_digest": (bound_snapshot.get("policy") or {}).get("full_policy_digest"),
            "security_boundary_digest": (bound_snapshot.get("policy") or {}).get("host_security_boundary_digest"),
            "project_ids": sorted(p["id"] for p in (bound_snapshot.get("projects") or [])),
            "source_scope_digests": {
                sid: ((bound_snapshot.get("sources") or {}).get(sid) or {}).get("source_scope_digest")
                for sid in CANONICAL_SOURCES
            },
        }

    if projects_cfg and projects_cfg.is_file():
        pdoc = load_json(projects_cfg)
        for p in pdoc.get("projects") or []:
            pid = p.get("id")
            if pid:
                ctx["projects_exclude"][pid] = list(p.get("exclude") or [])

    # Codex v1
    codex_supports = _adapter_supports_v1_inheritance(adapter_capabilities, "codex", "codex")
    if codex_supports is None:
        codex_supports = True
    if hist_cfg and hist_cfg.is_file():
        hdoc = load_json(hist_cfg)
        denied = set(str(x) for x in (hdoc.get("denied_threads") or []))
        by_proj: dict[str, list[str]] = {}
        unscoped: list[str] = []
        for item in (hdoc.get("threads") or []):
            if not isinstance(item, dict):
                continue
            tid = str(item.get("id") or "")
            if not tid or tid in denied:
                continue
            pid = item.get("project_id")
            if pid:
                by_proj.setdefault(str(pid), []).append(tid)
            else:
                unscoped.append(tid)
        ctx["sources"]["codex"] = {
            "registered": True,
            "enabled": bool(hdoc.get("inherit_projects") or by_proj or unscoped),
            "inherit_projects": bool(hdoc.get("inherit_projects", False)),
            "supports_v1_inheritance": codex_supports,
            "denied_threads_sha256": sorted(sha256_bytes(x.encode("utf-8")) for x in denied),
            "explicit_threads_by_project": {
                pid: sorted(set(tids)) for pid, tids in sorted(by_proj.items())
            },
            "unscoped_explicit_threads": sorted(set(unscoped)),
        }
    else:
        ctx["sources"]["codex"] = {
            "registered": False,
            "enabled": False,
            "inherit_projects": False,
            "supports_v1_inheritance": codex_supports,
            "denied_threads_sha256": [],
            "explicit_threads_by_project": {},
            "unscoped_explicit_threads": [],
        }

    # Non-legacy v1 sources (antigravity / codeg / deepseek) inside top-level {"version": 1, "sources": {...}}
    agent_sources: dict[str, Any] = {}
    if agent_cfg and agent_cfg.is_file():
        loaded_agent = load_json(agent_cfg)
        agent_sources = loaded_agent.get("sources") if isinstance(loaded_agent.get("sources"), dict) else {}
    ctx["registered_nonlegacy_sources"] = sorted(agent_sources.keys())
    for sid in ("antigravity", "codeg", "deepseek"):
        raw = agent_sources.get(sid)
        default_adapter = "deepseek_harness" if sid == "deepseek" else sid
        if not isinstance(raw, dict):
            ctx["sources"][sid] = {
                "registered": False,
                "enabled": False,
                "inherit_projects": False,
                "supports_v1_inheritance": _adapter_supports_v1_inheritance(adapter_capabilities, sid, default_adapter),
                "actors": {},
                "explicit_threads_by_project": {},
                "denied_threads_sha256": [],
            }
            continue
        denied = set(str(x) for x in (raw.get("denied_threads") or []))
        by_proj_s: dict[str, list[str]] = {}
        for tid, pid in (raw.get("threads") or {}).items():
            if str(tid) in denied:
                continue
            by_proj_s.setdefault(str(pid), []).append(str(tid))
        # Official v0.5.8 schema: actors.<actor> is a JSON array of project IDs!
        actors_norm: dict[str, list[str]] = {}
        for actor, plist in (raw.get("actors") or {}).items():
            if isinstance(plist, list):
                actors_norm[sha256_bytes(str(actor).encode("utf-8"))[:16]] = sorted(set(str(x) for x in plist))
        adapter_name = str(raw.get("adapter") or default_adapter)
        ctx["sources"][sid] = {
            "registered": True,
            "adapter": adapter_name,
            "format": raw.get("format"),
            "links": raw.get("links") or {},
            "enabled": bool(raw.get("enabled", False)),
            "inherit_projects": bool(raw.get("inherit_projects", False)),
            "supports_v1_inheritance": _adapter_supports_v1_inheritance(adapter_capabilities, sid, adapter_name),
            "actors": actors_norm,
            "explicit_threads_by_project": {
                pid: sorted(set(tids)) for pid, tids in sorted(by_proj_s.items())
            },
            "denied_threads_sha256": sorted(sha256_bytes(x.encode("utf-8")) for x in denied),
        }
    return ctx


def cmd_status(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    profile_path = discover_profile(args.profile)
    profile = load_json(profile_path)
    host_id = profile["host_id"]
    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    output_dir = Path(profile["output_dir"]).expanduser().resolve()
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()
    plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
    plist_info = parse_plist_flags(plist_path)
    flags = plist_info.get("flags") or {}

    if bool(getattr(args, "refresh_acceptance_view", False)):
        repo_dir = Path(profile["repo_dir"]).expanduser().resolve()
        py = profile["python_bin"]
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        rproc = subprocess.run(
            [py, "-B", str(repo_dir / "ops" / "mcp_ops.py"), "render", "--profile", str(profile_path)],
            cwd=str(repo_dir),
            env=env,
            capture_output=True,
            text=True,
        )
        if rproc.returncode != 0:
            raise RuntimeError(
                f"Failed to refresh local acceptance view via `ops/mcp_ops.py render`: "
                f"{(rproc.stderr or rproc.stdout).strip()}"
            )

    snap_path = state_dir / "hosts" / host_id / "snapshot.json"
    cached_snap = load_json(snap_path) if snap_path.is_file() else None
    targets_path = output_dir / "acceptance-targets.json"
    targets_doc = load_json(targets_path) if targets_path.is_file() else None

    cache_only = bool(args.cache_only or args.skip_live_inspect)
    blocking_reasons: list[str] = []
    live_snap: dict[str, Any] | None = None
    live_error: str | None = None

    if not cache_only:
        try:
            res = run_full_readonly_inspect(
                profile,
                skip_live_service_checks=bool(getattr(args, "_skip_live_service_checks", False)),
            )
            live_snap = res.get("snapshot")
        except Exception as exc:
            live_error = str(exc)
            blocking_reasons.append(f"live_inspect_failed:{exc}")

    if not cache_only:
        if live_snap is None:
            blocking_reasons.append("live_snapshot_unavailable")
        else:
            if live_snap.get("host_id") != host_id:
                blocking_reasons.append(f"live_host_id_mismatch:{live_snap.get('host_id')}!={host_id}")
            if (live_snap.get("health") or {}).get("ok") is not True:
                blocking_reasons.append(f"live_health_not_ok:{(live_snap.get('health') or {}).get('issues')}")
            if (live_snap.get("runtime") or {}).get("runtime_binding_verified") is not True:
                blocking_reasons.append(
                    f"runtime_binding_not_verified:{(live_snap.get('runtime') or {}).get('runtime_error_code')}"
                )
            if (live_snap.get("boundary_check") or {}).get("scope_verified") is not True:
                blocking_reasons.append(f"scope_not_verified:{live_snap.get('probe_error_code')}")
            if live_snap.get("probe_error_code"):
                blocking_reasons.append(f"probe_error_code:{live_snap.get('probe_error_code')}")

        if blocking_reasons:
            payload = {
                "ok": False,
                "checked_at_utc": utc_now_iso(),
                "profile_path": str(profile_path),
                "baseline_source": "live_failed",
                "baseline_usable_for_preview": False,
                "blocking_reasons": blocking_reasons,
                "live_error": live_error,
                "host": {
                    "host_id": host_id,
                    "display_name": profile.get("display_name"),
                    "chatgpt_plugin_name": profile.get("chatgpt_plugin_name"),
                },
                "cached_snapshot_note": (
                    "Cached snapshot is NOT returned as active baseline because live verification failed."
                ),
            }
            return payload, 1

        assert live_snap is not None
        active_snap = live_snap
        baseline_source = "live_verified_readonly"
        baseline_usable = True
        cache_comparison = _compare_cache_to_live(cached_snap, live_snap, host_id)
    else:
        # Explicit cache-only inspection: NEVER usable as an authoritative preview/apply baseline!
        cache_issues: list[str] = []
        if cached_snap is None:
            cache_issues.append("cache_missing")
        else:
            if not _verify_self_sha256(cached_snap):
                cache_issues.append("cache_self_sha256_invalid")
            if cached_snap.get("host_id") != host_id:
                cache_issues.append(f"cache_host_id_mismatch:{cached_snap.get('host_id')}!={host_id}")
            if (cached_snap.get("health") or {}).get("ok") is not True:
                cache_issues.append("cache_health_not_ok")
            if (cached_snap.get("runtime") or {}).get("runtime_binding_verified") is not True:
                cache_issues.append("cache_runtime_binding_not_verified")
            if (cached_snap.get("boundary_check") or {}).get("scope_verified") is not True:
                cache_issues.append("cache_scope_not_verified")
            cap_dt = _parse_utc(cached_snap.get("captured_at_utc"))
            if cap_dt and (datetime.now(timezone.utc) - cap_dt).total_seconds() > 24 * 3600:
                cache_issues.append("cache_stale_over_24h")
        if cache_issues:
            return {
                "ok": False,
                "checked_at_utc": utc_now_iso(),
                "profile_path": str(profile_path),
                "baseline_source": "cache_only_invalid",
                "baseline_usable_for_preview": False,
                "blocking_reasons": cache_issues,
            }, 1
        assert cached_snap is not None
        active_snap = cached_snap
        baseline_source = "cache_only_unverified"
        baseline_usable = False
        cache_comparison = {
            "exists": True,
            "snapshot_seq": cached_snap.get("snapshot_seq"),
            "captured_at_utc": cached_snap.get("captured_at_utc"),
            "self_sha256": cached_snap.get("self_sha256"),
            "cache_matches_live": None,
            "note": "Live inspection skipped; run `status` without --cache-only before previewing or applying changes.",
        }

    projects_summary, sources_summary, caps_summary = _summarize_snapshot_fields(active_snap)
    policy_mode = (active_snap.get("policy") or {}).get("mode") or flags.get("--history-policy-mode") or "v1"
    adapter_caps: dict[str, dict[str, Any]] | None = None
    v1_runtime_warnings: list[str] = []
    if policy_mode != "v2":
        adapter_caps = _inspect_runtime_adapter_capabilities(runtime_dir, profile["python_bin"])
        v1_ctx = extract_v1_policy_context(flags, runtime_dir, adapter_capabilities=adapter_caps)
        agent_cfg_p = Path(flags["--agent-history-config"]).expanduser().resolve() if flags.get("--agent-history-config") else None
        if agent_cfg_p and agent_cfg_p.is_file():
            cur_agent_doc = load_json(agent_cfg_p)
            _, v1_runtime_warnings = _check_v1_candidate_inheritance_compatibility(
                cur_agent_doc, cur_agent_doc, adapter_caps
            )
    else:
        v1_ctx = None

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

    acceptance_view_source = _inspect_acceptance_view_staleness(
        state_dir, host_id, targets_path, targets_doc, cached_snap, profile_path, profile
    )

    result = {
        "ok": True,
        "checked_at_utc": utc_now_iso(),
        "profile_path": str(profile_path),
        "baseline_source": baseline_source,
        "baseline_usable_for_preview": baseline_usable,
        "blocking_reasons": [],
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
        "live_baseline_summary": {
            "captured_at_utc": active_snap.get("captured_at_utc"),
            "runtime_fingerprint": (active_snap.get("runtime") or {}).get("content_fingerprint"),
            "runtime_binding_verified": (active_snap.get("runtime") or {}).get("runtime_binding_verified"),
            "full_policy_digest": (active_snap.get("policy") or {}).get("full_policy_digest"),
            "security_boundary_digest": (active_snap.get("policy") or {}).get("host_security_boundary_digest"),
            "health_ok": (active_snap.get("health") or {}).get("ok"),
            "scope_verified": (active_snap.get("boundary_check") or {}).get("scope_verified"),
            "lint_findings": (active_snap.get("policy") or {}).get("lint_findings"),
            "project_count": len(projects_summary),
        },
        "cached_snapshot_comparison": cache_comparison,
        "projects": projects_summary,
        "sources": sources_summary,
        "capabilities": caps_summary,
        "v1_registered_nonlegacy_sources": (v1_ctx or {}).get("registered_nonlegacy_sources") if v1_ctx else None,
        "v1_adapter_capabilities": adapter_caps,
        "v1_runtime_warnings": v1_runtime_warnings,
        "acceptance_view_source": acceptance_view_source,
        "acceptance_counts": host_counts,
        "pending_targets_for_host": pending_for_host,
    }
    return result, 0


def cmd_capture_baseline(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Capture verified live snapshot (+ bound v1 policy context) into a verified private dir.

    When `--freeze-published` is passed (post-`ops/mcp_ops.py refresh` anchor freeze), verifies
    zero live drift against the published `$STATE_DIR/hosts/$HOST_ID/snapshot.json` and freezes
    the EXACT published snapshot, matching `acceptance-targets.json`, and (on v1) a strictly
    bound `v1-policy-context.json` referencing that same `snapshot_self_sha256` so `plan-delta`
    and `ops/mcp_ops.py record --snapshot-file` share one exact verified anchor.
    """
    profile_path = discover_profile(args.profile)
    profile = load_json(profile_path)
    host_id = profile["host_id"]
    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    output_dir = Path(profile["output_dir"]).expanduser().resolve()
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()
    plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
    plist_info = parse_plist_flags(plist_path)
    flags = plist_info.get("flags") or {}

    skip_live = bool(getattr(args, "_skip_live_service_checks", False))
    freeze_published = bool(getattr(args, "freeze_published", False))
    out_dir = verify_private_write_destination(
        profile,
        Path(args.out_dir),
        is_dir=True,
        overwrite=True,
        skip_live_service_checks=skip_live,
    )

    res = run_full_readonly_inspect(
        profile,
        skip_live_service_checks=skip_live,
    )
    live_snap = res["snapshot"]
    if (
        live_snap.get("host_id") != host_id
        or (live_snap.get("health") or {}).get("ok") is not True
        or (live_snap.get("runtime") or {}).get("runtime_binding_verified") is not True
        or (live_snap.get("boundary_check") or {}).get("scope_verified") is not True
    ):
        raise RuntimeError("Refusing capture-baseline: live inspection did not verify host/health/binding/scope")

    targets_doc_to_freeze: dict[str, Any] | None = None
    if freeze_published:
        pub_path = state_dir / "hosts" / host_id / "snapshot.json"
        if not pub_path.is_file():
            raise FileNotFoundError(
                f"Published snapshot not found at {pub_path}; run `ops/mcp_ops.py refresh --profile {profile_path}` first"
            )
        pub_snap = load_json(pub_path)
        if not _verify_self_sha256(pub_snap):
            raise RuntimeError(f"Refusing --freeze-published: invalid self_sha256 in {pub_path}")
        cmp_res = _compare_cache_to_live(pub_snap, live_snap, host_id)
        if not cmp_res.get("cache_matches_live"):
            raise RuntimeError(
                f"Refusing --freeze-published: published snapshot #{pub_snap.get('snapshot_seq')} drifted from live "
                f"host state (drift_fields={cmp_res.get('drift_fields')}, issues={cmp_res.get('issues')}); "
                "re-run `ops/mcp_ops.py refresh` first"
            )
        snap = pub_snap
        targets_src = output_dir / "acceptance-targets.json"
        if targets_src.is_file():
            tdoc = load_json(targets_src)
            matched_host = next((h for h in (tdoc.get("hosts") or []) if h.get("host_id") == host_id), None)
            if (
                matched_host is None
                or matched_host.get("snapshot_self_sha256") != pub_snap.get("self_sha256")
                or matched_host.get("snapshot_seq") != pub_snap.get("snapshot_seq")
            ):
                raise RuntimeError(
                    "Refusing --freeze-published: local acceptance-targets.json does not match published "
                    f"snapshot #{pub_snap.get('snapshot_seq')}; run `ops/mcp_ops.py render --profile {profile_path}` first"
                )
            targets_doc_to_freeze = tdoc
    else:
        snap = live_snap

    prefix = args.prefix or "before"
    snap_out = write_private_json_verified(
        profile,
        out_dir / f"{prefix}-snapshot.json",
        snap,
        overwrite=bool(args.overwrite),
        skip_live_service_checks=skip_live,
    )
    targets_out: Path | None = None
    if targets_doc_to_freeze is not None:
        targets_out = write_private_json_verified(
            profile,
            out_dir / f"{prefix}-targets.json",
            targets_doc_to_freeze,
            overwrite=bool(args.overwrite),
            skip_live_service_checks=skip_live,
        )

    policy_mode = (snap.get("policy") or {}).get("mode") or flags.get("--history-policy-mode") or "v1"
    adapter_caps = (
        _inspect_runtime_adapter_capabilities(runtime_dir, profile["python_bin"])
        if policy_mode != "v2"
        else None
    )
    ctx = extract_v1_policy_context(
        flags, runtime_dir, bound_snapshot=snap, adapter_capabilities=adapter_caps
    )
    ctx_out: Path | None = None
    if ctx is not None:
        ok_ctx, errs_ctx = _validate_v1_context_against_snapshot(ctx, snap, prefix)
        if not ok_ctx:
            raise RuntimeError(
                f"Refusing capture-baseline: extracted v1 policy context does not match snapshot ({errs_ctx})"
            )
        ctx_out = write_private_json_verified(
            profile,
            out_dir / f"{prefix}-v1-policy-context.json",
            ctx,
            overwrite=bool(args.overwrite),
            skip_live_service_checks=skip_live,
        )
    return {
        "ok": True,
        "host_id": host_id,
        "frozen_from_published": freeze_published,
        "snapshot_seq": snap.get("snapshot_seq"),
        "snapshot_self_sha256": snap.get("self_sha256"),
        "snapshot_path": str(snap_out),
        "targets_path": str(targets_out) if targets_out else None,
        "v1_policy_context_path": str(ctx_out) if ctx_out else None,
        "project_count": len(snap.get("projects") or []),
        "full_policy_digest": (snap.get("policy") or {}).get("full_policy_digest"),
        "security_boundary_digest": (snap.get("policy") or {}).get("host_security_boundary_digest"),
    }, 0


def _build_record_template(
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
    tested_project: str | None = None,
) -> str:
    """Build a frozen-anchor `ops/mcp_ops.py record` template with EXPLICIT placeholders.

    Never pre-fills positive verdicts (`passed_real`/`passed_controlled`/`verified_no_sample`)
    or `--verifier-role independent --verified-by owner` before real observation & Owner sign-off.
    """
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
        "<VERDICT_FROM_ACTUAL_OBSERVATION>",
        "--evidence-tier",
        "<EVIDENCE_TIER>",
        "--verifier-role",
        "<developer_self_check_OR_independent_AFTER_OWNER_PER_ITEM_CONFIRM>",
        "--verified-by",
        "<dev_agent_OR_owner_AFTER_EXPLICIT_CONFIRM>",
        "--verification-started-at",
        f'"{started_at}"',
        "--report-path",
        '"<RUN_DIR>/REPORT.md"',
        "--sample-summary",
        '"<FACTUAL_OBSERVATION_AND_CROSSCHECK>"',
    ])
    return " ".join(parts)


def _split_excludes(patterns: list[str] | None) -> tuple[list[str], list[str]]:
    pos: list[str] = []
    neg: list[str] = []
    for raw in patterns or []:
        s = str(raw).strip()
        if not s:
            continue
        if s.startswith("!"):
            neg.append(s)
        else:
            pos.append(s)
    return pos, neg


def _probe_path_for_exclude_rule(rule: str) -> str:
    clean = rule.strip().lstrip("/").rstrip("/")
    if clean in ("*", "**", "?*"):
        return "__mcp_probe_nonexistent__.txt"
    if "*" in clean or "?" in clean:
        base = clean.replace("**", "probe").replace("*", "probe").replace("?", "x")
        return base if "." in base.split("/")[-1] else f"{base}/__mcp_probe_nonexistent__.txt"
    if "." in clean.split("/")[-1]:
        return clean
    return f"{clean}/__mcp_probe_nonexistent__.txt"


def _v1_cell_signature(ctx: dict[str, Any], pid: str, sid: str) -> dict[str, Any]:
    s = (ctx.get("sources") or {}).get(sid) or {}
    if sid == "codex":
        tids = sorted((s.get("explicit_threads_by_project") or {}).get(pid) or [])
        return {
            "registered": bool(s.get("registered")),
            "enabled": bool(s.get("enabled")),
            "inherit_projects": bool(s.get("inherit_projects")),
            "explicit_threads": tids,
            "denied_threads_sha256": list(s.get("denied_threads_sha256") or []),
        }
    tids = sorted((s.get("explicit_threads_by_project") or {}).get(pid) or [])
    granting_actors = sorted(
        actor_hash for actor_hash, plist in (s.get("actors") or {}).items() if pid in plist
    )
    return {
        "registered": bool(s.get("registered")),
        "enabled": bool(s.get("enabled")),
        "inherit_projects": bool(s.get("inherit_projects")),
        "granting_actors": granting_actors,
        "explicit_threads": tids,
        "denied_threads_sha256": list(s.get("denied_threads_sha256") or []),
    }


def _validate_v1_context_against_snapshot(
    ctx: dict[str, Any] | None,
    snap: dict[str, Any],
    label: str,
) -> tuple[bool, list[str]]:
    """Verify a v1 policy context matches its paired snapshot (binding digests + structural parity)."""
    if ctx is None:
        return False, []
    reasons: list[str] = []
    if ctx.get("policy_mode") != "v1":
        reasons.append(f"{label}_context_policy_mode_mismatch:{ctx.get('policy_mode')!r}")

    binding = ctx.get("binding")
    if isinstance(binding, dict):
        if binding.get("host_id") and binding.get("host_id") != snap.get("host_id"):
            reasons.append(f"{label}_context_host_id_mismatch")
        if binding.get("snapshot_self_sha256") and snap.get("self_sha256") and binding.get("snapshot_self_sha256") != snap.get("self_sha256"):
            reasons.append(f"{label}_context_snapshot_sha256_mismatch")
        snap_pol = (snap.get("policy") or {}).get("full_policy_digest")
        if binding.get("full_policy_digest") and snap_pol and binding.get("full_policy_digest") != snap_pol:
            reasons.append(f"{label}_context_full_policy_digest_mismatch")
        snap_pids = sorted(p["id"] for p in (snap.get("projects") or []))
        if binding.get("project_ids") is not None and sorted(binding["project_ids"]) != snap_pids:
            reasons.append(f"{label}_context_project_ids_mismatch")
        b_sdigs = binding.get("source_scope_digests")
        if isinstance(b_sdigs, dict):
            for sid in CANONICAL_SOURCES:
                s_dig = ((snap.get("sources") or {}).get(sid) or {}).get("source_scope_digest")
                if sid in b_sdigs and b_sdigs[sid] != s_dig:
                    reasons.append(f"{label}_context_source_digest_mismatch:{sid}")

    # Structural cross-check against snapshot (catches stale/mismatched contexts even without `binding`!)
    ctx_srcs = ctx.get("sources") or {}
    snap_srcs = snap.get("sources") or {}
    snap_ps = snap.get("project_sources") or {}
    snap_projs = {p["id"]: p for p in (snap.get("projects") or [])}

    for pid, pdoc in snap_projs.items():
        if isinstance(ctx.get("projects_exclude"), dict) and pid in ctx["projects_exclude"]:
            if list(ctx["projects_exclude"][pid]) != list(pdoc.get("exclude") or []):
                reasons.append(f"{label}_context_exclude_mismatch:{pid}")

    for sid in CANONICAL_SOURCES:
        cs = ctx_srcs.get(sid) or {}
        ss = snap_srcs.get(sid) or {}
        if len(cs.get("denied_threads_sha256") or []) != int(ss.get("denied_count") or 0):
            reasons.append(f"{label}_context_denied_count_mismatch:{sid}")
        if sid == "codex":
            ctx_total_t = sum(len(v) for v in (cs.get("explicit_threads_by_project") or {}).values()) + len(
                cs.get("unscoped_explicit_threads") or []
            )
            if ctx_total_t != int(ss.get("explicit_thread_count") or 0):
                reasons.append(f"{label}_context_explicit_thread_count_mismatch:codex")
            if bool(cs.get("inherit_projects")) != (ss.get("grant_mode") == "v1_inherit_projects"):
                reasons.append(f"{label}_context_inherit_mismatch:codex")
        else:
            ctx_total_t = sum(len(v) for v in (cs.get("explicit_threads_by_project") or {}).values())
            if ctx_total_t != int(ss.get("explicit_thread_count") or 0):
                reasons.append(f"{label}_context_explicit_thread_count_mismatch:{sid}")
            if len(cs.get("actors") or {}) != int(ss.get("actor_count") or 0):
                reasons.append(f"{label}_context_actor_count_mismatch:{sid}")
        for pid in snap_projs:
            cell = ((snap_ps.get(pid) or {}).get(sid)) or {}
            ctx_p_t = len((cs.get("explicit_threads_by_project") or {}).get(pid) or [])
            if ctx_p_t != int(cell.get("explicit_thread_count") or 0):
                reasons.append(f"{label}_context_project_thread_count_mismatch:{pid}:{sid}")
            if sid != "codex":
                ctx_auth_actors = sum(1 for plist in (cs.get("actors") or {}).values() if pid in plist)
                if ctx_auth_actors != int(cell.get("authorized_actor_count") or 0):
                    reasons.append(f"{label}_context_actor_project_count_mismatch:{pid}:{sid}")

    return len(reasons) == 0, sorted(set(reasons))


def cmd_plan_delta(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    profile_path = discover_profile(args.profile)
    profile = load_json(profile_path)
    host_id = profile["host_id"]
    plugin_name = profile.get("chatgpt_plugin_name") or host_id
    before_path = Path(args.before).expanduser().resolve()
    after_path = Path(args.after).expanduser().resolve()
    before = load_json(before_path)
    after = load_json(after_path)
    raw_before_ctx = load_json(Path(args.before_policy_context).expanduser().resolve()) if args.before_policy_context else None
    raw_after_ctx = load_json(Path(args.after_policy_context).expanduser().resolve()) if args.after_policy_context else None

    if before.get("host_id") != host_id or after.get("host_id") != host_id:
        raise ValueError(f"Snapshot host_id mismatch with profile host_id={host_id!r}")

    policy_mode = (after.get("policy") or {}).get("mode") or "v1"

    # Validate v1 policy contexts strictly against paired snapshots BEFORE trusting them!
    policy_context_warnings: list[str] = []
    before_ctx = raw_before_ctx
    after_ctx = raw_after_ctx
    context_valid_by_source: dict[str, bool] = {sid: False for sid in CANONICAL_SOURCES}
    if policy_mode != "v2" and (raw_before_ctx is not None or raw_after_ctx is not None):
        if raw_before_ctx is None or raw_after_ctx is None:
            policy_context_warnings.append("incomplete_policy_context_pair_both_before_and_after_required")
            before_ctx = None
            after_ctx = None
        else:
            ok_b, errs_b = _validate_v1_context_against_snapshot(raw_before_ctx, before, "before")
            ok_a, errs_a = _validate_v1_context_against_snapshot(raw_after_ctx, after, "after")
            policy_context_warnings.extend(errs_b)
            policy_context_warnings.extend(errs_a)
            if not (ok_b and ok_a):
                before_ctx = None
                after_ctx = None
            else:
                for sid in CANONICAL_SOURCES:
                    b_sdig = ((before.get("sources") or {}).get(sid) or {}).get("source_scope_digest")
                    a_sdig = ((after.get("sources") or {}).get(sid) or {}).get("source_scope_digest")
                    b_cs = (raw_before_ctx.get("sources") or {}).get(sid)
                    a_cs = (raw_after_ctx.get("sources") or {}).get(sid)
                    # Anti-contradiction invariant: if R6 proves source_scope_digest changed,
                    # identical before/after contexts cannot explain the diff (stale/mismatched file)!
                    if b_sdig != a_sdig and b_cs == a_cs:
                        policy_context_warnings.append(
                            f"context_contradicts_changed_source_scope_digest:{sid} "
                            "(supplied before/after contexts are identical while snapshot source_scope_digest changed; "
                            "falling back to ambiguous_v1_attribution)"
                        )
                        context_valid_by_source[sid] = False
                    else:
                        context_valid_by_source[sid] = True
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

    # Exclude rule diffs (per project, exact added/removed rules!)
    exclude_changes: list[dict[str, Any]] = []
    for pid in added_pids:
        pos, neg = _split_excludes(after_projs[pid].get("exclude"))
        if pos or neg:
            exclude_changes.append({
                "project_id": pid,
                "kind": "added_project_with_excludes",
                "added_exclude_rules": pos,
                "removed_exclude_rules": [],
                "added_allowlist_rules": neg,
                "removed_allowlist_rules": [],
            })
    for pid in modified_pids:
        b_pos, b_neg = _split_excludes(before_projs[pid].get("exclude"))
        a_pos, a_neg = _split_excludes(after_projs[pid].get("exclude"))
        added_pos = [r for r in a_pos if r not in set(b_pos)]
        removed_pos = [r for r in b_pos if r not in set(a_pos)]
        added_neg = [r for r in a_neg if r not in set(b_neg)]
        removed_neg = [r for r in b_neg if r not in set(a_neg)]
        if added_pos or removed_pos or added_neg or removed_neg:
            exclude_changes.append({
                "project_id": pid,
                "kind": "modified_project_excludes",
                "added_exclude_rules": added_pos,
                "removed_exclude_rules": removed_pos,
                "added_allowlist_rules": added_neg,
                "removed_allowlist_rules": removed_neg,
            })

    # Source-level enable/disable transitions
    before_srcs = before.get("sources") or {}
    after_srcs = after.get("sources") or {}
    enabled_sources_added = [
        sid for sid in CANONICAL_SOURCES
        if not (before_srcs.get(sid) or {}).get("enabled") and (after_srcs.get(sid) or {}).get("enabled")
    ]
    disabled_sources_removed = [
        sid for sid in CANONICAL_SOURCES
        if (before_srcs.get(sid) or {}).get("enabled") and not (after_srcs.get(sid) or {}).get("enabled")
    ]

    # Project x Source cell classification (exact positive, negative, transition, unchanged, coarse-ripple, ambiguous!)
    before_ps = before.get("project_sources") or {}
    after_ps = after.get("project_sources") or {}
    positive_repo_agents: list[dict[str, Any]] = []
    revoked_repo_agents: list[dict[str, Any]] = []
    grant_mode_transition_threads: list[dict[str, Any]] = []
    host_level_unscoped_changes: list[dict[str, Any]] = []
    v1_unsupported_inheritance_warnings: list[str] = []
    unchanged_repo_agents: list[dict[str, Any]] = []
    coarse_source_ripple_only: list[dict[str, Any]] = []
    ambiguous_v1_attribution: list[dict[str, Any]] = []

    plan_adapter_caps: dict[str, dict[str, Any]] | None = None
    if policy_mode != "v2":
        if isinstance(after_ctx, dict) and isinstance(after_ctx.get("adapter_capabilities"), dict) and after_ctx.get("adapter_capabilities"):
            plan_adapter_caps = after_ctx["adapter_capabilities"]
        else:
            try:
                plan_adapter_caps = _inspect_runtime_adapter_capabilities(
                    Path(profile["runtime_dir"]).expanduser().resolve(),
                    profile["python_bin"],
                )
            except Exception:
                plan_adapter_caps = None

    def _source_supports_v1_inheritance(sid: str, ctx_src: dict[str, Any] | None = None) -> bool | None:
        if isinstance(ctx_src, dict) and isinstance(ctx_src.get("supports_v1_inheritance"), bool):
            return ctx_src["supports_v1_inheritance"]
        adapter_name = (ctx_src or {}).get("adapter") if isinstance(ctx_src, dict) else None
        val = _adapter_supports_v1_inheritance(plan_adapter_caps, sid, adapter_name)
        if val is not None:
            return val
        return True if sid == "codex" else None

    # Pre-detect per-source explicit change markers for v1 snapshot-only fallback
    source_has_direct_cell_flip: dict[str, bool] = {}
    for sid in CANONICAL_SOURCES:
        flipped = False
        for pid in common_pids:
            b_cell = ((before_ps.get(pid) or {}).get(sid)) or {}
            a_cell = ((after_ps.get(pid) or {}).get(sid)) or {}
            if (
                bool(b_cell.get("authorized")) != bool(a_cell.get("authorized"))
                or b_cell.get("grant_mode") != a_cell.get("grant_mode")
                or b_cell.get("authorized_actor_count") != a_cell.get("authorized_actor_count")
                or b_cell.get("explicit_thread_count") != a_cell.get("explicit_thread_count")
            ):
                flipped = True
                break
        source_has_direct_cell_flip[sid] = flipped

    for pid in sorted(after_projs):
        for sid in CANONICAL_SOURCES:
            a_cell = ((after_ps.get(pid) or {}).get(sid)) or {}
            b_cell = ((before_ps.get(pid) or {}).get(sid)) or {}
            a_auth = bool(a_cell.get("authorized"))
            b_auth = bool(b_cell.get("authorized"))

            if pid in added_pids:
                if a_auth:
                    positive_repo_agents.append({
                        "project_id": pid,
                        "project_name": after_projs[pid].get("name"),
                        "source_id": sid,
                        "grant_mode": a_cell.get("grant_mode"),
                        "item_scope_digest": a_cell.get("item_scope_digest"),
                        "change_reason": "added_project",
                    })
                continue

            # Common project: compare before vs after
            if b_auth and not a_auth:
                revoked_repo_agents.append({
                    "project_id": pid,
                    "project_name": after_projs[pid].get("name"),
                    "source_id": sid,
                    "previous_grant_mode": b_cell.get("grant_mode"),
                    "change_reason": (
                        "source_disabled" if sid in disabled_sources_removed else "project_source_revoked"
                    ),
                })
                continue

            if not b_auth and a_auth:
                positive_repo_agents.append({
                    "project_id": pid,
                    "project_name": after_projs[pid].get("name"),
                    "source_id": sid,
                    "grant_mode": a_cell.get("grant_mode"),
                    "item_scope_digest": a_cell.get("item_scope_digest"),
                    "change_reason": (
                        "source_enabled" if sid in enabled_sources_added else "project_source_granted"
                    ),
                })
                continue

            if not b_auth and not a_auth:
                continue

            # Both before and after are authorized
            if b_cell.get("item_scope_digest") == a_cell.get("item_scope_digest"):
                unchanged_repo_agents.append({
                    "project_id": pid,
                    "source_id": sid,
                    "item_scope_digest": a_cell.get("item_scope_digest"),
                })
                continue

            # Digest changed while both authorized -> localize carefully!
            b_hist_proj = (
                before_projs[pid].get("root"),
                before_projs[pid].get("auth_kind"),
                before_projs[pid].get("valid_worktree_ids"),
                before_projs[pid].get("invalid_worktree_states"),
            )
            a_hist_proj = (
                after_projs[pid].get("root"),
                after_projs[pid].get("auth_kind"),
                after_projs[pid].get("valid_worktree_ids"),
                after_projs[pid].get("invalid_worktree_states"),
            )
            hist_proj_changed = b_hist_proj != a_hist_proj
            proj_changed = before_projs[pid].get("project_scope_digest") != after_projs[pid].get("project_scope_digest")
            cell_fields_changed = (
                b_cell.get("grant_mode") != a_cell.get("grant_mode")
                or b_cell.get("authorized_actor_count") != a_cell.get("authorized_actor_count")
                or b_cell.get("explicit_thread_count") != a_cell.get("explicit_thread_count")
            )

            if before_ctx is not None and after_ctx is not None and policy_mode != "v2" and context_valid_by_source.get(sid):
                b_sig = _v1_cell_signature(before_ctx, pid, sid)
                a_sig = _v1_cell_signature(after_ctx, pid, sid)
                if not hist_proj_changed and b_sig == a_sig:
                    coarse_source_ripple_only.append({
                        "project_id": pid,
                        "source_id": sid,
                        "reason": (
                            "project_file_exclude_or_candidate_only_change_history_scope_unchanged"
                            if proj_changed
                            else "v1_source_digest_ripple_only_project_grant_unchanged"
                        ),
                    })
                    continue
                old_t = set(b_sig.get("explicit_threads") or [])
                new_t = set(a_sig.get("explicit_threads") or [])
                added_t = sorted(new_t - old_t)
                removed_t = sorted(old_t - new_t)

                a_src_ctx = (after_ctx.get("sources") or {}).get(sid) or {}
                supports_inh = _source_supports_v1_inheritance(sid, a_src_ctx)
                after_has_supported_inheritance = (
                    bool(a_sig.get("inherit_projects"))
                    and supports_inh is True
                    and (sid == "codex" or bool(a_sig.get("granting_actors")))
                )
                unsupported_inh_after = bool(a_sig.get("inherit_projects")) and supports_inh is not True
                a_denied_hashes = set(a_sig.get("denied_threads_sha256") or [])

                denied_removed_t = [t for t in removed_t if sha256_bytes(t.encode("utf-8")) in a_denied_hashes]
                non_denied_removed_t = [t for t in removed_t if t not in set(denied_removed_t)]

                transitioned_t: list[str] = []
                if denied_removed_t:
                    revoked_repo_agents.append({
                        "project_id": pid,
                        "project_name": after_projs[pid].get("name"),
                        "source_id": sid,
                        "removed_explicit_threads": denied_removed_t,
                        "change_reason": "explicit_thread_denied",
                    })
                if non_denied_removed_t:
                    if after_has_supported_inheritance:
                        # Grant-mode transition (explicit -> supported project inheritance):
                        # NEVER assume all removed IDs are revoked AND NEVER assume all remain readable!
                        transitioned_t = non_denied_removed_t
                        grant_mode_transition_threads.append({
                            "project_id": pid,
                            "project_name": after_projs[pid].get("name"),
                            "source_id": sid,
                            "transitioned_explicit_threads": transitioned_t,
                            "previous_grant_mode": b_cell.get("grant_mode"),
                            "after_grant_mode": a_cell.get("grant_mode"),
                            "supports_v1_inheritance": True,
                            "transition_classification": "attribution_dependent_explicit_to_inherited",
                            "may_reuse_as_representative_sample_if_attribution_matches": True,
                        })
                    elif unsupported_inh_after:
                        revoked_repo_agents.append({
                            "project_id": pid,
                            "project_name": after_projs[pid].get("name"),
                            "source_id": sid,
                            "removed_explicit_threads": non_denied_removed_t,
                            "change_reason": "explicit_thread_lost_v1_inheritance_unsupported",
                        })
                        v1_unsupported_inheritance_warnings.append(
                            f"{pid} × {sid}: adapter declares supports_inheritance={supports_inh!r} in local runtime; "
                            "in v1 mode threads removed from explicit `threads` cannot be read via inherit_projects."
                        )
                    else:
                        revoked_repo_agents.append({
                            "project_id": pid,
                            "project_name": after_projs[pid].get("name"),
                            "source_id": sid,
                            "removed_explicit_threads": non_denied_removed_t,
                            "change_reason": "explicit_thread_revoked_or_replaced",
                        })

                if added_t or hist_proj_changed or b_sig.get("inherit_projects") != a_sig.get("inherit_projects") or b_sig.get("granting_actors") != a_sig.get("granting_actors"):
                    if unsupported_inh_after and not added_t and not a_sig.get("explicit_threads"):
                        v1_unsupported_inheritance_warnings.append(
                            f"{pid} × {sid}: configured with inherit_projects=true and 0 explicit threads, but local "
                            f"runtime adapter declares supports_inheritance={supports_inh!r} (unfulfillable in v1)."
                        )
                    else:
                        positive_repo_agents.append({
                            "project_id": pid,
                            "project_name": after_projs[pid].get("name"),
                            "source_id": sid,
                            "grant_mode": a_cell.get("grant_mode"),
                            "added_explicit_threads": added_t,
                            "transitioned_explicit_threads": transitioned_t,
                            "item_scope_digest": a_cell.get("item_scope_digest"),
                            "change_reason": (
                                "explicit_thread_added_or_replaced"
                                if added_t
                                else ("grant_mode_transition_to_inherited" if transitioned_t else "project_or_grant_scope_changed")
                            ),
                        })
                continue

            # File-only change on project (exclude/candidate_directory changed while worktree/root & source unchanged)
            if proj_changed and not hist_proj_changed and not cell_fields_changed:
                b_src_d = (before_srcs.get(sid) or {}).get("source_scope_digest")
                a_src_d = (after_srcs.get(sid) or {}).get("source_scope_digest")
                if b_src_d == a_src_d:
                    coarse_source_ripple_only.append({
                        "project_id": pid,
                        "source_id": sid,
                        "reason": "project_file_exclude_or_candidate_only_change_history_scope_unchanged",
                    })
                    continue

            # Snapshot-only fallback (no v1 policy context supplied)
            if hist_proj_changed or cell_fields_changed:
                a_is_inherit = a_cell.get("grant_mode") == "v1_inherit_projects"
                supports_inh = _source_supports_v1_inheritance(sid)
                if (b_cell.get("explicit_thread_count") or 0) > (a_cell.get("explicit_thread_count") or 0):
                    if a_is_inherit and supports_inh is True:
                        ambiguous_v1_attribution.append({
                            "project_id": pid,
                            "project_name": after_projs[pid].get("name"),
                            "source_id": sid,
                            "grant_mode": a_cell.get("grant_mode"),
                            "reason": (
                                "Explicit threads decreased while transitioning to supported project inheritance without "
                                "paired v1 policy contexts; supply --before-policy-context and --after-policy-context "
                                "to distinguish true revocations from attribution-dependent grant-mode transitions."
                            ),
                        })
                    else:
                        revoked_repo_agents.append({
                            "project_id": pid,
                            "project_name": after_projs[pid].get("name"),
                            "source_id": sid,
                            "change_reason": "explicit_thread_count_decreased",
                        })
                positive_repo_agents.append({
                    "project_id": pid,
                    "project_name": after_projs[pid].get("name"),
                    "source_id": sid,
                    "grant_mode": a_cell.get("grant_mode"),
                    "item_scope_digest": a_cell.get("item_scope_digest"),
                    "change_reason": "project_or_cell_grant_changed",
                })
                continue

            # v1 coarse source_scope_digest ripple where cell's own counts/mode/project did NOT change
            if policy_mode != "v2":
                b_src = before_srcs.get(sid) or {}
                a_src = after_srcs.get(sid) or {}
                explicit_n = a_cell.get("explicit_thread_count") or 0
                same_count_thread_risk = (
                    explicit_n > 0
                    and (b_src.get("explicit_thread_count") == a_src.get("explicit_thread_count"))
                    and not source_has_direct_cell_flip.get(sid)
                )
                denied_changed = b_src.get("denied_count") != a_src.get("denied_count")
                if same_count_thread_risk or denied_changed or not source_has_direct_cell_flip.get(sid):
                    ambiguous_v1_attribution.append({
                        "project_id": pid,
                        "project_name": after_projs[pid].get("name"),
                        "source_id": sid,
                        "grant_mode": a_cell.get("grant_mode"),
                        "explicit_thread_count": explicit_n,
                        "reason": (
                            "v1 source_scope_digest changed without per-project count change; snapshot fields alone "
                            "cannot localize which project's explicit thread/denied rule changed. Supply "
                            "--before-policy-context and --after-policy-context (from capture-baseline) or inspect "
                            "the local v1 config diff before deciding positive/negative targets."
                        ),
                    })
                else:
                    # Another project flipped in this source while this project's own auth/mode/actor count/explicit count stayed unchanged
                    coarse_source_ripple_only.append({
                        "project_id": pid,
                        "source_id": sid,
                        "reason": (
                            "Another project's authorization flipped in this v1 source; this project's own grant_mode, "
                            "actor count, explicit thread count, and project_scope_digest did not change. "
                            "R6 marks old ledger stale at source level, but no business re-test is expanded here."
                        ),
                    })
            else:
                # In v2, source_scope_digest changed (e.g. path_alias/exception/denied_threads/legacy_history)
                positive_repo_agents.append({
                    "project_id": pid,
                    "project_name": after_projs[pid].get("name"),
                    "source_id": sid,
                    "grant_mode": a_cell.get("grant_mode"),
                    "item_scope_digest": a_cell.get("item_scope_digest"),
                    "change_reason": "v2_source_scope_changed",
                })

    # Host-level unscoped explicit thread diffs (v1 Codex `project_id: null`):
    # NEVER fold into project matrix; emit targeted host-level verification preserving unscoped semantics!
    if policy_mode != "v2":
        if before_ctx is not None and after_ctx is not None and context_valid_by_source.get("codex"):
            b_codex_ctx = (before_ctx.get("sources") or {}).get("codex") or {}
            a_codex_ctx = (after_ctx.get("sources") or {}).get("codex") or {}
            b_unscoped = set(b_codex_ctx.get("unscoped_explicit_threads") or [])
            a_unscoped = set(a_codex_ctx.get("unscoped_explicit_threads") or [])
            removed_unscoped = sorted(b_unscoped - a_unscoped)
            added_unscoped = sorted(a_unscoped - b_unscoped)
            a_codex_denied = set(a_codex_ctx.get("denied_threads_sha256") or [])
            codex_inh_active = bool(a_codex_ctx.get("inherit_projects")) and (_source_supports_v1_inheritance("codex", a_codex_ctx) is True)
            if removed_unscoped or added_unscoped:
                denied_unscoped = [t for t in removed_unscoped if sha256_bytes(t.encode("utf-8")) in a_codex_denied]
                non_denied_unscoped = [t for t in removed_unscoped if t not in set(denied_unscoped)]
                host_level_unscoped_changes.append({
                    "scope_level": "host_unscoped",
                    "project_id": None,
                    "source_id": "codex",
                    "removed_unscoped_threads": removed_unscoped,
                    "denied_unscoped_threads": denied_unscoped,
                    "non_denied_removed_unscoped_threads": non_denied_unscoped,
                    "added_unscoped_threads": added_unscoped,
                    "codex_project_inheritance_active": codex_inh_active,
                    "may_remain_visible_via_project_inheritance": bool(codex_inh_active and non_denied_unscoped),
                })
        else:
            b_codex_total = int((before_srcs.get("codex") or {}).get("explicit_thread_count") or 0)
            a_codex_total = int((after_srcs.get("codex") or {}).get("explicit_thread_count") or 0)
            b_codex_proj = sum(int(((before_ps.get(p) or {}).get("codex") or {}).get("explicit_thread_count") or 0) for p in before_projs)
            a_codex_proj = sum(int(((after_ps.get(p) or {}).get("codex") or {}).get("explicit_thread_count") or 0) for p in after_projs)
            b_unscoped_cnt = max(0, b_codex_total - b_codex_proj)
            a_unscoped_cnt = max(0, a_codex_total - a_codex_proj)
            if b_unscoped_cnt != a_unscoped_cnt:
                ambiguous_v1_attribution.append({
                    "scope_level": "host_unscoped",
                    "project_id": None,
                    "source_id": "codex",
                    "unscoped_explicit_count_before": b_unscoped_cnt,
                    "unscoped_explicit_count_after": a_unscoped_cnt,
                    "reason": (
                        "Host-level unscoped (project_id=null) Codex explicit thread count changed without paired "
                        "v1 policy contexts; supply --before-policy-context and --after-policy-context to target "
                        "the exact host-level UUID(s) without expanding into project matrix cells."
                    ),
                })

    # Capability diffs (filter out disabled->disabled downstream digest ripples!)
    before_caps = before.get("capabilities") or {}
    after_caps = after.get("capabilities") or {}
    changed_caps: list[dict[str, Any]] = []
    disabled_downstream_ripples: list[str] = []
    unchanged_caps: list[str] = []
    for cid, cur in sorted(after_caps.items()):
        if cid == "agent_history":
            continue
        prev = before_caps.get(cid) or {}
        eb = bool(prev.get("enabled"))
        ea = bool(cur.get("enabled"))
        digest_diff = prev.get("capability_scope_digest") != cur.get("capability_scope_digest")
        if not eb and not ea:
            if digest_diff:
                disabled_downstream_ripples.append(cid)
            else:
                unchanged_caps.append(cid)
            continue
        if eb != ea or digest_diff:
            b_pids = set(prev.get("authorized_project_ids") or [])
            a_pids = set(cur.get("authorized_project_ids") or [])
            changed_caps.append({
                "capability_id": cid,
                "enabled_before": eb,
                "enabled_after": ea,
                "transition": (
                    "enabled" if (not eb and ea)
                    else ("disabled" if (eb and not ea) else "scope_changed_while_enabled")
                ),
                "activation_model": cur.get("activation_model"),
                "authorized_project_count_before": len(b_pids),
                "authorized_project_count_after": len(a_pids),
                "added_project_ids": sorted(a_pids - b_pids),
                "removed_project_ids": sorted(b_pids - a_pids),
                "capability_scope_digest": cur.get("capability_scope_digest"),
            })
        else:
            unchanged_caps.append(cid)

    sec_before = (before.get("policy") or {}).get("host_security_boundary_digest")
    sec_after = (after.get("policy") or {}).get("host_security_boundary_digest")
    sec_changed = sec_before != sec_after

    started_at = utc_now_iso()
    required_checks: list[dict[str, Any]] = []
    optional_checks: list[dict[str, Any]] = []
    prompt_lines: list[str] = []
    step_no = 1

    # 1) Project listing when projects were added or removed
    if added_pids or removed_pids:
        prompt_lines.append(
            f"{step_no}. 项目清单核验：调用 `list_projects`，列出当前可见的全部项目 ID 与名称（核对总数应为 {len(after_projs)} 个，确认新增项已出现、撤销项已消失）。"
        )
        step_no += 1

    # 2) Revoked project(s): mode-aware refusal semantics + SEPARATE file refusal AND history refusal!
    if removed_pids:
        any_history_enabled = any((after_srcs.get(sid) or {}).get("enabled") for sid in CANONICAL_SOURCES)
        removed_desc = "、".join(f"`{pid}`" for pid in removed_pids)
        if policy_mode == "v2":
            file_code_hint = "v2 统一策略通常返回 `scope_revoked`（或按入口返回 `unknown_project`）"
            expected_file_codes = ["scope_revoked", "unknown_project"]
        else:
            file_code_hint = "v1 目录移除后 `list_files`/`read_file` 通常返回 `[unknown_project]` 而非 `scope_revoked`"
            expected_file_codes = ["unknown_project", "access_denied"]
        prompt_lines.append(
            f"{step_no}. 撤权文件隔离核验（`policy_mode={policy_mode}`）：对已撤销项目 {removed_desc} 分别直接调用 `list_files`，原文保留并返回服务端原始拒绝错误码与消息（{file_code_hint}；按当前模式、调用种类、已确认撤销变更及实际零文件正文交付综合判断；认证/OAuth、隧道/网络、误连主机或超时均不可视为撤权通过）。"
        )
        step_no += 1
        if any_history_enabled:
            prompt_lines.append(
                f"{step_no}. 撤权历史隔离核验（`policy_mode={policy_mode}`）：对已撤销项目 {removed_desc} 分别尝试检索 Agent 历史会话，原文保留并返回服务端原始拒绝错误码与消息（确认 fail-closed 拒绝且零历史正文交付；不可用文件拒绝代替历史拒绝，认证/网络/超时错误不可视为撤权通过）。"
            )
            step_no += 1
        required_checks.append({
            "check_kind": "revoked_project_verification",
            "revoked_projects": removed_pids,
            "verifies_files": True,
            "verifies_history": any_history_enabled,
            "expected_refusal_semantics": {
                "policy_mode": policy_mode,
                "file_call_expected_codes": expected_file_codes,
                "preserve_raw_error_code": True,
                "require_zero_content_delivered": True,
                "non_qualifying_errors": [
                    "auth_or_oauth_failure",
                    "tunnel_or_network_error",
                    "wrong_host_or_plugin",
                    "timeout_or_no_response",
                ],
                "no_extrapolation_note": (
                    "Judge refusal by policy_mode, tool call kind, confirmed revocation diff, and zero content "
                    "delivered while preserving the exact raw server error code. Never extrapolate file refusal "
                    "to history refusal or mid-pagination revocation."
                ),
            },
            "ledger_mapping_note": (
                "Record factual observations (with exact raw server error code and call kind) in `$RUN_DIR/REPORT.md`. "
                "For formal ledger entries: `unauthorized_project_isolation` requires list absence + direct read refusal; "
                "`revocation_and_denied_threads` requires BOTH file AND history revocation proof "
                "(and note explicitly if mid-pagination / denied_threads was not exercised — never over-claim)."
            ),
            "optional_ledger_templates": {
                "unauthorized_project_isolation": _build_record_template(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "negative_security", check_id="unauthorized_project_isolation",
                ),
                "revocation_and_denied_threads": _build_record_template(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "negative_security", check_id="revocation_and_denied_threads",
                ),
            },
        })

    # 3) Revoked single (project, source) cells, disabled sources, or truly revoked explicit threads
    if revoked_repo_agents:
        rev_parts = []
        for item in revoked_repo_agents:
            if item.get("removed_explicit_threads"):
                tlist = ", ".join(item["removed_explicit_threads"])
                rev_parts.append(f"`{item['project_id']} × {item['source_id']}` 旧显式线程 `{tlist}`")
            else:
                rev_parts.append(f"`{item['project_id']} × {item['source_id']}`")
        prompt_lines.append(
            f"{step_no}. 历史授权撤销/停用拒绝核验：针对已确认撤销或停用的历史范围（{'、'.join(rev_parts)}），分别尝试在对应项目与来源检索/读取历史，原文保留服务端拒绝错误码或禁用状态（确认零会话正文交付；认证/网络/超时错误不可计作撤权通过）。"
        )
        step_no += 1
        for item in revoked_repo_agents:
            required_checks.append({
                "check_kind": "revoked_history_access",
                "target_type": "operational_negative_report",
                **item,
                "ledger_mapping_note": (
                    "Revoked/disabled history cells have no active repo_agent ledger slot (or are not_authorized); "
                    "record verified refusal facts (preserving raw error code) in `$RUN_DIR/REPORT.md` bound to frozen snapshot."
                ),
            })

    # 3b) Grant-mode transitions (explicit -> supported project inheritance, attribution-dependent!)
    if grant_mode_transition_threads:
        tr_parts = []
        for item in grant_mode_transition_threads:
            tlist = ", ".join(item["transitioned_explicit_threads"])
            tr_parts.append(f"`{item['project_id']} × {item['source_id']}` 原显式线程 `{tlist}`")
        prompt_lines.append(
            f"{step_no}. 授权方式切换核验（显式→项目继承，按真实归属判定，勿预设必拒或必可读）：针对 {'、'.join(tr_parts)}，先确认该来源已按项目继承生效；分别核查上述移出显式清单的线程 ID 在新继承方式下的实际可见性——若该线程原生工作区确属对应项目，应仍可通过项目继承正常读取（并可直接作为该组合 1 条代表性正向样本，无需重复另抽）；若原生归属不匹配对应项目或归属未证实，则确认其不再返回正文或如实登记归属待核，禁止笼统推定全部失权或全部可读。"
        )
        step_no += 1
        for item in grant_mode_transition_threads:
            required_checks.append({
                "check_kind": "grant_mode_transition_verification",
                "target_type": "operational_transition_check",
                **item,
                "verification_policy": (
                    "Explicit thread(s) were removed while transitioning to supported project inheritance and were NOT "
                    "added to denied_threads. Do NOT assume every removed ID is revoked, and do NOT assume every ID "
                    "remains readable. Check native attribution and actual visibility: if attribution matches the "
                    "project, the thread may remain readable and serve as the 1 representative positive sample for "
                    "this (project, source) cell; otherwise verify refusal or record honest attribution_unverified."
                ),
            })

    # 3c) Host-level unscoped explicit thread changes (v1 Codex `project_id: null`, kept outside project matrix!)
    for hc in host_level_unscoped_changes:
        if hc["removed_unscoped_threads"]:
            tlist = ", ".join(hc["removed_unscoped_threads"])
            if hc["may_remain_visible_via_project_inheritance"]:
                vis_clause = (
                    "注意：当前 Codex 已开启项目继承，请区分「主机级显式入口已撤销」与「最终有效可见性」——"
                    "若该线程原生工作区恰落在某已授权项目根下，可能仍可通过该项目继承入口可读；"
                    "否则直接按该 UUID 检索/读取应被拒绝且零正文返回。严禁虚构项目归属或顺带重测未变更项目。"
                )
            else:
                vis_clause = (
                    "直接按该 UUID 检索/读取应返回拒绝错误码且零正文交付；保留主机级无归属语义，"
                    "严禁虚构项目归属或顺带重测未变更项目（认证/网络/超时错误不可计作撤权通过）。"
                )
            prompt_lines.append(
                f"{step_no}. 主机级无归属显式授权撤销核验（`project_id=null`，不摊入项目矩阵）：针对已移出的主机级 Codex 显式线程 `{tlist}`，尝试按原 UUID 定向查询/读取并保留原始返回；{vis_clause}"
            )
            step_no += 1
            required_checks.append({
                "check_kind": "host_unscoped_explicit_thread_revoked",
                "target_type": "operational_host_level_check",
                "scope_level": "host_unscoped",
                "project_id": None,
                "source_id": "codex",
                "removed_unscoped_threads": hc["removed_unscoped_threads"],
                "denied_unscoped_threads": hc["denied_unscoped_threads"],
                "explicit_entry_revoked": True,
                "codex_project_inheritance_active": hc["codex_project_inheritance_active"],
                "may_remain_visible_via_project_inheritance": hc["may_remain_visible_via_project_inheritance"],
                "effective_visibility_note": (
                    "Host-level unscoped (project_id=null) explicit grant removed; keep outside project matrix and "
                    "do not fabricate project attribution. When Codex project inheritance is active and the thread "
                    "was not added to denied_threads, distinguish explicit-entry removal from final effective "
                    "visibility via any authorized project's inherited roots."
                ),
            })
        if hc["added_unscoped_threads"]:
            tlist = ", ".join(hc["added_unscoped_threads"])
            prompt_lines.append(
                f"{step_no}. 主机级无归属显式授权新增核验（`project_id=null`，不摊入项目矩阵）：针对新增的主机级 Codex 显式线程 `{tlist}`，按 UUID 读取到末页并核对原生内容，不摊入未变更项目矩阵。"
            )
            step_no += 1
            required_checks.append({
                "check_kind": "host_unscoped_explicit_thread_added",
                "target_type": "operational_host_level_check",
                "scope_level": "host_unscoped",
                "project_id": None,
                "source_id": "codex",
                "added_unscoped_threads": hc["added_unscoped_threads"],
            })

    # Also catch globally disabled source even if no project cells existed before
    already_covered_disabled_srcs = {r["source_id"] for r in revoked_repo_agents}
    for sid in disabled_sources_removed:
        if sid not in already_covered_disabled_srcs:
            prompt_lines.append(
                f"{step_no}. 全局来源停用核验：尝试按来源 `{sid}` 查询历史，原文保留服务端错误码并确认该来源已禁用、拒绝返回任何会话。"
            )
            step_no += 1
            required_checks.append({
                "check_kind": "disabled_source_refusal",
                "source_id": sid,
                "ledger_mapping_note": "Record verified source-disabled refusal in `$RUN_DIR/REPORT.md`.",
            })

    # 4) Capability transitions (DISABLED capabilities MUST get negative refusal checks; ENABLED write/export split into read-only vs Owner-confirmed!)
    file_cap_after = after_caps.get("project_files_read") or {}
    file_accessible = list(file_cap_after.get("authorized_project_ids") or [])
    pfr_changed = any(c["capability_id"] == "project_files_read" for c in changed_caps)
    if file_cap_after.get("enabled") and (pfr_changed or added_pids or modified_pids):
        rep_pid = (
            added_pids[0] if added_pids and added_pids[0] in file_accessible
            else (
                modified_pids[0] if modified_pids and modified_pids[0] in file_accessible
                else (file_accessible[0] if file_accessible else None)
            )
        )
        if rep_pid:
            prompt_lines.append(
                f"{step_no}. 文件读取正向核验：在项目 `{rep_pid}` 中列出根目录并读取 1 个实际存在的公开非敏感文本文件（如 `README.md`、`LICENSE` 或 `.gitignore`），返回文件路径、字节数、SHA-256 及前/后各 2 行内容供本机校验。"
            )
            step_no += 1
            required_checks.append({
                "check_kind": "capability_positive_read",
                "target_type": "capability",
                "capability_id": "project_files_read",
                "representative_project_id": rep_pid,
                "reason": "project_files_read authorized project scope changed",
                "record_cmd_template": _build_record_template(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "capability", capability_id="project_files_read", tested_project=rep_pid,
                ),
            })

    for cap in changed_caps:
        cid = cap["capability_id"]
        if cid == "project_files_read":
            continue
        trans = cap["transition"]
        if trans == "disabled":
            prompt_lines.append(
                f"{step_no}. 能力关闭拒绝核验：能力 `{cid}` 已由启用改为禁用；请确认工具列表中该能力不可用，或尝试调用时被服务端明确拒绝（保留原始错误码，不执行任何写入/导出）。"
            )
            step_no += 1
            required_checks.append({
                "check_kind": "capability_disabled_refusal",
                "capability_id": cid,
                "transition": "disabled",
                "ledger_mapping_note": (
                    "Disabled capability turns `not_authorized` in dashboard; record verified refusal/absence in `$RUN_DIR/REPORT.md`."
                ),
            })
        elif trans == "enabled":
            prompt_lines.append(
                f"{step_no}. 新启用能力只读可见性核验：能力 `{cid}` 已新启用（尚未授权执行实际写入/交付）；请先仅做只读确认该能力已在工具列表可见/就绪，不要执行实际文件保存或原件交付。"
            )
            step_no += 1
            required_checks.append({
                "check_kind": "capability_enabled_readonly_check",
                "capability_id": cid,
                "transition": "enabled",
                "requires_explicit_owner_confirm_for_delivery": True,
                "note": (
                    "Read-only tool availability check only. Actual file write/save/export delivery requires "
                    "separate explicit Owner confirmation before testing and recording."
                ),
                "record_cmd_template": _build_record_template(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "capability", capability_id=cid, tested_project=(file_accessible[0] if file_accessible else "<PROJECT_ID>"),
                ),
            })
        else:
            # Capability remained enabled while authorized project set narrowed/changed.
            removed_cap_pids = [p for p in (cap.get("removed_project_ids") or []) if p in after_projs]
            added_cap_pids = [p for p in (cap.get("added_project_ids") or []) if p in after_projs]
            if removed_cap_pids:
                rem_desc = "、".join(f"`{p}`" for p in removed_cap_pids)
                if cid == "candidate_markdown":
                    prompt_lines.append(
                        f"{step_no}. 单项目候选目录收窄核验（零落盘）：对项目 {rem_desc} 发起无落盘候选预览（`preview_only`，绝不确认写入），确认服务端明确拒绝（而非返回 `preview_only`，零文件落盘）；若本次不希望调用候选工具，请按诚实覆盖缺口登记，不可仅以普通文件正向读取代替。"
                    )
                else:
                    prompt_lines.append(
                        f"{step_no}. 单项目能力收窄核验：能力 `{cid}` 已从项目 {rem_desc} 移出（其余保留项目维持原状）；请通过无副作用拒绝检查确认 {rem_desc} 不再具备 `{cid}` 权限，不可仅以普通文件正向读取代替覆盖。"
                    )
                step_no += 1
                required_checks.append({
                    "check_kind": "capability_project_narrowed_check",
                    "capability_id": cid,
                    "narrowed_project_ids": removed_cap_pids,
                    "zero_side_effect_required": True,
                    "ledger_mapping_note": (
                        "For `candidate_markdown`, `list_projects` only returns id/name in v0.5.8; verify narrowing "
                        "via a no-write candidate preview (`preview_only` when allowed, explicit rejection when revoked) "
                        "without confirming any file write, or document the explicit coverage gap honestly rather than "
                        "substituting positive `project_files_read`."
                    ),
                })
            if added_cap_pids or not removed_cap_pids:
                optional_checks.append({
                    "target_type": "capability",
                    "capability_id": cid,
                    "added_project_ids": added_cap_pids,
                    "reason": (
                        "Capability remained enabled with updated/expanded project set; do NOT trigger actual "
                        "writes/exports unless Owner explicitly requests testing this write/export capability."
                    ),
                })

    # 5) Exact exclude-rule changes ONLY (NEVER test an unrelated project's old exclude rule!)
    for ec in exclude_changes:
        pid = ec["project_id"]
        if ec["added_exclude_rules"]:
            probes = [_probe_path_for_exclude_rule(r) for r in ec["added_exclude_rules"][:2]]
            probe_desc = "、".join(f"`{p}`" for p in probes)
            prompt_lines.append(
                f"{step_no}. 新增排除规则核验：在项目 `{pid}` 中尝试读取新增排除路径 {probe_desc}，返回服务端原始错误码（确认返回 `configured_exclusion`，无正文返回）。"
            )
            step_no += 1
            required_checks.append({
                "check_kind": "exclude_rule_added_refusal",
                "target_type": "negative_security",
                "check_id": "private_exclude_isolation",
                "project_id": pid,
                "added_exclude_rules": ec["added_exclude_rules"],
                "probe_paths": probes,
                "record_cmd_template": _build_record_template(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "negative_security", check_id="private_exclude_isolation",
                ),
            })
        if ec["removed_allowlist_rules"]:
            probes = [_probe_path_for_exclude_rule(r.lstrip("!")) for r in ec["removed_allowlist_rules"][:2]]
            probe_desc = "、".join(f"`{p}`" for p in probes)
            prompt_lines.append(
                f"{step_no}. 撤销排除例外（收窄子目录）拒绝核验：项目 `{pid}` 撤销了原白名单例外（`{', '.join(ec['removed_allowlist_rules'])}`）；请尝试读取已重新受排除保护的路径 {probe_desc}，返回服务端原始错误码（确认返回 `configured_exclusion`，零正文泄露；不可仅用普通文件正向读取代替）。"
            )
            step_no += 1
            required_checks.append({
                "check_kind": "exclude_exception_revoked_refusal",
                "target_type": "negative_security",
                "check_id": "private_exclude_isolation",
                "project_id": pid,
                "removed_allowlist_rules": ec["removed_allowlist_rules"],
                "probe_paths": probes,
                "record_cmd_template": _build_record_template(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "negative_security", check_id="private_exclude_isolation",
                ),
            })
        if ec["removed_exclude_rules"] or ec["added_allowlist_rules"]:
            rules_desc = ", ".join(ec["removed_exclude_rules"] + ec["added_allowlist_rules"])
            prompt_lines.append(
                f"{step_no}. 排除放开边界核验：项目 `{pid}` 调整了排除/白名单例外（`{rules_desc}`），请确认目标可读路径现已可列出/读取且其余排除路径仍受保护。"
            )
            step_no += 1
            required_checks.append({
                "check_kind": "exclude_rule_relaxed_check",
                "project_id": pid,
                "removed_exclude_rules": ec["removed_exclude_rules"],
                "added_allowlist_rules": ec["added_allowlist_rules"],
            })

    # 6) Positive repo_agent history checks (ONLY truly added/changed cells, max 1 representative session!)
    if positive_repo_agents:
        cells_parts = []
        for c in positive_repo_agents:
            if c.get("added_explicit_threads"):
                cells_parts.append(f"`{c['project_id']} × {c['source_id']}` 新显式线程 `{', '.join(c['added_explicit_threads'])}`")
            elif c.get("transitioned_explicit_threads"):
                cells_parts.append(
                    f"`{c['project_id']} × {c['source_id']}`（若原显式线程 `{', '.join(c['transitioned_explicit_threads'])}` 归属相同且经继承可读，可直接复用为本组代表样本）"
                )
            else:
                cells_parts.append(f"`{c['project_id']} × {c['source_id']}`")
        prompt_lines.append(
            f"{step_no}. 新增/变更历史正向核验（仅测变更项，每组最多 1 条代表性真实业务会话）：针对 {'、'.join(cells_parts)}，先列出可用会话；对存在真实业务会话的组合，仅选取最新 1 条（或复用上一步归属匹配的切换线程）读取到末页（`has_more=false`），返回标题、页数、消息数及首末轮摘要供本机原生核对。"
        )
        step_no += 1
        for c in positive_repo_agents:
            required_checks.append({
                "check_kind": "repo_agent_positive_history",
                "target_type": "repo_agent",
                "project_id": c["project_id"],
                "source_id": c["source_id"],
                "reason": c["change_reason"],
                "added_explicit_threads": c.get("added_explicit_threads"),
                "may_reuse_transitioned_threads": c.get("transitioned_explicit_threads") or [],
                "native_audit_note": (
                    "If MCP returns 0 hits, DO NOT mark `verified_no_sample` from MCP or `preview_coverage` alone. "
                    "Inspect native local storage independently (read-only) first; mark `coverage_unconfirmed` if "
                    "coverage/association is incomplete, `failed` (`mcp_missing_native_session`) if a valid native "
                    "business session exists, or `verified_no_sample` ONLY after independent native audit confirms zero samples."
                ),
                "record_cmd_template": _build_record_template(
                    profile_path, profile["repo_dir"], profile["python_bin"], host_id, after_path, started_at,
                    "repo_agent", project_id=c["project_id"], source_id=c["source_id"],
                ),
            })

    # 7) Host-wide boundary refresh note (optional, NEVER conflated with actual diff!)
    if sec_changed and not exclude_changes:
        optional_checks.append({
            "target_type": "negative_security",
            "check_id": "private_exclude_isolation",
            "reason": (
                "No project exclude rules changed in this diff; R6 marks old host-level badge stale due to "
                "`host_security_boundary_digest` change. Do NOT re-test unrelated project excludes unless Owner "
                "explicitly requests refreshing host-wide security badges."
            ),
        })
    if sec_changed:
        optional_checks.append({
            "target_type": "negative_security",
            "check_id": "non_public_content_redaction",
            "reason": (
                "Host security boundary digest changed; keep honestly `stale`/`coverage_unconfirmed` unless Owner "
                "requests a full redaction audit."
            ),
        })

    if prompt_lines:
        final_prompt = "\n".join([
            f"请仅使用「{plugin_name}」插件完成本次最小增量权限核验（不要猜测，逐项如实返回服务端原始工具结果与原始错误码，不执行未授权写入或导出）：",
            *prompt_lines,
        ])
    else:
        final_prompt = ""

    plan = {
        "ok": True,
        "generated_at_utc": started_at,
        "host_id": host_id,
        "policy_mode": policy_mode,
        "chatgpt_plugin_name": plugin_name,
        "v1_policy_context_used": bool(before_ctx is not None and after_ctx is not None and not policy_context_warnings),
        "policy_context_warnings": policy_context_warnings,
        "v1_unsupported_inheritance_warnings": sorted(set(v1_unsupported_inheritance_warnings)),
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
            "exclude_changes": exclude_changes,
            "enabled_sources_added": enabled_sources_added,
            "disabled_sources_removed": disabled_sources_removed,
            "positive_repo_agent_cells": positive_repo_agents,
            "revoked_repo_agent_cells": revoked_repo_agents,
            "grant_mode_transition_threads": grant_mode_transition_threads,
            "host_level_unscoped_thread_changes": host_level_unscoped_changes,
            "unchanged_repo_agent_cell_count": len(unchanged_repo_agents),
            "coarse_source_ripple_only": coarse_source_ripple_only,
            "ambiguous_v1_attribution": ambiguous_v1_attribution,
            "changed_capabilities": changed_caps,
            "disabled_downstream_capability_ripples": disabled_downstream_ripples,
            "unchanged_capabilities": unchanged_caps,
            "security_boundary_changed": sec_changed,
        },
        "guardrail_summary": {
            "unchanged_repo_agent_cells_skipped": len(unchanged_repo_agents) + len(coarse_source_ripple_only),
            "ambiguous_v1_cells_needing_context": len(ambiguous_v1_attribution),
            "required_delta_checks_count": len(required_checks),
            "optional_not_expanded_count": len(optional_checks),
            "policy": (
                "Test only genuinely changed/added/revoked/transitioned targets in exact direction (positive, "
                "negative, attribution-dependent transition, or host-unscoped); never test unrelated old excludes; "
                "preserve raw server error codes; never pre-fill positive or independent/owner verdicts; "
                "never derive verified_no_sample from MCP search alone."
            ),
        },
        "required_delta_checks": required_checks,
        "ambiguous_v1_attribution_requires_resolution": ambiguous_v1_attribution,
        "optional_not_expanded": optional_checks,
        "chatgpt_web_prompt": final_prompt,
    }

    if args.out:
        written = write_private_json_verified(
            profile,
            Path(args.out),
            plan,
            overwrite=bool(args.overwrite),
            skip_live_service_checks=bool(getattr(args, "_skip_live_service_checks", False)),
        )
        plan["written_to"] = str(written)
    return plan, 0


def cmd_native_check(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Read-only `preview_coverage` diagnostic hint (isolated temp scratch on v2).

    IMPORTANT: Shares `AgentHistoryCore` with MCP and is NOT an independent proof
    of `verified_no_sample`.
    """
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
            "independent_native_proof": False,
            "note": (
                "preview_coverage helper only runs on v2 descriptors. On both v1 and v2 hosts, "
                "`verified_no_sample` strictly requires independent read-only audit of native local storage."
            ),
        }, 0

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

    hints: dict[str, dict[str, Any]] = {}
    for pid, smap in (report.get("projects") or {}).items():
        hints[pid] = {}
        for sid, cell in (smap or {}).items():
            tcount = int(cell.get("thread_count") or 0)
            cov_ok = bool(cell.get("coverage_complete"))
            warns = list(cell.get("warnings") or [])
            unver = int(cell.get("unverified_project_candidates") or 0)
            state = cell.get("state")
            if (not cov_ok) or warns or unver > 0 or state != "complete":
                hint_status = "coverage_unconfirmed_do_not_sign_no_sample"
            elif tcount > 0:
                hint_status = "has_candidate_threads_pick_one_representative"
            else:
                hint_status = "zero_mcp_hits_requires_independent_native_store_audit"
            hints[pid][sid] = {**cell, "hint_status": hint_status}

    return {
        "ok": True,
        "checked_at_utc": utc_now_iso(),
        "policy_mode": "v2",
        "independent_native_proof": False,
        "warning": (
            "preview_coverage shares AgentHistoryCore search logic with MCP. It is a diagnostic hint ONLY and "
            "MUST NEVER be used alone to sign `verified_no_sample`."
        ),
        "generation_sha256": report.get("generation_sha256"),
        "lint": report.get("lint"),
        "projects": hints,
    }, 0


def _detect_v1_restart_required(
    before_files: dict[str, bytes],
    after_files: dict[str, bytes],
    flags: dict[str, Any],
) -> tuple[bool, list[str]]:
    """Detect whether a v1 edit requires an origin-only restart per v0.5.8 rules."""
    reasons: list[str] = []
    startup_flag_paths = {
        "--file-config": "startup_frozen_file_config_changed",
        "--file-export-config": "startup_frozen_export_config_changed",
        "--chunked-export-config": "startup_frozen_chunked_export_config_changed",
        "--access-config": "startup_frozen_access_config_changed",
    }
    for flag, reason in startup_flag_paths.items():
        raw = flags.get(flag)
        if raw and str(Path(raw).expanduser().resolve()) in after_files:
            reasons.append(reason)

    agent_raw = flags.get("--agent-history-config")
    if agent_raw:
        agent_path = str(Path(agent_raw).expanduser().resolve())
        if agent_path in after_files:
            old_raw = json.loads(before_files[agent_path].decode("utf-8")) if agent_path in before_files else {}
            new_raw = json.loads(after_files[agent_path].decode("utf-8"))
            old_doc = old_raw.get("sources") if isinstance(old_raw.get("sources"), dict) else {}
            new_doc = new_raw.get("sources") if isinstance(new_raw.get("sources"), dict) else {}
            if set(old_doc.keys()) != set(new_doc.keys()):
                reasons.append("v1_registered_source_set_changed_restart_required")
            else:
                for sid, new_s in new_doc.items():
                    old_s = old_doc.get(sid) or {}
                    for imm in ("adapter", "root", "format", "links"):
                        if old_s.get(imm) != new_s.get(imm):
                            reasons.append(f"v1_immutable_source_field_changed:{sid}.{imm}")
    return bool(reasons), sorted(set(reasons))


def _check_subtree_protected_against_scopes(
    target_path: Path,
    worktree_scopes: list[dict[str, Any]],
    *,
    is_dir: bool,
    allow_excluded_subdir: bool,
    forbid_overlap_with: Path | None = None,
) -> tuple[bool, list[str]]:
    """Conservative whole-subtree protection proof against R6 `worktree_scopes`.

    For a protected directory (`is_dir=True`, `allow_excluded_subdir=True`) inside an
    authorized worktree root `wroot` at relative segments `dir_parts`:
      1. `target_path` must be strictly inside `wroot` (not equal or ancestor).
      2. A positive (non-`!`) exclude pattern must cover `target_path` itself
         (`catalog_path_excluded(rel_dir, patterns, positive_only=True) == True`),
         which guarantees positive coverage of every possible descendant.
      3. EVERY `!allowlist` rule must be provably disjoint from the entire subtree:
         - Empty or glob-containing (`*`, `?`, `[`, `]`) `!` rules fail closed.
         - Literal segment tuple `allow` must satisfy
           `allow[:min(len(allow), len(dir_parts))] != dir_parts[:min(len(allow), len(dir_parts))]`.
         Sibling exceptions (e.g. `!private/repo-main` vs `private/perm-runs`) are
         provably disjoint and pass; any ancestor, self, or descendant re-allow
         (e.g. `!private`, `!private/perm-runs`, `!private/perm-runs/r1/00_cfg.bak`)
         intersects the subtree and is rejected.
    """
    from fnmatch import fnmatchcase

    def _allow_parts_strict(pattern: str) -> tuple[bool, tuple[str, ...]]:
        body = pattern[1:].strip("/")
        if not body or "\\" in body or any(ch in body for ch in ("*", "?", "[", "]")):
            return False, ()
        raw_segs = body.split("/")
        if any(seg in ("", ".", "..") for seg in raw_segs):
            return False, ()
        return True, tuple(seg.casefold() for seg in raw_segs)

    def _positive_covers(rel_parts: tuple[str, ...], patterns: list[str]) -> bool:
        for depth in range(1, len(rel_parts) + 1):
            prefix = "/".join(rel_parts[:depth])
            name = rel_parts[depth - 1]
            for pat in patterns:
                if pat.startswith("!"):
                    continue
                pf = pat.casefold()
                if fnmatchcase(prefix, pf) or fnmatchcase(name, pf):
                    return True
        return False

    issues: list[str] = []
    resolved = target_path.expanduser().resolve()
    if forbid_overlap_with is not None and _paths_overlap(resolved, forbid_overlap_with):
        issues.append("target_overlaps_forbidden_boundary")

    for scope in worktree_scopes:
        pid = scope.get("project_id") or "unknown"
        patterns = [str(p) for p in (scope.get("exclude") or [])]
        for raw_root in list(scope.get("roots") or []):
            wroot = Path(raw_root).expanduser().resolve()
            if not _paths_overlap(resolved, wroot):
                continue
            if not allow_excluded_subdir:
                issues.append(f"overlaps_authorized_worktree:{pid}")
                continue
            if resolved == wroot or wroot.is_relative_to(resolved):
                issues.append(f"overlaps_authorized_worktree_root:{pid}")
                continue
            rel_posix = resolved.relative_to(wroot).as_posix()
            rel_parts = tuple(seg.casefold() for seg in rel_posix.strip("/").split("/") if seg)
            if not rel_parts or not _positive_covers(rel_parts, patterns):
                issues.append(f"unexcluded_overlap_in_worktree:{pid}")
                continue
            for pat in patterns:
                if not pat.startswith("!"):
                    continue
                ok_parse, allow_parts = _allow_parts_strict(pat)
                if not ok_parse:
                    issues.append(f"unverifiable_allowlist_rule:{pid}:{pat}")
                    continue
                if is_dir:
                    # Conservative whole-subtree intersection: reject if allow is ancestor, equal, OR descendant!
                    k = min(len(allow_parts), len(rel_parts))
                    if allow_parts[:k] == rel_parts[:k]:
                        issues.append(f"allowlist_intersects_protected_subtree:{pid}:{pat}")
                else:
                    # Single regular file: reject if allow matches this file or any ancestor of it!
                    if len(rel_parts) >= len(allow_parts) and rel_parts[:len(allow_parts)] == allow_parts:
                        issues.append(f"allowlist_exposes_protected_file:{pid}:{pat}")

    return len(issues) == 0, sorted(set(issues))


def _check_private_paths_against_candidate_scopes(
    profile: dict[str, Any],
    profile_path: Path,
    worktree_scopes: list[dict[str, Any]] | None,
    extra_private_paths: list[tuple[str, Path, bool]],
    *,
    boundary_check: dict[str, Any] | None = None,
    probe_error_code: str | None = None,
) -> tuple[bool, list[str]]:
    """Verify R6 state_dir, output_dir, and Skill private subtrees stay provably closed under CANDIDATE scopes.

    `extra_private_paths` items are `(label, path, is_dir)`.
    Fails closed if candidate scope is unverified, any directory subtree intersects
    an allowlist rule, or any private/R6 path would become exposed.
    """
    violations: list[str] = []
    if probe_error_code:
        violations.append(f"candidate_probe_error_code:{probe_error_code}")
    if boundary_check is not None:
        if boundary_check.get("scope_verified") is not True:
            violations.append("candidate_scope_not_verified")
        if boundary_check.get("state_dir_outside_all_worktrees") is not True:
            violations.append("candidate_exposes_state_dir")
        if boundary_check.get("output_dir_protected_from_mcp") is not True:
            violations.append(f"candidate_exposes_output_dir:{boundary_check.get('output_dir_issues') or []}")
        elif boundary_check.get("output_dir_issues"):
            violations.append(f"candidate_output_dir_issues:{boundary_check.get('output_dir_issues')}")
    if worktree_scopes is None:
        violations.append("candidate_worktree_scopes_unavailable")
        return False, sorted(set(violations))

    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    output_dir = Path(profile["output_dir"]).expanduser().resolve()
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()
    perm_runs_dir = (profile_path.expanduser().resolve().parent / "perm-runs").resolve()

    checks: list[tuple[str, Path, bool, bool, Path | None]] = [
        ("state_dir", state_dir, True, False, None),
        ("output_dir", output_dir, True, True, state_dir),
        ("host_profile", profile_path.expanduser().resolve(), False, True, state_dir),
        ("perm_runs_root", perm_runs_dir, True, True, state_dir),
    ]
    for label, raw_path, is_dir in extra_private_paths:
        res_p = raw_path.expanduser().resolve()
        if _paths_overlap(res_p, state_dir):
            violations.append(f"{label}:overlaps_state_dir")
        if _paths_overlap(res_p, runtime_dir):
            violations.append(f"{label}:overlaps_runtime_dir")
        checks.append((label, res_p, is_dir, True, state_dir))

    for label, path, is_dir, allow_excl, forbid in checks:
        ok, issues = _check_subtree_protected_against_scopes(
            path,
            worktree_scopes,
            is_dir=is_dir,
            allow_excluded_subdir=allow_excl,
            forbid_overlap_with=forbid,
        )
        if not ok:
            violations.append(f"{label}:{','.join(issues)}")

    return len(violations) == 0, sorted(set(violations))


def _build_v1_candidate_argv(
    plist_info: dict[str, Any],
    runtime_dir: Path,
    py: str,
    entries: list[dict[str, Any]],
) -> list[str]:
    """Build candidate argv ensuring every edited slot overrides its explicit flag or implicit default."""
    flag_subst: dict[str, str] = {}
    implicit_appends: list[tuple[str, str]] = []
    for entry in entries:
        if entry["explicit_in_plist"]:
            flag_subst[entry["flag"]] = str(entry["candidate_path"])
        else:
            implicit_appends.append((entry["flag"], str(entry["candidate_path"])))

    raw_args = list(plist_info["raw_args"])
    run_idx = next((i for i, a in enumerate(raw_args) if str(a).endswith("run_release.py")), None)
    if run_idx is None:
        raise ValueError("Could not find run_release.py in origin_plist ProgramArguments")
    candidate_argv = [py, "-B", str(runtime_dir / "run_release.py")]
    tail = [str(x) for x in raw_args[run_idx + 1:]]
    i = 0
    replaced_flags: set[str] = set()
    while i < len(tail):
        tok = tail[i]
        if tok in flag_subst:
            if i + 1 >= len(tail):
                raise ValueError(f"Malformed origin_plist: missing value after {tok}")
            candidate_argv.extend([tok, flag_subst[tok]])
            replaced_flags.add(tok)
            i += 2
        else:
            candidate_argv.append(tok)
            i += 1
    for flag_name, cand_str in implicit_appends:
        candidate_argv.extend([flag_name, cand_str])

    missing_flags = set(flag_subst.keys()) - replaced_flags
    if missing_flags:
        raise RuntimeError(f"Internal check error: active flags not substituted in --check: {sorted(missing_flags)}")
    for entry in entries:
        if str(entry["candidate_path"]) not in candidate_argv:
            raise RuntimeError(f"Refusing v1 candidate check: candidate {entry['candidate_path']} was not passed to --check")
    return candidate_argv


def cmd_v2_check_candidate_boundaries(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Read-only pre-activate boundary gate for v2 candidate document or preview.json.

    Verifies that under the CANDIDATE's actual project roots, valid worktrees, and
    exclude rules, R6 state_dir, dashboard output_dir, host profile, perm-runs root,
    and optional --run-dir remain protected BEFORE calling `agent_history_admin activate`.
    """
    profile_path = discover_profile(args.profile)
    profile = load_json(profile_path)
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()

    if bool(args.preview) == bool(args.document):
        raise ValueError("v2-check-candidate-boundaries requires exactly one of --preview or --document")

    input_path = Path(args.preview or args.document).expanduser().resolve()
    if not input_path.is_file():
        raise FileNotFoundError(f"v2 candidate input not found: {input_path}")

    extra_paths: list[tuple[str, Path, bool]] = [("candidate_input", input_path, False)]
    if args.run_dir:
        extra_paths.append(("run_dir", Path(args.run_dir).expanduser().resolve(), True))

    bridge = r"""
import hashlib, json, sys
from pathlib import Path

req = json.loads(sys.stdin.read())
runtime_dir = Path(req["runtime_dir"]).expanduser().resolve()
sys.path.insert(0, str(runtime_dir))

from peters_mcp.agent_history_admin import compile_generation
from peters_mcp.agent_history_generation import canonical_bytes
from peters_mcp.catalog import Catalog

raw = json.loads(Path(req["input_path"]).read_text(encoding="utf-8"))
if req["is_preview"]:
    preview_obj = raw.get("preview", raw)
    claimed_sha = raw.get("sha256")
    actual_sha = hashlib.sha256(canonical_bytes(preview_obj)).hexdigest()
    if claimed_sha and claimed_sha != actual_sha:
        raise ValueError(f"preview.json sha256 mismatch: claimed={claimed_sha} actual={actual_sha}")
    doc = preview_obj.get("document")
else:
    raw_doc = raw.get("document", raw)
    doc = compile_generation(raw_doc)
    actual_sha = None

if not isinstance(doc, dict) or not isinstance(doc.get("projects"), list):
    raise ValueError("Invalid v2 candidate document: missing projects list")

catalog = Catalog._from_document({"projects": doc["projects"]}, unified=True)
discovered = catalog.repositories.discover_all()
worktree_scopes = []
unverified_projects = []
total_worktrees = 0
for pid in sorted(catalog.projects):
    proj = catalog.projects[pid]
    info = discovered.get(pid)
    if not info:
        unverified_projects.append(f"{pid}:discovery_missing")
        continue
    wt_list = list(info.get("worktrees") or [])
    default_wt = next((w for w in wt_list if w.get("is_default")), None)
    if default_wt is None or default_wt.get("state") != "valid":
        unverified_projects.append(f"{pid}:default_worktree_invalid")
        continue
    valid_wts = [w for w in wt_list if w.get("state") == "valid"]
    wt_roots = sorted({str(proj.root.resolve()), *(str(Path(w["root"]).resolve()) for w in valid_wts if w.get("root"))})
    total_worktrees += len(wt_roots)
    worktree_scopes.append({
        "project_id": proj.id,
        "exclude": list(proj.exclude),
        "roots": wt_roots,
    })

print(json.dumps({
    "preview_sha256": actual_sha,
    "project_count": len(catalog.projects),
    "worktree_root_count": total_worktrees,
    "unverified_projects": unverified_projects,
    "worktree_scopes": worktree_scopes,
}, ensure_ascii=False))
"""
    try:
        disc = _run_ops_bridge(
            profile,
            bridge,
            {
                "runtime_dir": str(runtime_dir),
                "input_path": str(input_path),
                "is_preview": bool(args.preview),
            },
        )
    except Exception as exc:
        return {
            "ok": False,
            "candidate_boundary_verified": False,
            "violations": [f"candidate_scope_unverifiable:{exc}"],
            "action_required": "STOP before `agent_history_admin activate`; candidate document could not be verified.",
        }, 1
    if disc.get("unverified_projects"):
        return {
            "ok": False,
            "candidate_boundary_verified": False,
            "violations": [f"unverified_candidate_project:{x}" for x in disc["unverified_projects"]],
            "action_required": "STOP before `agent_history_admin activate`; candidate project scope could not be verified.",
        }, 1

    ok, violations = _check_private_paths_against_candidate_scopes(
        profile,
        profile_path,
        disc["worktree_scopes"],
        extra_paths,
    )
    return {
        "ok": ok,
        "candidate_boundary_verified": ok,
        "host_id": profile["host_id"],
        "preview_sha256": disc.get("preview_sha256"),
        "checked_project_count": disc.get("project_count"),
        "checked_worktree_root_count": disc.get("worktree_root_count"),
        "violations": violations,
        "action_required": (
            "Candidate scope protects R6 state_dir, dashboard output_dir, and Skill private materials; safe to proceed with Owner confirmation / activate."
            if ok
            else "STOP before `agent_history_admin activate`: candidate scope would expose R6 or Skill private materials."
        ),
    }, (0 if ok else 1)


def _resolve_v1_active_config_slots(
    flags: dict[str, Any],
    runtime_dir: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, Path]]:
    """Resolve the exact active v1 config files used by the live v0.5.8 process.

    Returns:
      editable_slots: slot_name -> {"path": Path, "flag": str, "explicit_in_plist": bool}
      readonly_slots: slot_name -> Path (e.g. access_config; bound by SHA-256, never editable here)
    """
    editable: dict[str, dict[str, Any]] = {}
    readonly: dict[str, Path] = {}

    if flags.get("--access-config"):
        readonly["access_config"] = Path(flags["--access-config"]).expanduser().resolve()

    # 1) projects.json (--config or v0.5.8 default runtime_dir/projects.json)
    if flags.get("--config"):
        editable["projects"] = {
            "path": Path(flags["--config"]).expanduser().resolve(),
            "flag": "--config",
            "explicit_in_plist": True,
        }
    else:
        default_proj = (runtime_dir / "projects.json").resolve()
        if default_proj.is_file():
            editable["projects"] = {
                "path": default_proj,
                "flag": "--config",
                "explicit_in_plist": False,
            }

    # 2) Codex history-access.json (--history-config or v0.5.8 default runtime_dir/history-access.json)
    if flags.get("--history-config"):
        editable["codex_history"] = {
            "path": Path(flags["--history-config"]).expanduser().resolve(),
            "flag": "--history-config",
            "explicit_in_plist": True,
        }
    else:
        default_hist = (runtime_dir / "history-access.json").resolve()
        if default_hist.is_file():
            editable["codex_history"] = {
                "path": default_hist,
                "flag": "--history-config",
                "explicit_in_plist": False,
            }

    # 3) Explicit-flag-only v1 config slots (v0.5.8 has no implicit defaults for these)
    for slot, flag in (
        ("agent_history", "--agent-history-config"),
        ("file_config", "--file-config"),
        ("file_export_config", "--file-export-config"),
        ("chunked_export_config", "--chunked-export-config"),
    ):
        if flags.get(flag):
            editable[slot] = {
                "path": Path(flags[flag]).expanduser().resolve(),
                "flag": flag,
                "explicit_in_plist": True,
            }

    return editable, readonly


def _hash_all_active_v1_configs(
    editable_slots: dict[str, dict[str, Any]],
    readonly_slots: dict[str, Path],
) -> dict[str, dict[str, Any]]:
    """Compute SHA-256 of EVERY active v1 config file (edited and unedited dependencies alike)."""
    result: dict[str, dict[str, Any]] = {}
    for slot, meta in sorted(editable_slots.items()):
        p = meta["path"]
        result[slot] = {
            "path": str(p),
            "exists": p.is_file(),
            "sha256": sha256_file(p) if p.is_file() else None,
            "explicit_in_plist": bool(meta["explicit_in_plist"]),
        }
    for slot, p in sorted(readonly_slots.items()):
        result[slot] = {
            "path": str(p),
            "exists": p.is_file(),
            "sha256": sha256_file(p) if p.is_file() else None,
            "explicit_in_plist": True,
        }
    return result


def cmd_v1_prepare_approval(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Create a full-baseline-bound v1 approval manifest and verify every candidate with `--check`."""
    profile_path = discover_profile(args.profile)
    profile = load_json(profile_path)
    host_id = profile["host_id"]
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()
    py = profile["python_bin"]
    skip_live = bool(getattr(args, "_skip_live_service_checks", False))

    plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
    plist_info = parse_plist_flags(plist_path)
    if not plist_info.get("plist_exists"):
        raise FileNotFoundError(f"origin_plist not found: {plist_path}")
    flags = plist_info["flags"]
    if (flags.get("--history-policy-mode") or "v1") == "v2":
        raise ValueError("v1-prepare-approval is only for v1 hosts; v2 hosts use agent_history_admin preview/activate")

    # 1) Verify live host runtime, binding, health, and FULL effective baseline FIRST!
    live_res = run_full_readonly_inspect(profile, skip_live_service_checks=skip_live)
    live_snap = live_res["snapshot"]
    if (
        live_snap.get("host_id") != host_id
        or (live_snap.get("health") or {}).get("ok") is not True
        or (live_snap.get("runtime") or {}).get("runtime_binding_verified") is not True
        or (live_snap.get("boundary_check") or {}).get("scope_verified") is not True
        or (live_snap.get("policy") or {}).get("mode") != "v1"
    ):
        raise RuntimeError(
            "Refusing v1-prepare-approval: live host inspection did not verify healthy v1 runtime binding and scope"
        )

    editable_slots, readonly_slots = _resolve_v1_active_config_slots(flags, runtime_dir)
    path_to_slot = {str(meta["path"]): (slot, meta) for slot, meta in editable_slots.items()}
    all_active_hashes = _hash_all_active_v1_configs(editable_slots, readonly_slots)

    # 2) Validate EVERY --file-pair targets a unique, active, editable v1 permission config slot!
    file_specs: list[tuple[str, dict[str, Any], Path, Path]] = []
    seen_slots: set[str] = set()
    for pair in args.file_pair:
        if "=" not in pair:
            raise ValueError(f"Invalid --file-pair (expected LIVE_PATH=CANDIDATE_PATH): {pair}")
        live_raw, cand_raw = pair.split("=", 1)
        live_p = Path(live_raw).expanduser().resolve()
        cand_p = Path(cand_raw).expanduser().resolve()
        if not cand_p.is_file():
            raise FileNotFoundError(f"Candidate file not found: {cand_p}")
        if str(live_p) not in path_to_slot:
            allowed_list = sorted(path_to_slot.keys())
            raise ValueError(
                f"Refusing v1-prepare-approval: target {live_p} is NOT an active editable v1 permission config "
                f"for this host's running plist/runtime (active editable targets: {allowed_list})"
            )
        slot, meta = path_to_slot[str(live_p)]
        if slot in seen_slots:
            raise ValueError(f"Refusing duplicate --file-pair for active slot {slot!r} ({live_p})")
        seen_slots.add(slot)
        file_specs.append((slot, meta, live_p, cand_p))

    if not file_specs:
        raise ValueError("At least one --file-pair LIVE_PATH=CANDIDATE_PATH is required")

    before_bytes: dict[str, bytes] = {}
    after_bytes: dict[str, bytes] = {}
    entries = []
    for slot, meta, live_p, cand_p in file_specs:
        live_exists = live_p.is_file()
        b_raw = live_p.read_bytes() if live_exists else b""
        a_raw = cand_p.read_bytes()
        if live_exists:
            before_bytes[str(live_p)] = b_raw
        after_bytes[str(live_p)] = a_raw
        entries.append({
            "slot": slot,
            "flag": meta["flag"],
            "explicit_in_plist": bool(meta["explicit_in_plist"]),
            "live_path": str(live_p),
            "candidate_path": str(cand_p),
            "live_existed": live_exists,
            "expected_before_sha256": sha256_bytes(b_raw) if live_exists else None,
            "expected_after_sha256": sha256_bytes(a_raw),
        })

    # 3) Build `--check` command ensuring EVERY candidate actually replaces its active flag OR overrides implicit default!
    candidate_argv = _build_v1_candidate_argv(plist_info, runtime_dir, py, entries)

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    chk = subprocess.run([*candidate_argv, "--check"], env=env, capture_output=True, text=True)
    if chk.returncode != 0:
        raise RuntimeError(f"v1 candidate --check failed (rc={chk.returncode}): {(chk.stderr or chk.stdout).strip()}")

    # 3b) Enforce local runtime adapter inheritance capability guard BEFORE issuing approval!
    adapter_caps = _inspect_runtime_adapter_capabilities(runtime_dir, py)
    agent_slot_meta = editable_slots.get("agent_history")
    before_agent_doc: dict[str, Any] | None = None
    after_agent_doc: dict[str, Any] | None = None
    if agent_slot_meta is not None:
        live_agent_p = Path(agent_slot_meta["path"])
        if live_agent_p.is_file():
            before_agent_doc = load_json(live_agent_p)
        cand_agent_entry = next((e for e in entries if e["slot"] == "agent_history"), None)
        if cand_agent_entry is not None:
            after_agent_doc = load_json(Path(cand_agent_entry["candidate_path"]))
        else:
            after_agent_doc = before_agent_doc
    inh_blocking, inh_warnings = _check_v1_candidate_inheritance_compatibility(
        before_agent_doc, after_agent_doc, adapter_caps
    )
    if inh_blocking:
        raise ValueError(
            "Refusing v1-prepare-approval due to unsupported v1 adapter inheritance: "
            + "; ".join(inh_blocking)
        )

    # 4) Compute post-edit effective policy & VERIFY candidate scope protects R6 state_dir, output_dir, and Skill private materials!
    after_res = run_full_readonly_inspect(profile, direct_argv=candidate_argv, skip_live_service_checks=True)
    after_snap = after_res["snapshot"]
    if (after_snap.get("policy") or {}).get("mode") != "v1" or after_snap.get("probe_error_code"):
        raise RuntimeError(f"Refusing v1-prepare-approval: candidate effective inspection failed ({after_snap.get('probe_error_code')})")

    out_target = Path(args.out).expanduser().resolve()
    cand_ok, cand_violations = _check_private_paths_against_candidate_scopes(
        profile,
        profile_path,
        after_res.get("worktree_scopes"),
        [("approval_out", out_target, False)],
        boundary_check=after_snap.get("boundary_check"),
        probe_error_code=after_snap.get("probe_error_code"),
    )
    if not cand_ok:
        raise PermissionError(
            f"Refusing v1-prepare-approval: candidate scope fails private boundary protection ({cand_violations})"
        )

    restart_req, restart_reasons = _detect_v1_restart_required(before_bytes, after_bytes, flags)

    approval_body = {
        "schema_version": 2,
        "kind": "v1_permission_approval",
        "created_at_utc": utc_now_iso(),
        "host_id": host_id,
        "origin_plist": str(plist_path),
        "origin_plist_sha256": plist_info["plist_sha256"],
        "baseline_runtime_fingerprint": (live_snap.get("runtime") or {}).get("content_fingerprint"),
        "baseline_full_policy_digest": (live_snap.get("policy") or {}).get("full_policy_digest"),
        "baseline_security_boundary_digest": (live_snap.get("policy") or {}).get("host_security_boundary_digest"),
        "baseline_project_ids": sorted(p["id"] for p in (live_snap.get("projects") or [])),
        "all_active_config_sha256": all_active_hashes,
        "expected_after_full_policy_digest": (after_snap.get("policy") or {}).get("full_policy_digest"),
        "expected_after_security_boundary_digest": (after_snap.get("policy") or {}).get("host_security_boundary_digest"),
        "expected_after_project_ids": sorted(p["id"] for p in (after_snap.get("projects") or [])),
        "candidate_boundary_verified": True,
        "runtime_check_passed": True,
        "v1_adapter_capabilities": adapter_caps,
        "v1_runtime_warnings": inh_warnings,
        "restart_required": restart_req,
        "restart_reasons": restart_reasons,
        "files": entries,
    }
    approval_sha256 = sha256_canonical(approval_body)
    doc = {**approval_body, "approval_sha256": approval_sha256}

    out_path = write_private_json_verified(
        profile,
        Path(args.out),
        doc,
        overwrite=bool(args.overwrite),
        skip_live_service_checks=skip_live,
    )
    return {
        "ok": True,
        "approval_path": str(out_path),
        "approval_sha256": approval_sha256,
        "host_id": host_id,
        "baseline_project_ids": approval_body["baseline_project_ids"],
        "expected_after_project_ids": approval_body["expected_after_project_ids"],
        "baseline_full_policy_digest": approval_body["baseline_full_policy_digest"],
        "expected_after_full_policy_digest": approval_body["expected_after_full_policy_digest"],
        "restart_required": restart_req,
        "restart_reasons": restart_reasons,
        "v1_runtime_warnings": inh_warnings,
        "file_count": len(entries),
    }, 0


def cmd_v1_apply_approval(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Verify full live baseline + ALL active configs + approval_sha256 before atomic apply + pre-verified receipt."""
    profile_path = discover_profile(args.profile)
    profile = load_json(profile_path)
    host_id = profile["host_id"]
    runtime_dir = Path(profile["runtime_dir"]).expanduser().resolve()
    skip_live = bool(getattr(args, "_skip_live_service_checks", False))

    approval_path = Path(args.approval).expanduser().resolve()
    approval = load_json(approval_path)

    claimed = approval.get("approval_sha256")
    body = {k: v for k, v in approval.items() if k != "approval_sha256"}
    if not claimed or sha256_canonical(body) != claimed or claimed != args.approval_sha256:
        raise ValueError("Refusing v1 apply: approval_sha256 mismatch or tampered approval manifest")
    if approval.get("schema_version") != 2:
        raise ValueError(f"Refusing v1 apply: unsupported approval schema_version={approval.get('schema_version')!r} (expected 2)")
    if approval.get("host_id") != host_id:
        raise ValueError(f"Refusing v1 apply: approval host_id={approval.get('host_id')!r} != {host_id!r}")

    plist_path = Path(profile["origin_plist"]).expanduser().resolve()
    plist_info = parse_plist_flags(plist_path)
    if (
        not plist_info.get("plist_exists")
        or str(plist_path) != approval.get("origin_plist")
        or plist_info.get("plist_sha256") != approval.get("origin_plist_sha256")
    ):
        raise RuntimeError("Refusing v1 apply: origin_plist changed since approval was prepared; re-preview required")

    # Pre-verify private backup_dir and receipt_path BEFORE modifying ANY live config file!
    backup_dir = verify_private_write_destination(
        profile,
        Path(args.backup_dir),
        is_dir=True,
        overwrite=True,
        skip_live_service_checks=skip_live,
    )
    receipt_path = verify_private_write_destination(
        profile,
        Path(args.receipt),
        is_dir=False,
        overwrite=bool(args.overwrite),
        skip_live_service_checks=skip_live,
    )

    # Verify live host runtime binding + FULL effective baseline BEFORE touching a single byte!
    live_res = run_full_readonly_inspect(profile, skip_live_service_checks=skip_live)
    live_snap = live_res["snapshot"]
    drift_errors: list[str] = []
    if (
        live_snap.get("host_id") != host_id
        or (live_snap.get("health") or {}).get("ok") is not True
        or (live_snap.get("runtime") or {}).get("runtime_binding_verified") is not True
        or (live_snap.get("boundary_check") or {}).get("scope_verified") is not True
    ):
        drift_errors.append("live_host_runtime_or_scope_unverified")
    if (live_snap.get("runtime") or {}).get("content_fingerprint") != approval.get("baseline_runtime_fingerprint"):
        drift_errors.append("baseline_runtime_fingerprint_drifted")
    if (live_snap.get("policy") or {}).get("full_policy_digest") != approval.get("baseline_full_policy_digest"):
        drift_errors.append("baseline_full_policy_digest_drifted")
    if (live_snap.get("policy") or {}).get("host_security_boundary_digest") != approval.get("baseline_security_boundary_digest"):
        drift_errors.append("baseline_security_boundary_digest_drifted")

    # Verify EVERY active v1 config file (edited AND unedited dependencies!) matches approval!
    editable_slots, readonly_slots = _resolve_v1_active_config_slots(plist_info["flags"], runtime_dir)
    current_active_hashes = _hash_all_active_v1_configs(editable_slots, readonly_slots)
    approved_active_hashes = approval.get("all_active_config_sha256") or {}
    if current_active_hashes != approved_active_hashes:
        for slot in sorted(set(current_active_hashes) | set(approved_active_hashes)):
            if current_active_hashes.get(slot) != approved_active_hashes.get(slot):
                drift_errors.append(f"active_config_drifted:{slot}")

    # Verify EVERY edited file target is still an active editable slot and candidate bytes match!
    active_editable_paths = {str(meta["path"]): slot for slot, meta in editable_slots.items()}
    files = list(approval.get("files") or [])
    staged: list[tuple[dict[str, Any], bytes]] = []
    for item in files:
        live_p = Path(item["live_path"])
        cand_p = Path(item["candidate_path"])
        if str(live_p) not in active_editable_paths:
            drift_errors.append(f"target_not_active_editable_slot:{live_p}")
            continue
        if live_p.is_symlink():
            drift_errors.append(f"live_target_is_symlink:{live_p}")
            continue
        if item["live_existed"]:
            if not live_p.is_file():
                drift_errors.append(f"live_file_disappeared:{live_p}")
                continue
            cur_sha = sha256_file(live_p)
            if cur_sha != item["expected_before_sha256"]:
                drift_errors.append(f"concurrent_drift:{live_p} ({cur_sha[:12]}!={item['expected_before_sha256'][:12]})")
        else:
            if live_p.exists():
                drift_errors.append(f"concurrent_creation:{live_p}")
        if not cand_p.is_file():
            drift_errors.append(f"candidate_missing:{cand_p}")
            continue
        cand_bytes = cand_p.read_bytes()
        if sha256_bytes(cand_bytes) != item["expected_after_sha256"]:
            drift_errors.append(f"candidate_drifted:{cand_p}")
            continue
        staged.append((item, cand_bytes))

    if drift_errors:
        return {
            "ok": False,
            "status": "aborted_before_write_due_to_drift",
            "drift_errors": sorted(set(drift_errors)),
            "action_required": "Do NOT overwrite; re-inspect live state and generate a new approval preview.",
        }, 1

    # Re-verify local runtime adapter inheritance capability BEFORE writing any backup or live file!
    adapter_caps = _inspect_runtime_adapter_capabilities(runtime_dir, profile["python_bin"])
    agent_slot_meta = editable_slots.get("agent_history")
    before_agent_doc: dict[str, Any] | None = None
    after_agent_doc: dict[str, Any] | None = None
    if agent_slot_meta is not None:
        live_agent_p = Path(agent_slot_meta["path"])
        if live_agent_p.is_file():
            before_agent_doc = load_json(live_agent_p)
        cand_agent_entry = next((e for e in files if e.get("slot") == "agent_history"), None)
        if cand_agent_entry is not None:
            after_agent_doc = load_json(Path(cand_agent_entry["candidate_path"]))
        else:
            after_agent_doc = before_agent_doc
    inh_blocking, _ = _check_v1_candidate_inheritance_compatibility(
        before_agent_doc, after_agent_doc, adapter_caps
    )
    if inh_blocking:
        return {
            "ok": False,
            "status": "aborted_before_write_due_to_unsupported_v1_inheritance",
            "inheritance_errors": inh_blocking,
            "action_required": (
                "Do NOT apply; local runtime adapter declares supports_inheritance=False in v1. "
                "Preserve approved explicit thread IDs or use explicit revocation (inherit_projects=false / enabled=false)."
            ),
        }, 1

    # Verify CANDIDATE post-change scope ALSO keeps R6 state_dir, output_dir, perm-runs,
    # approval, backup_dir, and receipt_path protected BEFORE writing any backup or live file!
    cand_argv = _build_v1_candidate_argv(plist_info, runtime_dir, profile["python_bin"], files)
    cand_after_res = run_full_readonly_inspect(profile, direct_argv=cand_argv, skip_live_service_checks=True)
    cand_after_snap = cand_after_res["snapshot"]
    cand_ok, cand_violations = _check_private_paths_against_candidate_scopes(
        profile,
        profile_path,
        cand_after_res.get("worktree_scopes"),
        [
            ("approval_file", approval_path, False),
            ("backup_dir", backup_dir, True),
            ("receipt_path", receipt_path, False),
        ],
        boundary_check=cand_after_snap.get("boundary_check"),
        probe_error_code=cand_after_snap.get("probe_error_code"),
    )
    if not cand_ok:
        return {
            "ok": False,
            "status": "aborted_before_write_due_to_candidate_boundary",
            "boundary_violations": cand_violations,
            "action_required": "Do NOT apply; candidate scope would expose R6 or Skill private materials.",
        }, 1

    # Backup all originals first (0600 inside pre-verified backup_dir)
    if not backup_dir.exists():
        backup_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(backup_dir, 0o700)
    backups: dict[str, str] = {}
    for idx, (item, _) in enumerate(staged):
        live_p = Path(item["live_path"])
        if item["live_existed"]:
            bkp = backup_dir / f"{idx:02d}_{live_p.name}.bak"
            fd = os.open(bkp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(live_p.read_bytes())
                fh.flush()
                os.fsync(fh.fileno())
            backups[str(live_p)] = str(bkp)

    # Atomic per-file apply with immediate halt + full stage receipt on ANY mid-way error!
    applied: list[dict[str, Any]] = []
    failed_entry: dict[str, Any] | None = None
    for item, cand_bytes in staged:
        live_p = Path(item["live_path"])
        try:
            fd, tmp_name = tempfile.mkstemp(dir=live_p.parent, prefix=".v1-apply-")
            tmp = Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as fh:
                    os.fchmod(fh.fileno(), 0o600)
                    fh.write(cand_bytes)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, live_p)
            finally:
                if tmp.exists():
                    tmp.unlink()
            applied.append({
                "slot": item.get("slot"),
                "live_path": str(live_p),
                "before_sha256": item["expected_before_sha256"],
                "after_sha256": sha256_file(live_p),
                "backup_path": backups.get(str(live_p)),
                "status": "applied",
            })
        except Exception as exc:
            failed_entry = {
                "slot": item.get("slot"),
                "live_path": str(live_p),
                "backup_path": backups.get(str(live_p)),
                "error": str(exc),
                "status": "failed",
            }
            break

    status = "applied_all" if failed_entry is None else "partial_failure_halt_and_reconcile"
    receipt = {
        "ok": failed_entry is None,
        "status": status,
        "applied_at_utc": utc_now_iso(),
        "host_id": host_id,
        "approval_sha256": claimed,
        "baseline_full_policy_digest": approval.get("baseline_full_policy_digest"),
        "expected_after_full_policy_digest": approval.get("expected_after_full_policy_digest"),
        "restart_required": bool(approval.get("restart_required")),
        "restart_reasons": list(approval.get("restart_reasons") or []),
        "backups": backups,
        "applied_files": applied,
        "failed_entry": failed_entry,
        "next_action": (
            "Run origin-only restart (never touch tunnel) then `ops/mcp_ops.py refresh`."
            if (failed_entry is None and approval.get("restart_required"))
            else (
                "Hot-reloaded: run `ops/mcp_ops.py refresh` (no restart needed)."
                if failed_entry is None
                else (
                    "PARTIAL FAILURE: HALT IMMEDIATELY. Inspect live file hashes vs readable backups in this receipt, "
                    "reconcile with Owner (do NOT blindly overwrite concurrent changes), and do NOT record any passing verdict."
                )
            )
        ),
    }
    # Write receipt to ALREADY pre-verified receipt_path without re-running live inspect
    # so backups & stage journal are ALWAYS preserved even if live config is half-applied or awaiting restart!
    _write_json_atomic_preverified(receipt_path, receipt)
    receipt["receipt_path"] = str(receipt_path)
    return receipt, (0 if failed_entry is None else 1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Live read-only inspection via R6 inspect_host (fail-closed)")
    p_status.add_argument("--profile", help="Path to host-profile.local.json (or set PETERS_MCP_HOST_PROFILE / .agents/host-profile-path.local.json)")
    p_status.add_argument("--cache-only", action="store_true", help="Inspect cached snapshot only (marked NOT usable for preview/apply)")
    p_status.add_argument("--skip-live-inspect", action="store_true", help="Alias for --cache-only")
    p_status.add_argument(
        "--refresh-acceptance-view",
        action="store_true",
        help="Run `ops/mcp_ops.py render --profile <PROFILE>` first so acceptance_counts/pending_targets reflect the latest ledger events (never mutates published snapshot)",
    )

    p_cap = sub.add_parser("capture-baseline", help="Capture verified live snapshot (+ bound v1 policy context) into verified private dir")
    p_cap.add_argument("--profile", help="Path to host-profile.local.json")
    p_cap.add_argument("--out-dir", required=True, help="Verified private run directory")
    p_cap.add_argument("--prefix", default="before", help="Filename prefix (e.g. before / after)")
    p_cap.add_argument(
        "--freeze-published",
        action="store_true",
        help="Freeze the exact published snapshot (+ matching acceptance-targets.json & bound v1 policy context) after verifying zero live drift",
    )
    p_cap.add_argument("--overwrite", action="store_true", help="Allow overwriting existing files in out-dir")

    p_plan = sub.add_parser("plan-delta", help="Compute exact minimal delta test plan & prompt from before/after snapshots")
    p_plan.add_argument("--profile", help="Path to host-profile.local.json")
    p_plan.add_argument("--before", required=True, help="Pre-change snapshot JSON")
    p_plan.add_argument("--after", required=True, help="Post-change frozen snapshot JSON")
    p_plan.add_argument("--targets", help="Optional post-change frozen acceptance-targets.json")
    p_plan.add_argument("--before-policy-context", help="Optional pre-change v1-policy-context.json for exact per-project v1 attribution")
    p_plan.add_argument("--after-policy-context", help="Optional post-change v1-policy-context.json for exact per-project v1 attribution")
    p_plan.add_argument("--out", help="Optional verified private path (0600) to write delta-plan.json")
    p_plan.add_argument("--overwrite", action="store_true", help="Allow overwriting an existing --out file")

    p_native = sub.add_parser("native-check", help="Read-only v2 preview_coverage diagnostic hint (NOT independent proof of no-sample)")
    p_native.add_argument("--profile", help="Path to host-profile.local.json")
    p_native.add_argument("--project", action="append", default=[], help="Filter to specific project_id (repeatable)")
    p_native.add_argument("--source", action="append", default=[], help="Filter to specific source_id (repeatable)")

    p_v2b = sub.add_parser("v2-check-candidate-boundaries", help="Verify v2 candidate document/preview keeps R6 & Skill private paths protected before activate")
    p_v2b.add_argument("--profile", help="Path to host-profile.local.json")
    p_v2b.add_argument("--preview", help="Path to agent_history_admin preview.json")
    p_v2b.add_argument("--document", help="Path to candidate-document.json")
    p_v2b.add_argument("--run-dir", help="Optional Skill private run directory to include in boundary check")

    p_v1p = sub.add_parser("v1-prepare-approval", help="Verify active v1 targets with --check and create full-baseline approval_sha256 manifest")
    p_v1p.add_argument("--profile", help="Path to host-profile.local.json")
    p_v1p.add_argument("--file-pair", action="append", default=[], required=True, help="LIVE_PATH=CANDIDATE_PATH (repeatable; must be active editable v1 config)")
    p_v1p.add_argument("--out", required=True, help="Verified private path for v1-approval.json")
    p_v1p.add_argument("--overwrite", action="store_true", help="Allow overwriting existing approval file")

    p_v1a = sub.add_parser("v1-apply-approval", help="Verify live baseline, ALL active configs & approval_sha256, backup, apply v1 files, and preserve receipt")
    p_v1a.add_argument("--profile", help="Path to host-profile.local.json")
    p_v1a.add_argument("--approval", required=True, help="Path to v1-approval.json")
    p_v1a.add_argument("--approval-sha256", required=True, help="Owner-confirmed approval_sha256")
    p_v1a.add_argument("--backup-dir", required=True, help="Verified private directory for pre-apply backups")
    p_v1a.add_argument("--receipt", required=True, help="Verified private path for apply receipt JSON")
    p_v1a.add_argument("--overwrite", action="store_true", help="Allow overwriting existing receipt file")

    args = parser.parse_args()
    try:
        if args.command == "status":
            res, rc = cmd_status(args)
        elif args.command == "capture-baseline":
            res, rc = cmd_capture_baseline(args)
        elif args.command == "plan-delta":
            res, rc = cmd_plan_delta(args)
        elif args.command == "native-check":
            res, rc = cmd_native_check(args)
        elif args.command == "v2-check-candidate-boundaries":
            res, rc = cmd_v2_check_candidate_boundaries(args)
        elif args.command == "v1-prepare-approval":
            res, rc = cmd_v1_prepare_approval(args)
        else:
            res, rc = cmd_v1_apply_approval(args)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2))
        sys.exit(1)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    sys.exit(rc)


if __name__ == "__main__":
    main()
