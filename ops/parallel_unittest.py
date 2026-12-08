#!/usr/bin/env python3
"""Zero-dependency stdlib parallel unittest runner for CI and local verification.

Runs independent unittest modules/classes/methods across bounded worker subprocesses with
PYTHONDONTWRITEBYTECODE=1 and `-B`, preserving strict isolation and deterministic exit codes.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any


def _run_one_target(
    target: str,
    *,
    cwd: Path,
    pythonpath: str | None,
    timeout_s: float,
    verbose: bool,
) -> dict[str, Any]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if pythonpath is not None:
        env["PYTHONPATH"] = pythonpath
    cmd = [sys.executable, "-B", "-m", "unittest"]
    if verbose:
        cmd.append("-v")
    cmd.append(target)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        elapsed = time.monotonic() - t0
        return {
            "target": target,
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "elapsed_s": round(elapsed, 3),
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        elapsed = time.monotonic() - t0
        return {
            "target": target,
            "ok": False,
            "returncode": 124,
            "elapsed_s": round(elapsed, 3),
            "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else "",
            "stderr": f"Timed out after {timeout_s:.1f}s\n" + ((exc.stderr or "") if isinstance(exc.stderr, str) else ""),
            "timed_out": True,
        }


def run_targets_parallel(
    targets: list[str],
    *,
    cwd: Path,
    pythonpath: str | None = None,
    workers: int | None = None,
    timeout_s: float = 600.0,
    verbose: bool = False,
) -> dict[str, Any]:
    if not targets:
        raise ValueError("At least one unittest target is required")
    eff_workers = max(1, min(workers or min(4, os.cpu_count() or 2), len(targets)))
    wall_t0 = time.monotonic()
    results_by_target: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=eff_workers) as pool:
        futures = {
            pool.submit(
                _run_one_target,
                target,
                cwd=cwd,
                pythonpath=pythonpath,
                timeout_s=timeout_s,
                verbose=verbose,
            ): target
            for target in targets
        }
        for fut in as_completed(futures):
            res = fut.result()
            results_by_target[res["target"]] = res
    wall_s = round(time.monotonic() - wall_t0, 3)
    ordered = [results_by_target[t] for t in targets]
    failed = [r for r in ordered if not r["ok"]]
    return {
        "ok": len(failed) == 0,
        "workers": eff_workers,
        "target_count": len(ordered),
        "failed_count": len(failed),
        "wall_seconds": wall_s,
        "results": ordered,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stdlib parallel unittest runner")
    parser.add_argument("--cwd", default=".", help="Working directory for unittest subprocesses")
    parser.add_argument("--pythonpath", default=None, help="PYTHONPATH override for subprocesses")
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 2))
    parser.add_argument("--timeout", type=float, default=600.0)
    parser.add_argument("--discover", help="Directory containing test_*.py modules to run in parallel")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument("targets", nargs="*", help="Explicit unittest targets (modules, classes, or methods)")
    args = parser.parse_args(argv)

    cwd = Path(args.cwd).expanduser().resolve()
    targets = list(args.targets)
    if args.discover:
        disc_dir = (cwd / args.discover).resolve() if not Path(args.discover).is_absolute() else Path(args.discover).resolve()
        if not disc_dir.is_dir():
            print(f"Discover directory not found: {disc_dir}", file=sys.stderr)
            return 2
        for path in sorted(disc_dir.glob("test_*.py")):
            targets.append(path.stem)
    if not targets:
        print("No unittest targets specified or discovered.", file=sys.stderr)
        return 2

    summary = run_targets_parallel(
        targets,
        cwd=cwd,
        pythonpath=args.pythonpath,
        workers=args.workers,
        timeout_s=args.timeout,
        verbose=args.verbose,
    )
    if args.json_output:
        compact = {
            "ok": summary["ok"],
            "workers": summary["workers"],
            "target_count": summary["target_count"],
            "failed_count": summary["failed_count"],
            "wall_seconds": summary["wall_seconds"],
            "targets": [
                {"target": r["target"], "ok": r["ok"], "returncode": r["returncode"], "elapsed_s": r["elapsed_s"]}
                for r in summary["results"]
            ],
        }
        print(json.dumps(compact, ensure_ascii=False, indent=2))
    else:
        for r in summary["results"]:
            status = "PASS" if r["ok"] else f"FAIL(rc={r['returncode']})"
            print(f"[{status}] {r['target']} ({r['elapsed_s']:.2f}s)")
            if not r["ok"]:
                if r["stdout"]:
                    print(r["stdout"], file=sys.stderr)
                if r["stderr"]:
                    print(r["stderr"], file=sys.stderr)
        print(
            f"PARALLEL_UNITTEST: {'OK' if summary['ok'] else 'FAILED'} "
            f"({summary['target_count']} targets, {summary['failed_count']} failed, "
            f"{summary['wall_seconds']:.2f}s across {summary['workers']} workers)"
        )
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
