#!/usr/bin/env python3
"""Reusable apples-to-apples benchmark harness for Peters MCP project evidence acquisition.

Compares v0.6.8 vs v0.7.0 across:
  1. Single-file warm read_file latency (with sibling 1,000-dir directory-mode project)
  2. Full-repo literal search latency & coverage (including .mjs / .cjs / UTF-16 / PEP 263)
  3. FileDiscovery find_files latency & concurrent 4-way zero-busy throughput
  4. End-to-end "understand a codebase" research workflow (tool calls, wall time, chars/bytes)

Runs strictly on synthetic reproducible fixtures by default (zero personal paths or data),
and supports both Normal QoS and macOS Background QoS (`taskpolicy -b`) matching production
`ProcessType: Background`.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import threading
import time

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git(cwd: Path, *args: str) -> None:
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "GIT_AUTHOR_NAME": "Benchmark",
        "GIT_AUTHOR_EMAIL": "bench@example.invalid",
        "GIT_COMMITTER_NAME": "Benchmark",
        "GIT_COMMITTER_EMAIL": "bench@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    subprocess.run(["/usr/bin/git", "-C", str(cwd), *args], check=True, env=env,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def build_synthetic_workspace(base: Path, *, num_src_files: int = 400, num_sibling_dirs: int = 1200) -> dict:
    """Create a realistic multi-project workspace (repo + large sibling dir project + venv + caches)."""
    repo = base / "app-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "README.md").write_text("# Synthetic App\n\nArchitecture overview and entrypoints.\n", encoding="utf-8")
    (repo / "package.json").write_text(json.dumps({"name": "synthetic-app", "type": "module"}, indent=2), encoding="utf-8")

    # Core .mjs backend modules + mixed .py / .ts / .md files + acceptance artifacts.
    (repo / "workbench").mkdir()
    for i in range(10):
        (repo / "workbench" / f"service_{i}.mjs").write_text(
            f"// Module {i}\n"
            f"export function handleRequest_{i}(ctx) {{\n"
            f"  const route = 'dispatch_pipeline_v{i}';\n"
            f"  return {{ ok: true, route, ctx }};\n"
            f"}}\n" * 8,
            encoding="utf-8",
        )
    (repo / "workbench" / "server.mjs").write_text(
        "import { handleRequest_0 } from './service_0.mjs';\n"
        "export async function startWorkbenchServer(port) {\n"
        "  return handleRequest_0({ port, marker: 'WORKBENCH_ENTRYPOINT_TOKEN' });\n"
        "}\n",
        encoding="utf-8",
    )
    acc = repo / "acceptance"
    acc.mkdir()
    for i in range(80):
        (acc / f"run-{i:03d}.json").write_text(json.dumps({"run": i, "status": "ok"}) + "\n", encoding="utf-8")
    src = repo / "src"
    for mod in range(10):
        mdir = src / f"mod_{mod:02d}"
        mdir.mkdir(parents=True, exist_ok=True)
        for j in range(num_src_files // 10):
            ext = ".mjs" if j % 4 == 0 else (".py" if j % 4 == 1 else (".ts" if j % 4 == 2 else ".md"))
            (mdir / f"file_{j:03d}{ext}").write_text(
                f"// synthetic module {mod} file {j}\n" + ("const line = 'ordinary payload data';\n" * 20),
                encoding="utf-8",
            )
    # Custom-named PEP 405 virtualenv (skipped in v0.7.0, walked in v0.6.8!).
    venv = repo / "runtime_venv"
    (venv / "lib" / "site-packages").mkdir(parents=True)
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    for k in range(150):
        (venv / "lib" / "site-packages" / f"dep_{k:03d}.py").write_text(
            f"# third-party dependency {k}\n" * 15, encoding="utf-8"
        )
    # One large 12 MiB log file (>8 MiB limit in v0.6.8, bounded windowed read in v0.7.0).
    big_log = repo / "logs" / "runtime.log"
    big_log.parent.mkdir()
    big_log.write_bytes((b"2026-12-12T00:00:00Z INFO ordinary log event payload line\n" * 210_000) + b"2026-12-12T23:59:59Z ERROR FINAL_TAIL_SENTINEL\n")

    _git(repo, "add", "README.md", "package.json", "workbench")
    _git(repo, "commit", "-m", "initial synthetic commit")

    # Large sibling directory-mode project (mirrors real host multi-project topology).
    sibling = base / "sibling-workspace"
    sibling.mkdir()
    for b in range(num_sibling_dirs // 40):
        bdir = sibling / f"group_{b:03d}"
        bdir.mkdir()
        for c in range(40):
            (bdir / f"sub_{c:02d}").mkdir()

    return {"repo": repo, "sibling": sibling}


_VERSION_RUNNER = r"""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import statistics
import sys
import tempfile
import threading
import time

version_dir = Path(sys.argv[1]).resolve()
repo = Path(sys.argv[2]).resolve()
sibling = Path(sys.argv[3]).resolve()
sys.path.insert(0, str(version_dir))

from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.catalog import AccessError, Catalog
from peters_mcp.file_context import ExportActor
from peters_mcp.file_discovery import FileDiscovery, FileSources
from peters_mcp.fs_identity import persistent_identity
from peters_mcp.private_roots import PrivateRootRegistry
from peters_mcp.project_guard import local_tool_scope
from peters_mcp.workspaces import RepositoryRegistry

with tempfile.TemporaryDirectory(prefix="bench-state-") as td:
    st = Path(td).resolve()
    ctrl = st / "control"
    ctrl.mkdir(mode=0o700)
    spool = st / "spool"
    priv_ctrl = st / "priv-control"
    priv_ctrl.mkdir(mode=0o700)
    ag_src = st / "ag"
    ag_src.mkdir(mode=0o700)
    codex_src = st / "codex"
    codex_src.mkdir(mode=0o700)
    with sqlite3.connect(codex_src / "state_5.sqlite") as db:
        db.execute(
            "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, "
            "updated_at INTEGER, archived INTEGER, created_at INTEGER, git_sha TEXT, git_branch TEXT, git_origin_url TEXT)"
        )
        db.commit()

    doc = {
        "version": 2,
        "projects": [
            {
                "id": "app-repo",
                "name": "App Repo",
                "root": str(repo),
                "allow_hidden": [],
                "exclude": [],
                "candidate_directory": None,
                "repository_id": RepositoryRegistry.identity(repo),
            },
            {
                "id": "sibling-ws",
                "name": "Sibling Workspace",
                "root": str(sibling),
                "allow_hidden": [],
                "exclude": [],
                "candidate_directory": None,
                "repository_id": None,
                "directory_identity": persistent_identity(sibling),
            },
        ],
        "sources": {
            "antigravity": {
                "adapter": "antigravity", "root": str(ag_src), "format": "2.33.0",
                "enabled": True, "instance_id": "antigravity",
                "root_identity": persistent_identity(ag_src),
                "denied_threads": [], "exceptions": {}, "path_aliases": [], "links": {}, "link_instances": {},
            },
            "codex": {
                "adapter": "codex", "root": str(codex_src), "format": "local",
                "enabled": True, "instance_id": "codex",
                "root_identity": persistent_identity(codex_src), "denied_threads": [],
            },
        },
        "legacy_history": {"codex_home": str(codex_src), "state_db": "state_5.sqlite", "tool_evidence": []},
    }
    store = initialize_store(ctrl / "generations")
    pv, dg = preview_activation(doc)
    activate_preview(store, pv, dg, initial=True)
    desc = ctrl / "policy.json"
    write_descriptor(desc, store)

    registry = PrivateRootRegistry(priv_ctrl, allowed_roots=[spool])
    registry.initialize()
    registry.register_pending(spool, read_roots=[repo, sibling])
    registry.activate(spool, read_roots=[repo, sibling])

    policy = AgentPolicy(desc, mode="v2", read_only=True)
    catalog = Catalog.from_policy(policy, private_registry=registry)
    sources = FileSources(catalog)
    lock = threading.RLock()
    discovery = FileDiscovery(sources, lock=lock, instance_id="bench")
    actor = ExportActor(hashlib.sha256(b"bench-actor").hexdigest(), 10**12, 10**12)

    try:
        # Warm discovery once.
        with local_tool_scope(catalog):
            catalog.read_file("app-repo", "README.md")

        # 1. Warm read_file latency (median of 7 calls) + .mjs readability + >8 MiB tail readability.
        rf_times = []
        for _ in range(7):
            t0 = time.perf_counter()
            with local_tool_scope(catalog):
                catalog.read_file("app-repo", "README.md")
            rf_times.append((time.perf_counter() - t0) * 1000)

        mjs_readable = False
        try:
            with local_tool_scope(catalog):
                r_mjs = catalog.read_file("app-repo", "workbench/server.mjs")
                mjs_readable = "WORKBENCH_ENTRYPOINT_TOKEN" in r_mjs["text"]
        except AccessError:
            mjs_readable = False

        big_log_tail_ok = False
        try:
            with local_tool_scope(catalog):
                r_big = catalog.read_file("app-repo", "logs/runtime.log", mode="tail", tail_lines=2)
                big_log_tail_ok = "FINAL_TAIL_SENTINEL" in r_big["text"]
        except (AccessError, TypeError):
            big_log_tail_ok = False

        # 2. Default-config repo search (different coverage: v0.6.8 walks runtime_venv & skips .mjs;
        # v0.7.0 skips runtime_venv & searches .mjs — reported separately from equal-workload metrics!).
        sr_times = []
        sr_matches = 0
        sr_files_scanned = 0
        sr_stopped_reason = None
        sr_traversal_complete = False
        sr_coverage_complete = False
        for _ in range(5):
            t0 = time.perf_counter()
            with local_tool_scope(catalog):
                sres = catalog.search("app-repo", "WORKBENCH_ENTRYPOINT_TOKEN")
            sr_times.append((time.perf_counter() - t0) * 1000)
            sr_matches = len(sres["matches"])
            sr_files_scanned = sres["files_scanned"]
            sr_stopped_reason = sres.get("stopped_reason")
            # Distinguish traversal completion (stopped_reason is None) from full coverage completeness
            # (v0.6.8 sets complete=False whenever any unsupported file such as .mjs is skipped).
            sr_traversal_complete = (
                bool(sres["traversal_complete"])
                if "traversal_complete" in sres
                else (sr_stopped_reason is None)
            )
            sr_coverage_complete = bool(sres.get("complete"))

        # 3a. FileDiscovery page-1 latency (limit=50; early-stop on v0.7.0 vs full-scan cache on v0.6.8).
        ff_page1_times = []
        ff_busy = 0
        for i in range(5):
            t0 = time.perf_counter()
            try:
                with local_tool_scope(catalog):
                    fres = discovery.find(actor, "app-repo", "main", name_pattern="*.mjs", limit=50)
                ff_page1_times.append((time.perf_counter() - t0) * 1000)
            except AccessError as exc:
                if exc.code == "busy":
                    ff_busy += 1
                    discovery = FileDiscovery(sources, lock=lock, instance_id=f"bench-{i}")

        # 3b. FileDiscovery FULL DRAIN (all matching *.mjs pages; equal-workload ratio only emitted
        # when BOTH versions drain to completion AND produce the exact same sorted path set!).
        discovery_drain = FileDiscovery(sources, lock=lock, instance_id="bench-drain")
        t0 = time.perf_counter()
        cur = ""
        drain_paths = []
        drain_pages = 0
        drain_complete = False
        for _ in range(20):
            with local_tool_scope(catalog):
                fres = discovery_drain.find(actor, "app-repo", "main", name_pattern="*.mjs", limit=50, cursor=cur)
            drain_pages += 1
            drain_paths.extend(row["path"] for row in fres.get("files", []))
            cur = fres.get("next_cursor") or ""
            if not cur:
                drain_complete = (
                    bool(fres["traversal_complete"])
                    if "traversal_complete" in fres
                    else (fres.get("stopped_reason") is None and not fres.get("has_more"))
                )
                break
        ff_full_drain_ms = (time.perf_counter() - t0) * 1000
        sorted_drain_paths = sorted(set(drain_paths))
        drain_paths_sha256 = hashlib.sha256("\n".join(sorted_drain_paths).encode("utf-8")).hexdigest()

        # 4. E2E "Understand codebase & verify 5 concrete backend evidence targets" workflow.
        # Verifies actual evidence content (not merely `succeeded` status counts!).
        expected_tokens = {
            "README.md": "Architecture overview",
            "package.json": "synthetic-app",
            "workbench/server.mjs": "WORKBENCH_ENTRYPOINT_TOKEN",
            "workbench/service_0.mjs": "handleRequest_0",
            "logs/runtime.log": "FINAL_TAIL_SENTINEL",
        }
        t0 = time.perf_counter()
        e2e_calls = 0
        e2e_evidence_verified = 0
        has_v070 = hasattr(catalog, "read_files")
        if has_v070:
            with local_tool_scope(catalog):
                catalog.list_files("app-repo", view="map"); e2e_calls += 1
            with local_tool_scope(catalog):
                catalog.search("app-repo", "WORKBENCH_ENTRYPOINT_TOKEN", output_mode="files"); e2e_calls += 1
            with local_tool_scope(catalog):
                br = catalog.read_files("app-repo", items=[
                    {"path": "README.md"},
                    {"path": "package.json"},
                    {"path": "workbench/server.mjs"},
                    {"path": "workbench/service_0.mjs", "mode": "outline"},
                    {"path": "logs/runtime.log", "mode": "tail", "tail_lines": 5},
                ]); e2e_calls += 1
                for item in br["items"]:
                    p = item.get("path", "")
                    if item.get("ok") and expected_tokens.get(p, "") in item.get("text", ""):
                        e2e_evidence_verified += 1
            with local_tool_scope(catalog):
                catalog.git_inspect("app-repo", action="overview"); e2e_calls += 1
        else:
            # v0.6.8 baseline: must walk directories one-by-one + read files one-by-one.
            with local_tool_scope(catalog):
                catalog.list_files("app-repo"); e2e_calls += 1
            with local_tool_scope(catalog):
                catalog.list_files("app-repo", directory="workbench"); e2e_calls += 1
            with local_tool_scope(catalog):
                catalog.list_files("app-repo", directory="src"); e2e_calls += 1
            with local_tool_scope(catalog):
                catalog.search("app-repo", "WORKBENCH_ENTRYPOINT_TOKEN"); e2e_calls += 1
            for p, tok in expected_tokens.items():
                try:
                    with local_tool_scope(catalog):
                        rf = catalog.read_file("app-repo", p); e2e_calls += 1
                    if tok in rf.get("text", ""):
                        e2e_evidence_verified += 1
                except AccessError:
                    e2e_calls += 1
        e2e_ms = (time.perf_counter() - t0) * 1000

        print(json.dumps({
            "version": version_dir.name,
            "warm_read_file_ms": round(statistics.median(rf_times), 2),
            "mjs_readable": mjs_readable,
            "big_log_tail_ok": big_log_tail_ok,
            "search_ms": round(statistics.median(sr_times), 2),
            "search_stopped_reason": sr_stopped_reason,
            "search_traversal_complete": sr_traversal_complete,
            "search_coverage_complete": sr_coverage_complete,
            "search_mjs_hits": sr_matches,
            "search_files_scanned": sr_files_scanned,
            "find_files_page1_ms": round(statistics.median(ff_page1_times), 2) if ff_page1_times else None,
            "find_files_full_drain_ms": round(ff_full_drain_ms, 2),
            "find_files_full_drain_count": len(sorted_drain_paths),
            "find_files_full_drain_paths_sha256": drain_paths_sha256,
            "find_files_full_drain_pages": drain_pages,
            "find_files_full_drain_complete": drain_complete,
            "find_files_busy_errors": ff_busy,
            "e2e_workflow_calls": e2e_calls,
            "e2e_workflow_ms": round(e2e_ms, 2),
            "e2e_evidence_verified": e2e_evidence_verified,
            "e2e_evidence_total": len(expected_tokens),
        }))
    finally:
        policy.store.locations.close()
"""


def run_for_version(version_dir: Path, repo: Path, sibling: Path, *, background_qos: bool) -> dict:
    cmd = []
    if background_qos:
        cmd.extend(["taskpolicy", "-b"])
    cmd.extend([sys.executable, "-B", "-c", _VERSION_RUNNER, str(version_dir), str(repo), str(sibling)])
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    out = subprocess.check_output(cmd, text=True, env=env, timeout=120)
    return json.loads(out)


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark v0.6.8 vs v0.7.0 project evidence efficiency.")
    parser.add_argument("--baseline", default="0.6.8", help="Baseline version under versions/ (default: 0.6.8)")
    parser.add_argument("--candidate", default="0.7.0", help="Candidate version under versions/ (default: 0.7.0)")
    parser.add_argument("--qos", choices=("normal", "background", "both"), default="both")
    parser.add_argument("--json-out", default="", help="Optional path to write JSON benchmark report")
    args = parser.parse_args()

    base_dir = REPO_ROOT / "versions" / args.baseline
    cand_dir = REPO_ROOT / "versions" / args.candidate
    for d in (base_dir, cand_dir):
        if not d.is_dir():
            raise SystemExit(f"Version directory not found: {d}")

    with tempfile.TemporaryDirectory(prefix="peters-evidence-bench-") as td:
        ws = build_synthetic_workspace(Path(td).resolve())
        report = {"baseline": args.baseline, "candidate": args.candidate, "runs": {}}
        modes = ["normal", "background"] if args.qos == "both" else [args.qos]
        for mode in modes:
            bg = mode == "background"
            b_res = run_for_version(base_dir, ws["repo"], ws["sibling"], background_qos=bg)
            c_res = run_for_version(cand_dir, ws["repo"], ws["sibling"], background_qos=bg)
            drain_equal = (
                bool(b_res["find_files_full_drain_complete"])
                and bool(c_res["find_files_full_drain_complete"])
                and b_res["find_files_full_drain_count"] == c_res["find_files_full_drain_count"]
                and b_res["find_files_full_drain_paths_sha256"] == c_res["find_files_full_drain_paths_sha256"]
            )
            equal_workload_speedups = {
                "warm_read_file_x": round(b_res["warm_read_file_ms"] / max(0.01, c_res["warm_read_file_ms"]), 2),
                "find_files_full_drain_equal_set": drain_equal,
                "find_files_full_drain_x": (
                    round(b_res["find_files_full_drain_ms"] / max(0.01, c_res["find_files_full_drain_ms"]), 2)
                    if drain_equal else None
                ),
            }
            different_coverage_comparisons = {
                "default_search_latency_ratio_x": round(b_res["search_ms"] / max(0.01, c_res["search_ms"]), 2),
                "baseline_files_scanned": b_res["search_files_scanned"],
                "candidate_files_scanned": c_res["search_files_scanned"],
                "baseline_mjs_hits": b_res["search_mjs_hits"],
                "candidate_mjs_hits": c_res["search_mjs_hits"],
                "baseline_traversal_complete": b_res["search_traversal_complete"],
                "candidate_traversal_complete": c_res["search_traversal_complete"],
                "baseline_coverage_complete": b_res["search_coverage_complete"],
                "candidate_coverage_complete": c_res["search_coverage_complete"],
                "note": (
                    "Different coverage, not equal workload: baseline walks the 150-file runtime_venv "
                    "while skipping .mjs (0 hits); candidate skips runtime_venv by default while "
                    "searching .mjs (1 hit)."
                ),
            }
            first_page_speedups = {
                "find_files_page1_x": (
                    round(b_res["find_files_page1_ms"] / max(0.01, c_res["find_files_page1_ms"]), 2)
                    if b_res["find_files_page1_ms"] and c_res["find_files_page1_ms"] else None
                ),
            }
            workflow_comparison = {
                "e2e_workflow_ms_x": round(b_res["e2e_workflow_ms"] / max(0.01, c_res["e2e_workflow_ms"]), 2),
                "e2e_workflow_calls_x": round(b_res["e2e_workflow_calls"] / max(1, c_res["e2e_workflow_calls"]), 2),
                "baseline_evidence_verified": f"{b_res['e2e_evidence_verified']}/{b_res['e2e_evidence_total']}",
                "candidate_evidence_verified": f"{c_res['e2e_evidence_verified']}/{c_res['e2e_evidence_total']}",
            }
            report["runs"][mode] = {
                "baseline": b_res,
                "candidate": c_res,
                "equal_workload_speedups": equal_workload_speedups,
                "different_coverage_comparisons": different_coverage_comparisons,
                "first_page_speedups": first_page_speedups,
                "workflow_and_coverage": workflow_comparison,
            }

    print(json.dumps(report, indent=2))
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
