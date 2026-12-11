#!/usr/bin/env python3
"""Reusable synthetic MBP-scale Git continuity benchmark & complexity harness.

Compares multiple immutable/candidate ``versions/<x.y.z>`` trees apples-to-apples
on identical synthetic multi-project, multi-worktree, and large Codex SQLite fixtures
under both Normal QoS and macOS Background QoS (``taskpolicy -b``).

Measures:
1. Uninstrumented wall-clock time (Normal & Background QoS) on real ``AgentHistoryCore``
   browse operations (avoiding profiler overhead in wall-time numbers).
2. Exact structural call counts & ``cProfile`` operation counts:
   ``match_by_git_continuity``, ``_invalidate_stale_projects``,
   ``_compute_project_stamp``, ``_fast_git_common_dir``, ``_git_remote_urls``,
   ``_git_has_commits_batch``, ``posix.stat``, and total Python calls.
3. Local loopback HTTP promisor-fetch hit counter on partial-clone scenarios
   (zero external network traffic).
4. Optional end-to-end ``tools/mcp_lifecycle.py`` ``run_probe_b1`` under default
   per-source timeout budgets on deterministically built candidate bundles.

All fixtures live exclusively inside ephemeral ``/private/tmp`` directories and are
removed cleanly on exit. Never touches live runtime, configs, or real user history.
"""

from __future__ import annotations

import argparse
import cProfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pstats
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import uuid

REPO_ROOT = Path(__file__).resolve().parent.parent


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_AUTHOR_NAME": "Synthetic Tester",
        "GIT_AUTHOR_EMAIL": "tester@example.com",
        "GIT_COMMITTER_NAME": "Synthetic Tester",
        "GIT_COMMITTER_EMAIL": "tester@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=_git_env(),
    )
    return proc.stdout.strip()


def _init_repo(root: Path, remote_url: str) -> str:
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-q", "-b", "main")
    (root / "README.md").write_text(f"# synthetic repo {root.name} ({remote_url})\n", encoding="utf-8")
    _git(root, "add", "README.md")
    _git(root, "commit", "-q", "-m", f"init {root.name}")
    _git(root, "remote", "add", "origin", remote_url)
    return _git(root, "rev-parse", "HEAD")


class _PromisorTrapServer:
    """Loopback HTTP server that counts any accidental partial-clone lazy-fetch hits."""

    def __init__(self) -> None:
        self.hits = 0
        self._lock = threading.Lock()
        trap = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with trap._lock:
                    trap.hits += 1
                self.send_response(503)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                with trap._lock:
                    trap.hits += 1
                self.send_response(503)
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def reset_hits(self) -> None:
        with self._lock:
            self.hits = 0

    def get_hits(self) -> int:
        with self._lock:
            return self.hits

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def build_synthetic_fixture(
    root: Path,
    *,
    scenario: str,
    total_rows: int = 6413,
    continuity_candidates: int = 4816,
    foreign_subdirs: int = 1,
    promisor_port: int | None = None,
) -> dict:
    """Build a 6-project / 16-worktree synthetic topology and Codex DB.

    Scenarios:
      - ``full_repos``: 6 projects / 16 worktrees (1+9+2+1+1+2), all complete repos.
      - ``with_partial_clone``: project 4 is a blobless shallow partial clone pointing
        to the local loopback promisor trap server.
      - ``with_include_config``: project 5 carries an external ``[include]`` config
        directive to exercise ``metadata_incomplete`` / fork-amplification guards.
    """
    if scenario not in ("full_repos", "with_partial_clone", "with_include_config"):
        raise ValueError(f"Unknown scenario: {scenario}")
    ws = root / "workspaces"
    ws.mkdir(parents=True, exist_ok=True)

    # Project 0: directory project (1 root)
    p0 = ws / "proj-docs"
    p0.mkdir()
    (p0 / "notes.md").write_text("Synthetic documentation workspace\n", encoding="utf-8")

    # Project 1: repository with 9 worktrees (main + 8 linked)
    p1 = ws / "proj-repo-nine"
    sha1 = _init_repo(p1, "https://github.com/example/repo-nine.git")
    p1_wts = [p1]
    for i in range(8):
        wt = ws / f"proj-repo-nine-wt-{i}"
        _git(p1, "worktree", "add", "-q", "-b", f"branch-{i}", str(wt))
        p1_wts.append(wt)

    # Project 2: repository with 2 worktrees
    p2 = ws / "proj-repo-two-a"
    sha2 = _init_repo(p2, "https://github.com/example/repo-two-a.git")
    wt2 = ws / "proj-repo-two-a-wt-1"
    _git(p2, "worktree", "add", "-q", "-b", "wt-a1", str(wt2))

    # Project 3: directory project (1 root)
    p3 = ws / "proj-downloads"
    p3.mkdir()
    (p3 / "sample.md").write_text("Synthetic downloads workspace\n", encoding="utf-8")

    # Project 4: either full repo or blobless shallow partial clone
    p4 = ws / "proj-repo-partial"
    if scenario == "with_partial_clone":
        bare4 = root / "bare4.git"
        seed4 = root / "seed4"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare4)], check=True, capture_output=True, env=_git_env())
        _git(bare4, "config", "uploadpack.allowFilter", "true")
        _git(bare4, "config", "uploadpack.allowAnySHA1InWant", "true")
        _init_repo(seed4, bare4.as_uri())
        _git(seed4, "push", "-q", "origin", "main")
        shutil.rmtree(seed4)
        subprocess.run(
            ["git", "clone", "-q", "--filter=blob:none", "--depth=1", bare4.as_uri(), str(p4)],
            check=True,
            capture_output=True,
            env=_git_env(),
        )
        remote4 = (
            f"http://127.0.0.1:{promisor_port}/example/repo-partial.git"
            if promisor_port is not None
            else "https://github.com/example/repo-partial.git"
        )
        _git(p4, "remote", "set-url", "origin", remote4)
        if promisor_port is None:
            _git(p4, "config", "http.proxy", "http://127.0.0.1:1")
        sha4 = _git(p4, "rev-parse", "HEAD")
    else:
        sha4 = _init_repo(p4, "https://github.com/example/repo-four.git")

    # Project 5: repository with 2 worktrees (optionally with [include] directive)
    p5 = ws / "proj-repo-two-b"
    sha5 = _init_repo(p5, "https://github.com/example/repo-two-b.git")
    wt5 = ws / "proj-repo-two-b-wt-1"
    _git(p5, "worktree", "add", "-q", "-b", "wt-b1", str(wt5))
    if scenario == "with_include_config":
        ext_cfg = root / "external-repo5.gitconfig"
        ext_cfg.write_text(
            '[remote "extra"]\n\turl = https://github.com/example/repo-two-b-extra.git\n',
            encoding="utf-8",
        )
        _git(p5, "config", "include.path", str(ext_cfg))

    # 6 live unrelated repos outside authorized projects
    live_foreign_repos: list[tuple[Path, str, str]] = []
    for i in range(6):
        fr = root / f"foreign-live-repo-{i}"
        furl = f"https://github.com/unrelated/foreign-{i}.git"
        fsha = _init_repo(fr, furl)
        live_foreign_repos.append((fr, fsha, furl))

    codex_home = root / "codex_home"
    sdir = codex_home / "sessions" / "2026" / "12" / "10"
    sdir.mkdir(parents=True, exist_ok=True)
    db_path = codex_home / "state_5.sqlite"
    now = int(time.time())
    iso = datetime.now(timezone.utc).isoformat()
    rows: list[tuple] = []

    def add_real_thread(
        tid: str,
        cwd: str,
        title: str,
        *,
        git_sha: str = "",
        git_url: str = "",
        updated: int = now,
    ) -> None:
        rollout = sdir / f"rollout-2026-12-10T01-00-00-{tid}.jsonl"
        meta: dict = {"id": tid, "cwd": cwd, "timestamp": iso}
        if git_sha or git_url:
            meta["git"] = {
                **({"commit_hash": git_sha} if git_sha else {}),
                **({"repository_url": git_url} if git_url else {}),
            }
        lines = [
            json.dumps({"timestamp": iso, "type": "session_meta", "payload": meta}),
            json.dumps({"timestamp": iso, "type": "event_msg", "payload": {"type": "task_started", "turn_id": "t1"}}),
            json.dumps({"timestamp": iso, "type": "turn_context", "payload": {"turn_id": "t1", "cwd": cwd}}),
            json.dumps({
                "timestamp": iso,
                "type": "response_item",
                "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"Prompt for {title}"}]},
            }),
            json.dumps({
                "timestamp": iso,
                "type": "response_item",
                "payload": {"type": "message", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": f"Answer for {title}"}]},
            }),
        ]
        rollout.write_text("\n".join(lines) + "\n", encoding="utf-8")
        rows.append((tid, str(rollout), cwd, title, updated, 0, updated - 10, git_sha, "main", git_url))

    # 15 real authorized threads (5 docs, 5 live repo-nine, 3 migrated repo-nine, 2 repo-two-a)
    for i in range(5):
        add_real_thread(str(uuid.uuid4()), str(p0), f"Docs Thread {i}", updated=now - i * 10)
    for i in range(5):
        add_real_thread(
            str(uuid.uuid4()),
            str(p1_wts[i % len(p1_wts)]),
            f"RepoNine Live {i}",
            git_sha=sha1,
            git_url="https://github.com/example/repo-nine.git",
            updated=now - 100 - i,
        )
    for i in range(3):
        add_real_thread(
            str(uuid.uuid4()),
            str(root / f"pruned-repo-nine-wt-{i}"),
            f"RepoNine Migrated {i}",
            git_sha=sha1,
            git_url="https://github.com/example/repo-nine.git",
            updated=now - 50 - i,
        )
    for i in range(2):
        add_real_thread(
            str(uuid.uuid4()),
            str(p2),
            f"RepoTwoA Live {i}",
            git_sha=sha2,
            git_url="https://github.com/example/repo-two-a.git",
            updated=now - 200 - i,
        )

    # Remaining rows split into continuity candidates (half live foreign repo, half pruned foreign repo)
    # plus non-git rows.
    remaining = max(0, total_rows - len(rows))
    cand_count = min(remaining, max(0, continuity_candidates))
    live_foreign_count = cand_count // 2
    gone_foreign_count = cand_count - live_foreign_count
    nogit_count = remaining - cand_count

    for i in range(nogit_count):
        tid = f"1000{i:04x}-0000-4000-8000-{i:012x}"
        rows.append((tid, str(sdir / f"rollout-nogit-{tid}.jsonl"), f"/nonexistent/nogit/{i % 20}", f"NoGit {i}", now - 5000 - i, 1, now - 5010 - i, "", "", ""))

    live_foreign_targets: list[tuple[Path, str, str]] = []
    for fr, fsha, furl in live_foreign_repos:
        if foreign_subdirs <= 1:
            live_foreign_targets.append((fr, fsha, furl))
        else:
            for sub_i in range(foreign_subdirs):
                sub_dir = fr / f"component-{sub_i}"
                sub_dir.mkdir(exist_ok=True)
                live_foreign_targets.append((sub_dir, fsha, furl))

    for i in range(live_foreign_count):
        tid = f"2000{i:04x}-0000-4000-8000-{i:012x}"
        fr, fsha, furl = live_foreign_targets[i % len(live_foreign_targets)]
        rows.append((tid, str(sdir / f"rollout-livef-{tid}.jsonl"), str(fr), f"LiveForeign {i}", now - 10000 - i, 1 if i < (live_foreign_count * 4 // 5) else 0, now - 10010 - i, fsha, "main", furl))

    for i in range(gone_foreign_count):
        tid = f"3000{i:04x}-0000-4000-8000-{i:012x}"
        fake_sha = f"{(i % 120) + 1:040x}"
        fake_url = f"https://github.com/unrelated/gone-{i % 30}.git"
        rows.append((tid, str(sdir / f"rollout-gonef-{tid}.jsonl"), f"/nonexistent/pruned-foreign-{i % 60}", f"GoneForeign {i}", now - 20000 - i, 1 if i < (gone_foreign_count * 4 // 5) else 0, now - 20010 - i, fake_sha, "main", fake_url))

    with sqlite3.connect(db_path) as db:
        db.execute(
            "CREATE TABLE threads ("
            "id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, "
            "updated_at INTEGER, archived INTEGER, created_at INTEGER, "
            "git_sha TEXT, git_branch TEXT, git_origin_url TEXT)"
        )
        db.executemany("INSERT INTO threads VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
        db.commit()

    projects_doc = [
        {"id": "proj-docs", "name": "Docs", "root": str(p0)},
        {"id": "proj-repo-nine", "name": "RepoNine", "root": str(p1)},
        {"id": "proj-repo-two-a", "name": "RepoTwoA", "root": str(p2)},
        {"id": "proj-downloads", "name": "Downloads", "root": str(p3)},
        {"id": "proj-repo-partial", "name": "RepoPartial", "root": str(p4)},
        {"id": "proj-repo-two-b", "name": "RepoTwoB", "root": str(p5)},
    ]
    return {
        "scenario": scenario,
        "projects": projects_doc,
        "codex_home": str(codex_home),
        "total_rows": len(rows),
        "continuity_candidates": cand_count + 3,
        "shas": {"p1": sha1, "p2": sha2, "p4": sha4, "p5": sha5},
    }


def init_policy_descriptor(version_dir: Path, fixture: dict, ctrl_dir: Path) -> Path:
    """Create a v2 policy descriptor compatible with v0.6.6+."""
    script = r"""
import json, sys
from pathlib import Path
ver_dir, ctrl_dir_s, fixture_json = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, ver_dir)
from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.fs_identity import persistent_identity
fixture = json.loads(fixture_json)
ctrl = Path(ctrl_dir_s)
ctrl.mkdir(parents=True, exist_ok=True)
ctrl.chmod(0o700)
enriched = [{**p, "directory_identity": persistent_identity(Path(p["root"]))} for p in fixture["projects"]]
codex_home = Path(fixture["codex_home"])
doc = {
    "version": 2,
    "projects": enriched,
    "sources": {
        "codex": {
            "adapter": "codex",
            "root": str(codex_home),
            "format": "local",
            "enabled": True,
            "instance_id": "codex",
            "root_identity": persistent_identity(codex_home),
            "denied_threads": [],
        }
    },
    "legacy_history": {"codex_home": str(codex_home), "state_db": "state_5.sqlite", "tool_evidence": []},
}
store = initialize_store(ctrl / "generations")
pv, dg = preview_activation(doc, previous=None)
activate_preview(store, pv, dg, initial=True)
desc = ctrl / "policy.json"
write_descriptor(desc, store)
print(str(desc))
"""
    out = subprocess.check_output(
        [sys.executable, "-B", "-c", script, str(version_dir), str(ctrl_dir), json.dumps(fixture)],
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    ).strip()
    return Path(out)


def _worker_run_core(version_dir: Path, policy_desc: Path, project_id: str, instrument: bool) -> dict:
    sys.path.insert(0, str(version_dir))
    import peters_mcp.git_continuity as gc
    from peters_mcp.agent_history import AgentHistoryCore
    from peters_mcp.agent_history_policy import AgentPolicy
    from peters_mcp.catalog import Catalog
    from peters_mcp.history import HistoryAccess
    from peters_mcp.project_guard import local_tool_scope

    counts = {
        "match_by_git_continuity": 0,
        "_invalidate_stale_projects": 0,
        "_compute_project_stamp": 0,
        "_fast_git_common_dir": 0,
        "_git_remote_urls": 0,
        "_git_has_commits_batch": 0,
        "git_subprocesses": 0,
    }
    if instrument:
        def _wrap_method(cls, name: str, key: str) -> None:
            orig = getattr(cls, name, None)
            if orig is None:
                return
            def _wrapped(self, *args, **kwargs):
                counts[key] += 1
                return orig(self, *args, **kwargs)
            setattr(cls, name, _wrapped)

        def _wrap_func(mod, name: str, key: str) -> None:
            orig = getattr(mod, name, None)
            if orig is None:
                return
            def _wrapped(*args, **kwargs):
                counts[key] += 1
                return orig(*args, **kwargs)
            setattr(mod, name, _wrapped)

        _wrap_method(gc.ProjectGitIndex, "match_by_git_continuity", "match_by_git_continuity")
        _wrap_method(gc.ProjectGitIndex, "_invalidate_stale_projects", "_invalidate_stale_projects")
        _wrap_method(gc.ProjectGitIndex, "_compute_project_stamp", "_compute_project_stamp")
        _wrap_func(gc, "_fast_git_common_dir", "_fast_git_common_dir")
        _wrap_func(gc, "_git_remote_urls", "_git_remote_urls")
        _wrap_func(gc, "_git_has_commits_batch", "_git_has_commits_batch")

        orig_popen = gc.subprocess.Popen
        orig_run = gc.subprocess.run

        def _wrapped_popen(*args, **kwargs):
            counts["git_subprocesses"] += 1
            return orig_popen(*args, **kwargs)

        def _wrapped_run(*args, **kwargs):
            counts["git_subprocesses"] += 1
            return orig_run(*args, **kwargs)

        gc.subprocess.Popen = _wrapped_popen
        gc.subprocess.run = _wrapped_run

    policy = AgentPolicy(policy_desc, mode="v2")
    catalog = Catalog.from_policy(policy)
    legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)
    core = AgentHistoryCore(policy, catalog, legacy, b"k" * 32)

    def _run_once():
        with local_tool_scope(catalog):
            return legacy._drain(core.operation_iter("find_agent_threads", {
                "project_id": project_id,
                "query": "",
                "agent": "",
                "source_id": "codex",
                "cursor": "",
                "limit": 10,
                "actor": "a" * 64,
                "policy_actor": "local",
            }))

    t0 = time.perf_counter()
    posix_stat_calls = None
    total_python_calls = None
    if instrument:
        pr = cProfile.Profile()
        pr.enable()
        res = _run_once()
        pr.disable()
        dt = time.perf_counter() - t0
        ps = pstats.Stats(pr)
        total_python_calls = ps.total_calls
        stat_total = 0
        for (_, _, func_name), (cc, nc, _, _, _) in ps.stats.items():
            if "posix.stat" in func_name or "nt.stat" in func_name:
                stat_total += nc
        posix_stat_calls = stat_total
    else:
        res = _run_once()
        dt = time.perf_counter() - t0

    return {
        "version": version_dir.name,
        "project_id": project_id,
        "elapsed_s": round(dt, 4),
        "status": res["status"],
        "threads": len(res["threads"]),
        "coverage_complete": res["coverage_complete"],
        "warnings": res["coverage"][0]["warnings"] if res.get("coverage") else [],
        "counts": counts if instrument else None,
        "posix_stat_calls": posix_stat_calls,
        "total_python_calls": total_python_calls,
    }


def _invoke_worker(
    version_dir: Path,
    policy_desc: Path,
    project_id: str,
    *,
    qos: str,
    instrument: bool,
    timeout_s: float = 180.0,
) -> dict:
    cmd = [
        sys.executable,
        "-B",
        str(Path(__file__).resolve()),
        "--_worker",
        str(version_dir),
        str(policy_desc),
        project_id,
        "1" if instrument else "0",
    ]
    if qos == "background" and shutil.which("taskpolicy"):
        cmd = ["taskpolicy", "-b", *cmd]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
    except subprocess.TimeoutExpired:
        return {
            "version": version_dir.name,
            "project_id": project_id,
            "elapsed_s": f">{timeout_s:.1f}s (timeout)",
            "timed_out": True,
            "status": "worker_timeout",
            "threads": None,
            "coverage_complete": False,
            "warnings": ["benchmark_worker_timeout"],
            "counts": None,
            "posix_stat_calls": None,
            "total_python_calls": None,
        }
    if proc.returncode != 0:
        raise RuntimeError(
            f"Worker failed ({version_dir.name}, {project_id}, qos={qos}, rc={proc.returncode}): "
            f"{(proc.stderr or proc.stdout).strip()}"
        )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _run_probe_b1_for_version(
    version: str,
    candidate_dir: Path,
    policy_desc: Path,
    work_root: Path,
    *,
    qos: str,
    timeout_s: float = 120.0,
    per_source_timeout: float | None = None,
) -> dict:
    """Invoke tools/mcp_lifecycle.py run_probe_b1 with default per-source timeout budget."""
    sys.path.insert(0, str(REPO_ROOT))
    import tools.mcp_lifecycle as lc

    work_root.mkdir(parents=True, exist_ok=True)
    os.chmod(work_root, 0o700)
    access_cfg = work_root / "access.json"
    if not access_cfg.is_file():
        lc.atomic_write_json(
            access_cfg,
            {
                "mode": "disabled",
                "expected_audience": "",
                "team_domain": "https://example.cloudflareaccess.com",
            },
            mode=0o600,
        )
    file_cfg = lc._bootstrap_starter_file_config(
        bundle_root=candidate_dir,
        python_bin=Path(sys.executable),
        private_dir=work_root,
        policy_descriptor=policy_desc,
    )
    projects_cfg = work_root / "projects.json"
    if not projects_cfg.is_file():
        lc.atomic_write_json(projects_cfg, {"projects": []}, mode=0o600)

    server_argv = [
        sys.executable,
        "-B",
        str(candidate_dir / "run_release.py"),
        "--config",
        str(projects_cfg),
        "--access-config",
        str(access_cfg),
        "--file-config",
        str(file_cfg),
        "--file-inspection-only",
        "--agent-history-config",
        str(policy_desc),
        "--history-policy-mode",
        "v2",
        "--port",
        "8766",
    ]
    probe_script = r"""
import json, sys, time
from pathlib import Path
repo_root, cand_s, argv_json, passed_json = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, repo_root)
import tools.mcp_lifecycle as lc
passed_timeout = json.loads(passed_json)
detected_qos = lc.detect_qos()
t0 = time.perf_counter()
try:
    res = lc.run_probe_b1(
        runtime_dir=Path(cand_s),
        server_argv=json.loads(argv_json),
        python_bin=Path(sys.executable),
        env_overrides={"PYTHONDONTWRITEBYTECODE": "1"},
        per_source_timeout=passed_timeout,
    )
    dt = time.perf_counter() - t0
    print(json.dumps({
        "ok": bool(res.get("ok")),
        "wall_s": round(dt, 4),
        "detected_qos": detected_qos,
        "passed_per_source_timeout": passed_timeout,
        "per_source_timeout_s": res.get("per_source_timeout_s"),
        "codex_state": (res.get("source_sample_states") or {}).get("codex"),
        "codex_elapsed_ms": ((res.get("history_notes") or {}).get("codex") or {}).get("elapsed_ms"),
        "codex_bounded_timeout": ((res.get("history_notes") or {}).get("codex") or {}).get("bounded_timeout"),
        "config_warmup_ms": res.get("config_warmup_ms"),
        "redaction_leaks_found": res.get("redaction_leaks_found"),
        "error": None,
    }))
except lc.ProbeB1Error as exc:
    dt = time.perf_counter() - t0
    res = exc.result or {}
    print(json.dumps({
        "ok": False,
        "wall_s": round(dt, 4),
        "detected_qos": detected_qos,
        "passed_per_source_timeout": passed_timeout,
        "per_source_timeout_s": res.get("per_source_timeout_s"),
        "codex_state": (res.get("source_sample_states") or {}).get("codex"),
        "codex_elapsed_ms": ((res.get("history_notes") or {}).get("codex") or {}).get("elapsed_ms"),
        "codex_bounded_timeout": ((res.get("history_notes") or {}).get("codex") or {}).get("bounded_timeout"),
        "config_warmup_ms": res.get("config_warmup_ms"),
        "redaction_leaks_found": res.get("redaction_leaks_found"),
        "error": str(exc),
    }))
"""
    cmd = [
        sys.executable,
        "-B",
        "-c",
        probe_script,
        str(REPO_ROOT),
        str(candidate_dir),
        json.dumps(server_argv),
        json.dumps(per_source_timeout),
    ]
    if qos == "background" and shutil.which("taskpolicy"):
        cmd = ["taskpolicy", "-b", *cmd]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "wall_s": f">{timeout_s:.1f}s (timeout)",
            "timed_out": True,
            "per_source_timeout_s": None,
            "codex_state": "harness_timeout",
            "codex_elapsed_ms": None,
            "codex_bounded_timeout": True,
            "config_warmup_ms": None,
            "redaction_leaks_found": None,
            "error": f"benchmark probe harness timed out after {timeout_s:.1f}s",
        }
    if proc.returncode != 0:
        raise RuntimeError(f"Probe B1 harness failed for {version} ({qos}): {(proc.stderr or proc.stdout).strip()}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


def print_summary_table(report: dict) -> None:
    print("\n## Git Continuity Benchmark Summary\n")
    print(
        f"Fixture: 6 projects / 16 worktrees (1+9+2+1+1+2), "
        f"{report['config']['rows']} total Codex rows, "
        f"{report['config']['continuity_candidates']} continuity candidates.\n"
    )
    for scen_name, scen_data in report["scenarios"].items():
        print(f"### Scenario: `{scen_name}`\n")
        print(
            "| Version | Project | Normal (s) | Bg QoS (s) | match_calls | invalidate | stamps | common_dir | remote_urls | posix.stat | py_calls | promisor_hits | threads | cov |"
        )
        print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")
        for ver, vdata in scen_data["versions"].items():
            for proj, pdata in vdata["projects"].items():
                norm = pdata.get("normal", {})
                bg = pdata.get("background", {})
                inst = pdata.get("instrumented", {})
                c = inst.get("counts") or {}
                print(
                    f"| v{ver} | `{proj}` | "
                    f"{norm.get('elapsed_s', '-')} | "
                    f"{bg.get('elapsed_s', '-')} | "
                    f"{c.get('match_by_git_continuity', '-')} | "
                    f"{c.get('_invalidate_stale_projects', '-')} | "
                    f"{c.get('_compute_project_stamp', '-')} | "
                    f"{c.get('_fast_git_common_dir', '-')} | "
                    f"{c.get('_git_remote_urls', '-')} | "
                    f"{inst.get('posix_stat_calls', '-')} | "
                    f"{inst.get('total_python_calls', '-')} | "
                    f"{norm.get('promisor_http_hits', 0)} | "
                    f"{norm.get('threads', '-')} | "
                    f"{norm.get('coverage_complete', '-')} |"
                )
        if any("probe_b1" in vdata for vdata in scen_data["versions"].values()):
            print("\n**Lifecycle CLI `run_probe_b1` (default timeout budget)**:\n")
            print("| Version | QoS | ok | wall (s) | codex_state | codex_ms | budget (s) | warmup_ms | promisor_hits |")
            print("|---|---|---|---:|---|---:|---:|---:|---:|")
            for ver, vdata in scen_data["versions"].items():
                for qos_name, pb in (vdata.get("probe_b1") or {}).items():
                    print(
                        f"| v{ver} | {qos_name} | {pb.get('ok')} | {pb.get('wall_s')} | "
                        f"`{pb.get('codex_state')}` | {pb.get('codex_elapsed_ms')} | "
                        f"{pb.get('per_source_timeout_s')} | {pb.get('config_warmup_ms')} | "
                        f"{pb.get('promisor_http_hits', 0)} |"
                    )
        print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Synthetic MBP-scale Git continuity benchmark harness.")
    parser.add_argument("--versions", default="0.6.6,0.6.7,0.6.8", help="Comma-separated versions under versions/")
    parser.add_argument(
        "--scenarios",
        default="full_repos,with_partial_clone,with_include_config",
        help="Comma-separated scenarios: full_repos, with_partial_clone, with_include_config",
    )
    parser.add_argument("--projects", default="proj-docs,proj-repo-nine", help="Comma-separated project IDs to benchmark")
    parser.add_argument("--qos", default="normal,background", help="Comma-separated QoS modes: normal, background")
    parser.add_argument("--rows", type=int, default=6413, help="Total synthetic Codex SQLite rows")
    parser.add_argument("--continuity-candidates", type=int, default=4816, help="Rows carrying git_sha & git_origin_url")
    parser.add_argument("--foreign-subdirs", type=int, default=1, help="Distinct subdirectories per live foreign repo (e.g. 24 -> 144 distinct live cwds)")
    parser.add_argument("--no-probe-b1", action="store_true", help="Skip built-bundle lifecycle Probe B1 comparison")
    parser.add_argument("--worker-timeout", type=float, default=120.0, help="Hard timeout (seconds) per benchmark worker")
    parser.add_argument("--json-out", default="", help="Optional path to write full JSON results")
    parser.add_argument("--_worker", nargs=4, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args._worker:
        vdir_s, desc_s, proj_id, inst_s = args._worker
        res = _worker_run_core(Path(vdir_s), Path(desc_s), proj_id, instrument=(inst_s == "1"))
        print(json.dumps(res))
        return 0

    versions = [v.strip() for v in args.versions.split(",") if v.strip()]
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    projects = [p.strip() for p in args.projects.split(",") if p.strip()]
    qos_modes = [q.strip() for q in args.qos.split(",") if q.strip()]
    for v in versions:
        vdir = REPO_ROOT / "versions" / v
        if not vdir.is_dir():
            raise SystemExit(f"Missing version directory: {vdir}")

    tmp_root = Path(tempfile.mkdtemp(prefix="peters-bench-git-", dir="/private/tmp")).resolve()
    trap = _PromisorTrapServer()
    try:
        # Build candidate bundles once if Probe B1 is enabled
        built_candidates: dict[str, Path] = {}
        if not args.no_probe_b1:
            sys.path.insert(0, str(REPO_ROOT))
            import tools.mcp_lifecycle as lc

            for v in versions:
                cand_dir, _ = lc._build_local_candidate(
                    REPO_ROOT,
                    f"versions/{v}",
                    tmp_root / f"stage-{v}",
                    Path(sys.executable),
                )
                built_candidates[v] = cand_dir

        report: dict = {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "config": {
                "versions": versions,
                "scenarios": scenarios,
                "projects": projects,
                "qos_modes": qos_modes,
                "rows": args.rows,
                "continuity_candidates": args.continuity_candidates,
                "foreign_subdirs": args.foreign_subdirs,
                "include_probe_b1": not args.no_probe_b1,
                "taskpolicy_available": bool(shutil.which("taskpolicy")),
            },
            "scenarios": {},
        }

        for scen in scenarios:
            scen_root = tmp_root / f"scen-{scen}"
            scen_root.mkdir(parents=True, exist_ok=True)
            fixture = build_synthetic_fixture(
                scen_root,
                scenario=scen,
                total_rows=args.rows,
                continuity_candidates=args.continuity_candidates,
                foreign_subdirs=args.foreign_subdirs,
                promisor_port=trap.port if scen == "with_partial_clone" else None,
            )
            policy_desc = init_policy_descriptor(
                REPO_ROOT / "versions" / versions[-1],
                fixture,
                scen_root / "control",
            )
            scen_entry: dict = {"fixture": {"total_rows": fixture["total_rows"], "continuity_candidates": fixture["continuity_candidates"]}, "versions": {}}
            for v in versions:
                vdir = REPO_ROOT / "versions" / v
                ventry: dict = {"projects": {}}
                for proj in projects:
                    pentry: dict = {}
                    for q in qos_modes:
                        trap.reset_hits()
                        r = _invoke_worker(vdir, policy_desc, proj, qos=q, instrument=False, timeout_s=args.worker_timeout)
                        r["promisor_http_hits"] = trap.get_hits()
                        pentry[q] = r
                    trap.reset_hits()
                    inst = _invoke_worker(vdir, policy_desc, proj, qos="normal", instrument=True, timeout_s=args.worker_timeout)
                    inst["promisor_http_hits"] = trap.get_hits()
                    pentry["instrumented"] = inst
                    ventry["projects"][proj] = pentry

                if not args.no_probe_b1:
                    ventry["probe_b1"] = {}
                    for q in qos_modes:
                        trap.reset_hits()
                        pb = _run_probe_b1_for_version(
                            v,
                            built_candidates[v],
                            policy_desc,
                            scen_root / f"probe-cfg-{v}",
                            qos=q,
                            timeout_s=args.worker_timeout,
                        )
                        pb["promisor_http_hits"] = trap.get_hits()
                        ventry["probe_b1"][q] = pb
                scen_entry["versions"][v] = ventry
            report["scenarios"][scen] = scen_entry

        if args.json_out:
            out_path = Path(args.json_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            os.chmod(out_path, 0o600)
        print_summary_table(report)
        return 0
    finally:
        trap.close()
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
