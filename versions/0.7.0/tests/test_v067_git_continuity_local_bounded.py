"""v0.6.7 regression tests for Issue #39: strictly local-only, bounded, cooperative
Git continuity under partial clones, shallow clones, multi-worktree repositories,
slow/failing Git checks, and macOS Background QoS (`taskpolicy -b`).

Synthetic fixtures only — zero real user paths, host configs, or business data.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from peters_mcp import git_continuity as gc
from peters_mcp.agent_history import AgentHistoryCore
from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.agent_history_service import AgentHistoryService
from peters_mcp.catalog import Catalog, Project
from peters_mcp.fs_identity import persistent_identity
from peters_mcp.git_continuity import ProjectGitIndex
from peters_mcp.history import HistoryAccess
from peters_mcp.history_process import IsolatedHistory
from peters_mcp.project_guard import local_tool_scope
from tests.test_history import encode as codex_encode, message as codex_message, record as codex_record
from tests.test_workspaces import fixture_git


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_repo(root: Path, *, remote_url: str = "", filename: str = "README.md") -> str:
    root.mkdir(parents=True, exist_ok=True)
    fixture_git(root, "init", "-b", "main")
    (root / filename).write_text("synthetic\n", encoding="utf-8")
    fixture_git(root, "add", filename)
    fixture_git(root, "commit", "-m", "init")
    if remote_url:
        fixture_git(root, "remote", "add", "origin", remote_url)
    return _git(root, "rev-parse", "HEAD")


def _create_bare_two_commit_upstream(root: Path, name: str) -> tuple[Path, str, str]:
    bare = root / f"{name}.git"
    seed = root / f"{name}-seed"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    _git(bare, "config", "uploadpack.allowFilter", "true")
    _git(bare, "config", "uploadpack.allowAnySHA1InWant", "true")
    seed.mkdir(parents=True, exist_ok=True)
    fixture_git(seed, "init", "-b", "main")
    (seed / "doc.txt").write_text("v1\n", encoding="utf-8")
    fixture_git(seed, "add", "doc.txt")
    fixture_git(seed, "commit", "-m", "commit-1")
    c1 = _git(seed, "rev-parse", "HEAD")
    (seed / "doc.txt").write_text("v2\n", encoding="utf-8")
    fixture_git(seed, "add", "doc.txt")
    fixture_git(seed, "commit", "-m", "commit-2")
    c2 = _git(seed, "rev-parse", "HEAD")
    fixture_git(seed, "remote", "add", "origin", bare.as_uri())
    fixture_git(seed, "push", "-q", "origin", "main")
    shutil.rmtree(seed)
    return bare, c1, c2


def _create_partial_clone_with_trapped_promisor(
    bare: Path,
    dest: Path,
    marker: Path,
    *,
    sleep_seconds: int = 12,
    extra_remote_url: str = "",
) -> Path:
    subprocess.run(
        ["git", "clone", "-q", "--filter=blob:none", "--depth=1", bare.as_uri(), str(dest)],
        check=True,
    )
    wrapper = dest.parent / f"trapped-upload-pack-{dest.name}.sh"
    wrapper.write_text(
        f"#!/bin/sh\necho CALLED >> {json.dumps(str(marker))}\nsleep {int(sleep_seconds)}\nexit 1\n",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    _git(dest, "config", "remote.origin.uploadpack", str(wrapper))
    if extra_remote_url:
        _git(dest, "remote", "add", "upstream", extra_remote_url)
    return dest


def _objects_snapshot(repo: Path) -> list[tuple[str, int, int]]:
    obj_root = repo / ".git" / "objects"
    snap = []
    for p in sorted(obj_root.rglob("*")):
        st = p.lstat()
        snap.append((str(p.relative_to(obj_root)), st.st_size, st.st_mtime_ns))
    return snap


def _write_codex_thread(
    codex_home: Path,
    tid: str,
    cwd: str,
    title: str,
    *,
    turns: int = 2,
    git_sha: str = "",
    git_origin_url: str = "",
    updated_at: int | None = None,
):
    now = updated_at if updated_at is not None else int(time.time())
    iso = datetime.now(timezone.utc).isoformat()
    sdir = codex_home / "sessions" / "2026" / "12" / "09"
    sdir.mkdir(parents=True, exist_ok=True)
    rollout = sdir / f"rollout-2026-12-09T01-00-00-{tid}.jsonl"
    meta_payload = {"id": tid, "cwd": cwd, "timestamp": iso}
    if git_sha or git_origin_url:
        meta_payload["git"] = {
            **({"commit_hash": git_sha} if git_sha else {}),
            **({"repository_url": git_origin_url} if git_origin_url else {}),
        }
    lines = [codex_record("session_meta", meta_payload)]
    for idx in range(turns):
        turn_id = f"turn-{idx + 1}"
        lines.append(codex_record("event_msg", {"type": "task_started", "turn_id": turn_id}))
        lines.append(codex_record("turn_context", {"turn_id": turn_id, "cwd": cwd}))
        lines.append(codex_message(
            f"Question {idx + 1} for {title} " + ("q" * 90),
            role="user",
            native_id=f"u-{idx + 1}",
        ))
        lines.append(codex_message(
            f"Answer {idx + 1} for {title} " + ("a" * 140),
            role="assistant",
            phase="final_answer",
            native_id=f"a-{idx + 1}",
        ))
    rollout.write_bytes(codex_encode(lines))
    db_path = codex_home / "state_5.sqlite"
    with sqlite3.connect(db_path) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS threads ("
            "id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, "
            "updated_at INTEGER, archived INTEGER, created_at INTEGER, "
            "git_sha TEXT, git_branch TEXT, git_origin_url TEXT)"
        )
        db.execute(
            "INSERT OR REPLACE INTO threads VALUES (?, ?, ?, ?, ?, 0, ?, ?, 'main', ?)",
            (tid, str(rollout), cwd, title, now, now - 10, git_sha, git_origin_url),
        )
        db.commit()


def _setup_v2_policy(
    root: Path,
    projects_doc: list[dict],
    codex_home: Path,
    *,
    denied_threads: list[str] | None = None,
) -> tuple[Path, AgentPolicy, Catalog]:
    control_dir = root / "control"
    control_dir.mkdir(parents=True, exist_ok=True)
    control_dir.chmod(0o700)
    enriched_projects = []
    for item in projects_doc:
        p = dict(item)
        if "directory_identity" not in p:
            p["directory_identity"] = persistent_identity(Path(p["root"]))
        enriched_projects.append(p)
    doc = {
        "version": 2,
        "projects": enriched_projects,
        "sources": {
            "codex": {
                "adapter": "codex",
                "root": str(codex_home),
                "format": "local",
                "enabled": True,
                "instance_id": "codex",
                "root_identity": persistent_identity(codex_home),
                "denied_threads": list(denied_threads or ()),
            },
        },
        "legacy_history": {
            "codex_home": str(codex_home),
            "state_db": "state_5.sqlite",
            "tool_evidence": [],
        },
    }
    store = initialize_store(control_dir / "generations")
    pv, dg = preview_activation(doc, previous=None)
    activate_preview(store, pv, dg, initial=True)
    desc = control_dir / "policy.json"
    write_descriptor(desc, store)
    policy = AgentPolicy(desc, mode="v2")
    catalog = Catalog.from_policy(policy)
    return desc, policy, catalog


class TestV067GitContinuityLocalBounded(unittest.TestCase):
    def test_partial_clone_never_triggers_promisor_fetch_or_object_mutation_under_background_qos(self):
        with tempfile.TemporaryDirectory(prefix="v067-bg-partial-") as td:
            root = Path(td).resolve()
            proj_full = root / "proj-full"
            full_sha = _init_repo(
                proj_full,
                remote_url="https://github.com/example/full-repo.git",
            )
            # 1. Trapped file:// partial clone: verify ZERO promisor fetch and ZERO object mutations
            # while discovering all live threads and completing full pagination under taskpolicy -b.
            # (Note: moved worktree commit continuity fails closed when an adjacent partial clone has
            # a local file:// remote; clean network-remote partial clone continuity is verified below.)
            bare_p, _c1_p, _c2_p = _create_bare_two_commit_upstream(root, "partial-up")
            marker = root / "promisor_called"
            proj_partial = _create_partial_clone_with_trapped_promisor(
                bare_p,
                root / "proj-partial",
                marker,
                sleep_seconds=12,
            )
            # Also create a real partial/shallow clone with a clean disjoint network origin (matching
            # production GitHub partial clones) to verify moved-worktree continuity is preserved!
            proj_partial_net = root / "proj-partial-net"
            subprocess.run(
                ["git", "clone", "-q", "--filter=blob:none", "--depth=1", bare_p.as_uri(), str(proj_partial_net)],
                check=True,
            )
            _git(proj_partial_net, "remote", "set-url", "origin", "https://github.com/example/partial-repo.git")
            _git(proj_partial_net, "config", "http.proxy", "http://127.0.0.1:1")
            before_objects = _objects_snapshot(proj_partial)
            before_objects_net = _objects_snapshot(proj_partial_net)

            codex_home = root / "codex_home"
            codex_home.mkdir()
            base_ts = int(time.time()) - 200
            for idx in range(3):
                _write_codex_thread(
                    codex_home,
                    str(uuid.uuid4()),
                    str(proj_full),
                    f"Healthy Live Thread {idx + 1}",
                    turns=4 if idx == 0 else 1,
                    updated_at=base_ts + idx * 10,
                )
            # Legitimately moved/pruned worktree of proj-full (verified by full_sha).
            moved_tid = str(uuid.uuid4())
            _write_codex_thread(
                codex_home,
                moved_tid,
                str(root / "deleted-old-wt-full"),
                "Moved Worktree Thread Alpha",
                turns=2,
                git_sha=full_sha,
                updated_at=base_ts + 50,
            )
            # 6 foreign missing-cwd threads with unknown SHAs (Issue #39 production trigger).
            for idx in range(6):
                _write_codex_thread(
                    codex_home,
                    str(uuid.uuid4()),
                    str(root / f"gone-foreign-{idx}"),
                    f"Foreign Gone {idx}",
                    turns=1,
                    git_sha=f"{idx + 1:040x}",
                    updated_at=base_ts - 100 - idx,
                )

            projects_doc = [
                {"id": "proj-full", "name": "Full", "root": str(proj_full)},
                {"id": "proj-partial", "name": "Partial", "root": str(proj_partial)},
            ]
            policy_path, _, _ = _setup_v2_policy(root / "v2-trapped", projects_doc, codex_home)
            projects_doc_net = [
                {"id": "proj-full", "name": "Full", "root": str(proj_full)},
                {"id": "proj-partial-net", "name": "PartialNet", "root": str(proj_partial_net)},
            ]
            policy_path_net, _, _ = _setup_v2_policy(root / "v2-net", projects_doc_net, codex_home)

            script = root / "bg_verify.py"
            script.write_text(
                "\n".join([
                    "import json, sys, time",
                    "from pathlib import Path",
                    "from peters_mcp.agent_history_policy import AgentPolicy",
                    "from peters_mcp.agent_history_service import AgentHistoryService",
                    "from peters_mcp.catalog import Catalog",
                    "from peters_mcp.history import HistoryAccess",
                    "from peters_mcp.history_process import IsolatedHistory",
                    "from peters_mcp.project_guard import local_tool_scope",
                    "def main():",
                    "    policy_trapped_path, policy_net_path = Path(sys.argv[1]), Path(sys.argv[2])",
                    "    t0 = time.monotonic()",
                    "    # Phase A: Trapped file:// partial clone — 0 fetch, all 3 live threads discovered & paginated,",
                    "    # and local-remote partial clone safely fails closed on moved-worktree commit claim!",
                    "    p_trap = AgentPolicy(policy_trapped_path, mode='v2')",
                    "    c_trap = Catalog.from_policy(p_trap)",
                    "    l_trap = HistoryAccess(None, tuple(c_trap.projects), c_trap, unified_policy=p_trap)",
                    "    svc_trap = AgentHistoryService(p_trap, l_trap, local=True)",
                    "    try:",
                    "        with local_tool_scope(c_trap):",
                    "            res = svc_trap.find_agent_threads(project_id='proj-full', query='', source_id='codex', limit=10)",
                    "            while res.get('status') == 'processing':",
                    "                res = svc_trap.find_agent_threads(project_id='proj-full', query='', source_id='codex', limit=10, cursor=res['next_cursor'])",
                    "            assert res['status'] == 'ready', res",
                    "            titles = sorted(t['title'] for t in res['threads'])",
                    "            assert len(titles) == 3, titles",
                    "            assert res['coverage_complete'] is False and 'coverage_unverified' in res['coverage'][0]['warnings'], res",
                    "            target = next(t for t in res['threads'] if t['title'] == 'Healthy Live Thread 1')",
                    "            pages, entries, cur = 0, 0, ''",
                    "            while True:",
                    "                page = svc_trap.read_agent_thread(thread_ref=target['thread_ref'], view='all', cursor=cur, limit=1, max_chars=240)",
                    "                while page.get('status') == 'processing':",
                    "                    page = svc_trap.read_agent_thread(thread_ref=target['thread_ref'], view='all', cursor=page['next_cursor'], limit=1, max_chars=240)",
                    "                assert page['status'] == 'ready', page",
                    "                pages += 1",
                    "                entries += len(page['entries'])",
                    "                if not page['has_more']:",
                    "                    break",
                    "                cur = page['next_cursor']",
                    "            assert pages >= 4 and entries >= 8, (pages, entries)",
                    "    finally:",
                    "        svc_trap.close()",
                    "    # Phase B: Disjoint network-remote partial clone — moved worktree preserved with coverage_complete=True!",
                    "    policy = AgentPolicy(policy_net_path, mode='v2')",
                    "    catalog = Catalog.from_policy(policy)",
                    "    legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)",
                    "    svc = AgentHistoryService(policy, legacy, local=True)",
                    "    try:",
                    "        with local_tool_scope(catalog):",
                    "            res = svc.find_agent_threads(project_id='proj-full', query='', source_id='codex', limit=10)",
                    "            while res.get('status') == 'processing':",
                    "                res = svc.find_agent_threads(project_id='proj-full', query='', source_id='codex', limit=10, cursor=res['next_cursor'])",
                    "            assert res['status'] == 'ready', res",
                    "            titles = sorted(t['title'] for t in res['threads'])",
                    "            assert len(titles) == 4, titles",
                    "            assert 'Moved Worktree Thread Alpha' in titles, titles",
                    "            assert res['coverage_complete'] is True, res",
                    "            assert res['coverage'][0]['warnings'] == [], res['coverage']",
                    "            search = svc.find_agent_threads(project_id='proj-full', query='Moved Worktree', source_id='codex', limit=10)",
                    "            while search.get('status') == 'processing':",
                    "                search = svc.find_agent_threads(project_id='proj-full', query='Moved Worktree', source_id='codex', limit=10, cursor=search['next_cursor'])",
                    "            assert search['status'] == 'ready' and len(search['threads']) == 1, search",
                    "        worker = IsolatedHistory(legacy, wait_seconds=4.0, step_seconds=3.0)",
                    "        try:",
                    "            with local_tool_scope(catalog):",
                    "                epoch = policy.snapshot()",
                    "                lres = worker._call('find_codex_threads', {",
                    "                    'query': '', 'project_id': 'proj-full', 'cursor': '', 'limit': 10,",
                    "                    'actor': 'a'*64, 'policy_actor': 'local', 'policy_digest': epoch[1],",
                    "                })",
                    "                while lres.get('status') == 'processing':",
                    "                    lres = worker._call('find_codex_threads', {",
                    "                        'query': '', 'project_id': 'proj-full', 'cursor': lres['next_cursor'], 'limit': 10,",
                    "                        'actor': 'a'*64, 'policy_actor': 'local', 'policy_digest': epoch[1],",
                    "                    })",
                    "                assert lres['status'] == 'ready', lres",
                    "                assert len(lres['threads']) == 4, lres",
                    "                assert lres['coverage_complete'] is True, lres",
                    "        finally:",
                    "            worker.close()",
                    "        print(json.dumps({'ok': True, 'elapsed_s': round(time.monotonic() - t0, 3), 'pages': pages}))",
                    "    finally:",
                    "        svc.close()",
                    "if __name__ == '__main__':",
                    "    main()",
                ]),
                encoding="utf-8",
            )

            cmd = [sys.executable, "-B", str(script), str(policy_path), str(policy_path_net)]
            if sys.platform == "darwin" and Path("/usr/sbin/taskpolicy").exists():
                cmd = ["/usr/sbin/taskpolicy", "-b", *cmd]
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            version_root = str(Path(__file__).resolve().parents[1])
            env["PYTHONPATH"] = f"{version_root}:{version_root}/tests"
            proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            out = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertTrue(out["ok"])
            self.assertFalse(marker.exists(), "Promisor upload-pack must NEVER be invoked!")
            self.assertEqual(_objects_snapshot(proj_partial), before_objects)
            self.assertEqual(_objects_snapshot(proj_partial_net), before_objects_net)

    def test_partial_clone_unfetched_commit_reports_honest_incomplete_coverage(self):
        with tempfile.TemporaryDirectory(prefix="v067-partial-cov-") as td:
            root = Path(td).resolve()
            bare_p, c1_unfetched, _c2_head = _create_bare_two_commit_upstream(root, "partial-cov")
            marker = root / "promisor_called"
            proj_partial = _create_partial_clone_with_trapped_promisor(
                bare_p,
                root / "proj-partial",
                marker,
                sleep_seconds=12,
                extra_remote_url="https://github.com/example/partial-cov.git",
            )
            codex_home = root / "codex_home"
            codex_home.mkdir()
            _write_codex_thread(codex_home, str(uuid.uuid4()), str(proj_partial), "Partial Live Thread", turns=1)
            # Missing-cwd thread with unfetched commit SHA and no git_origin_url -> cannot prove absent!
            _write_codex_thread(
                codex_home,
                str(uuid.uuid4()),
                str(root / "deleted-partial-wt"),
                "Unfetched Partial Commit Thread",
                turns=1,
                git_sha=c1_unfetched,
                git_origin_url="",
            )
            projects_doc = [{"id": "proj-partial", "name": "Partial", "root": str(proj_partial)}]
            _, policy, catalog = _setup_v2_policy(root, projects_doc, codex_home)

            legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)
            core = AgentHistoryCore(policy, catalog, legacy, b"k" * 32)
            with local_tool_scope(catalog):
                # 1. Unified empty-query browse
                browse = legacy._drain(core.operation_iter("find_agent_threads", {
                    "project_id": "proj-partial", "query": "", "agent": "", "source_id": "codex",
                    "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
                }))
                self.assertEqual(browse["status"], "ready")
                self.assertEqual([t["title"] for t in browse["threads"]], ["Partial Live Thread"])
                self.assertFalse(browse["coverage_complete"])
                self.assertIn("coverage_unverified", browse["coverage"][0]["warnings"])

                # 2. Unified non-empty query search
                search = legacy._drain(core.operation_iter("find_agent_threads", {
                    "project_id": "proj-partial", "query": "Partial Live", "agent": "", "source_id": "codex",
                    "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
                }))
                self.assertEqual(search["status"], "ready")
                self.assertEqual(len(search["threads"]), 1)
                self.assertFalse(search["coverage_complete"])
                self.assertIn("coverage_unverified", search["coverage"][0]["warnings"])

                # 3. Legacy find_codex_threads
                epoch = policy.snapshot()
                lres = legacy._drain(legacy.operation_iter("find_codex_threads", {
                    "query": "", "project_id": "proj-partial", "cursor": "", "limit": 10,
                    "actor": "a" * 64, "policy_actor": "local", "policy_digest": epoch[1],
                }))
                self.assertEqual(lres["status"], "ready")
                self.assertEqual(len(lres["threads"]), 1)
                self.assertFalse(lres["coverage_complete"])
                self.assertTrue(any(w["reason"] == "coverage_unverified" for w in lres["warnings"]))

            self.assertFalse(marker.exists(), "Promisor upload-pack must NEVER be invoked!")

            # Control: when a clean network-remote partial clone has complete network metadata
            # and the missing-cwd thread carries an explicit disjoint remote URL, partial repo
            # is cleanly ruled out and coverage_complete is True.
            proj_partial_ctrl = root / "proj-partial-net-ctrl"
            subprocess.run(
                ["git", "clone", "-q", "--filter=blob:none", "--depth=1", bare_p.as_uri(), str(proj_partial_ctrl)],
                check=True,
            )
            _git(proj_partial_ctrl, "remote", "set-url", "origin", "https://github.com/example/partial-cov.git")
            _git(proj_partial_ctrl, "config", "http.proxy", "http://127.0.0.1:1")
            codex_home_ctrl = root / "codex_home_ctrl"
            codex_home_ctrl.mkdir()
            _write_codex_thread(codex_home_ctrl, str(uuid.uuid4()), str(proj_partial_ctrl), "Partial Live Ctrl", turns=1)
            _write_codex_thread(
                codex_home_ctrl,
                str(uuid.uuid4()),
                str(root / "deleted-other-repo"),
                "Explicitly Disjoint Remote Thread",
                turns=1,
                git_sha="ab" * 20,
                git_origin_url="https://github.com/unrelated/disjoint-repo.git",
            )
            projects_doc_ctrl = [{"id": "proj-partial", "name": "Partial", "root": str(proj_partial_ctrl)}]
            _, policy_ctrl, catalog_ctrl = _setup_v2_policy(root / "ctrl", projects_doc_ctrl, codex_home_ctrl)
            legacy_ctrl = HistoryAccess(None, tuple(catalog_ctrl.projects), catalog_ctrl, unified_policy=policy_ctrl)
            core_ctrl = AgentHistoryCore(policy_ctrl, catalog_ctrl, legacy_ctrl, b"m" * 32)
            with local_tool_scope(catalog_ctrl):
                ctrl_res = legacy_ctrl._drain(core_ctrl.operation_iter("find_agent_threads", {
                    "project_id": "proj-partial", "query": "", "agent": "", "source_id": "codex",
                    "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
                }))
                self.assertTrue(ctrl_res["coverage_complete"], ctrl_res)
                self.assertEqual(ctrl_res["coverage"][0]["warnings"], [])

    def test_timeout_or_failed_git_check_no_sequential_amplification_and_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="v067-fail-closed-") as td:
            root = Path(td).resolve()
            repo_a = root / "repo-a"
            repo_b = root / "repo-b"
            sha_a = _init_repo(repo_a, remote_url="https://github.com/example/a.git", filename="a.md")
            _init_repo(repo_b, remote_url="https://github.com/example/b.git", filename="b.md")

            # 1. Batch failure makes ONLY 1 call (zero sequential fallback amplification) even across >64 SHAs!
            calls = []

            def fake_fail_iter(repo_root, args, **kwargs):
                calls.append((str(repo_root), args))
                yield {"phase": "scanning"}
                return None, None

            many_shas = [f"{i + 1:040x}" for i in range(130)]
            with patch.object(gc, "_run_git_local_iter", side_effect=fake_fail_iter):
                gen = gc._git_has_commits_batch_iter(repo_a, many_shas)
                yields = 0
                while True:
                    try:
                        next(gen)
                        yields += 1
                    except StopIteration as done:
                        res = done.value
                        break
            self.assertEqual(len(calls), 1, "Must fail fast per broken repo with zero sequential fallback")
            self.assertGreaterEqual(yields, 2)
            self.assertEqual(len(res), 130)
            self.assertTrue(all(v is None for v in res.values()))

            # 2. Cooperative selectors timeout yields checkpoints and terminates child cleanly within bound.
            sleeper_pid_file = root / "sleeper.pid"
            real_popen = subprocess.Popen

            def spawn_sleeper(cmd, **kwargs):
                return real_popen(
                    [sys.executable, "-c",
                     f"import os, time; open({str(sleeper_pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(20)"],
                    stdin=kwargs.get("stdin"),
                    stdout=kwargs.get("stdout"),
                    stderr=kwargs.get("stderr"),
                )

            t0 = time.monotonic()
            with patch.object(gc.subprocess, "Popen", side_effect=spawn_sleeper):
                gen = gc._run_git_local_iter(repo_a, ("status",), max_seconds=0.35, poll_seconds=0.05)
                ticks = 0
                while True:
                    try:
                        cp = next(gen)
                        self.assertEqual(cp, {"phase": "scanning"})
                        ticks += 1
                    except StopIteration as done:
                        rc, raw = done.value
                        break
            elapsed = time.monotonic() - t0
            self.assertIsNone(rc)
            self.assertIsNone(raw)
            self.assertGreaterEqual(ticks, 2)
            self.assertLess(elapsed, 2.0)
            if sleeper_pid_file.exists():
                pid = int(sleeper_pid_file.read_text().strip())
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)

            # 3. Cross-project security: when Project B fails its Git check (None), Project A MUST NOT
            # falsely claim unique ownership of sha_a; fails closed + marks last_evidence_unavailable=True.
            catalog = Catalog([
                Project(id="proj-a", name="A", root=repo_a),
                Project(id="proj-b", name="B", root=repo_b),
            ])
            snapshots = catalog.repositories.discover_all()
            idx = ProjectGitIndex(catalog, snapshots)
            orig_batch_iter = gc._git_has_commits_batch_iter

            def fail_only_b(rpath, shas, **kwargs):
                if Path(rpath).resolve() == repo_b.resolve():
                    yield {"phase": "scanning"}
                    return {s: None for s in shas}
                return (yield from orig_batch_iter(rpath, shas, **kwargs))

            gone = str(root / "deleted-wt")
            with patch.object(gc, "_git_has_commits_batch_iter", side_effect=fail_only_b):
                matched = idx.match_by_git_continuity(gone, (), (sha_a,), project_id="proj-a")
                self.assertIsNone(matched, "Failed check in Project B must block unique claim by Project A")
                self.assertTrue(idx.last_evidence_unavailable)

            # After transient failure clears on next request, reset_transient_failures() recovers cleanly!
            idx.reset_transient_failures()
            recovered = idx.match_by_git_continuity(gone, (), (sha_a,), project_id="proj-a")
            self.assertIsNotNone(recovered)
            self.assertEqual(recovered["project_id"], "proj-a")
            self.assertFalse(idx.last_evidence_unavailable)

    def test_shared_remote_partial_clone_and_security_boundaries_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="v067-shared-partial-") as td:
            root = Path(td).resolve()
            bare, c1, _c2 = _create_bare_two_commit_upstream(root, "shared-upstream")
            full_clone = root / "full-clone"
            subprocess.run(["git", "clone", "-q", bare.as_uri(), str(full_clone)], check=True)
            marker = root / "shared_promisor_called"
            partial_clone = _create_partial_clone_with_trapped_promisor(
                bare, root / "partial-clone", marker, sleep_seconds=12,
            )

            # 1. Shared-upstream partial clone: c1 exists locally in full-clone, unfetched in partial-clone.
            # Must fail closed (cannot prove partial-clone doesn't share c1) and report evidence unavailable!
            cat_shared = Catalog([
                Project(id="full", name="Full", root=full_clone, exclude=("secret/**",)),
                Project(id="partial", name="Partial", root=partial_clone),
            ])
            snaps_shared = cat_shared.repositories.discover_all()
            idx_shared = ProjectGitIndex(cat_shared, snaps_shared)
            gone = str(root / "deleted-shared-wt")
            self.assertIsNone(idx_shared.match_by_git_continuity(gone, (), (c1,), project_id="full"))
            self.assertTrue(idx_shared.last_evidence_unavailable)
            self.assertFalse(marker.exists())

            # 2. Explicitly excluded path under full-clone is NEVER rescued by Git continuity.
            excl_path = str(full_clone / "secret" / "nested")
            self.assertIsNone(idx_shared.match_by_git_continuity(excl_path, (), (c1,), project_id="full"))

            # 3. Revoked project: remove partial from catalog -> full-clone now uniquely owns c1!
            cat_revoked = Catalog([Project(id="full", name="Full", root=full_clone, exclude=("secret/**",))])
            snaps_revoked = cat_revoked.repositories.discover_all()
            idx_revoked = ProjectGitIndex(cat_revoked, snaps_revoked)
            hit = idx_revoked.match_by_git_continuity(gone, (), (c1,), project_id="full")
            self.assertIsNotNone(hit)
            self.assertEqual(hit["project_id"], "full")
            self.assertFalse(idx_revoked.last_evidence_unavailable)
            # Asking for revoked project_id never matches.
            self.assertIsNone(idx_revoked.match_by_git_continuity(gone, (), (c1,), project_id="partial"))

    def test_multi_worktree_prefetch_deduplicates_by_common_dir_and_skips_irrelevant_rows(self):
        with tempfile.TemporaryDirectory(prefix="v067-dedup-") as td:
            root = Path(td).resolve()
            repo = root / "main-repo"
            sha = _init_repo(repo, remote_url="https://github.com/example/multi-wt.git")
            for idx in range(3):
                _git(repo, "worktree", "add", "-b", f"wt-{idx}", str(root / f"linked-wt-{idx}"))

            catalog = Catalog([Project(id="multi", name="Multi", root=repo, exclude=("private/**",))])
            snapshots = catalog.repositories.discover_all()
            idx = ProjectGitIndex(catalog, snapshots)
            self.assertEqual(len(idx._projects["multi"]["git_repos"]), 4)

            batch_calls = []
            orig_batch = gc._git_has_commits_batch_iter

            def spy_batch(rpath, shas, **kwargs):
                batch_calls.append((str(rpath), list(shas)))
                return (yield from orig_batch(rpath, shas, **kwargs))

            with patch.object(gc, "_git_has_commits_batch_iter", side_effect=spy_batch):
                list(idx.prefetch_commits_iter([sha, "11" * 20, "22" * 20]))

            # 4 worktrees sharing 1 common_dir -> EXACTLY ONE git cat-file batch invocation!
            self.assertEqual(len(batch_calls), 1, batch_calls)

            # Also verify _metadata_iter skips denied, excluded, live, and deleted-subdir rows
            # so prefetch_commits_iter is NOT called at all when unnecessary!
            codex_home = root / "codex_home"
            codex_home.mkdir()
            denied_tid = str(uuid.uuid4())
            _write_codex_thread(codex_home, str(uuid.uuid4()), str(repo), "Live Row", git_sha=sha)
            _write_codex_thread(codex_home, denied_tid, str(root / "gone-denied"), "Denied Row", git_sha="33" * 20)
            _write_codex_thread(codex_home, str(uuid.uuid4()), str(repo / "private" / "sub"), "Excluded Row", git_sha="44" * 20)
            _write_codex_thread(codex_home, str(uuid.uuid4()), str(repo / "deleted-subdir"), "Deleted Subdir Row", git_sha="55" * 20)
            projects_doc = [{"id": "multi", "name": "Multi", "root": str(repo), "exclude": ["private/**"]}]
            _, policy, v2_cat = _setup_v2_policy(root, projects_doc, codex_home, denied_threads=[denied_tid])
            legacy = HistoryAccess(None, tuple(v2_cat.projects), v2_cat, unified_policy=policy)
            with local_tool_scope(v2_cat):
                epoch = policy.snapshot()
                cfg = legacy._drain(legacy._configuration_iter(
                    caller={"actor": "a" * 64, "policy_actor": "local", "policy_digest": epoch[1]},
                    project_id="multi",
                ))
                with patch.object(ProjectGitIndex, "prefetch_commits_iter", side_effect=AssertionError("should not prefetch")):
                    rows = legacy._drain(legacy._metadata_iter(cfg, project_id="multi", query=""))
                # Live Row + Deleted Subdir Row matched lexically; Denied and Excluded excluded; 0 git prefetch!
                self.assertEqual(len(rows), 2)

    def test_r1_cold_moved_thread_reads_propagate_heartbeats_for_slow_remote_and_cat_file(self):
        with tempfile.TemporaryDirectory(prefix="v067-r1-cold-read-") as td:
            root = Path(td).resolve()
            real_git = shutil.which("git")
            self.assertIsNotNone(real_git)

            # Create 4 independent authorized Git repos; proj-0 has a real `git worktree move` thread.
            repos = []
            for idx in range(4):
                r = root / f"repo-{idx}"
                sha = _init_repo(r, remote_url=f"https://github.com/example/r1-repo-{idx}.git", filename=f"f{idx}.md")
                repos.append((r, sha))
            wt_old = root / "wt-original"
            wt_new = root / "wt-moved"
            _git(repos[0][0], "worktree", "add", "-q", "-b", "wt-move-branch", str(wt_old))
            moved_sha = _git(wt_old, "rev-parse", "HEAD")

            codex_home = root / "codex_home"
            codex_home.mkdir()
            moved_tid = str(uuid.uuid4())
            _write_codex_thread(
                codex_home,
                moved_tid,
                str(wt_old),
                "Cold Moved Worktree Thread",
                turns=2,
                git_sha=moved_sha,
                git_origin_url="",
            )
            # Perform real `git worktree move` so wt_old no longer exists on disk!
            _git(repos[0][0], "worktree", "move", str(wt_old), str(wt_new))
            self.assertFalse(wt_old.exists())

            projects_doc = [
                {"id": f"proj-{idx}", "name": f"P{idx}", "root": str(r)}
                for idx, (r, _) in enumerate(repos)
            ]
            policy_path, _, _ = _setup_v2_policy(root, projects_doc, codex_home)

            # Build a real wrapper `git` script that injects controlled local latency into
            # `remote -v` or `cat-file` (each individually < 1.8s local cap, combined > 3.0s step_seconds).
            shim_dir = root / "git-shim"
            shim_dir.mkdir(mode=0o700)
            git_wrapper = shim_dir / "git"
            git_wrapper.write_text(
                f"#!{sys.executable}\n"
                "import os, subprocess, sys, time\n"
                "args = sys.argv[1:]\n"
                "r_delay = float(os.environ.get('V067_R1_REMOTE_DELAY', '0') or '0')\n"
                "c_delay = float(os.environ.get('V067_R1_CATFILE_DELAY', '0') or '0')\n"
                "if r_delay > 0 and 'remote' in args and '-v' in args:\n"
                "    time.sleep(r_delay)\n"
                "elif c_delay > 0 and 'cat-file' in args:\n"
                "    time.sleep(c_delay)\n"
                f"os.execv({real_git!r}, [{real_git!r}, *args])\n",
                encoding="utf-8",
            )
            git_wrapper.chmod(0o755)

            # Discover canonical thread_ref cleanly first (normal speed) so cold read exercises
            # an independently discovered unified thread_ref and legacy thread_id on fresh workers!
            discover_script = root / "discover_ref.py"
            discover_script.write_text(
                "\n".join([
                    "import json, sys",
                    "from pathlib import Path",
                    "from peters_mcp.agent_history_policy import AgentPolicy",
                    "from peters_mcp.agent_history_service import AgentHistoryService",
                    "from peters_mcp.catalog import Catalog",
                    "from peters_mcp.history import HistoryAccess",
                    "from peters_mcp.project_guard import local_tool_scope",
                    "def main():",
                    "    policy = AgentPolicy(Path(sys.argv[1]), mode='v2')",
                    "    catalog = Catalog.from_policy(policy)",
                    "    legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)",
                    "    svc = AgentHistoryService(policy, legacy, local=True)",
                    "    try:",
                    "        with local_tool_scope(catalog):",
                    "            res = svc.find_agent_threads(project_id='proj-0', query='', source_id='codex', limit=5)",
                    "            while res.get('status') == 'processing':",
                    "                res = svc.find_agent_threads(project_id='proj-0', query='', source_id='codex', limit=5, cursor=res['next_cursor'])",
                    "            assert res['status'] == 'ready' and len(res['threads']) == 1, res",
                    "            print(json.dumps({'thread_ref': res['threads'][0]['thread_ref'], 'key': svc.key.hex(), 'actor': svc.local_actor}))",
                    "    finally:",
                    "        svc.close()",
                    "if __name__ == '__main__':",
                    "    main()",
                ]),
                encoding="utf-8",
            )
            version_root = str(Path(__file__).resolve().parents[1])
            base_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": f"{version_root}:{version_root}/tests"}
            dproc = subprocess.run(
                [sys.executable, "-B", str(discover_script), str(policy_path)],
                capture_output=True, text=True, env=base_env, timeout=45, check=True,
            )
            disc_out = json.loads(dproc.stdout.strip().splitlines()[-1])
            thread_ref = disc_out["thread_ref"]
            svc_key_hex = disc_out["key"]
            svc_actor = disc_out["actor"]

            cold_script = root / "cold_read.py"
            cold_script.write_text(
                "\n".join([
                    "import json, sys",
                    "from pathlib import Path",
                    "from peters_mcp.agent_history_policy import AgentPolicy",
                    "from peters_mcp.agent_history_service import AgentHistoryService",
                    "from peters_mcp.catalog import Catalog",
                    "from peters_mcp.history import HistoryAccess",
                    "from peters_mcp.history_process import IsolatedHistory",
                    "from peters_mcp.project_guard import local_tool_scope",
                    "def main():",
                    "    policy_path, tref, key_hex, local_actor, tid = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]",
                    "    # 1. Cold unified read_agent_thread (fresh process + fresh worker + cold ProjectGitIndex)",
                    "    p1 = AgentPolicy(policy_path, mode='v2')",
                    "    c1 = Catalog.from_policy(p1)",
                    "    l1 = HistoryAccess(None, tuple(c1.projects), c1, unified_policy=p1)",
                    "    svc = AgentHistoryService(p1, l1, local=True)",
                    "    svc.key = bytes.fromhex(key_hex)",
                    "    svc.local_actor = local_actor",
                    "    try:",
                    "        with local_tool_scope(c1):",
                    "            u = svc.read_agent_thread(thread_ref=tref, view='all', cursor='', limit=20, max_chars=20000)",
                    "            while u.get('status') == 'processing':",
                    "                u = svc.read_agent_thread(thread_ref=tref, view='all', cursor=u['next_cursor'], limit=20, max_chars=20000)",
                    "            assert u['status'] == 'ready', u",
                    "            assert len(u['entries']) == 4, u",
                    "    finally:",
                    "        svc.close()",
                    "    # 2. Fresh cold legacy read_codex_thread",
                    "    p2 = AgentPolicy(policy_path, mode='v2')",
                    "    c2 = Catalog.from_policy(p2)",
                    "    l2 = HistoryAccess(None, tuple(c2.projects), c2, unified_policy=p2)",
                    "    worker = IsolatedHistory(l2, wait_seconds=4.0, step_seconds=3.0)",
                    "    try:",
                    "        with local_tool_scope(c2):",
                    "            epoch = p2.snapshot()",
                    "            r = worker._call('read_codex_thread', {",
                    "                'thread_id': tid, 'cursor': '', 'limit': 20, 'max_chars': 20000,",
                    "                'include_tool_refs': False, 'view': 'all', 'turn_id': '',",
                    "                'actor': 'a'*64, 'policy_actor': 'local', 'policy_digest': epoch[1],",
                    "            })",
                    "            while r.get('status') == 'processing':",
                    "                r = worker._call('read_codex_thread', {",
                    "                    'thread_id': tid, 'cursor': r['next_cursor'], 'limit': 20, 'max_chars': 20000,",
                    "                    'include_tool_refs': False, 'view': 'all', 'turn_id': '',",
                    "                    'actor': 'a'*64, 'policy_actor': 'local', 'policy_digest': epoch[1],",
                    "                })",
                    "            assert r['status'] == 'ready', r",
                    "            assert len(r['entries']) == 4, r",
                    "    finally:",
                    "        worker.close()",
                    "    print(json.dumps({'ok': True}))",
                    "if __name__ == '__main__':",
                    "    main()",
                ]),
                encoding="utf-8",
            )

            for label, extra_env in (
                ("slow_remote_v", {"V067_R1_REMOTE_DELAY": "1.1", "V067_R1_CATFILE_DELAY": "0"}),
                ("slow_cat_file", {"V067_R1_REMOTE_DELAY": "0", "V067_R1_CATFILE_DELAY": "1.1"}),
            ):
                run_env = {
                    **base_env,
                    **extra_env,
                    "PATH": f"{shim_dir}{os.pathsep}{base_env.get('PATH', '')}",
                }
                cmd = [sys.executable, "-B", str(cold_script), str(policy_path), thread_ref, svc_key_hex, svc_actor, moved_tid]
                if sys.platform == "darwin" and Path("/usr/sbin/taskpolicy").exists():
                    cmd = ["/usr/sbin/taskpolicy", "-b", *cmd]
                proc = subprocess.run(cmd, capture_output=True, text=True, env=run_env, timeout=90)
                self.assertEqual(
                    proc.returncode, 0,
                    f"Cold read failed for {label}: stdout={proc.stdout}\nstderr={proc.stderr}",
                )
                self.assertTrue(json.loads(proc.stdout.strip().splitlines()[-1])["ok"])

    def test_r5_strict_network_remote_normalization_and_local_partial_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="v067-r5-remotes-") as td:
            root = Path(td).resolve()
            spaced_dir = root / "shared space prefix"
            spaced_dir.mkdir()
            bare_a, c1_a, _ = _create_bare_two_commit_upstream(spaced_dir, "repo alpha")
            bare_b, _c1_b, _ = _create_bare_two_commit_upstream(spaced_dir, "repo beta")

            # 1. Clean disjoint network partial clones: full_a preserves moved-worktree continuity
            # with coverage_complete=True, and zero fetches!
            full_net = root / "full-net"
            subprocess.run(["git", "clone", "-q", bare_a.as_uri(), str(full_net)], check=True)
            _git(full_net, "remote", "set-url", "origin", "https://github.com/example/alpha-repo.git")
            partial_net_disjoint = root / "partial-net-disjoint"
            subprocess.run(
                ["git", "clone", "-q", "--filter=blob:none", "--depth=1", bare_b.as_uri(), str(partial_net_disjoint)],
                check=True,
            )
            _git(partial_net_disjoint, "remote", "set-url", "origin", "git@github.com:example/beta-repo.git")
            _git(partial_net_disjoint, "config", "http.proxy", "http://127.0.0.1:1")
            rem_disjoint = gc._git_remote_urls(partial_net_disjoint)
            self.assertTrue(rem_disjoint.complete)
            self.assertEqual(rem_disjoint, frozenset({"github.com/example/beta-repo"}))

            codex_home = root / "codex_home"
            codex_home.mkdir()
            _write_codex_thread(codex_home, str(uuid.uuid4()), str(full_net), "Alpha Live", turns=1)
            _write_codex_thread(
                codex_home, str(uuid.uuid4()), str(root / "gone-alpha-wt"), "Alpha Moved",
                turns=1, git_sha=c1_a,
            )
            projects_doc = [
                {"id": "proj-a", "name": "Alpha", "root": str(full_net)},
                {"id": "proj-b", "name": "Beta", "root": str(partial_net_disjoint)},
            ]
            _, policy, catalog = _setup_v2_policy(root / "v2-net-disjoint", projects_doc, codex_home)
            legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)
            core = AgentHistoryCore(policy, catalog, legacy, b"s" * 32)
            with local_tool_scope(catalog):
                res = legacy._drain(core.operation_iter("find_agent_threads", {
                    "project_id": "proj-a", "query": "", "agent": "", "source_id": "codex",
                    "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
                }))
            self.assertEqual(res["status"], "ready")
            self.assertEqual(sorted(t["title"] for t in res["threads"]), ["Alpha Live", "Alpha Moved"])
            self.assertTrue(res["coverage_complete"], res)

            # 2. Shared network upstream (HTTPS vs SSH SCP spelling of the same repo) MUST fail closed!
            partial_net_shared = root / "partial-net-shared"
            subprocess.run(
                ["git", "clone", "-q", "--filter=blob:none", "--depth=1", bare_a.as_uri(), str(partial_net_shared)],
                check=True,
            )
            _git(partial_net_shared, "remote", "set-url", "origin", "git@github.com:example/alpha-repo.git")
            cat_shared_net = Catalog([
                Project(id="full-a", name="A", root=full_net),
                Project(id="partial-same", name="SameNet", root=partial_net_shared),
            ])
            idx_shared_net = ProjectGitIndex(cat_shared_net, cat_shared_net.repositories.discover_all())
            self.assertIsNone(idx_shared_net.match_by_git_continuity(str(root / "gone-same"), (), (c1_a,), project_id="full-a"))
            self.assertTrue(idx_shared_net.last_evidence_unavailable)

            # 3. EVERY local / file:// / file://localhost / symlink / decoy-HEAD / trailing-space /
            # U+2028 partial clone MUST mark complete=False and fail closed (ZERO fragile local-path
            # equivalence guessing, ZERO promisor fetch)!
            marker = root / "local_promisor_called"
            wrapper = root / "local-upload-pack.sh"
            wrapper.write_text(f"#!/bin/sh\necho CALLED >> {json.dumps(str(marker))}\nexit 1\n", encoding="utf-8")
            wrapper.chmod(0o755)
            localhost_uri_a = "file://localhost" + bare_a.as_uri()[len("file://"):]
            for tag, url, use_nolocal in (
                ("raw_path", str(bare_a), True),
                ("hostless_file_uri", bare_a.as_uri(), False),
                ("localhost_file_uri", localhost_uri_a, False),
            ):
                pdest = root / f"partial-local-{tag}"
                cmd = ["git", "clone", "-q", "--filter=blob:none", "--depth=1"]
                if use_nolocal:
                    cmd.append("--no-local")
                subprocess.run([*cmd, url, str(pdest)], check=True)
                _git(pdest, "config", "remote.origin.uploadpack", str(wrapper))
                rem = gc._git_remote_urls(pdest)
                self.assertFalse(rem.complete, f"Local/file remote {tag} must mark complete=False")
                self.assertEqual(rem, frozenset())
                cat_loc = Catalog([
                    Project(id="full-a", name="A", root=full_net),
                    Project(id="partial-loc", name="Loc", root=pdest),
                ])
                idx_loc = ProjectGitIndex(cat_loc, cat_loc.repositories.discover_all())
                self.assertIsNone(idx_loc.match_by_git_continuity(str(root / f"gone-{tag}"), (), (c1_a,), project_id="full-a"))
                self.assertTrue(idx_loc.last_evidence_unavailable)

            # 4. Compressed & expanded IPv6 SSH/SCP remotes match cleanly and stay complete=True;
            # ASCII-LF splitting preserves U+2028 records; malformed/exotic remotes mark complete=False
            # without raising while retaining recognized network entries!
            ipv6_parsed = gc._parse_remote_v_output(
                full_net, 0,
                b"origin\tssh://git@[2001:db8::1]/org/repo.git (fetch) [blob:none]\n"
                b"origin\tssh://git@[2001:db8::1]/org/repo.git (push)\n",
            )
            self.assertTrue(ipv6_parsed.complete)
            self.assertEqual(ipv6_parsed, frozenset({"2001:db8::1/org/repo"}))
            self.assertEqual(gc.normalize_git_url("git@[2001:db8::1]:org/repo.git"), "2001:db8::1/org/repo")
            self.assertEqual(
                gc.normalize_git_url("ssh://git@[2001:0db8:0000:0000:0000:0000:0000:0001]/org/repo.git"),
                "2001:db8::1/org/repo",
            )

            malformed = gc._parse_remote_v_output(
                full_net, 0,
                b"good\thttps://github.com/example/valid.git (fetch) [tree:0]\n"
                b"bad1\thttps://[unclosed-ipv6/repo.git (fetch)\n"
                b"bad2\thttps://example.com:notaport/repo.git (fetch)\n"
                b"bad3\tgit@[not::valid::ipv6]:org/repo.git (fetch)\n"
                b"bad4\tgit@[2001:db8::1:org/repo.git (fetch)\n"
                b"bad5\tfile://localhost:8080/tmp/repo.git (fetch)\n"
                b"bad6\tfile://localhost:badport/tmp/repo.git (fetch)\n"
                b"bad7\tfile://other-host/share/repo.git (fetch)\n"
                b"bad8\text::custom-helper repo (fetch)\n"
                b"bad9\thttps://github.com/org/repo.git?x=1 (fetch)\n"
                b"bad10\thttps://github.com/org/../repo.git (fetch)\n"
                b"bad11\t/tmp/repo\xe2\x80\xa8line (fetch) [blob:none]\n"
                b"bad12\tnot-a-valid-record-without-suffix\n"
                b"bad13\t https://github.com/org/leading-space.git (fetch)\n"
                b"bad14\thttps://github.com/org/trailing-space.git  (fetch)\n"
                b"bad15\thttps://github.com/org/bare-query.git? (fetch)\n"
                b"bad16\thttps://github.com/org/bare-frag.git# (fetch)\n"
                b"bad17\thttps://github.com/org/ctrl\x07char.git (fetch)\n"
                b"bad18\thttps://github.com/org/invalid\xffutf8.git (fetch)\n"
                b"bad19\tssh://git@[fe80::1%en0]/org/scoped.git (fetch)\n"
                b"bad20\tssh://git@[fe80::1%25en0]/org/scoped25.git (fetch)\n"
                b"bad21\thttps://github.com:/org/empty-port.git (fetch)\n"
                b"bad22\thttps://github.com:0/org/zero-port.git (fetch)\n"
                b"bad23\thttps://github.com//org/double-slash.git (fetch)\n",
            )
            self.assertFalse(malformed.complete)
            self.assertEqual(malformed, frozenset({"github.com/example/valid"}))

            # Verify every R6 P2 malformed spelling individually rejects with complete=False
            for bad_url in (
                " https://github.com/org/repo.git",
                "https://github.com/org/repo.git ",
                "https://github.com/org/repo.git?",
                "https://github.com/org/repo.git#",
                "git@github.com:org/repo.git?",
                "git@github.com:org/repo.git#",
                "https://github.com/org/\x07repo.git",
                "https://github.com/org/\x7frepo.git",
                "ssh://git@[fe80::1%en0]/org/repo.git",
                "ssh://git@[fe80::1%25en0]/org/repo.git",
                "git@[fe80::1%en0]:org/repo.git",
                "https://github.com:/org/repo.git",
                "https://github.com:0/org/repo.git",
                "https://@github.com/org/repo.git",
                "https://github.com//org/repo.git",
                "https://github.com/org/repo.git//",
            ):
                self.assertEqual(gc.normalize_git_url(bad_url), "", f"Must reject malformed URL: {bad_url!r}")
            self.assertFalse(gc._parse_remote_v_output(full_net, 0, b"bad\thttps://github.com/a/\xffb.git (fetch)\n").complete)

            # 5. R6 P1 regression: linked worktree with `extensions.worktreeConfig=true` adding a
            # checkout-specific local/file:// remote (or config.worktree promisor setting) MUST NOT
            # be hidden by main checkout's cached remote/completeness entry!
            wt_cfg_main = root / "wtcfg-main"
            _init_repo(wt_cfg_main, remote_url="https://github.com/example/wtcfg-repo.git")
            wt_cfg_linked = root / "wtcfg-linked"
            _git(wt_cfg_main, "worktree", "add", "-q", "-b", "wtcfg-branch", str(wt_cfg_linked))
            _git(wt_cfg_main, "config", "extensions.worktreeConfig", "true")
            _git(wt_cfg_linked, "config", "--worktree", "remote.localwt.url", bare_a.as_uri())
            _git(wt_cfg_linked, "config", "--worktree", "remote.localwt.fetch", "+refs/heads/*:refs/remotes/localwt/*")
            _git(wt_cfg_linked, "config", "--worktree", "remote.localwt.promisor", "true")
            main_rem = gc._git_remote_urls(wt_cfg_main)
            linked_rem = gc._git_remote_urls(wt_cfg_linked)
            self.assertTrue(main_rem.complete)
            self.assertFalse(linked_rem.complete)
            cat_wtcfg = Catalog([
                Project(id="full-a", name="A", root=full_net),
                Project(id="wtcfg", name="WtCfg", root=wt_cfg_main),
            ])
            idx_wtcfg = ProjectGitIndex(cat_wtcfg, cat_wtcfg.repositories.discover_all())
            idx_wtcfg._ensure_git_metadata_loaded()
            self.assertTrue(idx_wtcfg._projects["wtcfg"]["metadata_incomplete"])
            self.assertTrue(idx_wtcfg._projects["wtcfg"]["has_partial_or_shallow"])
            self.assertTrue(idx_wtcfg._partial_repo_may_share_history("full-a", "wtcfg"))
            self.assertIsNone(idx_wtcfg.match_by_git_continuity(str(root / "gone-wtcfg"), (), (c1_a,), project_id="full-a"))
            self.assertTrue(idx_wtcfg.last_evidence_unavailable)
            # Even when the linked worktree is absent from snapshots, uninventoried config.worktree fails closed!
            idx_wtcfg_unlisted = ProjectGitIndex(cat_wtcfg, {})
            idx_wtcfg_unlisted._ensure_git_metadata_loaded()
            self.assertTrue(idx_wtcfg_unlisted._projects["wtcfg"]["metadata_incomplete"])
            self.assertTrue(idx_wtcfg_unlisted._projects["wtcfg"]["has_partial_or_shallow"])
            self.assertTrue(idx_wtcfg_unlisted._partial_repo_may_share_history("full-a", "wtcfg"))

            # 6. R7 P1 & P2 regressions:
            # (a) includeIf.gitdir adding a local remote to an excluded/omitted linked worktree
            #     WITHOUT any config.worktree file must fail closed on completeness!
            inc_main = root / "inc-main"
            _init_repo(inc_main, remote_url="https://github.com/example/inc-repo.git")
            inc_excl_parent = inc_main / "excluded-wts"
            inc_excl_parent.mkdir()
            inc_linked = inc_excl_parent / "linked-inc"
            _git(inc_main, "worktree", "add", "-q", "-b", "inc-branch", str(inc_linked))
            extra_inc_cfg = root / "extra-inc.gitconfig"
            extra_inc_cfg.write_text(
                f'[remote "localinc"]\n\turl = {bare_a.as_uri()}\n\tpromisor = yes\n',
                encoding="utf-8",
            )
            inc_linked_gitdir = gc._resolve_linked_gitdir(inc_linked)
            self.assertIsNotNone(inc_linked_gitdir)
            with (inc_main / ".git" / "config").open("a", encoding="utf-8") as fh:
                fh.write(f'\n[includeIf "gitdir:{inc_linked_gitdir}"]\n\tpath = {extra_inc_cfg}\n')
            self.assertTrue(gc._git_remote_urls(inc_main).complete)
            self.assertFalse(gc._git_remote_urls(inc_linked).complete)
            cat_inc = Catalog([
                Project(id="full-a", name="A", root=full_net),
                Project(id="inc", name="Inc", root=inc_main, exclude=("excluded-wts/**",)),
            ])
            # Omitted linked checkout (empty snapshots) AND excluded linked checkout (real discover_all):
            for snaps_inc in ({}, cat_inc.repositories.discover_all()):
                idx_inc = ProjectGitIndex(cat_inc, snaps_inc)
                idx_inc._ensure_git_metadata_loaded()
                self.assertTrue(idx_inc._projects["inc"]["metadata_incomplete"])
                self.assertTrue(idx_inc._projects["inc"]["has_partial_or_shallow"])
                self.assertTrue(idx_inc._partial_repo_may_share_history("full-a", "inc"))

            # (b) Effective promisor via shared [include] and non-literal Git booleans (yes/on/1/bare):
            for btag, cfg_snippet in (
                ("shared_include", f'[include]\n\tpath = {extra_inc_cfg}\n'),
                ("bool_yes", '[remote "origin"]\n\tpromisor = yes\n'),
                ("bool_on", '[remote "origin"]\n\tpromisor = on\n'),
                ("bool_1", '[remote "origin"]\n\tpromisor = 1\n'),
                ("bare_key", '[remote "origin"]\n\tpromisor\n'),
            ):
                brepo = root / f"prom-{btag}"
                _init_repo(brepo, remote_url=f"https://github.com/example/prom-{btag}.git")
                with (brepo / ".git" / "config").open("a", encoding="utf-8") as fh:
                    fh.write("\n" + cfg_snippet)
                is_p, is_s = gc._inspect_common_dir_completeness(str((brepo / ".git").resolve()), repo_root=brepo)
                self.assertTrue(is_p, f"Expected partial=True for {btag}")
                self.assertFalse(is_s)

            # 7. R8 P1 & P2 regressions:
            # (a) Ordinary config values & comments containing `promisor` or `[include]` must NOT
            #     trigger false partial/varying/incomplete status or defeat 1-call worktree dedup!
            val_main = root / "val-main"
            _init_repo(val_main, remote_url="https://github.com/example/val-repo.git")
            val_excl_parent = val_main / "excluded-val"
            val_excl_parent.mkdir()
            val_linked_excl = val_excl_parent / "wt-excl"
            val_linked_vis = root / "val-linked-vis"
            _git(val_main, "worktree", "add", "-q", "-b", "val-excl-br", str(val_linked_excl))
            _git(val_main, "worktree", "add", "-q", "-b", "val-vis-br", str(val_linked_vis))
            _git(val_main, "config", "branch.main.description", "branch mentions promisor and [include]")
            _git(val_main, "remote", "add", "mirror", "https://github.com/example/[include]/promisor.git")
            with (val_main / ".git" / "config").open("a", encoding="utf-8") as fh:
                fh.write("\n# [include]\n; promisor = true\n# worktreeConfig = true\n")
            is_p_val, is_s_val = gc._inspect_common_dir_completeness(str((val_main / ".git").resolve()), repo_root=val_main)
            self.assertFalse(is_p_val)
            self.assertFalse(is_s_val)
            self.assertFalse(gc._common_dir_may_vary_by_worktree(str((val_main / ".git").resolve())))
            cat_val = Catalog([Project(id="val", name="Val", root=val_main, exclude=("excluded-val/**",))])
            idx_val = ProjectGitIndex(cat_val, cat_val.repositories.discover_all())
            val_remote_calls = []
            orig_remotes = gc._git_remote_urls

            def spy_val_remotes(rpath):
                val_remote_calls.append(str(rpath))
                return orig_remotes(rpath)

            with patch.object(gc, "_git_remote_urls", side_effect=spy_val_remotes):
                list(idx_val.ensure_git_metadata_loaded_iter())
            self.assertEqual(len(val_remote_calls), 1, "Non-directive [include] in values/comments must keep 1-call dedup")
            self.assertFalse(idx_val._projects["val"]["has_partial_or_shallow"])
            self.assertFalse(idx_val._projects["val"]["metadata_incomplete"])

            # (b) R8 P1: Cached HistoryAccess._git_index MUST invalidate stale complete metadata
            #     when Git config or worktreeConfig changes on disk, while comment-only edits
            #     remain complete and deduplicated!
            cache_main = root / "cache-main"
            _init_repo(cache_main, remote_url="https://github.com/example/cache-repo.git")
            cache_linked = root / "cache-linked"
            _git(cache_main, "worktree", "add", "-q", "-b", "cache-wt-br", str(cache_linked))
            codex_home_c = root / "codex_home_cache"
            codex_home_c.mkdir()
            _write_codex_thread(codex_home_c, str(uuid.uuid4()), str(cache_main), "Cache Thread", turns=1)
            _, policy_c, catalog_c = _setup_v2_policy(
                root / "cache-policy",
                [{"id": "cache-proj", "name": "Cache", "root": str(cache_main)}],
                codex_home_c,
            )
            legacy_c = HistoryAccess(None, tuple(catalog_c.projects), catalog_c, unified_policy=policy_c)
            with local_tool_scope(catalog_c):
                epoch_c = policy_c.snapshot()
                caller_c = {"actor": "c" * 64, "policy_actor": "local", "policy_digest": epoch_c[1]}
                cfg1 = legacy_c._drain(legacy_c._configuration_iter(caller=caller_c, project_id="cache-proj"))
                idx1 = legacy_c._git_index(cfg1)
                idx1._ensure_git_metadata_loaded()
                self.assertFalse(idx1._projects["cache-proj"]["metadata_incomplete"])

                # Comment-only edit keeps complete & 1-call dedup on reload
                with (cache_main / ".git" / "config").open("a", encoding="utf-8") as fh:
                    fh.write("\n# benign comment edit\n")
                cfg2 = legacy_c._drain(legacy_c._configuration_iter(caller=caller_c, project_id="cache-proj"))
                idx2 = legacy_c._git_index(cfg2)
                self.assertIs(idx1, idx2)
                c_calls = []
                with patch.object(gc, "_git_remote_urls", side_effect=lambda p: (c_calls.append(str(p)), orig_remotes(p))[1]):
                    idx2._ensure_git_metadata_loaded()
                self.assertEqual(len(c_calls), 1)
                self.assertFalse(idx2._projects["cache-proj"]["metadata_incomplete"])

                # Now enable worktreeConfig + add local file:// remote on linked checkout!
                _git(cache_main, "config", "extensions.worktreeConfig", "true")
                _git(cache_linked, "config", "--worktree", "remote.localwt.url", bare_a.as_uri())
                cfg3 = legacy_c._drain(legacy_c._configuration_iter(caller=caller_c, project_id="cache-proj"))
                idx3 = legacy_c._git_index(cfg3)
                self.assertIs(idx1, idx3)
                idx3._ensure_git_metadata_loaded()
                self.assertTrue(
                    idx3._projects["cache-proj"]["metadata_incomplete"],
                    "Reused cached ProjectGitIndex must detect worktreeConfig + linked local remote edit",
                )

            # 8. R9 P1 regressions:
            # (a) Symlinked `.git/config` whose target file changes via `git config --file` MUST
            #     invalidate cached remote metadata immediately on reset/re-ensure!
            sym_repo = root / "sym-cfg-repo"
            _init_repo(sym_repo, remote_url="https://example.invalid/team/previous.git")
            real_cfg = sym_repo / ".git" / "config"
            ext_cfg = root / "external-git-config"
            shutil.move(str(real_cfg), str(ext_cfg))
            os.symlink(str(ext_cfg), str(real_cfg))
            cat_sym = Catalog([Project(id="sym", name="Sym", root=sym_repo)])
            idx_sym = ProjectGitIndex(cat_sym, cat_sym.repositories.discover_all())
            idx_sym._ensure_git_metadata_loaded()
            self.assertEqual(idx_sym._projects["sym"]["remotes"], frozenset({"example.invalid/team/previous"}))
            self.assertFalse(idx_sym._projects["sym"]["metadata_incomplete"])
            subprocess.run(
                ["git", "config", "--file", str(ext_cfg), "remote.origin.url", "https://example.invalid/team/current.git"],
                check=True,
            )
            idx_sym.reset_transient_failures()
            idx_sym._ensure_git_metadata_loaded()
            self.assertEqual(idx_sym._projects["sym"]["remotes"], frozenset({"example.invalid/team/current"}))
            self.assertFalse(idx_sym._projects["sym"]["metadata_incomplete"])

            # (b) Remote config edit DURING cooperative `ensure_git_metadata_loaded_iter()` MUST
            #     NOT publish stale remote bound to a post-edit stamp!
            mid_repo = root / "mid-scan-repo"
            _init_repo(mid_repo, remote_url="https://example.invalid/team/previous.git")
            cat_mid = Catalog([Project(id="mid", name="Mid", root=mid_repo)])
            idx_mid = ProjectGitIndex(cat_mid, cat_mid.repositories.discover_all())
            gen_mid = idx_mid.ensure_git_metadata_loaded_iter()
            first_cp = next(gen_mid)
            self.assertEqual(first_cp, {"phase": "scanning"})
            _git(mid_repo, "remote", "set-url", "origin", "https://example.invalid/team/current.git")
            for _ in gen_mid:
                pass
            self.assertEqual(idx_mid._projects["mid"]["remotes"], frozenset({"example.invalid/team/current"}))
            self.assertFalse(idx_mid._projects["mid"]["metadata_incomplete"])
            idx_mid.reset_transient_failures()
            idx_mid._ensure_git_metadata_loaded()
            self.assertEqual(idx_mid._projects["mid"]["remotes"], frozenset({"example.invalid/team/current"}))

            # 9. R10 P1 & P2 regressions:
            # (a) Overlapping scans A & B on the same ProjectGitIndex MUST atomically replace
            #     both forward `info['remotes']` and reverse `_url_to_projects` (zero stale lookup)!
            ov_repo = root / "overlap-repo"
            _init_repo(ov_repo, remote_url="https://example.invalid/team/u1.git")
            cat_ov = Catalog([Project(id="ov", name="Ov", root=ov_repo)])
            idx_ov = ProjectGitIndex(cat_ov, cat_ov.repositories.discover_all())
            gen_a = idx_ov.ensure_git_metadata_loaded_iter()
            self.assertEqual(next(gen_a), {"phase": "scanning"})
            _git(ov_repo, "remote", "set-url", "origin", "https://example.invalid/team/u2.git")
            for _ in idx_ov.ensure_git_metadata_loaded_iter():
                pass
            self.assertEqual(idx_ov._projects["ov"]["remotes"], frozenset({"example.invalid/team/u2"}))
            self.assertEqual(set(idx_ov._url_to_projects.keys()), {"example.invalid/team/u2"})
            _git(ov_repo, "remote", "set-url", "origin", "https://example.invalid/team/u3.git")
            for _ in gen_a:
                pass
            self.assertEqual(idx_ov._projects["ov"]["remotes"], frozenset({"example.invalid/team/u3"}))
            self.assertEqual(set(idx_ov._url_to_projects.keys()), {"example.invalid/team/u3"})
            self.assertFalse(idx_ov._projects["ov"]["metadata_incomplete"])

            # (b) External `include.path` target modified mid-scan MUST stay incomplete & uncached
            #     (never published as complete with mixed old/new remotes; same-request recheck reloads)!
            ext_inc_main = root / "ext-inc-main"
            _init_repo(ext_inc_main)
            ext_inc_wt = root / "ext-inc-wt"
            _git(ext_inc_main, "worktree", "add", "-q", "-b", "ext-inc-br", str(ext_inc_wt))
            shared_inc = root / "shared-origin.gitconfig"
            shared_inc.write_text('[remote "origin"]\n\turl = https://example.invalid/team/inc-old.git\n', encoding="utf-8")
            with (ext_inc_main / ".git" / "config").open("a", encoding="utf-8") as fh:
                fh.write(f"\n[include]\n\tpath = {shared_inc}\n")
            cat_einc = Catalog([Project(id="einc", name="EInc", root=ext_inc_main)])
            idx_einc = ProjectGitIndex(cat_einc, cat_einc.repositories.discover_all())
            gen_einc = idx_einc.ensure_git_metadata_loaded_iter()
            self.assertEqual(next(gen_einc), {"phase": "scanning"})
            subprocess.run(
                ["git", "config", "--file", str(shared_inc), "remote.origin.url", "https://example.invalid/team/inc-new.git"],
                check=True,
            )
            for _ in gen_einc:
                pass
            self.assertTrue(idx_einc._projects["einc"]["metadata_incomplete"])
            # Same-request recheck (no reset!) reloads fresh single URL immediately:
            idx_einc._ensure_git_metadata_loaded()
            self.assertEqual(idx_einc._projects["einc"]["remotes"], frozenset({"example.invalid/team/inc-new"}))
            self.assertTrue(idx_einc._projects["einc"]["metadata_incomplete"])

            # (c) Cyclic symlink in `.git/config` MUST NOT raise RuntimeError on cold OR warm scan,
            #     must produce uncached incomplete state, and must recover when target is restored!
            cyc_repo = root / "cyc-cfg-repo"
            _init_repo(cyc_repo, remote_url="https://example.invalid/team/cyc.git")
            cyc_cfg = cyc_repo / ".git" / "config"
            cyc_backup = root / "cyc-backup-config"
            shutil.move(str(cyc_cfg), str(cyc_backup))
            cyc_a = root / "cyc-loop-a"
            cyc_b = root / "cyc-loop-b"
            os.symlink(str(cyc_backup), str(cyc_cfg))
            cat_cyc = Catalog([Project(id="cyc", name="Cyc", root=cyc_repo)])
            idx_cyc = ProjectGitIndex(cat_cyc, cat_cyc.repositories.discover_all())
            idx_cyc._ensure_git_metadata_loaded()
            self.assertFalse(idx_cyc._projects["cyc"]["metadata_incomplete"])
            # Replace backing target with a real symlink cycle (warm control):
            os.unlink(str(cyc_cfg))
            os.symlink(str(cyc_b), str(cyc_a))
            os.symlink(str(cyc_a), str(cyc_b))
            os.symlink(str(cyc_a), str(cyc_cfg))
            idx_cyc.reset_transient_failures()
            idx_cyc._ensure_git_metadata_loaded()
            self.assertTrue(idx_cyc._projects["cyc"]["metadata_incomplete"])
            # Cold scan with cyclic `.git/config` also degrades cleanly without raising:
            idx_cyc_cold = ProjectGitIndex(cat_cyc, cat_cyc.repositories.discover_all())
            idx_cyc_cold._ensure_git_metadata_loaded()
            self.assertTrue(idx_cyc_cold._projects["cyc"]["metadata_incomplete"])
            # Restore valid target -> recovers cleanly to complete!
            os.unlink(str(cyc_cfg))
            os.symlink(str(cyc_backup), str(cyc_cfg))
            idx_cyc.reset_transient_failures()
            idx_cyc._ensure_git_metadata_loaded()
            self.assertFalse(idx_cyc._projects["cyc"]["metadata_incomplete"])
            self.assertEqual(idx_cyc._projects["cyc"]["remotes"], frozenset({"example.invalid/team/cyc"}))

            # 10. R11 P2 regressions:
            # (a) Cyclic symlink at another registered project's root MUST NOT abort inventory
            #     for a healthy project; healthy project remains discoverable while cross-project
            #     uncertainty is preserved, and restores cleanly when the relocated root returns!
            p_healthy = root / "proj-healthy"
            p_other = root / "proj-other-reloc"
            p_other_moved = root / "proj-other-moved-away"
            healthy_sha = _init_repo(p_healthy, remote_url="https://example.invalid/team/healthy.git", filename="healthy.md")
            _init_repo(p_other, remote_url="https://example.invalid/team/other.git", filename="other.md")
            codex_home_r11 = root / "codex_home_r11"
            codex_home_r11.mkdir()
            _write_codex_thread(codex_home_r11, str(uuid.uuid4()), str(p_healthy), "Healthy Live", turns=1, git_sha=healthy_sha)
            _, policy_r11, catalog_r11 = _setup_v2_policy(
                root / "policy-r11",
                [
                    {"id": "healthy", "name": "Healthy", "root": str(p_healthy)},
                    {"id": "other", "name": "Other", "root": str(p_other)},
                ],
                codex_home_r11,
            )
            legacy_r11 = HistoryAccess(None, tuple(catalog_r11.projects), catalog_r11, unified_policy=policy_r11)
            ep_r11 = policy_r11.snapshot()
            caller_r11 = {"actor": "d" * 64, "policy_actor": "local", "policy_digest": ep_r11[1]}
            # Request 1 (before failed relocation):
            with local_tool_scope(catalog_r11):
                cfg_pre = legacy_r11._drain(legacy_r11._configuration_iter(caller=caller_r11, project_id="healthy"))
                idx_pre = legacy_r11._git_index(cfg_pre)
                idx_pre._ensure_git_metadata_loaded()
                self.assertFalse(idx_pre._projects["healthy"]["metadata_incomplete"])
                self.assertFalse(idx_pre._projects["other"]["metadata_incomplete"])
            # Move `other` away and leave a 2-link cycle at its old root:
            shutil.move(str(p_other), str(p_other_moved))
            r11_loop = root / "r11-root-loop"
            os.symlink(str(r11_loop), str(p_other))
            os.symlink(str(p_other), str(r11_loop))
            # Request 2 (during failed relocation): healthy project does NOT abort!
            with local_tool_scope(catalog_r11):
                cfg_dur = legacy_r11._drain(legacy_r11._configuration_iter(caller=caller_r11, project_id="healthy"))
                idx_dur = legacy_r11._git_index(cfg_dur)
                idx_dur._ensure_git_metadata_loaded()
                self.assertFalse(idx_dur._projects["healthy"]["metadata_incomplete"])
                self.assertTrue(idx_dur._projects["other"]["metadata_incomplete"])
                self.assertTrue(idx_dur._projects["other"]["root_unavailable"])
                # Cross-project missing-cwd continuity preserves uncertainty while `other` is unavailable:
                self.assertIsNone(idx_dur.match_by_git_continuity(str(root / "gone-healthy"), (), (healthy_sha,), project_id="healthy"))
                self.assertTrue(idx_dur.last_evidence_unavailable)
            # Restore `other` root -> Request 3 (after recovery):
            os.unlink(str(p_other))
            os.unlink(str(r11_loop))
            shutil.move(str(p_other_moved), str(p_other))
            with local_tool_scope(catalog_r11):
                cfg_post = legacy_r11._drain(legacy_r11._configuration_iter(caller=caller_r11, project_id="healthy"))
                idx_post = legacy_r11._git_index(cfg_post)
                idx_post._ensure_git_metadata_loaded()
                self.assertFalse(idx_post._projects["other"]["metadata_incomplete"])
                hit_post = idx_post.match_by_git_continuity(str(root / "gone-healthy"), (), (healthy_sha,), project_id="healthy")
                self.assertIsNotNone(hit_post)
                self.assertEqual(hit_post["project_id"], "healthy")

            # (b) Reused HistoryAccess index MUST recover when `--separate-git-dir` relocates
            #     metadata-old -> metadata and removes `[include]`!
            sep_parent = root / "sep-dir-proj"
            sep_parent.mkdir()
            sep_checkout = sep_parent / "checkout"
            sep_meta_old = root / "sep-metadata-old"
            sep_meta_new = root / "sep-metadata-new"
            subprocess.run(["git", "init", "-q", "-b", "main", f"--separate-git-dir={sep_meta_old}", str(sep_checkout)], check=True)
            _git(sep_checkout, "remote", "add", "origin", "https://example.invalid/team/sep-repo.git")
            benign_inc = root / "benign-inc.gitconfig"
            benign_inc.write_text("[core]\n\tabbrev = 12\n", encoding="utf-8")
            _git(sep_checkout, "config", "include.path", str(benign_inc))
            codex_home_sep = root / "codex_home_sep"
            codex_home_sep.mkdir()
            _write_codex_thread(codex_home_sep, str(uuid.uuid4()), str(sep_checkout), "Sep Thread", turns=1)
            _, policy_sep, catalog_sep = _setup_v2_policy(
                root / "policy-sep",
                [{"id": "sep", "name": "Sep", "root": str(sep_parent)}],
                codex_home_sep,
            )
            legacy_sep = HistoryAccess(None, tuple(catalog_sep.projects), catalog_sep, unified_policy=policy_sep)
            with local_tool_scope(catalog_sep):
                ep_sep = policy_sep.snapshot()
                caller_sep = {"actor": "e" * 64, "policy_actor": "local", "policy_digest": ep_sep[1]}
                cfg_s1 = legacy_sep._drain(legacy_sep._configuration_iter(caller=caller_sep, project_id="sep"))
                idx_s1 = legacy_sep._git_index(cfg_s1)
                idx_s1._ensure_git_metadata_loaded()
                self.assertTrue(idx_s1._projects["sep"]["metadata_incomplete"])
                self.assertEqual(idx_s1._projects["sep"]["common_dirs"], frozenset({str(sep_meta_old.resolve())}))
                # Relocate separate git dir and remove include section:
                subprocess.run(["git", "init", "-q", f"--separate-git-dir={sep_meta_new}", str(sep_checkout)], check=True)
                _git(sep_checkout, "config", "--remove-section", "include")
                cfg_s2 = legacy_sep._drain(legacy_sep._configuration_iter(caller=caller_sep, project_id="sep"))
                idx_s2 = legacy_sep._git_index(cfg_s2)
                idx_s2._ensure_git_metadata_loaded()
                self.assertEqual(idx_s2._projects["sep"]["common_dirs"], frozenset({str(sep_meta_new.resolve())}))
                self.assertFalse(idx_s2._projects["sep"]["metadata_incomplete"])
                self.assertEqual(idx_s2._projects["sep"]["remotes"], frozenset({"example.invalid/team/sep-repo"}))
                # Next warm call hits zero Git subprocesses:
                with patch.object(gc, "_git_remote_urls", side_effect=AssertionError("expected warm hit")):
                    idx_s2._ensure_git_metadata_loaded()
            self.assertFalse(marker.exists())

    def test_r1_bounded_metadata_file_reads_never_load_oversized_files_and_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="v067-r1-caps-") as td:
            root = Path(td).resolve()
            repo = root / "big-cfg-repo"
            sha = _init_repo(repo, remote_url="https://github.com/example/big-cfg.git")
            cfg_path = repo / ".git" / "config"
            orig_cfg = cfg_path.read_text(encoding="utf-8")
            # Pad .git/config to > 2.2 MiB with valid Git comments so the repo stays completely valid
            comment_line = "# " + ("x" * 98) + "\n"
            padded = orig_cfg + (comment_line * 23000)
            cfg_path.write_text(padded, encoding="utf-8")
            self.assertGreater(cfg_path.stat().st_size, 2_200_000)

            read_sizes = []
            orig_open = Path.open

            def spy_open(p_self, mode="r", *a, **kw):
                fh = orig_open(p_self, mode, *a, **kw)
                if p_self.resolve() == cfg_path.resolve() and "b" in mode:
                    orig_read = fh.read

                    def tracked_read(size=-1):
                        data = orig_read(size)
                        read_sizes.append((size, len(data)))
                        return data

                    fh.read = tracked_read
                return fh

            with patch.object(Path, "open", autospec=True, side_effect=spy_open):
                is_partial, is_shallow = gc._inspect_common_dir_completeness(str((repo / ".git").resolve()), repo_root=repo)
            self.assertTrue(is_partial, "Oversized >1 MiB config must fail closed as incomplete/partial")
            self.assertFalse(is_shallow)
            self.assertEqual(len(read_sizes), 1)
            self.assertEqual(read_sizes[0][0], gc._CONFIG_MAX_BYTES + 1)
            self.assertEqual(read_sizes[0][1], gc._CONFIG_MAX_BYTES + 1)

            # Verify oversized .git pointer & commondir files also bound reads to _POINTER_MAX_BYTES + 1
            fake_wt = root / "oversized-pointer-wt"
            fake_wt.mkdir()
            dotgit = fake_wt / ".git"
            dotgit.write_bytes(b"gitdir: " + (b"a" * 8192))
            data, truncated = gc._read_bounded_bytes(dotgit, gc._POINTER_MAX_BYTES)
            self.assertIsNone(data)
            self.assertTrue(truncated)
            self.assertIsNone(gc._resolve_linked_gitdir(fake_wt))
            self.assertEqual(gc._fast_git_common_dir(fake_wt), "")

            # Confirm oversized config propagates coverage_unverified when querying missing-cwd commit
            codex_home = root / "codex_home"
            codex_home.mkdir()
            _write_codex_thread(codex_home, str(uuid.uuid4()), str(repo), "Live Big Cfg", turns=1)
            _write_codex_thread(codex_home, str(uuid.uuid4()), str(root / "gone-big"), "Missing Big", turns=1, git_sha="fe" * 20)
            _, policy, catalog = _setup_v2_policy(root, [{"id": "big", "name": "Big", "root": str(repo)}], codex_home)
            legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)
            core = AgentHistoryCore(policy, catalog, legacy, b"b" * 32)
            with local_tool_scope(catalog):
                res = legacy._drain(core.operation_iter("find_agent_threads", {
                    "project_id": "big", "query": "", "agent": "", "source_id": "codex",
                    "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
                }))
            self.assertEqual(res["status"], "ready")
            self.assertFalse(res["coverage_complete"], res)
            self.assertIn("coverage_unverified", res["coverage"][0]["warnings"])
            self.assertEqual(sha, _git(repo, "rev-parse", "HEAD"))


if __name__ == "__main__":
    unittest.main()
