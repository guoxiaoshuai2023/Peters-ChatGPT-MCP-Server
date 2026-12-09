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
            bare_p, _c1_p, _c2_p = _create_bare_two_commit_upstream(root, "partial-up")
            marker = root / "promisor_called"
            proj_partial = _create_partial_clone_with_trapped_promisor(
                bare_p,
                root / "proj-partial",
                marker,
                sleep_seconds=12,
                extra_remote_url="https://github.com/example/partial-repo.git",
            )
            before_objects = _objects_snapshot(proj_partial)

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
            policy_path, _, _ = _setup_v2_policy(root, projects_doc, codex_home)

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
                    "    policy_path = Path(sys.argv[1])",
                    "    policy = AgentPolicy(policy_path, mode='v2')",
                    "    catalog = Catalog.from_policy(policy)",
                    "    legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)",
                    "    svc = AgentHistoryService(policy, legacy, local=True)",
                    "    t0 = time.monotonic()",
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
                    "            target = next(t for t in res['threads'] if t['title'] == 'Healthy Live Thread 1')",
                    "            pages = 0",
                    "            cur = ''",
                    "            entries = 0",
                    "            while True:",
                    "                page = svc.read_agent_thread(thread_ref=target['thread_ref'], view='all', cursor=cur, limit=1, max_chars=240)",
                    "                while page.get('status') == 'processing':",
                    "                    page = svc.read_agent_thread(thread_ref=target['thread_ref'], view='all', cursor=page['next_cursor'], limit=1, max_chars=240)",
                    "                assert page['status'] == 'ready', page",
                    "                pages += 1",
                    "                entries += len(page['entries'])",
                    "                if not page['has_more']:",
                    "                    break",
                    "                cur = page['next_cursor']",
                    "            assert pages >= 4 and entries >= 8, (pages, entries)",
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

            cmd = [sys.executable, "-B", str(script), str(policy_path)]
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

            # Control: when missing-cwd thread carries an explicit disjoint remote URL, partial repo
            # is cleanly ruled out and coverage_complete is True.
            codex_home_ctrl = root / "codex_home_ctrl"
            codex_home_ctrl.mkdir()
            _write_codex_thread(codex_home_ctrl, str(uuid.uuid4()), str(proj_partial), "Partial Live Ctrl", turns=1)
            _write_codex_thread(
                codex_home_ctrl,
                str(uuid.uuid4()),
                str(root / "deleted-other-repo"),
                "Explicitly Disjoint Remote Thread",
                turns=1,
                git_sha="ab" * 20,
                git_origin_url="https://github.com/unrelated/disjoint-repo.git",
            )
            _, policy_ctrl, catalog_ctrl = _setup_v2_policy(root / "ctrl", projects_doc, codex_home_ctrl)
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


if __name__ == "__main__":
    unittest.main()
