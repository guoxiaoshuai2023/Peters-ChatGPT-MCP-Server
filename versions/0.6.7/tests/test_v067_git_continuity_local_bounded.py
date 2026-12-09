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

    def test_r1_local_remotes_with_spaces_stay_distinct_and_shared_still_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="v067-r1-spaces-") as td:
            root = Path(td).resolve()
            spaced_dir = root / "shared space prefix"
            spaced_dir.mkdir()
            bare_a, c1_a, _ = _create_bare_two_commit_upstream(spaced_dir, "repo alpha")
            bare_b, _c1_b, _ = _create_bare_two_commit_upstream(spaced_dir, "repo beta")

            # Clone using raw absolute paths (NOT file:// URIs) containing spaces!
            full_a = root / "full-a"
            subprocess.run(["git", "clone", "-q", str(bare_a), str(full_a)], check=True)
            marker_b = root / "beta_promisor_called"
            partial_b = root / "partial-b"
            subprocess.run(["git", "clone", "-q", "--filter=blob:none", "--depth=1", bare_b.as_uri(), str(partial_b)], check=True)
            # Switch partial_b's origin URL to the raw absolute path with spaces!
            _git(partial_b, "remote", "set-url", "origin", str(bare_b))
            wrapper = root / "beta-upload-pack.sh"
            wrapper.write_text(f"#!/bin/sh\necho CALLED >> {json.dumps(str(marker_b))}\nexit 1\n", encoding="utf-8")
            wrapper.chmod(0o755)
            _git(partial_b, "config", "remote.origin.uploadpack", str(wrapper))

            # Distinct spaced local remotes MUST NOT conflate: full_a matches its moved worktree cleanly!
            codex_home = root / "codex_home"
            codex_home.mkdir()
            _write_codex_thread(codex_home, str(uuid.uuid4()), str(full_a), "Alpha Live", turns=1)
            _write_codex_thread(
                codex_home, str(uuid.uuid4()), str(root / "gone-alpha-wt"), "Alpha Moved",
                turns=1, git_sha=c1_a,
            )
            projects_doc = [
                {"id": "proj-a", "name": "Alpha", "root": str(full_a)},
                {"id": "proj-b", "name": "Beta", "root": str(partial_b)},
            ]
            _, policy, catalog = _setup_v2_policy(root, projects_doc, codex_home)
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
            self.assertFalse(marker_b.exists())

            # Control 1: genuinely shared spaced upstream across raw path, hostless file:///, and
            # file://localhost/ URIs MUST normalize identically and fail closed!
            localhost_uri_a = "file://localhost" + bare_a.as_uri()[len("file://"):]
            localhost_uri_b = "file://localhost" + bare_b.as_uri()[len("file://"):]
            self.assertEqual(gc.normalize_git_url(localhost_uri_a), "")
            self.assertEqual(
                gc._normalize_raw_remote_identity(str(bare_a)),
                gc._normalize_raw_remote_identity(bare_a.as_uri()),
            )
            self.assertEqual(
                gc._normalize_raw_remote_identity(str(bare_a)),
                gc._normalize_raw_remote_identity(localhost_uri_a),
            )
            self.assertNotEqual(
                gc._normalize_raw_remote_identity(localhost_uri_a),
                gc._normalize_raw_remote_identity(localhost_uri_b),
            )

            partial_same = _create_partial_clone_with_trapped_promisor(bare_a, root / "partial-same", marker_b)
            cat_same = Catalog([
                Project(id="full-a", name="A", root=full_a),
                Project(id="partial-same", name="Same", root=partial_same),
            ])
            idx_same = ProjectGitIndex(cat_same, cat_same.repositories.discover_all())
            self.assertIsNone(idx_same.match_by_git_continuity(str(root / "gone-same"), (), (c1_a,), project_id="full-a"))
            self.assertTrue(idx_same.last_evidence_unavailable)

            # Same origin via `file://localhost/...` partial clone MUST ALSO fail closed!
            partial_localhost = root / "partial-same-localhost"
            subprocess.run(
                ["git", "clone", "-q", "--filter=blob:none", "--depth=1", localhost_uri_a, str(partial_localhost)],
                check=True,
            )
            _git(partial_localhost, "config", "remote.origin.uploadpack", str(wrapper))
            self.assertEqual(gc._git_remote_urls(full_a).raw_urls, gc._git_remote_urls(partial_localhost).raw_urls)
            self.assertTrue(gc._git_remote_urls(partial_localhost).complete)
            cat_lh = Catalog([
                Project(id="full-a", name="A", root=full_a),
                Project(id="partial-lh", name="LocalhostSame", root=partial_localhost),
            ])
            idx_lh = ProjectGitIndex(cat_lh, cat_lh.repositories.discover_all())
            self.assertIsNone(idx_lh.match_by_git_continuity(str(root / "gone-lh"), (), (c1_a,), project_id="full-a"))
            self.assertTrue(idx_lh.last_evidence_unavailable)

            # Distinct `file://localhost/...` origins stay distinct (no false conflation)
            partial_b_lh = root / "partial-b-localhost"
            subprocess.run(
                ["git", "clone", "-q", "--filter=blob:none", "--depth=1", localhost_uri_b, str(partial_b_lh)],
                check=True,
            )
            _git(partial_b_lh, "config", "remote.origin.uploadpack", str(wrapper))
            cat_dist_lh = Catalog([
                Project(id="full-a", name="A", root=full_a),
                Project(id="partial-b-lh", name="BetaLH", root=partial_b_lh),
            ])
            idx_dist_lh = ProjectGitIndex(cat_dist_lh, cat_dist_lh.repositories.discover_all())
            hit_dist = idx_dist_lh.match_by_git_continuity(str(root / "gone-dist-lh"), (), (c1_a,), project_id="full-a")
            self.assertIsNotNone(hit_dist)
            self.assertEqual(hit_dist["project_id"], "full-a")
            self.assertFalse(idx_dist_lh.last_evidence_unavailable)

            # Unrecognized / non-local file:// remote marks complete=False and fails closed!
            unrec = gc._parse_remote_v_output(
                full_a, 0, b"origin\tfile://other-host/share/repo.git (fetch)\n",
            )
            self.assertFalse(unrec.complete)
            unrec_ext = gc._parse_remote_v_output(
                full_a, 0, b"origin\text::custom-helper repo (fetch)\n",
            )
            self.assertFalse(unrec_ext.complete)

            # R3 P1: Bare repo whose directory name ENDS WITH A LITERAL SPACE must produce one
            # identical complete identity across raw absolute path, hostless file:///, and
            # file://localhost/ URIs (all with partial-clone [blob:none] annotations)!
            trailing_bare = spaced_dir / "repo trailing "
            subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(trailing_bare)], check=True)
            _git(trailing_bare, "config", "uploadpack.allowFilter", "true")
            _git(trailing_bare, "config", "uploadpack.allowAnySHA1InWant", "true")
            seed_ts = root / "seed-trailing"
            seed_ts.mkdir()
            fixture_git(seed_ts, "init", "-b", "main")
            (seed_ts / "t.txt").write_text("trailing\n", encoding="utf-8")
            fixture_git(seed_ts, "add", "t.txt")
            fixture_git(seed_ts, "commit", "-m", "ts")
            fixture_git(seed_ts, "remote", "add", "origin", str(trailing_bare))
            fixture_git(seed_ts, "push", "-q", "origin", "main")
            shutil.rmtree(seed_ts)
            ts_hostless = trailing_bare.as_uri()
            ts_localhost = "file://localhost" + ts_hostless[len("file://"):]
            ts_clones = {}
            for tag, url in (("raw", str(trailing_bare)), ("hostless", ts_hostless), ("localhost", ts_localhost)):
                dest = root / f"ts-clone-{tag}"
                clone_cmd = ["git", "clone", "-q", "--filter=blob:none", "--depth=1"]
                if tag == "raw":
                    clone_cmd.append("--no-local")
                subprocess.run([*clone_cmd, url, str(dest)], check=True)
                rem = gc._git_remote_urls(dest)
                self.assertTrue(rem.complete, (tag, rem))
                ts_clones[tag] = rem.raw_urls
            self.assertEqual(ts_clones["raw"], ts_clones["hostless"], ts_clones)
            self.assertEqual(ts_clones["raw"], ts_clones["localhost"], ts_clones)

            # R4 P1a: Ordinary non-repo directory `alias` beside bare `alias.git` must resolve all
            # unsuffixed and suffixed forms to the exact same `alias.git` identity!
            alias_dir = spaced_dir / "alias"
            alias_dir.mkdir()
            (alias_dir / "note.txt").write_text("not a repo\n", encoding="utf-8")
            alias_bare, _, _ = _create_bare_two_commit_upstream(spaced_dir, "alias")
            alias_unsuffixed_uri = alias_dir.as_uri()
            alias_unsuffixed_lh = "file://localhost" + alias_unsuffixed_uri[len("file://"):]
            expected_alias_id = gc._normalize_raw_remote_identity(str(alias_bare))
            self.assertTrue(expected_alias_id.startswith("file:"))
            for variant in (str(alias_dir), alias_unsuffixed_uri, alias_unsuffixed_lh, alias_bare.as_uri()):
                self.assertEqual(gc._normalize_raw_remote_identity(variant), expected_alias_id, variant)

            # R4 P1b: Literal Unicode line separator U+2028 in repo name must NOT split git remote -v!
            u2028_bare = spaced_dir / "repo\u2028line"
            subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(u2028_bare)], check=True)
            _git(u2028_bare, "config", "uploadpack.allowFilter", "true")
            _git(u2028_bare, "config", "uploadpack.allowAnySHA1InWant", "true")
            seed_u = root / "seed-u2028"
            seed_u.mkdir()
            fixture_git(seed_u, "init", "-b", "main")
            (seed_u / "u.txt").write_text("u2028\n", encoding="utf-8")
            fixture_git(seed_u, "add", "u.txt")
            fixture_git(seed_u, "commit", "-m", "u2028")
            fixture_git(seed_u, "remote", "add", "origin", str(u2028_bare))
            fixture_git(seed_u, "push", "-q", "origin", "main")
            shutil.rmtree(seed_u)
            u_hostless = u2028_bare.as_uri()
            u_localhost = "file://localhost" + u_hostless[len("file://"):]
            u_clones = {}
            for tag, url in (("raw", str(u2028_bare)), ("hostless", u_hostless), ("localhost", u_localhost)):
                dest = root / f"u2028-clone-{tag}"
                clone_cmd = ["git", "clone", "-q", "--filter=blob:none", "--depth=1"]
                if tag == "raw":
                    clone_cmd.append("--no-local")
                subprocess.run([*clone_cmd, url, str(dest)], check=True)
                rem = gc._git_remote_urls(dest)
                self.assertTrue(rem.complete, (tag, rem))
                self.assertEqual(len(rem.raw_urls), 1, (tag, rem.raw_urls))
                u_clones[tag] = rem.raw_urls
            self.assertEqual(u_clones["raw"], u_clones["hostless"], u_clones)
            self.assertEqual(u_clones["raw"], u_clones["localhost"], u_clones)

            # R3/R4 P2: Valid compressed & expanded IPv6 remotes match; malformed SCP/IPv6/file-port
            # values never raise and always mark complete=False while retaining valid entries!
            ipv6_parsed = gc._parse_remote_v_output(
                full_a, 0,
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
                full_a, 0,
                b"good\thttps://github.com/example/valid.git (fetch)\n"
                b"bad1\thttps://[unclosed-ipv6/repo.git (fetch)\n"
                b"bad2\thttps://example.com:notaport/repo.git (fetch)\n"
                b"bad3\tgit@[not::valid::ipv6]:org/repo.git (fetch)\n"
                b"bad4\tgit@[2001:db8::1:org/repo.git (fetch)\n"
                b"bad5\tfile://localhost:8080/tmp/repo.git (fetch)\n"
                b"bad6\tfile://localhost:badport/tmp/repo.git (fetch)\n",
            )
            self.assertFalse(malformed.complete)
            self.assertEqual(malformed, frozenset({"github.com/example/valid"}))
            self.assertEqual(malformed.raw_urls, frozenset({"net:github.com/example/valid"}))

            # R3 bonus: Two distinct existing bare repos `dual` and `dual.git` stay distinct!
            dual_plain = spaced_dir / "dual"
            dual_dotgit = spaced_dir / "dual.git"
            subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(dual_plain)], check=True)
            subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(dual_dotgit)], check=True)
            self.assertNotEqual(
                gc._normalize_raw_remote_identity(str(dual_plain)),
                gc._normalize_raw_remote_identity(str(dual_dotgit)),
            )
            self.assertEqual(
                gc._normalize_raw_remote_identity(str(full_a)),
                gc._normalize_raw_remote_identity(str(full_a / ".git")),
            )
            self.assertFalse(marker_b.exists())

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
