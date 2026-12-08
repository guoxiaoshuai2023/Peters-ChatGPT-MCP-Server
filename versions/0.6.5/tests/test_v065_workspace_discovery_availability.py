"""v0.6.5 regression tests for Issue #33: continuous history availability under
directory-mode growth, worktree additions, hot v2 policy activations, and macOS
background QoS (`taskpolicy -b`).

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

from peters_mcp import workspaces
from peters_mcp.agent_history import AgentHistoryCore, build_core as _real_build_core
from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.agent_history_service import AgentHistoryService
from peters_mcp.catalog import AccessError, Catalog
from peters_mcp.fs_identity import persistent_identity
from peters_mcp.history import HistoryAccess
from peters_mcp.history_process import IsolatedHistory
from peters_mcp.project_guard import commit_project, local_tool_scope, project_token
from tests.test_history import encode as codex_encode, message as codex_message, record as codex_record
from tests.test_workspaces import fixture_git


def _init_repo(root: Path, filename: str = "README.md"):
    root.mkdir(parents=True, exist_ok=True)
    fixture_git(root, "init", "-b", "main")
    (root / filename).write_text("synthetic\n", encoding="utf-8")
    fixture_git(root, "add", filename)
    fixture_git(root, "commit", "-m", "init")
    return root


def _dir_project(pid: str, root: Path, *, exclude=None):
    row = {
        "id": pid,
        "name": pid,
        "root": str(root),
        "directory_identity": persistent_identity(root),
    }
    if exclude is not None:
        row["exclude"] = list(exclude)
    return row


def _write_codex_thread(codex_home: Path, tid: str, cwd: Path, title: str, turns: int = 3):
    now = int(time.time())
    iso = datetime.now(timezone.utc).isoformat()
    sdir = codex_home / "sessions" / "2026" / "12" / "08"
    sdir.mkdir(parents=True, exist_ok=True)
    rollout = sdir / f"rollout-2026-12-08T01-00-00-{tid}.jsonl"
    lines = [
        codex_record("session_meta", {"id": tid, "cwd": str(cwd), "timestamp": iso}),
    ]
    for idx in range(turns):
        turn_id = f"turn-{idx + 1}"
        lines.append(codex_record("event_msg", {"type": "task_started", "turn_id": turn_id}))
        lines.append(codex_record("turn_context", {"turn_id": turn_id, "cwd": str(cwd)}))
        lines.append(codex_message(f"Synthetic question {idx + 1} for {title} " + ("q" * 80),
                                   role="user", native_id=f"u-{idx + 1}"))
        lines.append(codex_message(f"Synthetic answer {idx + 1} for {title} " + ("a" * 120),
                                   role="assistant", phase="final_answer", native_id=f"a-{idx + 1}"))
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
            "INSERT OR REPLACE INTO threads VALUES (?, ?, ?, ?, ?, 0, ?, '', '', '')",
            (tid, str(rollout), str(cwd), title, now, now - 10),
        )
        db.commit()


def _write_antigravity_thread(ag_root: Path, cid: str, cwd: Path, title: str, turns: int = 4):
    iso = datetime.now(timezone.utc).isoformat()
    db_path = ag_root / "conversation_summaries.db"
    with sqlite3.connect(db_path) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS conversation_summaries ("
            "conversation_id TEXT PRIMARY KEY, title TEXT, updated_at TEXT, "
            "workspace_uris TEXT, summary TEXT, is_archived INTEGER, raw_json TEXT)"
        )
        db.execute(
            "INSERT OR REPLACE INTO conversation_summaries VALUES (?, ?, ?, ?, '', 0, '')",
            (cid, title, iso, json.dumps([cwd.as_uri()])),
        )
        db.commit()
    log_dir = ag_root / "brain" / cid / ".system_generated" / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    step = 0
    for idx in range(turns):
        rows.append(json.dumps({
            "step_index": step,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": iso,
            "content": f"Synthetic prompt {idx + 1} for {title} " + ("u" * 90),
        }))
        step += 1
        rows.append(json.dumps({
            "step_index": step,
            "source": "MODEL",
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "created_at": iso,
            "content": f"Synthetic reply {idx + 1} for {title} " + ("r" * 140),
        }))
        step += 1
    (log_dir / "transcript.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")


def _slow_probe_build_core(spec):
    delay = float(spec.get("probe_delay", 0.0))
    orig_probe = workspaces._probe

    def delayed_probe(root):
        if delay > 0:
            time.sleep(delay)
        return orig_probe(root)

    workspaces._probe = delayed_probe
    return _real_build_core(spec)


class V065WorkspaceDiscoveryAvailabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.control = self.base / "control"
        self.control.mkdir(mode=0o700)
        self.ag_root = self.base / "ag-source"
        self.ag_root.mkdir(mode=0o700)
        self.codex_home = self.base / "codex-source"
        self.codex_home.mkdir(mode=0o700)
        with sqlite3.connect(self.codex_home / "state_5.sqlite") as db:
            db.execute(
                "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, "
                "updated_at INTEGER, archived INTEGER, created_at INTEGER, git_sha TEXT, git_branch TEXT, git_origin_url TEXT)"
            )
            db.commit()

    def _base_doc(self, projects):
        return {
            "version": 2,
            "projects": projects,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity",
                    "root": str(self.ag_root),
                    "format": "2.33.0",
                    "enabled": True,
                    "instance_id": "antigravity",
                    "root_identity": persistent_identity(self.ag_root),
                    "denied_threads": [],
                    "exceptions": {},
                    "path_aliases": [],
                    "links": {},
                    "link_instances": {},
                },
                "codex": {
                    "adapter": "codex",
                    "root": str(self.codex_home),
                    "format": "local",
                    "enabled": True,
                    "instance_id": "codex",
                    "root_identity": persistent_identity(self.codex_home),
                    "denied_threads": [],
                },
            },
            "legacy_history": {
                "codex_home": str(self.codex_home),
                "state_db": "state_5.sqlite",
                "tool_evidence": [],
            },
        }

    def _activate(self, doc, *, store=None, previous=None):
        if store is None:
            store = initialize_store(self.control / "generations")
        pv, dg = preview_activation(doc, previous=previous)
        epoch = activate_preview(store, pv, dg, initial=previous is None)
        desc = self.control / "policy.json"
        if previous is None:
            write_descriptor(desc, store)
        return store, desc, (pv["document"], epoch)

    def test_hot_v2_activation_preserves_view_and_discovery_cache_and_bounds_rediscovery(self):
        proj_a = self.base / "proj-a"
        proj_a.mkdir()
        (proj_a / "note.md").write_text("alpha\n", encoding="utf-8")
        proj_b = _init_repo(self.base / "proj-b")

        store, desc, prev = self._activate(self._base_doc([
            _dir_project("proj-a", proj_a),
            _dir_project("proj-b", proj_b),
        ]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)

        # Warm startup generation inside an operation scope (simulating ProjectResponseGate).
        with local_tool_scope(catalog):
            self.assertEqual(catalog.read_file("proj-a", "note.md")["text"], "alpha\n")

        # Hot-activate a 3rd directory-mode project with hundreds of dirs and 3 contained repos (no restart).
        proj_c = self.base / "proj-c"
        for i in range(6):
            for j in range(25):
                (proj_c / "research" / f"bucket-{i}" / f"leaf-{j}").mkdir(parents=True, exist_ok=True)
        for r in range(3):
            _init_repo(proj_c / "repos" / f"repo-{r}")
        _, _, prev = self._activate(self._base_doc([
            _dir_project("proj-a", proj_a),
            _dir_project("proj-b", proj_b),
            _dir_project("proj-c", proj_c),
        ]), store=store, previous=prev)

        # First request on the new generation warms the cached view + discovery cache.
        with local_tool_scope(catalog):
            res1 = catalog.read_file("proj-a", "note.md")
            self.assertEqual(res1["text"], "alpha\n")
            view1 = catalog._current_view()

        # Subsequent requests MUST reuse both the new generation view and live-stamp discovery cache (0 git calls).
        real_git = workspaces._git
        git_calls = []

        def count_git(root, op):
            git_calls.append((Path(root), op))
            return real_git(root, op)

        # Patch _git BEFORE warming once under the patched function identity (cache keys on id(_git)),
        # then confirm warm requests invoke 0 git calls and reuse the exact same view.
        with patch.object(workspaces, "_git", count_git):
            with local_tool_scope(catalog):
                catalog.read_file("proj-a", "note.md")
            self.assertTrue(git_calls, "cold pass under patched _git should populate cache")
            git_calls.clear()

            with local_tool_scope(catalog):
                view2 = catalog._current_view()
                self.assertIs(view2, view1)
                self.assertEqual(catalog.read_file("proj-a", "note.md")["text"], "alpha\n")
            self.assertEqual(git_calls, [], "warm read after hot v2 activation must hit verified cache")

            # Now write an ordinary file inside proj-c/research/bucket-0/leaf-0 -> local witness refresh only!
            (proj_c / "research" / "bucket-0" / "leaf-0" / "output.txt").write_text("artifact\n", encoding="utf-8")
            with patch.object(workspaces.RepositoryRegistry, "_contained_primary_repos_iter",
                              side_effect=AssertionError("ordinary file write must not trigger full BFS rescan")):
                with local_tool_scope(catalog):
                    self.assertEqual(catalog.read_file("proj-a", "note.md")["text"], "alpha\n")
            self.assertEqual(git_calls, [])

            # Add a worktree to proj-b -> ONLY proj-b should run _git, NOT proj-c's 3 repos!
            wt_b = self.base / "proj-b-wt1"
            fixture_git(proj_b, "worktree", "add", "-b", "side", str(wt_b))
            with local_tool_scope(catalog):
                wts = catalog.list_worktrees("proj-b")["worktrees"]
                self.assertEqual(len(wts), 2)
            probed_roots = {r for r, _ in git_calls}
            self.assertTrue(any(r in {proj_b, wt_b} for r in probed_roots))
            self.assertFalse(any(r.is_relative_to(proj_c) for r in probed_roots),
                             f"Unchanged proj-c repos should not be re-probed: {probed_roots}")

            # Commit-guard rediscovery after another proj-b worktree move also reuses proj-c's cache!
            with local_tool_scope(catalog):
                proof = catalog.repositories.discover("proj-a").topology
                tok = project_token(catalog, "proj-a")
            git_calls.clear()
            wt_b2 = self.base / "proj-b-wt1-moved"
            fixture_git(proj_b, "worktree", "move", str(wt_b), str(wt_b2))
            with commit_project(catalog, "proj-a", tok, topology=proof):
                pass
            probed_roots = {r for r, _ in git_calls}
            self.assertTrue(probed_roots)
            self.assertFalse(any(r.is_relative_to(proj_c) for r in probed_roots))

    def test_new_contained_repo_symlink_swap_overlap_and_revocation_stay_fail_closed(self):
        proj_a = self.base / "proj-a"
        proj_a.mkdir()
        (proj_a / "visible.md").write_text("ok\n", encoding="utf-8")
        proj_c = self.base / "proj-c"
        (proj_c / "sub" / "nested").mkdir(parents=True)
        repo0 = _init_repo(proj_c / "repos" / "repo-0")
        repo1 = _init_repo(proj_c / "repos" / "repo-1")

        store, desc, prev = self._activate(self._base_doc([
            _dir_project("proj-a", proj_a),
            _dir_project("proj-c", proj_c),
        ]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)

        # Warm cache
        with local_tool_scope(catalog):
            self.assertEqual(len(catalog.list_worktrees("proj-c")["worktrees"]), 3)  # main + repo-0 + repo-1

        # 1. Add a brand-new contained repo inside proj-c -> immediately discovered, and repo-0/repo-1 reuse per-repo cache!
        real_git = workspaces._git
        git_calls = []

        def count_git(root, op):
            git_calls.append(Path(root))
            return real_git(root, op)

        with patch.object(workspaces, "_git", count_git):
            with local_tool_scope(catalog):
                catalog.repositories.discover_all()
            git_calls.clear()
            repo2 = _init_repo(proj_c / "sub" / "nested" / "repo-2")
            with local_tool_scope(catalog):
                wts = catalog.repositories.discover("proj-c")["worktrees"]
                self.assertEqual(len(wts), 4)
                self.assertIn(str(repo2), {w["root"] for w in wts})
            self.assertIn(repo2, git_calls)
            self.assertNotIn(repo0, git_calls, "Existing unchanged repo-0 should hit per-repo cache")
            self.assertNotIn(repo1, git_calls, "Existing unchanged repo-1 should hit per-repo cache")

        # 2. Create an external linked worktree from repo-2 INSIDE proj-a -> overlap MUST be rejected!
        overlap_wt = proj_a / "intruder-wt"
        fixture_git(repo2, "worktree", "add", "-b", "overlap-branch", str(overlap_wt))
        with local_tool_scope(catalog):
            snap_a = catalog.repositories.discover("proj-a")
            self.assertEqual(snap_a["worktrees"][0]["state"], "conflict")
            self.assertEqual(snap_a["worktrees"][0]["reason"], "overlapping_project_scope")
            with self.assertRaises(AccessError):
                catalog.read_file("proj-a", "visible.md")
        # Remove the overlapping worktree -> immediately recovers!
        fixture_git(repo2, "worktree", "remove", "--force", str(overlap_wt))
        with local_tool_scope(catalog):
            self.assertEqual(catalog.read_file("proj-a", "visible.md")["text"], "ok\n")

        # 3. Replace a witnessed dir with a symlink to an external repo -> never pulls external repo in!
        outside_repo = _init_repo(self.base / "outside-repo")
        target_dir = proj_c / "sub" / "nested" / "symlink-slot"
        target_dir.mkdir()
        with local_tool_scope(catalog):
            catalog.list_worktrees("proj-c")
        target_dir.rmdir()
        target_dir.symlink_to(outside_repo, target_is_directory=True)
        with local_tool_scope(catalog):
            roots = {w["root"] for w in catalog.list_worktrees("proj-c")["worktrees"]}
            self.assertNotIn(str(outside_repo), roots)
            self.assertNotIn(str(target_dir), roots)

        # 4. Revoke proj-c via hot v2 activation -> immediately denied while proj-a stays readable!
        _, _, prev = self._activate(self._base_doc([
            _dir_project("proj-a", proj_a),
        ]), store=store, previous=prev)
        with local_tool_scope(catalog):
            self.assertEqual(catalog.read_file("proj-a", "visible.md")["text"], "ok\n")
            with self.assertRaises(AccessError):
                catalog.list_worktrees("proj-c")

    def test_exclude_carveout_and_protected_source_root_respected_by_fast_scan(self):
        proj = self.base / "monorepo"
        _init_repo(proj / "private" / "repo-main")
        _init_repo(proj / "private" / "secret-repo")
        nested_other = _init_repo(self.base / "sibling-proj")
        # Also test a protected directory inside exclude (self-hosted pattern).
        store, desc, _ = self._activate(self._base_doc([
            _dir_project("monorepo", proj, exclude=["private", "!private/repo-main"]),
            _dir_project("sibling-proj", nested_other),
        ]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)
        with local_tool_scope(catalog):
            wts = catalog.list_worktrees("monorepo")["worktrees"]
            roots = {w["root"] for w in wts}
            self.assertIn(str(proj), roots)
            self.assertIn(str(proj / "private" / "repo-main"), roots)
            self.assertNotIn(str(proj / "private" / "secret-repo"), roots)

    def test_cooperative_slow_validation_and_unrelated_worktree_addition_no_restart_loop(self):
        proj_a = self.base / "proj-a"
        proj_a.mkdir()
        proj_b = _init_repo(self.base / "proj-b")
        proj_c = self.base / "proj-c"
        for i in range(4):
            _init_repo(proj_c / "repos" / f"r{i}")
        for j in range(160):
            (proj_c / "tree" / f"d{j:03d}").mkdir(parents=True, exist_ok=True)

        cid_a = str(uuid.uuid4())
        _write_antigravity_thread(self.ag_root, cid_a, proj_a, "Target Alpha Thread", turns=5)
        tid_a = str(uuid.uuid4())
        _write_codex_thread(self.codex_home, tid_a, proj_a, "Target Codex Alpha Thread", turns=4)

        store, desc, _ = self._activate(self._base_doc([
            _dir_project("proj-a", proj_a),
            _dir_project("proj-b", proj_b),
            _dir_project("proj-c", proj_c),
        ]))
        from peters_mcp.agent_history_source import SourceRoot
        policy = AgentPolicy(desc, mode="v2")
        policy.scratch = self.base / "worker-scratch"
        policy.scratch.mkdir(mode=0o700)
        policy.scratch_identity = SourceRoot(policy.scratch).identity
        catalog = Catalog.from_policy(policy)
        legacy = HistoryAccess(None, catalog=catalog, unified_policy=policy)
        self.addCleanup(legacy.close)

        # Inject 0.12s per _probe across 5 repos (~0.60s+ total > tight step_seconds=0.45s,
        # wait_seconds=0.35s) so non-yielding discovery WOULD hit step_timeout -> restart_required,
        # whereas cooperative yielding converges smoothly via processing -> ready!
        worker = IsolatedHistory(
            legacy,
            _factory=_slow_probe_build_core,
            wait_seconds=0.35,
            step_seconds=0.45,
            _spec_extra={"agent_policy": policy, "agent_key": b"k" * 32, "probe_delay": 0.12},
        )
        self.addCleanup(worker.close)
        actor = "a" * 64
        args = {
            "project_id": "proj-a", "query": "Target Alpha", "agent": "",
            "source_id": "antigravity", "limit": 10, "actor": actor, "policy_actor": "local",
        }
        cursor = ""
        statuses = []
        result = None
        for _ in range(25):
            with local_tool_scope(catalog):
                res = worker._call("find_agent_threads", {**args, "cursor": cursor})
            statuses.append(res["status"])
            if res["status"] == "ready":
                result = res
                break
            self.assertEqual(res["status"], "processing", f"Unexpected non-processing status: {statuses}")
            cursor = res["next_cursor"]
        self.assertIsNotNone(result, f"Did not converge to ready; statuses={statuses}")
        self.assertEqual([t["title"] for t in result["threads"]], ["Target Alpha Thread"])
        events = [e["event"] for e in worker.diagnostic_events()]
        self.assertNotIn("worker_stop", events, f"Worker should never stop on bounded slow validation: {worker.diagnostic_events()}")

        # Paginate full thread content to terminal page (has_more=False)
        thread_ref = result["threads"][0]["thread_ref"]
        read_cursor = ""
        collected = []
        for _ in range(20):
            with local_tool_scope(catalog):
                page = worker._call("read_agent_thread", {
                    "thread_ref": thread_ref, "view": "all", "turn_id": "",
                    "cursor": read_cursor, "limit": 3, "max_chars": 4000,
                    "actor": actor, "policy_actor": "local",
                })
            if page["status"] == "processing":
                read_cursor = page["next_cursor"]
                continue
            self.assertEqual(page["status"], "ready")
            collected.extend(page["entries"])
            if not page["has_more"]:
                break
            read_cursor = page["next_cursor"]
        self.assertEqual(len(collected), 10)  # 5 turns * 2 messages

        # Single-project v2 Codex pagination stays valid across an UNRELATED worktree addition in proj-b!
        codex_worker = IsolatedHistory(legacy, wait_seconds=4.0, step_seconds=3.0)
        self.addCleanup(codex_worker.close)
        with local_tool_scope(catalog):
            epoch = policy.snapshot()
            c_find = codex_worker._call("find_codex_threads", {
                "query": "Target Codex Alpha", "project_id": "proj-a", "cursor": "", "limit": 10,
                "actor": actor, "policy_actor": "local", "policy_digest": epoch[1],
            })
        self.assertEqual(c_find["status"], "ready")
        self.assertEqual(len(c_find["threads"]), 1)
        # Add an unrelated worktree to proj-b, then continue reading/finding proj-a Codex without breakage!
        fixture_git(proj_b, "worktree", "add", "-b", "unrelated-wt", str(self.base / "proj-b-wt-unrelated"))
        with local_tool_scope(catalog):
            c_read = codex_worker._call("read_codex_thread", {
                "thread_id": tid_a, "cursor": "", "limit": 2, "max_chars": 4000,
                "include_tool_refs": False, "view": "latest_turn", "turn_id": "",
                "actor": actor, "policy_actor": "local", "policy_digest": epoch[1],
            })
        self.assertEqual(c_read["status"], "ready")
        self.assertTrue(any("Synthetic answer 4" in e["text"] for e in c_read["entries"]))

    @unittest.skipUnless(sys.platform == "darwin" and Path("/usr/sbin/taskpolicy").exists(),
                         "macOS taskpolicy -b background QoS test")
    def test_background_qos_real_taskpolicy_directory_growth_and_worktrees(self):
        """Run real macOS `taskpolicy -b` subprocess with 5 directory projects (1,200+ dirs,
        6 contained repos, 3 linked worktrees) and verify both AntiGravity and Codex history
        discovery + full pagination succeed cleanly with zero worker stops or restart loops.
        """
        proj_alpha = _init_repo(self.base / "alpha-main")
        for idx in range(1, 4):
            fixture_git(proj_alpha, "worktree", "add", "-b", f"stream-m{idx}",
                        str(self.base / f"alpha-wt-m{idx}"))
        proj_beta = self.base / "beta-studio"
        for b in range(24):
            for leaf in range(50):
                (proj_beta / "research" / f"grp-{b:02d}" / f"item-{leaf:02d}").mkdir(parents=True, exist_ok=True)
        for r in range(6):
            _init_repo(proj_beta / "eval-repos" / f"repo-{r}")
        proj_gamma = self.base / "gamma-notes"
        proj_gamma.mkdir()
        proj_delta = _init_repo(self.base / "delta-mcp")
        proj_eps = self.base / "eps-plain"
        proj_eps.mkdir()

        cid_alpha = str(uuid.uuid4())
        cid_beta = str(uuid.uuid4())
        cid_gamma = str(uuid.uuid4())
        tid_delta = str(uuid.uuid4())
        _write_antigravity_thread(self.ag_root, cid_alpha, self.base / "alpha-wt-m2", "Alpha M2 Build", turns=4)
        _write_antigravity_thread(self.ag_root, cid_beta, proj_beta, "Beta Studio Research", turns=4)
        _write_antigravity_thread(self.ag_root, cid_gamma, proj_gamma, "Gamma Strategy Study", turns=4)
        _write_codex_thread(self.codex_home, tid_delta, proj_delta, "Delta Independent Audit", turns=4)

        _, desc, _ = self._activate(self._base_doc([
            _dir_project("alpha-main", proj_alpha),
            _dir_project("beta-studio", proj_beta),
            _dir_project("gamma-notes", proj_gamma),
            _dir_project("delta-mcp", proj_delta),
            _dir_project("eps-plain", proj_eps),
        ]))

        script = (
            "import json, sys, time\n"
            f"sys.path.insert(0, {str(Path(__file__).resolve().parent.parent)!r})\n"
            "from peters_mcp.agent_history_policy import AgentPolicy\n"
            "from peters_mcp.agent_history_service import AgentHistoryService\n"
            "from peters_mcp.catalog import Catalog\n"
            "from peters_mcp.history import HistoryAccess\n"
            "from peters_mcp.project_guard import local_tool_scope\n"
            f"policy = AgentPolicy({str(desc)!r}, mode='v2')\n"
            "catalog = Catalog.from_policy(policy)\n"
            "legacy = HistoryAccess(None, catalog=catalog, unified_policy=policy)\n"
            "svc = AgentHistoryService(policy, legacy, local=True)\n"
            "svc.start(monitor_locations=False)\n"
            "try:\n"
            "    out = {}\n"
            "    targets = [\n"
            "        ('alpha-main', 'antigravity', 'Alpha M2 Build'),\n"
            "        ('beta-studio', 'antigravity', 'Beta Studio Research'),\n"
            "        ('gamma-notes', 'antigravity', 'Gamma Strategy Study'),\n"
            "        ('delta-mcp', 'codex', 'Delta Independent Audit'),\n"
            "    ]\n"
            "    for pid, src, q in targets:\n"
            "        cursor = ''\n"
            "        polls = 0\n"
            "        found = None\n"
            "        for _ in range(15):\n"
            "            polls += 1\n"
            "            with local_tool_scope(catalog):\n"
            "                res = svc.find_agent_threads(pid, query=q, source_id=src, cursor=cursor, limit=10)\n"
            "            if res['status'] == 'ready':\n"
            "                found = res\n"
            "                break\n"
            "            assert res['status'] == 'processing', (pid, src, res)\n"
            "            cursor = res['next_cursor']\n"
            "        assert found and len(found['threads']) == 1, (pid, src, found)\n"
            "        ref = found['threads'][0]['thread_ref']\n"
            "        rcur = ''\n"
            "        entries = []\n"
            "        for _ in range(15):\n"
            "            with local_tool_scope(catalog):\n"
            "                rd = svc.read_agent_thread(ref, cursor=rcur, view='all', limit=3, max_chars=4000)\n"
            "            if rd['status'] == 'processing':\n"
            "                rcur = rd['next_cursor']\n"
            "                continue\n"
            "            assert rd['status'] == 'ready', (pid, src, rd)\n"
            "            entries.extend(rd['entries'])\n"
            "            if not rd['has_more']:\n"
            "                break\n"
            "            rcur = rd['next_cursor']\n"
            "        out[pid] = {'polls': polls, 'entries': len(entries)}\n"
            "    t0 = time.monotonic()\n"
            "    with local_tool_scope(catalog):\n"
            "        catalog.repositories.discover_all()\n"
            "    out['warm_discover_ms'] = round((time.monotonic() - t0) * 1000, 1)\n"
            "    stops = []\n"
            "    for route, slot in svc._workers.items():\n"
            "        for ev in slot.worker.diagnostic_events():\n"
            "            if ev.get('event') == 'worker_stop':\n"
            "                stops.append((route, ev))\n"
            "    out['worker_stops'] = stops\n"
            "    print(json.dumps(out))\n"
            "finally:\n"
            "    svc.close()\n"
            "    legacy.close()\n"
        )
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.run(
            ["/usr/sbin/taskpolicy", "-b", sys.executable, "-B", "-c", script],
            capture_output=True, text=True, env=env, timeout=90, check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        summary = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(summary["worker_stops"], [], f"Unexpected worker stops under taskpolicy -b: {summary}")
        for pid in ("alpha-main", "beta-studio", "gamma-notes", "delta-mcp"):
            self.assertEqual(summary[pid]["entries"], 8, summary)
        self.assertLess(summary["warm_discover_ms"], 500.0, summary)


if __name__ == "__main__":
    unittest.main()
