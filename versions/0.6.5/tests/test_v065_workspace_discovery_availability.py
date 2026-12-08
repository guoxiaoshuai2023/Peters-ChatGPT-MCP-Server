"""v0.6.5 regression tests for Issue #33: continuous history availability under
directory-mode growth, worktree additions, hot v2 policy activations, and macOS
background QoS (`taskpolicy -b`).

Synthetic fixtures only — zero real user paths, host configs, or business data.
"""

from datetime import datetime, timezone
import errno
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
from peters_mcp.agent_history_source import SourceRoot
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


def _write_codex_thread(codex_home: Path, tid: str, cwd: Path, title: str, turns: int = 3, *,
                        include_tool_item: bool = False):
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
        if include_tool_item and idx == 0:
            lines.append(codex_record("event_msg", {
                "type": "item_completed",
                "turn_id": turn_id,
                "item": {
                    "type": "CommandExecution",
                    "id": "cmd-1",
                    "command": "run-synthetic-check",
                    "stdout": "SYNTHETIC_OUTPUT_" + ("Z" * 360),
                },
            }))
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

    def _base_doc(self, projects, *, tool_evidence=None):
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
                "tool_evidence": list(tool_evidence or []),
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

        # Inject 0.25s per _probe across 5 repos (~1.25s+ total > step_seconds=0.90s,
        # wait_seconds=0.50s) so non-yielding discovery WOULD hit step_timeout -> restart_required,
        # whereas cooperative yielding converges smoothly via processing -> ready even under taskpolicy -b!
        worker = IsolatedHistory(
            legacy,
            _factory=_slow_probe_build_core,
            wait_seconds=0.50,
            step_seconds=0.90,
            topology_seconds=12.0,
            _spec_extra={"agent_policy": policy, "agent_key": b"k" * 32, "probe_delay": 0.25},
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

    def test_delivery_topology_receipt_verifies_directory_members_and_fails_closed_on_overlap(self):
        """P1 regression: TopologyReceipt.current() validates directory-member witnesses at commit time.

        - Ordinary file write in another directory project passes local recheck with 0 rediscovery.
        - New non-overlapping contained repo invalidates receipt, triggers out-of-lock rediscovery,
          and still allows delivery when the selected project's effective members did not change.
        - New contained repo creating an overlap into the selected project between discovery and
          commit_project invalidates receipt, rediscovers out of lock, and fails closed (`scope_revoked`).
        - Nested protected source root inside a directory project does not stall commit_project.
        """
        proj_a = self.base / "proj-a"
        proj_a.mkdir()
        (proj_a / "note.md").write_text("alpha\n", encoding="utf-8")
        proj_c = self.base / "proj-c"
        (proj_c / "sub" / "nested").mkdir(parents=True)
        nested_scratch = proj_c / "sub" / "protected-scratch"
        nested_scratch.mkdir(mode=0o700)

        _, desc, _ = self._activate(self._base_doc([
            _dir_project("proj-a", proj_a),
            _dir_project("proj-c", proj_c),
        ]))
        policy = AgentPolicy(desc, mode="v2")
        policy.scratch = nested_scratch
        policy.scratch_identity = SourceRoot(nested_scratch).identity
        catalog = Catalog.from_policy(policy)

        # (a) Ordinary file write and benign nested empty mkdir in proj-c: proof.current() stays True,
        # 0 out-of-lock rediscovery; adding `.git` inside that new subdir immediately invalidates proof!
        with local_tool_scope(catalog):
            all_snaps = catalog.repositories.discover_all()
            proof = all_snaps.topology
            tok = project_token(catalog, "proj-a")
        self.assertTrue(proof.directories)
        (proj_c / "sub" / "nested" / "ordinary.txt").write_text("harmless\n", encoding="utf-8")
        benign_dir = proj_c / "sub" / "nested" / "empty-dir" / "leaf"
        benign_dir.mkdir(parents=True)
        self.assertTrue(proof.current(policy.snapshot(), time.monotonic() + 5.0))
        with patch.object(Catalog, "from_policy",
                          side_effect=AssertionError("ordinary file/empty-dir write must not trigger rediscovery")):
            with commit_project(catalog, "proj-a", tok, topology=proof):
                pass
        (benign_dir / ".git").mkdir()
        self.assertFalse(proof.current(policy.snapshot(), time.monotonic() + 5.0))
        (benign_dir / ".git").rmdir()
        shutil.rmtree(proj_c / "sub" / "nested" / "empty-dir")

        # (b) Brand-new non-overlapping contained repo in proj-c: proof.current() returns False,
        # triggers out-of-lock rediscovery, and commit_project for proj-a still succeeds.
        with local_tool_scope(catalog):
            proof2 = catalog.repositories.discover_all().topology
            tok2 = project_token(catalog, "proj-a")
        _init_repo(proj_c / "sub" / "nested" / "harmless-repo")
        self.assertFalse(proof2.current(policy.snapshot(), time.monotonic() + 5.0))
        rediscover_calls = []
        orig_from_policy = Catalog.from_policy

        def track_from_policy(*args, **kwargs):
            rediscover_calls.append(True)
            return orig_from_policy(*args, **kwargs)

        with patch.object(Catalog, "from_policy", side_effect=track_from_policy):
            with commit_project(catalog, "proj-a", tok2, topology=proof2):
                pass
        self.assertEqual(len(rediscover_calls), 1)

        # (c) Brand-new contained repo in proj-c adding an external linked worktree inside proj-a
        # BETWEEN discovery and commit_project -> MUST fail closed with `scope_revoked`!
        with local_tool_scope(catalog):
            proof3 = catalog.repositories.discover_all().topology
            tok3 = project_token(catalog, "proj-a")
        conflict_repo = _init_repo(proj_c / "sub" / "nested" / "conflict-repo")
        intruder_wt = proj_a / "intruder-wt"
        fixture_git(conflict_repo, "worktree", "add", "-b", "intruder", str(intruder_wt))
        self.assertFalse(proof3.current(policy.snapshot(), time.monotonic() + 5.0))
        with self.assertRaises(AccessError) as ctx:
            with commit_project(catalog, "proj-a", tok3, topology=proof3):
                pass
        self.assertEqual(ctx.exception.code, "scope_revoked")

        # Clean up overlap -> recovers cleanly on fresh discovery + commit.
        fixture_git(conflict_repo, "worktree", "remove", "--force", str(intruder_wt))
        with local_tool_scope(catalog):
            proof4 = catalog.repositories.discover_all().topology
            tok4 = project_token(catalog, "proj-a")
        with commit_project(catalog, "proj-a", tok4, topology=proof4):
            pass

    def test_legacy_codex_read_and_item_cursors_survive_unrelated_worktree_and_fail_on_overlap_or_revoke(self):
        """P2 regression: pre-change non-empty cursors and item_ids for legacy read_codex_thread
        and read_codex_thread_item survive unrelated project worktree additions, while failing
        closed on target-project overlap or policy revocation.
        """
        proj_a = self.base / "proj-a"
        proj_a.mkdir()
        proj_b = _init_repo(self.base / "proj-b")
        tid_a = str(uuid.uuid4())
        _write_codex_thread(self.codex_home, tid_a, proj_a, "Legacy Cursor Continuity",
                            turns=4, include_tool_item=True)

        store, desc, prev = self._activate(self._base_doc(
            [_dir_project("proj-a", proj_a), _dir_project("proj-b", proj_b)],
            tool_evidence=[{"id": tid_a, "allow_tool_results": True}],
        ))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)
        legacy = HistoryAccess(None, catalog=catalog, unified_policy=policy)
        self.addCleanup(legacy.close)
        worker = IsolatedHistory(legacy, wait_seconds=4.0, step_seconds=3.0)
        self.addCleanup(worker.close)
        actor = "a" * 64

        with local_tool_scope(catalog):
            epoch = policy.snapshot()
            page1 = worker._call("read_codex_thread", {
                "thread_id": tid_a, "cursor": "", "limit": 2, "max_chars": 800,
                "include_tool_refs": True, "view": "all", "turn_id": "",
                "actor": actor, "policy_actor": "local", "policy_digest": epoch[1],
            })
        self.assertEqual(page1["status"], "ready")
        self.assertTrue(page1["has_more"])
        pre_change_cursor = page1["next_cursor"]
        self.assertTrue(pre_change_cursor)
        tool_ref = next(e for e in page1["entries"] if e["kind"] == "tool_reference")
        pre_change_item_id = tool_ref["item_id"]

        # Issue page 1 of read_codex_thread_item BEFORE unrelated worktree change.
        with local_tool_scope(catalog):
            item_p1 = worker._call("read_codex_thread_item", {
                "thread_id": tid_a, "item_id": pre_change_item_id, "cursor": "", "max_chars": 120,
                "actor": actor, "policy_actor": "local", "policy_digest": epoch[1],
            })
        self.assertEqual(item_p1["status"], "ready")
        self.assertTrue(item_p1["has_more"])
        pre_change_item_cursor = item_p1["next_cursor"]
        self.assertTrue(pre_change_item_cursor)

        # Add an UNRELATED non-overlapping worktree to proj-b.
        fixture_git(proj_b, "worktree", "add", "-b", "side-wt", str(self.base / "proj-b-side-wt"))

        # Consume the PRE-CHANGE non-empty next_cursor all the way to terminal page!
        entries = list(page1["entries"])
        cursor = pre_change_cursor
        for _ in range(20):
            with local_tool_scope(catalog):
                nxt = worker._call("read_codex_thread", {
                    "thread_id": tid_a, "cursor": cursor, "limit": 2, "max_chars": 800,
                    "include_tool_refs": True, "view": "all", "turn_id": "",
                    "actor": actor, "policy_actor": "local", "policy_digest": epoch[1],
                })
            self.assertEqual(nxt["status"], "ready")
            entries.extend(nxt["entries"])
            if not nxt["has_more"]:
                break
            cursor = nxt["next_cursor"]
        self.assertEqual(len(entries), 9)  # 4 turns * 2 messages + 1 tool_reference

        # Consume BOTH the PRE-CHANGE item_id AND PRE-CHANGE item_page cursor to terminal page!
        item_text = item_p1["text"]
        icursor = pre_change_item_cursor
        for _ in range(20):
            with local_tool_scope(catalog):
                inxt = worker._call("read_codex_thread_item", {
                    "thread_id": tid_a, "item_id": pre_change_item_id, "cursor": icursor, "max_chars": 120,
                    "actor": actor, "policy_actor": "local", "policy_digest": epoch[1],
                })
            self.assertEqual(inxt["status"], "ready")
            item_text += inxt["text"]
            if not inxt["has_more"]:
                break
            icursor = inxt["next_cursor"]
        self.assertIn("SYNTHETIC_OUTPUT_", item_text)
        self.assertIn("run-synthetic-check", item_text)

        # Fail-closed check 1: an OVERLAPPING worktree into proj-a MUST invalidate pre-change cursors!
        overlap_wt = proj_a / "overlap-wt"
        fixture_git(proj_b, "worktree", "add", "-b", "overlap-wt", str(overlap_wt))
        with self.assertRaises(AccessError):
            with local_tool_scope(catalog):
                worker._call("read_codex_thread", {
                    "thread_id": tid_a, "cursor": pre_change_cursor, "limit": 2, "max_chars": 800,
                    "include_tool_refs": True, "view": "all", "turn_id": "",
                    "actor": actor, "policy_actor": "local", "policy_digest": epoch[1],
                })
        with self.assertRaises(AccessError):
            with local_tool_scope(catalog):
                worker._call("read_codex_thread_item", {
                    "thread_id": tid_a, "item_id": pre_change_item_id, "cursor": pre_change_item_cursor,
                    "max_chars": 120, "actor": actor, "policy_actor": "local", "policy_digest": epoch[1],
                })
        fixture_git(proj_b, "worktree", "remove", "--force", str(overlap_wt))

        # Fail-closed check 2: hot-revoking proj-a MUST invalidate pre-change cursors immediately!
        _, _, prev = self._activate(self._base_doc([_dir_project("proj-b", proj_b)]),
                                    store=store, previous=prev)
        with local_tool_scope(catalog):
            epoch2 = policy.snapshot()
        with self.assertRaises(AccessError):
            with local_tool_scope(catalog):
                worker._call("read_codex_thread", {
                    "thread_id": tid_a, "cursor": pre_change_cursor, "limit": 2, "max_chars": 800,
                    "include_tool_refs": True, "view": "all", "turn_id": "",
                    "actor": actor, "policy_actor": "local", "policy_digest": epoch2[1],
                })

    def test_transient_scandir_entry_oserror_marks_incomplete_and_recovers_without_parent_write(self):
        """P2 regression: a transient per-entry OSError during scandir keeps enumerated siblings,
        marks scan_witnesses_complete=False, and recovers automatically on the very next call
        without service restart or any parent directory write.
        """
        proj_c = self.base / "proj-c"
        repo_keep = _init_repo(proj_c / "repos" / "repo-keep")
        repo_transient = _init_repo(proj_c / "repos" / "repo-transient")

        _, desc, _ = self._activate(self._base_doc([_dir_project("proj-c", proj_c)]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)

        real_scandir = os.scandir
        injected = {"done": False}

        class _FlakyEntry:
            def __init__(self, inner):
                self._inner = inner
                self.name = inner.name

            def is_symlink(self):
                return self._inner.is_symlink()

            def is_dir(self, *, follow_symlinks=True):
                if self.name == "repo-transient" and not injected["done"]:
                    injected["done"] = True
                    raise OSError(errno.EIO, "transient metadata fault")
                return self._inner.is_dir(follow_symlinks=follow_symlinks)

        class _FlakyScan:
            def __init__(self, inner):
                self._inner = inner

            def __enter__(self):
                self._ctx = self._inner.__enter__()
                return self

            def __exit__(self, *exc):
                return self._inner.__exit__(*exc)

            def __iter__(self):
                for entry in self._ctx:
                    yield _FlakyEntry(entry)

        parent_before = os.lstat(proj_c / "repos")
        with patch.object(workspaces.os, "scandir", side_effect=lambda fd: _FlakyScan(real_scandir(fd))):
            snap1 = catalog.repositories.discover("proj-c")
        self.assertTrue(injected["done"])
        roots1 = {w["root"] for w in snap1["worktrees"]}
        self.assertIn(str(repo_keep), roots1, "Successfully enumerated siblings must be retained")
        self.assertNotIn(str(repo_transient), roots1)
        # Confirm cache recorded scan_witnesses_complete=False so it will not serve stale witnesses.
        key = catalog.repositories._project_cache_key("proj-c")
        cached1 = catalog.repositories._project_discovery_cache[key]
        self.assertFalse(cached1["scan_witnesses_complete"])

        # Without modifying proj-c/repos mtime/ctime and without restart, the very next call recovers!
        parent_after = os.lstat(proj_c / "repos")
        self.assertEqual((parent_before.st_mtime_ns, parent_before.st_ctime_ns),
                         (parent_after.st_mtime_ns, parent_after.st_ctime_ns))
        with local_tool_scope(catalog):
            snap2 = catalog.repositories.discover("proj-c")
        roots2 = {w["root"] for w in snap2["worktrees"]}
        self.assertIn(str(repo_keep), roots2)
        self.assertIn(str(repo_transient), roots2)
        self.assertTrue(catalog.repositories._project_discovery_cache[key]["scan_witnesses_complete"])

        # Also verify that if a transient OSError hits inside local_tool_scope and clears before
        # commit, TopologyReceipt.current() rejects the incomplete directory witness and fails closed.
        catalog.repositories._project_discovery_cache.clear()
        injected["done"] = False
        with self.assertRaises(AccessError) as ctx:
            with patch.object(workspaces.os, "scandir", side_effect=lambda fd: _FlakyScan(real_scandir(fd))):
                with local_tool_scope(catalog):
                    catalog.repositories.discover("proj-c")
        self.assertEqual(ctx.exception.code, "scope_revoked")

    def test_open_relative_dir_fd_ownership_and_identity_cleanup_translation(self):
        """P2 regression: _open_relative_dir closes `following` if closing `previous` fails,
        and _contained_primary_repos_iter translates `identity_cleanup_pending` to
        `source_cleanup_pending` without leaking any file descriptors.
        """
        def _open_fds():
            for fd_dir in ("/dev/fd", "/proc/self/fd"):
                if os.path.isdir(fd_dir):
                    return {int(x) for x in os.listdir(fd_dir) if x.isdigit()}
            return set()

        nested = self.base / "fd-test" / "a" / "b" / "c"
        nested.mkdir(parents=True)
        root_fd, _ = workspaces._open_path(self.base / "fd-test", directory=True)
        try:
            fds_before = _open_fds()
            real_close = workspaces._close_source_fd
            close_calls = {"count": 0}

            def fail_first_close(fd):
                close_calls["count"] += 1
                real_close(fd)
                if close_calls["count"] == 1:
                    raise AccessError("Simulated unconfirmed close", code="source_cleanup_pending")

            with patch.object(workspaces, "_close_source_fd", side_effect=fail_first_close):
                with self.assertRaises(AccessError) as ctx:
                    workspaces._open_relative_dir(root_fd, ("a", "b", "c"))
            self.assertEqual(ctx.exception.code, "source_cleanup_pending")
            self.assertGreaterEqual(close_calls["count"], 2, "Must close newly opened `following` FD in finally")
            self.assertEqual(_open_fds() - fds_before, set(), "No FD may leak on close failure")
        finally:
            workspaces._close_source_fd(root_fd)

        # Test identity_cleanup_pending translation inside _contained_primary_repos_iter.
        proj_c = self.base / "proj-ident"
        sub = proj_c / "sub"
        sub.mkdir(parents=True)
        _, desc, _ = self._activate(self._base_doc([_dir_project("proj-ident", proj_c)]))
        policy = AgentPolicy(desc, mode="v2")
        sub_ident = persistent_identity(sub)
        sub_ino = os.stat(sub).st_ino
        policy.persistent_roots = (*policy.persistent_roots, sub_ident)
        policy.protected_paths = (*policy.protected_paths, self.base / "unrelated-protected")
        catalog = Catalog.from_policy(policy)
        real_pid_fd = workspaces.persistent_identity_fd

        def fail_on_sub(fd):
            if os.fstat(fd).st_ino == sub_ino:
                raise AccessError("Unconfirmed identity close", code="identity_cleanup_pending")
            return real_pid_fd(fd)

        fds_before = _open_fds()
        with patch.object(workspaces, "persistent_identity_fd", side_effect=fail_on_sub):
            with self.assertRaises(AccessError) as ctx:
                with local_tool_scope(catalog):
                    catalog.repositories.discover("proj-ident")
        self.assertEqual(ctx.exception.code, "source_cleanup_pending")
        self.assertEqual(_open_fds() - fds_before, set(), "No FD may leak on identity_cleanup_pending")

    def test_git_commit_updates_head_preserving_fingerprint_and_blocks_stale_race_cache(self):
        """P2 regression: normal Git commits update displayed HEAD while preserving the scope
        fingerprint, and a commit racing between `git worktree list` and ref-stamp sampling
        never caches stale HEAD alongside the newer ref stamp.
        """
        proj_dir = self.base / "dir-proj"
        repo_a = _init_repo(proj_dir / "repo-a")
        repo_b = _init_repo(self.base / "repo-proj")
        repo_b_pin = workspaces.repository_pin_v2(repo_b)

        _, desc, _ = self._activate(self._base_doc([
            _dir_project("dir-proj", proj_dir),
            {
                "id": "repo-proj",
                "name": "repo-proj",
                "root": str(repo_b),
                "repository_id": repo_b_pin,
            },
        ]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)

        def _rev_head(repo):
            return fixture_git(repo, "rev-parse", "HEAD").strip()

        def _wt_head(snap, root):
            return next(w["head"] for w in snap["worktrees"] if w["root"] == str(root))

        # 1. Normal Git commit updates displayed HEAD while keeping fingerprint stable.
        with local_tool_scope(catalog):
            d1 = catalog.repositories.discover("dir-proj")
            r1 = catalog.repositories.discover("repo-proj")
        h_a1, h_b1 = _rev_head(repo_a), _rev_head(repo_b)
        self.assertEqual(_wt_head(d1, repo_a), h_a1)
        self.assertEqual(_wt_head(r1, repo_b), h_b1)

        for repo in (repo_a, repo_b):
            (repo / "README.md").write_text("commit-2\n", encoding="utf-8")
            fixture_git(repo, "add", "README.md")
            fixture_git(repo, "commit", "-m", "commit-2")
        h_a2, h_b2 = _rev_head(repo_a), _rev_head(repo_b)
        self.assertNotEqual(h_a2, h_a1)
        self.assertNotEqual(h_b2, h_b1)

        with local_tool_scope(catalog):
            d2 = catalog.repositories.discover("dir-proj")
            r2 = catalog.repositories.discover("repo-proj")
        self.assertEqual(_wt_head(d2, repo_a), h_a2)
        self.assertEqual(_wt_head(r2, repo_b), h_b2)
        self.assertEqual(d2["fingerprint"], d1["fingerprint"])
        self.assertEqual(r2["fingerprint"], r1["fingerprint"])

        # 2. Simulate a commit landing RIGHT AFTER `git worktree list` returns h_a2 / h_b2
        # and BEFORE ref-stamp sampling -> MUST NOT cache stale HEAD with the newer ref stamp!
        real_git = workspaces._git
        raced = set()

        def racing_git(root, op):
            out = real_git(root, op)
            p = Path(root)
            if op == "worktrees" and p in (repo_a, repo_b) and p not in raced:
                raced.add(p)
                (p / "README.md").write_text("commit-3-race\n", encoding="utf-8")
                fixture_git(p, "add", "README.md")
                fixture_git(p, "commit", "-m", "commit-3-race")
            return out

        with patch.object(workspaces, "_git", racing_git):
            with local_tool_scope(catalog):
                catalog.repositories.discover_all()
            h_a3, h_b3 = _rev_head(repo_a), _rev_head(repo_b)
            self.assertNotEqual(h_a3, h_a2)
            self.assertNotEqual(h_b3, h_b2)
            # The very next call (still under the same _git identity!) MUST NOT hit a stale cache!
            with local_tool_scope(catalog):
                d3 = catalog.repositories.discover("dir-proj")
                r3 = catalog.repositories.discover("repo-proj")
        self.assertEqual(_wt_head(d3, repo_a), h_a3, "Stale HEAD from raced discovery must not be cached")
        self.assertEqual(_wt_head(r3, repo_b), h_b3, "Stale HEAD from raced discovery must not be cached")
        self.assertEqual(d3["fingerprint"], d1["fingerprint"])
        self.assertEqual(r3["fingerprint"], r1["fingerprint"])

    def test_missing_or_regular_file_exclude_carveout_never_stalls_unrelated_reads_and_detects_transitions(self):
        """P1 R2 regression: absent or regular-file allowlisted child under an excluded parent in
        proj-b must witness cleanly (zero rediscovery loop) while transitions to/from a directory
        with a repo or overlap remain detected and fail-closed.
        """
        proj_a = self.base / "proj-a"
        proj_a.mkdir()
        (proj_a / "note.md").write_text("alpha-ok\n", encoding="utf-8")
        proj_b = self.base / "proj-b"
        (proj_b / "private").mkdir(parents=True)

        _, desc, _ = self._activate(self._base_doc([
            _dir_project("proj-a", proj_a),
            _dir_project("proj-b", proj_b, exclude=["private", "!private/allowed"]),
        ]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)

        # (a) Allowlisted child `private/allowed` is ABSENT -> unrelated read in proj-a completes fast, 0 rediscovery!
        t0 = time.monotonic()
        with patch.object(Catalog, "from_policy",
                          side_effect=AssertionError("absent carveout child must not trigger rediscovery loop")):
            with local_tool_scope(catalog):
                self.assertEqual(catalog.read_file("proj-a", "note.md")["text"], "alpha-ok\n")
        self.assertLess(time.monotonic() - t0, 2.0)

        # (b) Allowlisted child `private/allowed` is a REGULAR FILE -> still commits cleanly without looping!
        allowed_path = proj_b / "private" / "allowed"
        allowed_path.write_text("just a file\n", encoding="utf-8")
        with local_tool_scope(catalog):
            proof = catalog.repositories.discover_all().topology
            tok = project_token(catalog, "proj-a")
        self.assertTrue(proof.current(policy.snapshot(), time.monotonic() + 5.0))
        with patch.object(Catalog, "from_policy",
                          side_effect=AssertionError("regular-file carveout child must not trigger rediscovery loop")):
            with commit_project(catalog, "proj-a", tok, topology=proof):
                pass
            with local_tool_scope(catalog):
                self.assertEqual(catalog.read_file("proj-a", "note.md")["text"], "alpha-ok\n")

        # (c) Transition regular file -> directory containing a primary Git repo -> immediately discovered!
        allowed_path.unlink()
        carved_repo = _init_repo(allowed_path / "carved-repo")
        with local_tool_scope(catalog):
            roots = {w["root"] for w in catalog.list_worktrees("proj-b")["worktrees"]}
            self.assertIn(str(carved_repo), roots)
            self.assertEqual(catalog.read_file("proj-a", "note.md")["text"], "alpha-ok\n")

        # If carved-repo adds an overlapping worktree in proj-a, proj-a fails closed!
        intruder = proj_a / "carved-overlap"
        fixture_git(carved_repo, "worktree", "add", "-b", "carved-ov", str(intruder))
        with local_tool_scope(catalog):
            with self.assertRaises(AccessError):
                catalog.read_file("proj-a", "note.md")
        fixture_git(carved_repo, "worktree", "remove", "--force", str(intruder))

        # (d) Transition back to ABSENT -> proj-b drops carved-repo and proj-a stays fast and readable!
        shutil.rmtree(allowed_path)
        with local_tool_scope(catalog):
            roots_after = {w["root"] for w in catalog.list_worktrees("proj-b")["worktrees"]}
            self.assertNotIn(str(carved_repo), roots_after)
            self.assertEqual(catalog.read_file("proj-a", "note.md")["text"], "alpha-ok\n")

    def test_linked_worktree_detached_commit_and_same_oid_branch_switch_never_cache_stale_head(self):
        """P2 R2 regression: in both directory and repository modes, a linked-worktree detached
        commit or same-OID branch switch racing during discovery must never be cached with stale
        HEAD/branch across subsequent warm calls, while preserving authorization fingerprints.
        """
        proj_dir = self.base / "dir-linked"
        repo_d = _init_repo(proj_dir / "repo-d")
        wt_d = self.base / "wt-d-linked"
        fixture_git(repo_d, "worktree", "add", "-b", "branch-one", str(wt_d))

        repo_r = _init_repo(self.base / "repo-linked")
        wt_r = self.base / "wt-r-linked"
        fixture_git(repo_r, "worktree", "add", "-b", "branch-one", str(wt_r))
        pin_r = workspaces.repository_pin_v2(repo_r)

        _, desc, _ = self._activate(self._base_doc([
            _dir_project("dir-linked", proj_dir),
            {"id": "repo-linked", "name": "repo-linked", "root": str(repo_r), "repository_id": pin_r},
        ]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)

        def _wt_entry(snap, wt_path):
            return next(w for w in snap["worktrees"] if w["root"] == str(wt_path))

        def _rev_head(wt_path):
            return fixture_git(wt_path, "rev-parse", "HEAD").strip()

        with local_tool_scope(catalog):
            fp_d0 = catalog.repositories.discover("dir-linked")["fingerprint"]
            fp_r0 = catalog.repositories.discover("repo-linked")["fingerprint"]

        # 1. Same-OID branch switch racing right after `git worktree list` in BOTH modes.
        real_git = workspaces._git
        switched = set()

        def switch_after_list(root, op):
            out = real_git(root, op)
            p = Path(root)
            if op == "worktrees" and p in (repo_d, repo_r) and p not in switched:
                switched.add(p)
                wt = wt_d if p == repo_d else wt_r
                fixture_git(wt, "checkout", "-b", "branch-two")
            return out

        with patch.object(workspaces, "_git", switch_after_list):
            with local_tool_scope(catalog):
                catalog.repositories.discover_all()
            # Next 3 warm calls MUST all show `branch-two`, never stale `branch-one`!
            for _ in range(3):
                with local_tool_scope(catalog):
                    sd = catalog.repositories.discover("dir-linked")
                    sr = catalog.repositories.discover("repo-linked")
                self.assertEqual(_wt_entry(sd, wt_d)["branch"], "branch-two")
                self.assertEqual(_wt_entry(sr, wt_r)["branch"], "branch-two")
                self.assertEqual(sd["fingerprint"], fp_d0)
                self.assertEqual(sr["fingerprint"], fp_r0)

        # 2. Linked-worktree detached HEAD commit racing right after `git worktree list` in BOTH modes.
        fixture_git(wt_d, "checkout", "--detach")
        fixture_git(wt_r, "checkout", "--detach")
        detached_raced = set()

        def detach_commit_after_list(root, op):
            out = real_git(root, op)
            p = Path(root)
            if op == "worktrees" and p in (repo_d, repo_r) and p not in detached_raced:
                detached_raced.add(p)
                wt = wt_d if p == repo_d else wt_r
                (wt / "detached.txt").write_text("detached-commit\n", encoding="utf-8")
                fixture_git(wt, "add", "detached.txt")
                fixture_git(wt, "commit", "-m", "detached-commit")
            return out

        with patch.object(workspaces, "_git", detach_commit_after_list):
            with local_tool_scope(catalog):
                catalog.repositories.discover_all()
            new_d, new_r = _rev_head(wt_d), _rev_head(wt_r)
            for _ in range(3):
                with local_tool_scope(catalog):
                    sd = catalog.repositories.discover("dir-linked")
                    sr = catalog.repositories.discover("repo-linked")
                ed = _wt_entry(sd, wt_d)
                er = _wt_entry(sr, wt_r)
                self.assertIsNone(ed["branch"])
                self.assertIsNone(er["branch"])
                self.assertEqual(ed["head"], new_d)
                self.assertEqual(er["head"], new_r)
                self.assertEqual(sd["fingerprint"], fp_d0)
                self.assertEqual(sr["fingerprint"], fp_r0)

    def test_legacy_git_continuity_index_sees_new_other_project_repo_while_preserving_cursor(self):
        """P2 R2 regression: ProjectGitIndex cache must refresh when another project gains a new
        repository so final revalidation observes full cross-project membership, while keeping
        single-project read_codex_thread cursors valid.
        """
        proj_a = self.base / "proj-a"
        proj_a.mkdir()
        proj_b = self.base / "proj-b"
        proj_b.mkdir()
        tid_a = str(uuid.uuid4())
        _write_codex_thread(self.codex_home, tid_a, proj_a, "Continuity Cache Key Check", turns=3)

        _, desc, _ = self._activate(self._base_doc([
            _dir_project("proj-a", proj_a),
            _dir_project("proj-b", proj_b),
        ]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)
        legacy = HistoryAccess(None, catalog=catalog, unified_policy=policy)
        self.addCleanup(legacy.close)

        caller = {"actor": "a" * 64, "policy_actor": "local", "policy_digest": policy.snapshot()[1]}
        with local_tool_scope(catalog):
            prepared = legacy._drain(legacy._read_codex_thread_iter(
                tid_a, limit=2, max_chars=800, caller=caller,
            ))
        self.assertTrue(prepared["has_more"])
        cursor1 = prepared["next_cursor"]
        # Warm _git_index with proj-a's bound config before proj-b changes.
        cfg_before = prepared._validation_recipe[0]
        idx_before = legacy._git_index(cfg_before)
        self.assertEqual(idx_before._projects["proj-b"]["git_repos"], ())

        # Add a new contained repo in proj-b -> cross-project continuity index MUST see it!
        new_repo_b = _init_repo(proj_b / "added-repo")
        with local_tool_scope(catalog):
            fresh_cfg = legacy._drain(legacy._configuration_iter(caller=caller, project_id="proj-a"))
            self.assertEqual(fresh_cfg["scope"], cfg_before["scope"], "Single-project cursor scope stays stable")
            idx_after = legacy._git_index(fresh_cfg)
            self.assertIn(
                new_repo_b.resolve(),
                idx_after._projects["proj-b"]["git_repos"],
                f"Continuity index must include new proj-b repo {new_repo_b}: {idx_after._projects['proj-b']}",
            )
            # Revalidating the prepared result AND consuming cursor1 must both succeed!
            legacy._drain(legacy.revalidate_result_iter("read_codex_thread", {}, prepared))
            page2 = legacy._drain(legacy._read_codex_thread_iter(
                tid_a, cursor=cursor1, limit=2, max_chars=800, caller=caller,
            ))
        self.assertEqual(page2["status"], "ready")
        self.assertTrue(page2["entries"])

    def test_receipt_validation_never_enumerates_newly_appearing_protected_directory(self):
        """P2 R2 regression: when a protected root (such as policy.scratch) appears inside a
        witnessed directory project after selection, TopologyReceipt.current() must never call
        os.scandir on its inode and must defer to full discovery cleanly, while an ordinary
        unprotected mkdir still passes local receipt verification.
        """
        proj_a = self.base / "proj-a"
        proj_a.mkdir()
        (proj_a / "ok.md").write_text("ok\n", encoding="utf-8")
        proj_c = self.base / "proj-c"
        proj_c.mkdir()
        protected_scratch = proj_c / "agent-history-work"

        _, desc, _ = self._activate(self._base_doc([
            _dir_project("proj-a", proj_a),
            _dir_project("proj-c", proj_c),
        ]))
        policy = AgentPolicy(desc, mode="v2")
        policy.scratch = protected_scratch
        policy.protected_paths = (*policy.protected_paths, protected_scratch)
        catalog = Catalog.from_policy(policy)

        # Capture proof while protected_scratch does NOT exist yet.
        with local_tool_scope(catalog):
            proof = catalog.repositories.discover_all().topology
            tok = project_token(catalog, "proj-a")

        # Ordinary unprotected mkdir still passes proof.current() cleanly.
        (proj_c / "benign-dir").mkdir()
        self.assertTrue(proof.current(policy.snapshot(), time.monotonic() + 5.0))
        (proj_c / "benign-dir").rmdir()

        # Re-capture clean proof, then materialize protected_scratch AFTER selection.
        with local_tool_scope(catalog):
            proof2 = catalog.repositories.discover_all().topology
            tok2 = project_token(catalog, "proj-a")
        protected_scratch.mkdir(mode=0o700)
        scratch_ino = os.lstat(protected_scratch).st_ino

        scanned_inos = []
        real_scandir = os.scandir

        def spy_scandir(target):
            if isinstance(target, int):
                scanned_inos.append(os.fstat(target).st_ino)
            else:
                scanned_inos.append(os.lstat(target).st_ino)
            return real_scandir(target)

        with patch.object(workspaces.os, "scandir", side_effect=spy_scandir):
            self.assertFalse(proof2.current(policy.snapshot(), time.monotonic() + 5.0))
            with commit_project(catalog, "proj-a", tok2, topology=proof2):
                pass
        self.assertNotIn(scratch_ino, scanned_inos,
                         "Receipt validation and rediscovery must never call scandir on a protected root")

    def test_unicode_long_branch_and_reftable_warm_reuse_and_switch_freshness(self):
        """P2 R3 regression: Unicode branch names (`alpha` -> `alpha修改`), >256-byte shared-prefix
        branch selectors, and Git `reftable` repos (main + linked worktrees) must both refresh
        immediately after same-OID switches/detached commits AND hit warm cache (0 Git calls)
        when unchanged in both directory and repository modes.
        """
        proj_dir = self.base / "dir-sel"
        repo_d = _init_repo(proj_dir / "repo-d")
        wt_d = self.base / "wt-d-sel"
        fixture_git(repo_d, "worktree", "add", "-b", "alpha", str(wt_d))

        repo_r = _init_repo(self.base / "repo-sel")
        wt_r = self.base / "wt-r-sel"
        fixture_git(repo_r, "worktree", "add", "-b", "alpha", str(wt_r))
        pin_r = workspaces.repository_pin_v2(repo_r)

        _, desc, _ = self._activate(self._base_doc([
            _dir_project("dir-sel", proj_dir),
            {"id": "repo-sel", "name": "repo-sel", "root": str(repo_r), "repository_id": pin_r},
        ]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)

        def _wt_entry(snap, wt_path):
            return next(w for w in snap["worktrees"] if w["root"] == str(wt_path))

        real_git = workspaces._git

        # 1. Unicode same-OID switch (`alpha` -> `alpha修改`) racing during discovery + warm reuse.
        uni_raced = set()
        git_calls = []

        def uni_git(root, op):
            git_calls.append((Path(root), op))
            out = real_git(root, op)
            p = Path(root)
            if op == "worktrees" and p in (repo_d, repo_r) and p not in uni_raced:
                uni_raced.add(p)
                wt = wt_d if p == repo_d else wt_r
                fixture_git(wt, "checkout", "-b", "alpha修改")
            return out

        with patch.object(workspaces, "_git", uni_git):
            with local_tool_scope(catalog):
                catalog.repositories.discover_all()
            # First post-race call discovers fresh `alpha修改` and caches it; next 2 calls MUST hit warm cache (0 git)!
            with local_tool_scope(catalog):
                sd1 = catalog.repositories.discover("dir-sel")
                sr1 = catalog.repositories.discover("repo-sel")
            self.assertEqual(_wt_entry(sd1, wt_d)["branch"], "alpha修改")
            self.assertEqual(_wt_entry(sr1, wt_r)["branch"], "alpha修改")
            git_calls.clear()
            for _ in range(2):
                with local_tool_scope(catalog):
                    sd = catalog.repositories.discover("dir-sel")
                    sr = catalog.repositories.discover("repo-sel")
                self.assertEqual(_wt_entry(sd, wt_d)["branch"], "alpha修改")
                self.assertEqual(_wt_entry(sr, wt_r)["branch"], "alpha修改")
            self.assertEqual(git_calls, [], "Unchanged Unicode branch must reuse warm cache with 0 Git calls")

        # 1b. Trailing U+00A0 NO-BREAK SPACE (`alpha` -> `alpha\u00a0`) switch + warm reuse.
        fixture_git(wt_d, "checkout", "alpha")
        fixture_git(wt_r, "checkout", "alpha")
        nbsp_branch = "alpha\u00a0"
        nbsp_raced = set()
        git_calls.clear()

        def nbsp_git(root, op):
            git_calls.append((Path(root), op))
            out = real_git(root, op)
            p = Path(root)
            if op == "worktrees" and p in (repo_d, repo_r) and p not in nbsp_raced:
                nbsp_raced.add(p)
                wt = wt_d if p == repo_d else wt_r
                fixture_git(wt, "checkout", "-b", nbsp_branch)
            return out

        with patch.object(workspaces, "_git", nbsp_git):
            with local_tool_scope(catalog):
                catalog.repositories.discover_all()
            with local_tool_scope(catalog):
                sd1 = catalog.repositories.discover("dir-sel")
                sr1 = catalog.repositories.discover("repo-sel")
            self.assertEqual(_wt_entry(sd1, wt_d)["branch"], nbsp_branch)
            self.assertEqual(_wt_entry(sr1, wt_r)["branch"], nbsp_branch)
            git_calls.clear()
            for _ in range(3):
                with local_tool_scope(catalog):
                    sd = catalog.repositories.discover("dir-sel")
                    sr = catalog.repositories.discover("repo-sel")
                self.assertEqual(_wt_entry(sd, wt_d)["branch"], nbsp_branch)
                self.assertEqual(_wt_entry(sr, wt_r)["branch"], nbsp_branch)
            self.assertEqual(git_calls, [], "Unchanged U+00A0 branch must reuse warm cache with 0 Git calls")

        # 2. >256-byte selector switch sharing the first 256 bytes (`ref: refs/heads/...`) + warm reuse.
        # Construct multi-segment names so every path segment is <= 120 bytes (APFS-safe) while
        # `len("ref: refs/heads/" + b256) == 256` and `b288 = b256 + "/tail-extension-xyz"`.
        seg = "s" * 115
        b256 = f"{seg}/{seg}/" + ("x" * (256 - len("ref: refs/heads/") - 232))
        self.assertEqual(len(f"ref: refs/heads/{b256}"), 256)
        b288 = f"{b256}-extended-selector-suffix-012345"
        self.assertGreater(len(f"ref: refs/heads/{b288}"), 280)

        fixture_git(wt_d, "checkout", "-b", b256)
        fixture_git(wt_r, "checkout", "-b", b256)
        long_raced = set()
        git_calls.clear()

        def long_git(root, op):
            git_calls.append((Path(root), op))
            out = real_git(root, op)
            p = Path(root)
            if op == "worktrees" and p in (repo_d, repo_r) and p not in long_raced:
                long_raced.add(p)
                wt = wt_d if p == repo_d else wt_r
                fixture_git(wt, "checkout", "-b", b288)
            return out

        with patch.object(workspaces, "_git", long_git):
            with local_tool_scope(catalog):
                catalog.repositories.discover_all()
            with local_tool_scope(catalog):
                sd1 = catalog.repositories.discover("dir-sel")
                sr1 = catalog.repositories.discover("repo-sel")
            self.assertEqual(_wt_entry(sd1, wt_d)["branch"], b288)
            self.assertEqual(_wt_entry(sr1, wt_r)["branch"], b288)
            git_calls.clear()
            for _ in range(2):
                with local_tool_scope(catalog):
                    sd = catalog.repositories.discover("dir-sel")
                    sr = catalog.repositories.discover("repo-sel")
                self.assertEqual(_wt_entry(sd, wt_d)["branch"], b288)
                self.assertEqual(_wt_entry(sr, wt_r)["branch"], b288)
            self.assertEqual(git_calls, [], "Unchanged >256-byte branch must reuse warm cache with 0 Git calls")

        # 3. Git reftable backend (when supported by local git): warm reuse (0 Git calls) + switch freshness.
        rt_probe_dir = self.base / "reftable-probe"
        rt_probe_dir.mkdir()
        rt_check = subprocess.run(
            [workspaces.GIT, "init", "--ref-format=reftable", "-b", "main", str(rt_probe_dir)],
            capture_output=True, text=True, check=False,
        )
        if rt_check.returncode == 0:
            rt_dir_proj = self.base / "rt-dir-proj"
            rt_repo_d = rt_dir_proj / "rt-d"
            rt_repo_d.mkdir(parents=True)
            fixture_git(rt_repo_d, "init", "--ref-format=reftable", "-b", "main")
            (rt_repo_d / "README.md").write_text("rt\n", encoding="utf-8")
            fixture_git(rt_repo_d, "add", "README.md")
            fixture_git(rt_repo_d, "commit", "-m", "init")
            rt_wt_d = self.base / "rt-wt-d"
            fixture_git(rt_repo_d, "worktree", "add", "-b", "rt-one", str(rt_wt_d))

            rt_repo_r = self.base / "rt-repo-proj"
            rt_repo_r.mkdir()
            fixture_git(rt_repo_r, "init", "--ref-format=reftable", "-b", "main")
            (rt_repo_r / "README.md").write_text("rt\n", encoding="utf-8")
            fixture_git(rt_repo_r, "add", "README.md")
            fixture_git(rt_repo_r, "commit", "-m", "init")
            rt_wt_r = self.base / "rt-wt-r"
            fixture_git(rt_repo_r, "worktree", "add", "-b", "rt-one", str(rt_wt_r))
            rt_pin = workspaces.repository_pin_v2(rt_repo_r)

            rt_ctrl = self.base / "rt-control"
            rt_ctrl.mkdir(mode=0o700)
            rt_store = initialize_store(rt_ctrl / "generations")
            rt_pv, rt_dg = preview_activation(self._base_doc([
                _dir_project("rt-dir", rt_dir_proj),
                {"id": "rt-repo", "name": "rt-repo", "root": str(rt_repo_r), "repository_id": rt_pin},
            ]))
            activate_preview(rt_store, rt_pv, rt_dg, initial=True)
            rt_desc = rt_ctrl / "policy.json"
            write_descriptor(rt_desc, rt_store)
            rt_policy = AgentPolicy(rt_desc, mode="v2")
            rt_catalog = Catalog.from_policy(rt_policy)

            rt_raced = set()
            rt_calls = []

            def rt_git(root, op):
                rt_calls.append((Path(root), op))
                out = real_git(root, op)
                p = Path(root)
                if op == "worktrees" and p in (rt_repo_d, rt_repo_r) and p not in rt_raced:
                    rt_raced.add(p)
                    wt = rt_wt_d if p == rt_repo_d else rt_wt_r
                    fixture_git(wt, "checkout", "-b", "rt-two")
                return out

            with patch.object(workspaces, "_git", rt_git):
                with local_tool_scope(rt_catalog):
                    rt_catalog.repositories.discover_all()
                with local_tool_scope(rt_catalog):
                    rsd1 = rt_catalog.repositories.discover("rt-dir")
                    rsr1 = rt_catalog.repositories.discover("rt-repo")
                self.assertEqual(_wt_entry(rsd1, rt_wt_d)["branch"], "rt-two")
                self.assertEqual(_wt_entry(rsr1, rt_wt_r)["branch"], "rt-two")
                rt_calls.clear()
                for _ in range(3):
                    with local_tool_scope(rt_catalog):
                        rsd = rt_catalog.repositories.discover("rt-dir")
                        rsr = rt_catalog.repositories.discover("rt-repo")
                    self.assertEqual(_wt_entry(rsd, rt_wt_d)["branch"], "rt-two")
                    self.assertEqual(_wt_entry(rsr, rt_wt_r)["branch"], "rt-two")
                self.assertEqual(rt_calls, [], "Unchanged reftable repo must reuse warm cache with 0 Git calls")

                # Long >1,024-byte nested reftable branch (would ENAMETOOLONG as a loose ref!) must also warm-reuse!
                rt_long_1 = "/".join(["r" * 96] * 12)  # 1,163 bytes
                rt_long_2 = rt_long_1 + "-tail-end"    # 1,172 bytes
                fixture_git(rt_wt_d, "checkout", "-b", rt_long_1)
                fixture_git(rt_wt_r, "checkout", "-b", rt_long_1)
                with local_tool_scope(rt_catalog):
                    rt_catalog.repositories.discover_all()
                rt_calls.clear()
                for _ in range(3):
                    with local_tool_scope(rt_catalog):
                        rsd = rt_catalog.repositories.discover("rt-dir")
                        rsr = rt_catalog.repositories.discover("rt-repo")
                    self.assertEqual(_wt_entry(rsd, rt_wt_d)["branch"], rt_long_1)
                    self.assertEqual(_wt_entry(rsr, rt_wt_r)["branch"], rt_long_1)
                self.assertEqual(rt_calls, [], "Long >1,024-byte reftable branch must reuse warm cache with 0 Git calls")
                fixture_git(rt_wt_d, "checkout", "-b", rt_long_2)
                fixture_git(rt_wt_r, "checkout", "-b", rt_long_2)
                with local_tool_scope(rt_catalog):
                    rsd2 = rt_catalog.repositories.discover("rt-dir")
                    rsr2 = rt_catalog.repositories.discover("rt-repo")
                self.assertEqual(_wt_entry(rsd2, rt_wt_d)["branch"], rt_long_2)
                self.assertEqual(_wt_entry(rsr2, rt_wt_r)["branch"], rt_long_2)

    def test_git_continuity_final_revalidation_rechecks_when_other_project_changes_mid_validation(self):
        """P2 R3 regression: when a thread's attribution relies on cross-project git_commit_continuity
        and another project's Git membership changes AFTER the initial continuity check during
        revalidation, final revalidation MUST re-evaluate continuity against the new all-project
        topology (denying if uniqueness broke) and IsolatedHistory must enforce all-project
        topology stability while preserving single-project pre-change cursors across stable states.
        """
        proj_a = _init_repo(self.base / "cont-a")
        commit_a = fixture_git(proj_a, "rev-parse", "HEAD").strip()
        proj_b = self.base / "cont-b"
        proj_b.mkdir()

        # Thread recorded from a moved/deleted worktree whose attribution depends on git_commit_continuity!
        moved_cwd = self.base / "deleted-old-wt-path"
        tid = str(uuid.uuid4())
        _write_codex_thread(self.codex_home, tid, moved_cwd, "Continuity Mid-Validation Check", turns=3)
        with sqlite3.connect(self.codex_home / "state_5.sqlite") as db:
            db.execute("UPDATE threads SET git_sha = ? WHERE id = ?", (commit_a, tid))
            db.commit()

        _, desc, _ = self._activate(self._base_doc([
            _dir_project("cont-a", proj_a),
            _dir_project("cont-b", proj_b),
        ]))
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)
        legacy = HistoryAccess(None, catalog=catalog, unified_policy=policy)
        self.addCleanup(legacy.close)
        caller = {"actor": "a" * 64, "policy_actor": "local", "policy_digest": policy.snapshot()[1]}

        with local_tool_scope(catalog):
            prepared = legacy._drain(legacy._read_codex_thread_iter(
                tid, limit=2, max_chars=800, caller=caller,
            ))
        self.assertTrue(prepared._requires_all_projects_topology)
        self.assertTrue(prepared["has_more"])
        pre_cursor = prepared["next_cursor"]

        # Case 1: Inject an UNRELATED repo into cont-b right before final _configuration_iter in _revalidate_iter
        # -> _derive MUST be re-run against the updated all-project topology (and succeed!).
        orig_cfg_iter = legacy._configuration_iter
        orig_derive = legacy._derive
        cfg_calls = {"n": 0}
        derive_git_scopes = []

        def tracked_derive(cfg, row):
            derive_git_scopes.append(cfg.get("_git_index_scope"))
            return orig_derive(cfg, row)

        def mutate_unrelated_before_final(*args, **kwargs):
            cfg_calls["n"] += 1
            if cfg_calls["n"] == 2:
                _init_repo(proj_b / "unrelated-mid-repo", filename="unrelated-mid.md")
            return (yield from orig_cfg_iter(*args, **kwargs))

        with patch.object(legacy, "_configuration_iter", side_effect=mutate_unrelated_before_final), \
                patch.object(legacy, "_derive", side_effect=tracked_derive):
            legacy._drain(legacy.revalidate_result_iter("read_codex_thread", {}, prepared))
        self.assertEqual(len(set(derive_git_scopes)), 2,
                         "Continuity attribution must be re-derived when another project's Git membership changes")

        # Pre-change single-project cursor MUST still work cleanly now that cont-b's unrelated repo is stable!
        with local_tool_scope(catalog):
            page2 = legacy._drain(legacy._read_codex_thread_iter(
                tid, cursor=pre_cursor, limit=2, max_chars=800, caller=caller,
            ))
        self.assertEqual(page2["status"], "ready")
        self.assertTrue(page2["entries"])

        # Case 2: Inject a CLONE of cont-a (sharing commit_a!) into cont-b right before final _configuration_iter
        # -> breaks cross-project uniqueness -> MUST fail closed with `authorization_changed`!
        cfg_calls["n"] = 0
        conflict_clone = proj_b / "shared-commit-clone"

        def mutate_conflicting_before_final(*args, **kwargs):
            cfg_calls["n"] += 1
            if cfg_calls["n"] == 2:
                subprocess.run([workspaces.GIT, "clone", str(proj_a), str(conflict_clone)],
                               check=True, capture_output=True)
            return (yield from orig_cfg_iter(*args, **kwargs))

        with patch.object(legacy, "_configuration_iter", side_effect=mutate_conflicting_before_final):
            with self.assertRaises(AccessError) as ctx:
                legacy._drain(legacy.revalidate_result_iter("read_codex_thread", {}, prepared))
        self.assertEqual(ctx.exception.code, "authorization_changed")
        shutil.rmtree(conflict_clone)

        # Case 3: Verify _topology_project requires all-projects topology for continuity threads,
        # and through IsolatedHistory pre-change cursor works cleanly across stable unrelated changes!
        from peters_mcp.history_process import _topology_project
        self.assertIsNone(_topology_project("read_codex_thread", {}, prepared))
        worker = IsolatedHistory(legacy, wait_seconds=4.0, step_seconds=3.0)
        self.addCleanup(worker.close)
        with local_tool_scope(catalog):
            epoch = policy.snapshot()
            w_p1 = worker._call("read_codex_thread", {
                "thread_id": tid, "cursor": "", "limit": 2, "max_chars": 800,
                "include_tool_refs": False, "view": "all", "turn_id": "",
                "actor": "a" * 64, "policy_actor": "local", "policy_digest": epoch[1],
            })
        self.assertEqual(w_p1["status"], "ready")
        self.assertTrue(w_p1["has_more"])
        _init_repo(proj_b / "unrelated-post-p1-repo", filename="unrelated-post.md")
        with local_tool_scope(catalog):
            w_p2 = worker._call("read_codex_thread", {
                "thread_id": tid, "cursor": w_p1["next_cursor"], "limit": 2, "max_chars": 800,
                "include_tool_refs": False, "view": "all", "turn_id": "",
                "actor": "a" * 64, "policy_actor": "local", "policy_digest": epoch[1],
            })
        self.assertEqual(w_p2["status"], "ready")
        self.assertTrue(w_p2["entries"])

        # Case 4: Unified Codex-backed `find_agent_threads` + `read_agent_thread` must ALSO enforce
        # all-project topology stability during revalidation and parent delivery while keeping
        # pre-change thread_ref & next_cursor valid once unrelated project changes settle!
        core = AgentHistoryCore(policy, catalog, legacy, b"u" * 32)
        with local_tool_scope(catalog):
            ufind = legacy._drain(core.operation_iter("find_agent_threads", {
                "project_id": "cont-a", "query": "Continuity Mid-Validation", "agent": "",
                "source_id": "codex", "cursor": "", "limit": 10,
                "actor": "a" * 64, "policy_actor": "local",
            }))
            ufind = legacy._drain(core.revalidate_result_iter("find_agent_threads", {
                "project_id": "cont-a", "actor": "a" * 64, "policy_actor": "local",
            }, ufind))
        self.assertTrue(ufind._requires_all_projects_topology)
        self.assertEqual(len(ufind["threads"]), 1)
        tref = ufind["threads"][0]["thread_ref"]

        with local_tool_scope(catalog):
            uread = legacy._drain(core.operation_iter("read_agent_thread", {
                "thread_ref": tref, "view": "all", "turn_id": "", "cursor": "", "limit": 2,
                "max_chars": 800, "actor": "a" * 64, "policy_actor": "local",
            }))
        self.assertTrue(uread._requires_all_projects_topology)
        self.assertIsNone(_topology_project("read_agent_thread", {}, uread))
        self.assertTrue(uread["has_more"])
        u_pre_cursor = uread["next_cursor"]

        # Mutate cont-b mid-revalidation of unified `read_agent_thread` -> MUST raise restart_required!
        orig_core_cfg = core._configuration_iter
        core_cfg_calls = {"n": 0}

        def mutate_cont_b_on_final_scope(*args, **kwargs):
            core_cfg_calls["n"] += 1
            if core_cfg_calls["n"] == 2:
                _init_repo(proj_b / "unified-mid-repo", filename="umid.md")
            return (yield from orig_core_cfg(*args, **kwargs))

        with patch.object(core, "_configuration_iter", side_effect=mutate_cont_b_on_final_scope):
            with self.assertRaises(AccessError) as ctx:
                legacy._drain(core.revalidate_result_iter("read_agent_thread", {
                    "actor": "a" * 64, "policy_actor": "local",
                }, uread))
        self.assertEqual(ctx.exception.code, "restart_required")

        # Once cont-b is stable, pre-change `u_pre_cursor` on unified `read_agent_thread` succeeds cleanly!
        with local_tool_scope(catalog):
            uread2 = legacy._drain(core.operation_iter("read_agent_thread", {
                "thread_ref": tref, "view": "all", "turn_id": "", "cursor": u_pre_cursor, "limit": 2,
                "max_chars": 800, "actor": "a" * 64, "policy_actor": "local",
            }))
            uread2 = legacy._drain(core.revalidate_result_iter("read_agent_thread", {
                "actor": "a" * 64, "policy_actor": "local",
            }, uread2))
        self.assertTrue(uread2._requires_all_projects_topology)
        self.assertEqual(uread2["status"], "ready")
        self.assertTrue(uread2["entries"])


if __name__ == "__main__":
    unittest.main()
