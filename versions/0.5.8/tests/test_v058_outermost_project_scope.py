"""v0.5.8 outermost-project-scope tests:
1. Outermost project directory authorized ONCE (mode='directory') automatically
   covers the project root, ordinary subdirectories, nested primary Git repos
   (with optional '!relative/path' allowlist carve-outs under excluded parent
   folders), dynamically added linked Git worktrees on other branches, and
   verifiable same-project child/subagent threads.
2. Strict cross-project and private-content boundaries:
   - Excluded private siblings (existing and deleted) blocked for file access
     AND history attribution (with zero false unverified_project_candidates).
   - Self-hosted v2 authorization store nested inside an outer project root is
     rejected unless explicitly excluded, and always hard-blocked at runtime.
   - Foreign '.git' pointer files and symlinks planted inside a directory project
     never pull in external repos and fail closed as foreign_repository_boundary.
   - External linked worktrees overlapping another project fail closed as conflict.
   - Hot revocation immediately closes root, subdir, nested repo, and worktrees.
   - Directory projects whose '.git' is created after Day 1 keep pre-git-init
     directory sessions readable while external worktrees enforce strict birth.
3. Antigravity 2.36 native trajectory invariants:
   - Queued next-execution USER_INPUT (created_at < last_created with explicit
     monotonic started_at/completed_at >= last_commit) passes; forged/backdated
     variants fail closed.
   - Artifact-approval and artifact-comment USER_INPUT (CortexStepUserInput.7
     ArtifactComment, empty or non-empty user_response) passes without leaking
     local file:// URIs in public message text; forged variants fail closed.
"""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import unittest
import uuid

from peters_mcp.agent_history import AgentHistoryCore
from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_deepseek import _project_key as deepseek_project_key
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.agent_history_source import SourceRoot
from peters_mcp.catalog import AccessError, Catalog, path_excluded, validate_exclude_pattern
from peters_mcp.file_targets import FileTargets, TargetError
from peters_mcp.fs_identity import persistent_identity
from peters_mcp.history import HistoryAccess
from peters_mcp.workspaces import _git
from tests import test_agent_history_antigravity_native as native
from tests import test_agent_history_deepseek as deepseek
from tests.test_agent_history_antigravity_native import (
    FIRST, SECOND, SECONDS, SESSION, TRAJECTORY, desktop_spec, message, varint,
)
from tests.test_history import encode as codex_encode, message as codex_message, record as codex_record


def timestamp(seconds, nanos=0):
    return message((1, seconds), (2, nanos)) if nanos else message((1, seconds))


def _wait_next_second():
    start = int(time.time())
    while int(time.time()) <= start:
        time.sleep(0.05)


def _finish(iterator):
    while True:
        try:
            next(iterator)
        except StopIteration as done:
            return done.value


def _git_cmd(root, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_AUTHOR_NAME="Test Author",
        GIT_AUTHOR_EMAIL="test@example.invalid",
        GIT_COMMITTER_NAME="Test Author",
        GIT_COMMITTER_EMAIL="test@example.invalid",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        LC_ALL="C",
    )
    subprocess.run(["/usr/bin/git", "-C", str(root), *args], env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _init_git_repo(path):
    path.mkdir(parents=True, exist_ok=True)
    _git_cmd(path, "init", "-b", "main")
    (path / "README.md").write_text("# repo\n", encoding="utf-8")
    (path / "src").mkdir(exist_ok=True)
    (path / "src" / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
    _git_cmd(path, "add", ".")
    _git_cmd(path, "commit", "-m", "initial")


def _add_codex_thread(codex_home, thread_id, cwd, title, *, user_text="hello", answer_text="world",
                      created_at=None, ts_iso=None, forked_from_id=None, subagent_parent_id=None, extra_records=()):
    now_sec = int(time.time()) if created_at is None else created_at
    iso = ts_iso or datetime.fromtimestamp(now_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    sessions = codex_home / "sessions" / "2026" / "11" / "28"
    sessions.mkdir(parents=True, exist_ok=True)
    rollout = sessions / f"rollout-2026-11-28T00-00-00-{thread_id}.jsonl"
    meta_payload = {"id": thread_id, "cwd": str(cwd), "timestamp": iso}
    db_source = "vscode"
    if forked_from_id is not None:
        meta_payload["forked_from_id"] = forked_from_id
    if subagent_parent_id is not None:
        sub_obj = {"subagent": {"thread_spawn": {"parent_thread_id": subagent_parent_id, "depth": 1}}}
        meta_payload["source"] = sub_obj
        db_source = json.dumps(sub_obj)
    rows = [
        {"type": "session_meta", "payload": meta_payload, "timestamp": iso},
        {"type": "turn_context", "payload": {"turn_id": "t1", "cwd": str(cwd)}, "timestamp": iso},
        {
            "type": "response_item",
            "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": user_text}]},
            "timestamp": iso,
        },
        {
            "type": "response_item",
            "payload": {"type": "message", "role": "assistant", "phase": "final_answer",
                        "content": [{"type": "output_text", "text": answer_text}]},
            "timestamp": iso,
        },
        *extra_records,
    ]
    rollout.write_bytes(codex_encode(rows))
    db = sqlite3.connect(codex_home / "state_5.sqlite")
    try:
        db.execute(
            "CREATE TABLE IF NOT EXISTS threads ("
            "id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, "
            "updated_at INTEGER, created_at INTEGER, archived INTEGER DEFAULT 0, source TEXT DEFAULT 'vscode')"
        )
        db.execute(
            "INSERT OR REPLACE INTO threads (id, rollout_path, cwd, title, updated_at, created_at, archived, source) "
            "VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
            (thread_id, str(rollout), str(cwd), title, now_sec, now_sec, db_source),
        )
        db.commit()
    finally:
        db.close()
    return rollout


def _init_codeg_db(codeg_home):
    codeg_home.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(codeg_home / "codeg.db")
    try:
        db.executescript(
            """
            CREATE TABLE folder (
                id INTEGER PRIMARY KEY, path TEXT NOT NULL, kind TEXT NOT NULL,
                parent_id INTEGER, deleted_at TEXT
            );
            CREATE TABLE conversation (
                id INTEGER PRIMARY KEY, title TEXT, updated_at TEXT NOT NULL,
                agent_type TEXT NOT NULL, external_id TEXT, origin_cwd TEXT,
                folder_id INTEGER NOT NULL, kind TEXT NOT NULL, parent_id INTEGER, deleted_at TEXT
            );
            """
        )
        db.commit()
    finally:
        db.close()


def _add_codeg_thread(codeg_home, conv_id, folder_id, folder_path, title, *, user_text="codeg q", answer_text="codeg a"):
    now_ms = int(time.time() * 1000)
    iso = datetime.fromtimestamp(now_ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    session = f"codeg-session-{conv_id}"
    transcript = codeg_home / "acp-transcripts" / "goose" / f"{session}.jsonl"
    transcript.parent.mkdir(parents=True, exist_ok=True)
    records = [
        {"v": 1, "kind": "header", "agent": "custom:goose", "session_id": session,
         "cwd": str(folder_path), "started_at_ms": now_ms},
        {"t": now_ms + 1, "k": "prompt", "p": [{"type": "text", "text": user_text}]},
        {"t": now_ms + 2, "k": "update", "p": {"sessionUpdate": "agent_message_chunk",
                                               "content": {"type": "text", "text": answer_text}}},
        {"t": now_ms + 3, "k": "turn_end", "p": {"stopReason": "end_turn"}},
    ]
    transcript.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    db = sqlite3.connect(codeg_home / "codeg.db")
    try:
        db.execute("INSERT OR IGNORE INTO folder VALUES (?, ?, 'regular', NULL, NULL)",
                   (folder_id, str(folder_path)))
        db.execute(
            "INSERT OR REPLACE INTO conversation VALUES (?, ?, ?, 'custom:goose', ?, NULL, ?, 'regular', NULL, NULL)",
            (conv_id, title, iso, session, folder_id),
        )
        db.commit()
    finally:
        db.close()


def _add_deepseek_thread(ds_home, sid, cwd, title, *, user_text="ds q", answer_text="ds a"):
    key = deepseek_project_key(str(cwd))
    sdir = ds_home / key / sid
    sdir.mkdir(parents=True, exist_ok=True)
    now_ms = int(time.time() * 1000)
    items = [
        {**deepseek.header(sid, str(cwd)), "createdAt": now_ms},
        {**deepseek.event(0, "session/title", {"title": title}), "time": now_ms + 1},
        {**deepseek.event(1, "turn/start", {"turn": 1}), "time": now_ms + 2},
        {**deepseek.user(2, user_text), "time": now_ms + 3},
        {**deepseek.assistant(3, answer_text), "time": now_ms + 4},
    ]
    (sdir / "session.v4.jsonl").write_bytes(deepseek.records(*items))


class ExcludeAllowlistTests(unittest.TestCase):
    def test_exact_allowlist_carveout_and_specificity(self):
        rules = ("private", "!private/repo-main", "*.secret")
        self.assertTrue(path_excluded(("private",), rules))
        self.assertTrue(path_excluded(("private", "access.local.json"), rules))
        self.assertTrue(path_excluded(("private", "other-dir", "report.md"), rules))
        self.assertTrue(path_excluded(("private", "repo-main-evil", "x.md"), rules))
        self.assertFalse(path_excluded(("private", "repo-main"), rules))
        self.assertFalse(path_excluded(("private", "repo-main", "README.md"), rules))
        # Later or more-specific exclusions still block inside carved-out subtree.
        self.assertTrue(path_excluded(("private", "repo-main", "token.secret"), rules))
        self.assertTrue(path_excluded(("private", "repo-main", "private", "nested.txt"), rules))

        # Order-independence for unrelated suffix exclusions even if written before '!'.
        rules_before = ("*.secret", "private/*", "!private/repo-main")
        self.assertFalse(path_excluded(("private",), rules_before))
        self.assertTrue(path_excluded(("private", "access.local.json"), rules_before))
        self.assertFalse(path_excluded(("private", "repo-main", "src", "app.py"), rules_before))
        self.assertTrue(path_excluded(("private", "repo-main", "src", "x.secret"), rules_before))

        # External linked worktree evaluates positive rules only.
        self.assertTrue(path_excluded(("private", "x.txt"), rules, positive_only=True))
        self.assertFalse(path_excluded(("src", "app.py"), rules, positive_only=True))

    def test_invalid_negated_exclude_patterns_rejected(self):
        bad = [
            "!", "!!private/repo-main", "!/abs/path", "!private/", "!private/*",
            "!private/repo-?", "!private/[a-z]", "!private/../escape", "!private/./x",
            "!private//repo", "private\\repo", "private\x00x",
        ]
        for pattern in bad:
            with self.subTest(pattern=pattern):
                with self.assertRaises(AccessError):
                    validate_exclude_pattern(pattern)


class OutermostProjectScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="peters-v058-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()

        # Outermost project directory (contains nested primary Git repo inside excluded 'private/').
        self.outer = self.base / "outer-workspace"
        self.outer.mkdir()
        (self.outer / "README.md").write_text("# outer root\n", encoding="utf-8")
        self.docs = self.outer / "docs"
        self.docs.mkdir()
        (self.docs / "notes.md").write_text("outer docs note\n", encoding="utf-8")

        self.private_dir = self.outer / "private"
        self.private_dir.mkdir()
        (self.private_dir / "secret.json").write_text('{"secret": true}\n', encoding="utf-8")
        self.private_other = self.private_dir / "reports"
        self.private_other.mkdir()
        (self.private_other / "confidential.md").write_text("confidential\n", encoding="utf-8")
        self.lookalike = self.private_dir / "repo-main-evil"
        self.lookalike.mkdir()
        (self.lookalike / "leak.md").write_text("lookalike leak\n", encoding="utf-8")

        self.nested_repo = self.private_dir / "repo-main"
        _init_git_repo(self.nested_repo)
        (self.nested_repo / "src" / "token.secret").write_text("TOPSECRET\n", encoding="utf-8")

        # External linked worktree on another branch created from the nested primary repo.
        self.ext_wt = self.base / "wt-branch-b"
        _git_cmd(self.nested_repo, "worktree", "add", "-b", "feat/branch-b", str(self.ext_wt))
        (self.ext_wt / "branch_b.txt").write_text("from branch b\n", encoding="utf-8")

        # Unrelated foreign Git repository & foreign project.
        self.foreign_repo = self.base / "foreign-repo"
        _init_git_repo(self.foreign_repo)
        self.foreign_wt = self.base / "foreign-wt"
        _git_cmd(self.foreign_repo, "worktree", "add", "-b", "foreign-br", str(self.foreign_wt))

        # Self-hosted authorization store nested inside outer/private/control-v2/
        self.control_dir = self.private_dir / "control-v2"
        self.control_dir.mkdir(mode=0o700)
        os.chmod(self.control_dir, 0o700)
        self.store_dir = self.control_dir / "generations-state"
        self.descriptor = self.control_dir / "policy.json"

        # History sources (outside project scopes).
        self.sources_dir = self.base / "sources"
        self.sources_dir.mkdir(mode=0o700)
        self.codex_home = self.sources_dir / "codex"
        self.codex_home.mkdir(mode=0o700)
        self.codeg_home = self.sources_dir / "codeg"
        _init_codeg_db(self.codeg_home)
        self.ds_home = self.sources_dir / "deepseek"
        self.ds_home.mkdir(parents=True)

        self.actor = hashlib.sha256(b"owner@example.invalid").hexdigest()

    def _base_document(self, *, exclude=("private", "!private/repo-main", "*.secret"), extra_projects=()):
        projects = [
            {
                "id": "outer-app",
                "name": "Outer App",
                "root": str(self.outer),
                "exclude": list(exclude),
            },
            *extra_projects,
        ]
        return {
            "version": 2,
            "projects": projects,
            "sources": {
                "codex": {
                    "adapter": "codex",
                    "root": str(self.codex_home),
                    "format": "local",
                    "enabled": True,
                    "instance_id": "codex",
                },
                "codeg": {
                    "adapter": "codeg",
                    "root": str(self.codeg_home),
                    "format": "0.45.0",
                    "enabled": True,
                    "instance_id": "codeg-1",
                },
                "deepseek": {
                    "adapter": "deepseek_harness",
                    "root": str(self.ds_home),
                    "format": "0.2.2-rc.3",
                    "enabled": True,
                    "instance_id": "deepseek-1",
                },
            },
            "legacy_history": {
                "codex_home": str(self.codex_home),
                "state_db": "state_5.sqlite",
                "tool_evidence": [],
            },
        }

    def _activate_v2(self, document, *, store=None, previous=None, initial=True):
        if store is None:
            store = initialize_store(self.store_dir)
        preview, digest = preview_activation(document, previous=previous)
        new_digest = activate_preview(store, preview, digest, initial=initial)
        if initial:
            write_descriptor(self.descriptor, store)
        return store, new_digest

    def _find(self, core, project_id):
        return _finish(core.operation_iter(
            "find_agent_threads",
            {
                "project_id": project_id, "query": "", "agent": "", "source_id": "",
                "cursor": "", "limit": 20, "actor": self.actor, "policy_actor": self.actor,
            },
        ))

    def _read(self, core, thread_ref):
        return _finish(core.operation_iter(
            "read_agent_thread",
            {
                "thread_ref": thread_ref, "cursor": "", "limit": 50, "max_chars": 20000,
                "view": "all", "turn_id": "", "actor": self.actor, "policy_actor": self.actor,
            },
        ))

    def _open_core(self):
        policy = AgentPolicy(self.descriptor, mode="v2")
        scratch = self.control_dir / "agent-history-work"
        scratch.mkdir(mode=0o700, exist_ok=True)
        os.chmod(scratch, 0o700)
        policy.scratch = scratch
        policy.scratch_identity = SourceRoot(scratch).identity
        catalog = Catalog.from_policy(policy)
        catalog.set_agent_history_policy(policy)
        legacy = HistoryAccess(catalog=catalog, unified_policy=policy)
        self.addCleanup(legacy.close)
        core = AgentHistoryCore(policy, catalog, legacy, os.urandom(32))
        return policy, catalog, legacy, core

    def test_self_hosted_store_requires_explicit_exclude_and_stays_blocked(self):
        store = initialize_store(self.store_dir)
        # Without exclude covering store_dir -> MUST FAIL CLOSED at activation.
        bad_doc = self._base_document(exclude=("*.secret",))
        preview, digest = preview_activation(bad_doc)
        with self.assertRaises(AccessError) as exc:
            activate_preview(store, preview, digest, initial=True)
        self.assertEqual(exc.exception.code, "project_scope_overlap")

        # Authorizing the store directory itself (or a subdir inside store) -> ALWAYS FAIL CLOSED.
        inside_store = self.store_dir / "sub"
        inside_store.mkdir(mode=0o700)
        store_doc = self._base_document(exclude=())
        store_doc["projects"] = [{"id": "bad", "name": "Bad", "root": str(inside_store), "exclude": ["*"]}]
        p2, d2 = preview_activation(store_doc)
        with self.assertRaises(AccessError) as exc2:
            activate_preview(store, p2, d2, initial=True)
        self.assertEqual(exc2.exception.code, "project_scope_overlap")

        # With explicit exclude covering private/ (while carving out private/repo-main) -> ACTIVATES cleanly.
        good_doc = self._base_document()
        p3, d3 = preview_activation(good_doc)
        activate_preview(store, p3, d3, initial=True)
        write_descriptor(self.descriptor, store)
        _, catalog, _, _ = self._open_core()

        # Store, policy descriptor, and private siblings remain strictly blocked at runtime.
        for blocked_rel in (
            "private/secret.json",
            "private/reports/confidential.md",
            "private/repo-main-evil/leak.md",
            "private/control-v2/policy.json",
            "private/control-v2/generations-state/active.json",
            "private/repo-main/src/token.secret",
        ):
            with self.subTest(blocked_rel=blocked_rel):
                with self.assertRaises(AccessError):
                    catalog.read_file("outer-app", blocked_rel)

    def test_outermost_dir_once_covers_files_subtrees_nested_repo_dynamic_worktrees_and_histories(self):
        store, _ = self._activate_v2(self._base_document())
        policy, catalog, _, core = self._open_core()

        # 1. File tools: list_worktrees automatically discovers main + nested repo + external worktree.
        wt_info = catalog.list_worktrees("outer-app")
        self.assertEqual(wt_info["mode"], "directory")
        by_root = {row["root"]: row for row in wt_info["worktrees"]}
        self.assertEqual(set(by_root), {str(self.outer), str(self.nested_repo), str(self.ext_wt)})
        self.assertTrue(by_root[str(self.outer)]["is_default"])
        self.assertIsNone(by_root[str(self.outer)]["repository_id"])
        self.assertIsNotNone(by_root[str(self.nested_repo)]["repository_id"])
        self.assertEqual(by_root[str(self.nested_repo)]["repository_id"], by_root[str(self.ext_wt)]["repository_id"])

        # Reading across root, subdir, nested repo (both via main-relative path and explicit worktree_id), and external worktree.
        self.assertIn("outer root", catalog.read_file("outer-app", "README.md")["text"])
        self.assertIn("outer docs note", catalog.read_file("outer-app", "docs/notes.md")["text"])
        nested_via_main = catalog.read_file("outer-app", "private/repo-main/src/app.py")
        self.assertIn("VALUE = 42", nested_via_main["text"])
        self.assertEqual(nested_via_main["working_directory"]["root"], str(self.nested_repo))
        self.assertIn(
            "VALUE = 42",
            catalog.read_file("outer-app", "src/app.py", worktree_id=by_root[str(self.nested_repo)]["id"])["text"],
        )
        self.assertIn(
            "from branch b",
            catalog.read_file("outer-app", "branch_b.txt", worktree_id=by_root[str(self.ext_wt)]["id"])["text"],
        )

        # FileTargets inspect + publication_proof succeed for nested repo & external worktree, fail for excluded paths.
        targets = FileTargets(catalog)
        for wt_root in (self.nested_repo, self.ext_wt):
            wt_id = by_root[str(wt_root)]["id"]
            inspected = targets.inspect("outer-app", wt_id, "docs/new-file.md")
            self.assertTrue(inspected["scope_authorized"])
            frozen = targets.resolve("outer-app", wt_id, "docs/new-file.md", inspected["target_version"])
            proof = targets.publication_proof(frozen)
            self.assertIsNotNone(proof)
            proof()
        with self.assertRaises(TargetError) as exc_t:
            targets.inspect("outer-app", "main", "private/reports/new.md")
        self.assertEqual(exc_t.exception.code, "path_excluded")

        # 2. Dynamic post-activation ordinary subdir & new linked worktree on branch-c (NO policy edit!).
        new_subdir = self.outer / "docs" / "post-activation-sub"
        new_subdir.mkdir(parents=True)
        ext_wt2 = self.base / "wt-branch-c"
        _git_cmd(self.nested_repo, "worktree", "add", "-b", "feat/branch-c", str(ext_wt2))

        # Wait until the next whole second so integer-second Codex timestamps sit strictly after birthtime.
        _wait_next_second()

        # Populate threads across root, new subdir, nested repo, new worktree, AND excluded private dirs (existing + deleted).
        t_root = str(uuid.uuid4())
        t_sub = str(uuid.uuid4())
        t_nested = str(uuid.uuid4())
        t_wt2 = str(uuid.uuid4())
        t_child = str(uuid.uuid4())
        t_excl_existing = str(uuid.uuid4())
        t_excl_deleted = str(uuid.uuid4())

        deleted_private = self.private_dir / "ephemeral-qa-dir"
        deleted_private.mkdir()
        _add_codex_thread(self.codex_home, t_root, self.outer, "Outer Root Main Thread", answer_text="root final answer")
        _add_codex_thread(self.codex_home, t_sub, new_subdir, "New Subdir Thread", answer_text="subdir final answer")
        _add_codex_thread(self.codex_home, t_nested, self.nested_repo, "Nested Repo Thread", answer_text="nested final answer")
        _add_codex_thread(self.codex_home, t_wt2, ext_wt2, "Dynamic Worktree Branch C Thread", answer_text="wt2 final answer")
        # Subagent child Codex thread in ext_wt2 spawned from parent t_root in outer root!
        t_subagent = str(uuid.uuid4())
        now_sec = int(time.time())
        iso = datetime.fromtimestamp(now_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        _add_codex_thread(self.codex_home, t_child, ext_wt2, "Forked Child On Worktree",
                          answer_text="child final answer", created_at=now_sec, ts_iso=iso,
                          forked_from_id=t_root)
        _add_codex_thread(self.codex_home, t_subagent, ext_wt2, "Subagent Child On Worktree",
                          answer_text="subagent final answer", created_at=now_sec, ts_iso=iso,
                          subagent_parent_id=t_root)
        # Excluded private threads (existing and deleted on disk).
        _add_codex_thread(self.codex_home, t_excl_existing, self.private_other, "Secret Report Thread")
        _add_codex_thread(self.codex_home, t_excl_deleted, deleted_private, "Deleted Private QA Thread")
        deleted_private.rmdir()

        # Codeg + DeepSeek threads across outer root, nested repo, external worktree, and excluded private dir.
        _add_codeg_thread(self.codeg_home, 1, 1, self.outer, "Codeg Outer Thread")
        _add_codeg_thread(self.codeg_home, 2, 2, ext_wt2, "Codeg Dynamic Worktree Thread")
        _add_codeg_thread(self.codeg_home, 3, 3, self.private_other, "Codeg Excluded Private Thread")

        _add_deepseek_thread(self.ds_home, "ds-root-1", self.outer, "DeepSeek Outer Thread")
        _add_deepseek_thread(self.ds_home, "ds-wt2-1", ext_wt2, "DeepSeek Dynamic Worktree Thread")
        _add_deepseek_thread(self.ds_home, "ds-priv-1", self.private_other, "DeepSeek Excluded Private Thread")

        # Search ALL sources under the single outermost project_id='outer-app'.
        found = self._find(core, "outer-app")
        titles = {row["title"] for row in found["threads"]}
        self.assertEqual(
            titles,
            {
                "Outer Root Main Thread",
                "New Subdir Thread",
                "Nested Repo Thread",
                "Dynamic Worktree Branch C Thread",
                "Forked Child On Worktree",
                "Subagent Child On Worktree",
                "Codeg Outer Thread",
                "Codeg Dynamic Worktree Thread",
                "DeepSeek Outer Thread",
                "DeepSeek Dynamic Worktree Thread",
            },
        )
        # Excluded private threads MUST NOT appear AND deleted private dir MUST NOT cause unverified_project_candidates!
        for report in found["coverage"]:
            self.assertEqual(report.get("unverified_project_candidates", 0), 0, report)
            if report["source_id"] in {"codeg", "deepseek"}:
                self.assertTrue(report["coverage_complete"], report)
        # Read the dynamic worktree thread, forked child, and subagent child cleanly to the final turn.
        by_title = {row["title"]: row["thread_ref"] for row in found["threads"]}
        wt2_read = self._read(core, by_title["Dynamic Worktree Branch C Thread"])
        self.assertEqual(wt2_read["entries"][-1]["text"], "wt2 final answer")
        child_read = self._read(core, by_title["Forked Child On Worktree"])
        self.assertEqual(child_read["entries"][-1]["text"], "child final answer")
        subagent_read = self._read(core, by_title["Subagent Child On Worktree"])
        self.assertEqual(subagent_read["entries"][-1]["text"], "subagent final answer")

        # 3. Hot revocation: removing outer-app immediately closes ALL worktrees and history.
        prev_snapshot = policy.snapshot()
        empty_doc = self._base_document()
        empty_doc["projects"] = []
        self._activate_v2(empty_doc, store=store, previous=prev_snapshot, initial=False)
        with self.assertRaises(AccessError):
            catalog.read_file("outer-app", "README.md")
        with self.assertRaises(AccessError):
            self._read(core, by_title["Dynamic Worktree Branch C Thread"])

    def test_foreign_git_pointer_symlink_and_cross_project_worktree_overlap_fail_closed(self):
        # Plant a foreign linked worktree '.git' pointer file AND a symlink to foreign_repo inside outer/.
        hijack = self.outer / "hijack-foreign-wt"
        _git_cmd(self.foreign_repo, "worktree", "add", "-b", "hijack-br", str(hijack))
        sym_foreign = self.outer / "sym-foreign"
        sym_foreign.symlink_to(self.foreign_repo, target_is_directory=True)

        # Also configure Project B whose root overlaps a worktree we will attach to nested_repo.
        project_b = self.base / "project-b"
        project_b.mkdir()
        doc = self._base_document(
            extra_projects=({"id": "proj-b", "name": "Project B", "root": str(project_b)},),
        )
        self._activate_v2(doc)
        _, catalog, _, core = self._open_core()

        # Foreign repo and foreign_wt MUST NEVER appear in outer-app's worktrees.
        wt_roots = {row["root"] for row in catalog.list_worktrees("outer-app")["worktrees"]}
        self.assertNotIn(str(self.foreign_repo), wt_roots)
        self.assertNotIn(str(self.foreign_wt), wt_roots)
        self.assertNotIn(str(hijack), wt_roots)
        self.assertNotIn(str(sym_foreign), wt_roots)

        # Association on the planted foreign linked worktree & symlink MUST fail closed!
        hijack_assoc = catalog.repositories.associate(str(hijack))
        self.assertEqual(hijack_assoc["state"], "outside")
        self.assertEqual(hijack_assoc["reason"], "foreign_repository_boundary")
        self.assertNotEqual(catalog.repositories.associate(str(sym_foreign))["state"], "matched")
        self.assertEqual(catalog.repositories.associate(str(self.foreign_repo))["state"], "outside")

        # File read into the planted foreign worktree or symlink MUST fail closed!
        with self.assertRaises(AccessError):
            catalog.read_file("outer-app", "hijack-foreign-wt/README.md")
        with self.assertRaises(AccessError):
            catalog.read_file("outer-app", "sym-foreign/README.md")

        # Creating a worktree of outer-app's nested_repo INSIDE project-b marks it as 'conflict'.
        overlap_wt = project_b / "overlapping-wt"
        _git_cmd(self.nested_repo, "worktree", "add", "-b", "overlap-br", str(overlap_wt))
        discovered = catalog.repositories.discover("outer-app")
        overlap_entry = next(row for row in discovered["worktrees"] if row["root"] == str(overlap_wt))
        self.assertEqual(overlap_entry["state"], "conflict")
        self.assertEqual(overlap_entry["reason"], "overlapping_project_scope")
        with self.assertRaises(AccessError):
            catalog.read_file("outer-app", "README.md", worktree_id=overlap_entry["id"])

    def test_pre_git_init_directory_history_survives_later_git_init_while_worktree_enforces_birth(self):
        # Day 1: plain directory project (no .git yet) activated and has a Codex thread.
        plain_dir = self.base / "evolving-project"
        plain_dir.mkdir()
        doc = self._base_document()
        doc["projects"] = [{"id": "evolving", "name": "Evolving", "root": str(plain_dir)}]
        self._activate_v2(doc)
        _, catalog, _, core = self._open_core()

        _wait_next_second()
        t_day1 = str(uuid.uuid4())
        _add_codex_thread(self.codex_home, t_day1, plain_dir, "Pre-Git-Init Thread", answer_text="day 1 answer")
        before = self._find(core, "evolving")
        self.assertEqual([r["title"] for r in before["threads"]], ["Pre-Git-Init Thread"])

        # Day 2: user later runs `git init` at plain_dir and adds an external worktree.
        _wait_next_second()
        _init_git_repo(plain_dir)
        ext_wt = self.base / "evolving-wt-feature"
        _git_cmd(plain_dir, "worktree", "add", "-b", "feat/x", str(ext_wt))
        _wait_next_second()
        t_day2_wt = str(uuid.uuid4())
        _add_codex_thread(self.codex_home, t_day2_wt, ext_wt, "Post-Git-Init Worktree Thread", answer_text="day 2 wt")

        # A forged pre-birth thread claiming ext_wt BEFORE ext_wt existed MUST fail closed!
        t_forged_wt = str(uuid.uuid4())
        backdated_sec = int(time.time()) - 3600
        _add_codex_thread(self.codex_home, t_forged_wt, ext_wt, "Backdated Worktree Thread",
                          created_at=backdated_sec)

        after = self._find(core, "evolving")
        self.assertEqual(
            {r["title"] for r in after["threads"]},
            {"Pre-Git-Init Thread", "Post-Git-Init Worktree Thread"},
        )


class Antigravity236QueuedAndArtifactInputTests(unittest.TestCase):
    def _fixture(self):
        fx = native.AntigravityNativeTests(methodName="runTest")
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        return fx

    def test_queued_next_execution_user_input_passes_and_forged_fails_closed(self):
        fx = self._fixture()
        # Turn 0 (FIRST): step 0 at SECONDS, step 1 created=SECONDS+2, completed=SECONDS+3.
        # Turn 1 (SECOND): queued USER_INPUT submitted at SECONDS+1 (< step 1's created=SECONDS+2),
        # dequeued at started_at=SECONDS+4, completed_at=SECONDS+5 (>= last_commit SECONDS+3).
        fx.write_step(1, FIRST, 0, "Visible Gemini answer 0", created=SECONDS + 2,
                      finished=SECONDS + 3, completed=SECONDS + 3)

        def write_turn1_user(*, created_sec, started_sec=None, completed_sec=None):
            origin = message((1, TRAJECTORY), (2, 2), (3, 1), (4, SESSION))
            end_ts = timestamp(completed_sec if completed_sec is not None else created_sec)
            lifecycle = message((1, message((1, 3), (2, end_ts))))
            extra = []
            if completed_sec is not None:
                extra.append((8, timestamp(completed_sec)))
            if started_sec is not None:
                extra.append((32, timestamp(started_sec)))
            meta = message((1, timestamp(created_sec)), (3, 4), (12, SECOND), (20, origin), (26, lifecycle), *extra)
            pub = message((2, "问题 1"), (3, message((1, "问题 1"))), (18, desktop_spec()))
            payload = message((1, 14), (4, 3), (5, meta), (19, pub))
            fx.db.execute("INSERT OR REPLACE INTO steps VALUES(2,14,3,0,?,?,0)", (meta, payload))
            fx.db.commit()

        write_turn1_user(created_sec=SECONDS + 1, started_sec=SECONDS + 4, completed_sec=SECONDS + 5)
        fx.write_step(3, SECOND, 1, "Visible Gemini answer 1", created=SECONDS + 6,
                      finished=SECONDS + 7, completed=SECONDS + 7)
        obs = fx.result()
        self.assertEqual(obs.state, "workspace_verified", obs)

        # Forged: missing started_at (32) MUST fail closed.
        write_turn1_user(created_sec=SECONDS + 1, started_sec=None, completed_sec=SECONDS + 5)
        obs_no_start = fx.result()
        self.assertEqual(obs_no_start.state, "unverified")
        self.assertEqual(obs_no_start.reason, "native_step_time_mismatch")

        # Forged: created_at < birth MUST fail closed even with started_at/completed_at.
        write_turn1_user(created_sec=SECONDS - 10, started_sec=SECONDS + 4, completed_sec=SECONDS + 5)
        self.assertEqual(fx.result().reason, "native_step_time_mismatch")

        # Forged: completed_at < prior step's last_commit (SECONDS+3) MUST fail closed.
        write_turn1_user(created_sec=SECONDS + 1, started_sec=SECONDS + 1, completed_sec=SECONDS + 2)
        self.assertEqual(fx.result().reason, "native_step_time_mismatch")

    def test_artifact_approval_and_comment_user_input_validates_strictly(self):
        fx = self._fixture()
        uri = "file:///tmp/synthetic-brain/plan.md"
        wrapped_approval = (
            f"Comments on artifact URI: {uri}\n\n"
            "The user has approved this document.\n\n\n"
            "<USER_REQUEST>\n\n</USER_REQUEST>"
        )
        origin = message((1, TRAJECTORY), (2, 0), (3, 0), (4, SESSION))
        start = message((1, SECONDS), (2, 0))
        lifecycle = message((1, message((1, 3), (2, start))))
        user_meta = message((1, start), (3, 4), (12, FIRST), (20, origin), (26, lifecycle))
        comment_blob = message((1, uri), (7, 1))  # ArtifactComment(artifact_uri, approval_status=APPROVED)
        user_payload = message((7, comment_blob), (18, desktop_spec()))
        user_step = message((1, 14), (4, 3), (5, user_meta), (19, user_payload))
        fx.db.execute("UPDATE steps SET metadata=?, step_payload=? WHERE idx=0", (user_meta, user_step))
        fx.db.execute("UPDATE gen_metadata SET data=? WHERE idx=0",
                      (fx.invocation(FIRST, 1, wrapped_approval, 0),))
        fx.db.commit()
        fx.logs[0]["content"] = wrapped_approval
        fx.write_logs()

        obs = fx.result()
        self.assertEqual(obs.state, "workspace_verified", obs)
        proj = fx.reader.snapshot_for_inheritance(fx.thread)
        self.assertEqual(proj.messages[0].text, "[User approved artifact]")
        self.assertNotIn("file:///", proj.messages[0].text)

        # Case 2: Artifact comment WITH non-empty user_response (field 2).
        wrapped_with_body = (
            f"Comments on artifact URI: {uri}\n\n"
            "Comment: looks good\n\n"
            "<USER_REQUEST>\nproceed with step 2\n</USER_REQUEST>"
        )
        comment_with_note = message((1, uri), (4, "looks good"), (7, 1))
        user_payload2 = message((2, "proceed with step 2"), (7, comment_with_note), (18, desktop_spec()))
        user_step2 = message((1, 14), (4, 3), (5, user_meta), (19, user_payload2))
        fx.db.execute("UPDATE steps SET step_payload=? WHERE idx=0", (user_step2,))
        fx.db.execute("UPDATE gen_metadata SET data=? WHERE idx=0",
                      (fx.invocation(FIRST, 1, wrapped_with_body, 0),))
        fx.db.commit()
        fx.logs[0]["content"] = wrapped_with_body
        fx.write_logs()
        self.assertEqual(fx.result().state, "workspace_verified")
        self.assertEqual(fx.reader.snapshot_for_inheritance(fx.thread).messages[0].text, "proceed with step 2")

        # Forged: empty field 2 WITHOUT field 7 artifact_comments MUST fail closed.
        forged_empty = message((18, desktop_spec()))
        fx.db.execute("UPDATE steps SET step_payload=? WHERE idx=0",
                      (message((1, 14), (4, 3), (5, user_meta), (19, forged_empty)),))
        fx.db.commit()
        self.assertEqual(fx.result().reason, "native_visible_message_mismatch")

        # Forged: artifact_uri not matching transcript MUST fail closed.
        forged_uri = message((7, message((1, "file:///tmp/other/plan.md"), (7, 1))), (18, desktop_spec()))
        fx.db.execute("UPDATE steps SET step_payload=? WHERE idx=0",
                      (message((1, 14), (4, 3), (5, user_meta), (19, forged_uri)),))
        fx.db.commit()
        self.assertEqual(fx.result().reason, "native_visible_message_mismatch")


if __name__ == "__main__":
    unittest.main()
