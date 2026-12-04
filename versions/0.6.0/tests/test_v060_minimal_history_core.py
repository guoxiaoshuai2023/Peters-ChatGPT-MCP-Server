"""Permanent regression tests for v0.6.0 minimalist & continuous-availability history core."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

from peters_mcp.agent_history_antigravity import Adapter as AntigravityAdapter
from peters_mcp.agent_history_source import SourceRoot
from peters_mcp.catalog import AccessError, Catalog
from peters_mcp.git_continuity import ProjectGitIndex, normalize_git_url
from peters_mcp.history import HistoryAccess


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _pb_varint(field_no: int, value: int) -> bytes:
    return _encode_varint((field_no << 3) | 0) + _encode_varint(value)


def _pb_bytes(field_no: int, payload: bytes) -> bytes:
    return _encode_varint((field_no << 3) | 2) + _encode_varint(len(payload)) + payload


class MinimalAntiGravityReaderTests(unittest.TestCase):
    def _make_ag_root(self, td: Path, *, user_version: int = 4) -> Path:
        ag = td / "antigravity"
        ag.mkdir(mode=0o700)
        (ag / "conversations").mkdir(mode=0o700)
        (ag / "brain").mkdir(mode=0o700)
        conn = sqlite3.connect(ag / "conversation_summaries.db")
        conn.execute(f"PRAGMA user_version = {user_version}")
        conn.execute(
            """
            CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                title TEXT,
                step_count INTEGER,
                last_modified_time TEXT,
                workspace_uris TEXT,
                parent_conversation_id TEXT,
                nesting_depth INTEGER,
                project_id TEXT,
                future_extra_col TEXT
            )
            """
        )
        conn.commit()
        conn.close()
        return ag

    def test_future_version_and_index_lag_and_compacted_and_malformed_line_resilience(self):
        with tempfile.TemporaryDirectory(prefix="v060-ag-", dir="/private/tmp") as td:
            tdp = Path(td)
            os.chmod(tdp, 0o700)
            proj = tdp / "demo-project"
            proj.mkdir()
            ag = self._make_ag_root(tdp, user_version=9)
            cid = "11111111-2222-3333-4444-555555555555"

            # Insert with lagging step_count=1 while transcript actually has 6 steps!
            conn = sqlite3.connect(ag / "conversation_summaries.db")
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    cid,
                    "Resilient Active Thread",
                    1,
                    "2026-12-03T15:00:00Z",
                    json.dumps([f"file://{proj}"]),
                    "",
                    0,
                    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "v3-extra",
                ),
            )
            conn.commit()
            conn.close()

            logs = ag / "brain" / cid / ".system_generated" / "logs"
            logs.mkdir(parents=True)
            lines = [
                json.dumps({
                    "step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT",
                    "status": "CLEARED", "created_at": "2026-12-03T15:00:01Z",
                    "content": "First user message before /compact",
                }),
                json.dumps({
                    "step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE",
                    "status": "CLEARED", "created_at": "2026-12-03T15:00:02Z",
                    "thinking": "PRIVATE_REASONING_MUST_NOT_LEAK",
                    "content": "First public assistant reply.",
                }),
                json.dumps({
                    "step_index": 2, "source": "SYSTEM", "type": "SYSTEM_MESSAGE",
                    "status": "DONE", "created_at": "2026-12-03T15:00:03Z",
                    "content": "Unknown future system message (step 380 class)",
                }),
                "{corrupt middle json line",
                json.dumps({
                    "step_index": 4, "source": "USER_EXPLICIT", "type": "USER_INPUT",
                    "status": "DONE", "created_at": "2026-12-03T15:00:05Z",
                    "content": "",
                    "media": [{"mime_type": "image/png", "uri": "file:///tmp/x.png"}],
                }),
                json.dumps({
                    "step_index": 5, "source": "MODEL", "type": "PLANNER_RESPONSE",
                    "status": "DONE", "created_at": "2026-12-03T15:00:06Z",
                    "thinking": "ANOTHER_SECRET_THOUGHT",
                    "content": "Second public assistant reply after growth.",
                }),
            ]
            # Append an incomplete trailing write without newline to simulate live active chat!
            raw_text = "\n".join(lines) + "\n" + '{"step_index": 6, "type": "PLANNER_RESPONSE", "content": "partial'
            (logs / "transcript_full.jsonl").write_text(raw_text, encoding="utf-8")

            adapter = AntigravityAdapter(SourceRoot(ag), version="3.5.0-future")
            found = list(adapter.discover_project((str(proj),)))
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0].native_id, cid)

            projection = adapter.snapshot(found[0])
            self.assertEqual(len(projection.messages), 4)
            self.assertEqual([m.role for m in projection.messages], ["user", "assistant", "user", "assistant"])
            self.assertIn("First user message before /compact", projection.messages[0].text)
            self.assertEqual(projection.messages[1].text, "First public assistant reply.")
            self.assertIn("image/png", projection.messages[2].text)
            self.assertEqual(projection.messages[3].text, "Second public assistant reply after growth.")
            for m in projection.messages:
                self.assertNotIn("PRIVATE_REASONING_MUST_NOT_LEAK", m.text)
                self.assertNotIn("ANOTHER_SECRET_THOUGHT", m.text)
                self.assertNotIn("step 380", m.text)
            self.assertIn("partial_records_skipped", projection.warnings)
            self.assertIn("incomplete_tail_omitted", projection.warnings)
            self.assertEqual(projection.latest_turn_id, "turn:4")

    def test_db_only_fallback_ignores_unknown_fields_and_never_leaks_thinking(self):
        with tempfile.TemporaryDirectory(prefix="v060-ag-db-", dir="/private/tmp") as td:
            tdp = Path(td)
            os.chmod(tdp, 0o700)
            proj = tdp / "demo-project"
            proj.mkdir()
            ag = self._make_ag_root(tdp, user_version=3)
            cid = "22222222-3333-4444-5555-666666666666"

            conn = sqlite3.connect(ag / "conversation_summaries.db")
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (cid, "DB Only Thread", 2, "2026-12-03T15:10:00Z", json.dumps([f"file://{proj}"]), "", 0, "", ""),
            )
            conn.commit()
            conn.close()

            # Build conversations/<cid>.db with unknown field 41 & private thinking field 3!
            db = sqlite3.connect(ag / "conversations" / f"{cid}.db")
            db.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, step_payload BLOB)")
            user_meta = _pb_varint(3, 4)  # source=USER_EXPLICIT
            user_slot = _pb_bytes(1, b"Hello from DB fallback") + _pb_bytes(41, b"unknown_field_41_value")
            user_payload = _pb_varint(1, 14) + _pb_varint(4, 3) + _pb_bytes(5, user_meta) + _pb_bytes(19, user_slot)

            pr_meta = _pb_varint(3, 2)  # source=MODEL
            pr_slot = _pb_bytes(1, b"Public reply from DB") + _pb_bytes(3, b"SECRET_THINKING_BLOB") + _pb_bytes(41, b"unknown_41")
            pr_payload = _pb_varint(1, 15) + _pb_varint(4, 3) + _pb_bytes(5, pr_meta) + _pb_bytes(20, pr_slot)

            # Also an unknown step_type=999
            db.execute("INSERT INTO steps VALUES (0, 14, 3, ?, ?)", (user_meta, user_payload))
            db.execute("INSERT INTO steps VALUES (1, 999, 3, ?, ?)", (b"", _pb_varint(1, 999)))
            db.execute("INSERT INTO steps VALUES (2, 15, 3, ?, ?)", (pr_meta, pr_payload))
            db.commit()
            db.close()

            adapter = AntigravityAdapter(SourceRoot(ag), version="2.37.0")
            found = list(adapter.discover_project((str(proj),)))
            self.assertEqual(len(found), 1)
            proj_res = adapter.snapshot(found[0])
            self.assertEqual(len(proj_res.messages), 2)
            self.assertEqual(proj_res.messages[0].text, "Hello from DB fallback")
            self.assertEqual(proj_res.messages[1].text, "Public reply from DB")
            self.assertNotIn("SECRET_THINKING_BLOB", proj_res.messages[1].text)


class CodexGitWorktreeContinuityTests(unittest.TestCase):
    def _git(self, cwd: Path, *args: str) -> str:
        return subprocess.check_output(["git", "-C", str(cwd), *args], text=True, stderr=subprocess.DEVNULL).strip()

    def test_normalize_git_url(self):
        self.assertEqual(normalize_git_url("git@github.com:Owner/MyRepo.git"), "github.com/Owner/MyRepo")
        self.assertEqual(normalize_git_url("https://github.com/Owner/MyRepo.git"), "github.com/Owner/MyRepo")
        self.assertEqual(normalize_git_url("ssh://git@GITHUB.COM/Owner/MyRepo/"), "github.com/Owner/MyRepo")

    def test_legal_worktree_move_preserves_codex_thread_continuity_while_respecting_exclude_and_revocation(self):
        with tempfile.TemporaryDirectory(prefix="v060-wt-", dir="/private/tmp") as td:
            tdp = Path(td).resolve()
            repo = tdp / "authorized-repo"
            repo.mkdir()
            self._git(repo, "init")
            self._git(repo, "config", "user.email", "tester@example.com")
            self._git(repo, "config", "user.name", "Tester")
            (repo / "README.md").write_text("hello\n", encoding="utf-8")
            self._git(repo, "add", "README.md")
            self._git(repo, "commit", "-m", "init")
            self._git(repo, "remote", "add", "origin", "https://github.com/example-org/demo-repo.git")
            sha = self._git(repo, "rev-parse", "HEAD")

            # Create a linked worktree, record a thread in it, then legally move & remove the old path!
            old_wt = tdp / "old-worktree-location"
            new_wt = tdp / "new-worktree-location"
            self._git(repo, "worktree", "add", "-b", "feat/move-test", str(old_wt))
            self._git(repo, "worktree", "move", str(old_wt), str(new_wt))
            self.assertFalse(old_wt.exists())
            self.assertTrue(new_wt.exists())

            # Create an unrelated live git repo to ensure continuity never steals live unrelated repos.
            other_repo = tdp / "unrelated-live-repo"
            other_repo.mkdir()
            self._git(other_repo, "init")
            self._git(other_repo, "config", "user.email", "tester@example.com")
            self._git(other_repo, "config", "user.name", "Tester")
            (other_repo / "a.txt").write_text("other\n", encoding="utf-8")
            self._git(other_repo, "add", "a.txt")
            self._git(other_repo, "commit", "-m", "other")

            # Configure catalog with exclude=["private"]
            projects_cfg = tdp / "projects.json"
            projects_cfg.write_text(json.dumps({
                "projects": [{
                    "id": "demo-repo",
                    "name": "Demo Repo",
                    "root": str(repo),
                    "exclude": ["private"],
                }]
            }), encoding="utf-8")
            catalog = Catalog.from_config(projects_cfg)
            snapshots = catalog.repositories.discover_all()
            gidx = ProjectGitIndex(catalog, snapshots)

            # 1. Moved worktree old path matches via cryptographic commit containment!
            hit_sha = gidx.match_by_git_continuity(str(old_wt), [], [sha])
            self.assertIsNotNone(hit_sha)
            self.assertEqual(hit_sha["project_id"], "demo-repo")
            self.assertEqual(hit_sha["reason"], "git_commit_continuity")

            # 2. Moved worktree old path also matches via normalized remote URL!
            hit_url = gidx.match_by_git_continuity(str(old_wt), ["git@github.com:example-org/demo-repo.git"], [])
            self.assertIsNotNone(hit_url)
            self.assertEqual(hit_url["project_id"], "demo-repo")
            self.assertEqual(hit_url["reason"], "git_origin_continuity")

            # 3. Excluded subdir inside authorized repo is NEVER rescued!
            excluded_path = str(repo / "private" / "secret-work")
            self.assertTrue(gidx.is_explicitly_excluded(excluded_path))
            self.assertIsNone(gidx.match_by_git_continuity(excluded_path, ["https://github.com/example-org/demo-repo.git"], [sha]))
            self.assertIsNone(gidx.match_deleted_or_alias_subdir(excluded_path))

            # 4. Deleted non-excluded subdir inside authorized repo IS matched!
            deleted_sub = str(repo / "docs" / "removed-subdir")
            sub_hit = gidx.match_deleted_or_alias_subdir(deleted_sub)
            self.assertIsNotNone(sub_hit)
            self.assertEqual(sub_hit["project_id"], "demo-repo")

            # 5. Live unrelated git repo is NEVER stolen even if someone passed demo-repo's sha/url!
            self.assertIsNone(gidx.match_by_git_continuity(str(other_repo), ["https://github.com/example-org/demo-repo.git"], [sha]))

            # 6. End-to-end Codex HistoryAccess discovery + read on the moved worktree thread!
            codex_home = tdp / "codex_home"
            sessions_dir = codex_home / "sessions" / "2026" / "12" / "03"
            sessions_dir.mkdir(parents=True)
            tid = "01a99999-1111-7222-8333-444444444444"
            rollout = sessions_dir / f"rollout-2026-12-03T10-00-00-{tid}.jsonl"
            rollout.write_text(
                "\n".join([
                    json.dumps({
                        "type": "session_meta",
                        "timestamp": "2026-12-03T10:00:00Z",
                        "payload": {
                            "id": tid,
                            "cwd": str(old_wt),
                            "timestamp": "2026-12-03T10:00:00Z",
                            "git": {"commit_hash": sha, "branch": "feat/move-test"},
                        },
                    }),
                    json.dumps({
                        "type": "turn_context",
                        "timestamp": "2026-12-03T10:00:01Z",
                        "payload": {"turn_id": "t1", "cwd": str(old_wt)},
                    }),
                    json.dumps({
                        "type": "response_item",
                        "timestamp": "2026-12-03T10:00:02Z",
                        "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Migrated worktree question"}]},
                    }),
                    json.dumps({
                        "type": "future_unknown_record_type",
                        "timestamp": "2026-12-03T10:00:03Z",
                        "payload": {"anything": True},
                    }),
                    json.dumps({
                        "type": "response_item",
                        "timestamp": "2026-12-03T10:00:04Z",
                        "payload": {"type": "message", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "Migrated worktree answer"}]},
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            sdb = sqlite3.connect(codex_home / "state_5.sqlite")
            sdb.execute(
                """
                CREATE TABLE threads (
                    id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT,
                    updated_at INTEGER, archived INTEGER, created_at INTEGER,
                    git_sha TEXT, git_branch TEXT, git_origin_url TEXT
                )
                """
            )
            sdb.execute(
                "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (tid, str(rollout), str(old_wt), "Moved worktree thread", 1796350000, 0, 1796340000, sha, "feat/move-test", ""),
            )
            sdb.commit()
            sdb.close()

            hcfg = tdp / "history-access.json"
            hcfg.write_text(json.dumps({
                "version": 2,
                "codex_home": str(codex_home),
                "state_db": "state_5.sqlite",
                "inherit_projects": True,
                "threads": [],
                "denied_threads": [],
            }), encoding="utf-8")
            hist = HistoryAccess(hcfg, catalog.projects, catalog=catalog)
            found = hist.find_codex_threads(project_id="demo-repo")
            self.assertEqual(found["status"], "ready")
            self.assertEqual([t["thread_id"] for t in found["threads"]], [tid])
            read_res = hist.read_codex_thread(thread_id=tid)
            self.assertEqual(read_res["status"], "ready")
            texts = [e["text"] for e in read_res["entries"]]
            self.assertEqual(texts, ["Migrated worktree question", "Migrated worktree answer"])

            # 7. archived_sessions fallback: move rollout to archived_sessions/ without updating SQLite!
            arch_dir = codex_home / "archived_sessions"
            arch_dir.mkdir(exist_ok=True)
            shutil.move(str(rollout), str(arch_dir / rollout.name))
            read_arch = hist.read_codex_thread(thread_id=tid)
            self.assertEqual(read_arch["status"], "ready")
            self.assertEqual([e["text"] for e in read_arch["entries"]], ["Migrated worktree question", "Migrated worktree answer"])

            # 8. Revocation via denied_threads immediately blocks the migrated thread!
            hcfg.write_text(json.dumps({
                "version": 2,
                "codex_home": str(codex_home),
                "state_db": "state_5.sqlite",
                "inherit_projects": True,
                "threads": [],
                "denied_threads": [tid],
            }), encoding="utf-8")
            self.assertEqual(hist.find_codex_threads(project_id="demo-repo")["threads"], [])
            with self.assertRaises(AccessError):
                hist.read_codex_thread(thread_id=tid)


class ParameterErgonomicsTests(unittest.TestCase):
    def test_source_and_agent_alias_normalization_and_thread_ref_hint(self):
        from peters_mcp.agent_history_service import _normalize_agent_filter, _normalize_source_filter

        self.assertEqual(_normalize_source_filter("AntiGravity"), "antigravity")
        self.assertEqual(_normalize_source_filter("anti-gravity"), "antigravity")
        self.assertEqual(_normalize_source_filter(" AG "), "antigravity")
        self.assertEqual(_normalize_source_filter("Codex"), "codex")
        self.assertEqual(_normalize_agent_filter("DeepSeek_Harness"), "deepseek")
        self.assertEqual(_normalize_source_filter(""), "")


if __name__ == "__main__":
    unittest.main()
