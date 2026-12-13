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

            # Build conversations/<cid>.db with real native fields (USER_INPUT field 2/3/9,
            # PLANNER_RESPONSE field 1/8 + private thinking field 3) AND unknown field 41!
            db = sqlite3.connect(ag / "conversations" / f"{cid}.db")
            db.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, step_payload BLOB)")
            user_meta = _pb_varint(3, 4)  # source=USER_EXPLICIT
            user_slot = _pb_bytes(2, b"Hello from DB fallback") + _pb_bytes(41, b"unknown_field_41_value")
            user_payload = _pb_varint(1, 14) + _pb_varint(4, 3) + _pb_bytes(5, user_meta) + _pb_bytes(19, user_slot)

            # Attachment-only user message using real field 9 (Media: field 1=mime, field 5=uri)
            media_item = _pb_bytes(1, b"image/png") + _pb_bytes(5, b"file:///private/local/secret.png")
            attach_slot = _pb_bytes(9, media_item)
            attach_payload = _pb_varint(1, 14) + _pb_varint(4, 3) + _pb_bytes(5, user_meta) + _pb_bytes(19, attach_slot)

            # Structured item fallback (field 3): SlashCommandScopeItem (field 27) + plain text item!
            slash_info = _pb_bytes(1, b"grill-me") + _pb_varint(3, 1)
            slash_scope = _pb_bytes(27, _pb_bytes(1, slash_info))
            struct_item_cmd = _pb_bytes(2, slash_scope)
            struct_item_txt = _pb_bytes(1, b" review this plan")
            struct_slot = _pb_bytes(3, struct_item_cmd) + _pb_bytes(3, struct_item_txt)
            struct_payload = _pb_varint(1, 14) + _pb_varint(4, 5) + _pb_bytes(5, user_meta) + _pb_bytes(19, struct_slot)

            pr_meta = _pb_varint(3, 2)  # source=MODEL
            pr_slot = _pb_bytes(1, b"Public reply from DB") + _pb_bytes(3, b"SECRET_THINKING_BLOB") + _pb_bytes(41, b"unknown_41")
            pr_payload = _pb_varint(1, 15) + _pb_varint(4, 3) + _pb_bytes(5, pr_meta) + _pb_bytes(20, pr_slot)

            # Also an unknown step_type=999
            db.execute("INSERT INTO steps VALUES (0, 14, 3, ?, ?)", (user_meta, user_payload))
            db.execute("INSERT INTO steps VALUES (1, 999, 3, ?, ?)", (b"", _pb_varint(1, 999)))
            db.execute("INSERT INTO steps VALUES (2, 15, 3, ?, ?)", (pr_meta, pr_payload))
            db.execute("INSERT INTO steps VALUES (3, 14, 3, ?, ?)", (user_meta, attach_payload))
            db.execute("INSERT INTO steps VALUES (4, 14, 5, ?, ?)", (user_meta, struct_payload))
            db.commit()
            db.close()

            adapter = AntigravityAdapter(SourceRoot(ag), version="2.37.0")
            found = list(adapter.discover_project((str(proj),)))
            self.assertEqual(len(found), 1)
            from peters_mcp.agent_history_antigravity_native import capture
            obs, proj_res = capture(adapter, found[0])
            self.assertEqual(obs.state, "verified")
            self.assertEqual(proj_res.warnings, ())
            self.assertEqual(len(proj_res.messages), 4)
            self.assertEqual(proj_res.messages[0].text, "Hello from DB fallback")
            self.assertEqual(proj_res.messages[1].text, "Public reply from DB")
            self.assertEqual(proj_res.messages[2].text, "[Attachment-only user message: 1 attachment(s); image/png]")
            self.assertNotIn("secret.png", proj_res.messages[2].text)
            self.assertEqual(proj_res.messages[3].text, "/grill-me review this plan")
            self.assertNotIn("SECRET_THINKING_BLOB", proj_res.messages[1].text)

    def test_db_fallback_missing_status_col_and_pruned_slot_and_unknown_scope_report_partial(self):
        with tempfile.TemporaryDirectory(prefix="v060-ag-db-part-", dir="/private/tmp") as td:
            tdp = Path(td)
            os.chmod(tdp, 0o700)
            proj = tdp / "demo-project"
            proj.mkdir()
            ag = self._make_ag_root(tdp, user_version=3)
            cid = "22222222-3333-4444-5555-888888888888"

            conn = sqlite3.connect(ag / "conversation_summaries.db")
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (cid, "DB Partial Thread", 3, "2026-12-03T15:10:00Z", json.dumps([f"file://{proj}"]), "", 0, "", ""),
            )
            conn.commit()
            conn.close()

            # Table WITHOUT status column: must report status_column_missing even when protobuf field 4 == 3,
            # and must report partial on invalid UTF-8, empty ArtifactComment, unknown scope item, or pruned slot.
            db = sqlite3.connect(ag / "conversations" / f"{cid}.db")
            db.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, metadata BLOB, step_payload BLOB)")
            u_meta = _pb_varint(3, 4)
            # Step 0: valid finalized (field 4 = 3 in protobuf) with unknown scope item 99 + plain text
            unk_scope = _pb_bytes(99, b"unknown_chip")
            s0_slot = _pb_bytes(3, _pb_bytes(2, unk_scope)) + _pb_bytes(3, _pb_bytes(1, b"rest"))
            s0_pay = _pb_varint(1, 14) + _pb_varint(4, 3) + _pb_bytes(5, u_meta) + _pb_bytes(19, s0_slot)
            # Step 1: finalized compacted step with pruned empty slot 19
            s1_pay = _pb_varint(1, 14) + _pb_varint(4, 5) + _pb_bytes(5, u_meta)
            # Step 2: missing status in BOTH column and protobuf -> must be omitted with warning
            s2_pay = _pb_varint(1, 14) + _pb_bytes(5, u_meta) + _pb_bytes(19, _pb_bytes(2, b"NO_STATUS"))
            db.execute("INSERT INTO steps VALUES (0, 14, ?, ?)", (u_meta, s0_pay))
            db.execute("INSERT INTO steps VALUES (1, 14, ?, ?)", (u_meta, s1_pay))
            db.execute("INSERT INTO steps VALUES (2, 14, ?, ?)", (u_meta, s2_pay))
            db.commit()
            db.close()

            adapter = AntigravityAdapter(SourceRoot(ag), version="2.37.0")
            found = list(adapter.discover_project((str(proj),)))
            from peters_mcp.agent_history_antigravity_native import capture
            obs, proj_res = capture(adapter, found[0])
            self.assertEqual([m.text for m in proj_res.messages], ["rest"])
            self.assertEqual(obs.state, "partial")
            self.assertIn("status_column_missing", proj_res.warnings)
            self.assertIn("partial_records_skipped", proj_res.warnings)

            # Separate isolated DB tests: invalid UTF-8 tail & empty ArtifactComment MUST BOTH report partial!
            for label, cid_case, slot_bytes, expected_len in (
                ("bad_utf8", "22222222-3333-4444-5555-888888888881", _pb_bytes(3, _pb_bytes(1, b"hello\xff")), 1),
                ("empty_comment", "22222222-3333-4444-5555-888888888882", _pb_bytes(7, b""), 0),
            ):
                with self.subTest(label=label):
                    with sqlite3.connect(ag / "conversation_summaries.db") as cidx:
                        cidx.execute(
                            "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (cid_case, label, 1, "2026-12-03T15:10:00Z", json.dumps([f"file://{proj}"]), "", 0, "", ""),
                        )
                        cidx.commit()
                    cdb = sqlite3.connect(ag / "conversations" / f"{cid_case}.db")
                    cdb.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, step_payload BLOB)")
                    pay = _pb_varint(1, 14) + _pb_varint(4, 3) + _pb_bytes(5, u_meta) + _pb_bytes(19, slot_bytes)
                    cdb.execute("INSERT INTO steps VALUES (0, 14, 3, ?, ?)", (u_meta, pay))
                    cdb.commit()
                    cdb.close()
                    obs_c, proj_c = capture(adapter, adapter.describe(cid_case))
                    self.assertEqual(obs_c.state, "partial", (label, obs_c, proj_c.warnings))
                    self.assertIn("partial_records_skipped", proj_c.warnings)
                    self.assertEqual(len(proj_c.messages), expected_len)

    def test_db_fallback_rejects_unverified_source_and_unfinished_status_honestly(self):
        with tempfile.TemporaryDirectory(prefix="v060-ag-db-unv-", dir="/private/tmp") as td:
            tdp = Path(td)
            os.chmod(tdp, 0o700)
            proj = tdp / "demo-project"
            proj.mkdir()
            ag = self._make_ag_root(tdp, user_version=3)
            cid = "22222222-3333-4444-5555-777777777777"

            conn = sqlite3.connect(ag / "conversation_summaries.db")
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (cid, "DB Unverified Source Thread", 3, "2026-12-03T15:10:00Z", json.dumps([f"file://{proj}"]), "", 0, "", ""),
            )
            conn.commit()
            conn.close()

            db = sqlite3.connect(ag / "conversations" / f"{cid}.db")
            db.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, metadata BLOB, step_payload BLOB)")
            # Step 0: valid explicit user input
            u_meta = _pb_varint(3, 4)
            u_slot = _pb_bytes(2, b"Explicit user prompt")
            u_pay = _pb_varint(1, 14) + _pb_varint(4, 3) + _pb_bytes(5, u_meta) + _pb_bytes(19, u_slot)
            # Step 1: missing source metadata (source=0) -> MUST NOT be promoted to public!
            unv_slot = _pb_bytes(2, b"UNVERIFIED_SOURCE_MUST_NOT_LEAK")
            unv_pay = _pb_varint(1, 14) + _pb_varint(4, 3) + _pb_bytes(19, unv_slot)
            # Step 2: running assistant step (status=2) -> MUST be omitted with unfinished_messages_omitted!
            a_meta = _pb_varint(3, 2)
            a_slot = _pb_bytes(1, b"UNFINISHED_DRAFT")
            a_pay = _pb_varint(1, 15) + _pb_varint(4, 2) + _pb_bytes(5, a_meta) + _pb_bytes(20, a_slot)
            db.execute("INSERT INTO steps VALUES (0, 14, 3, ?, ?)", (u_meta, u_pay))
            db.execute("INSERT INTO steps VALUES (1, 14, 3, ?, ?)", (b"", unv_pay))
            db.execute("INSERT INTO steps VALUES (2, 15, 2, ?, ?)", (a_meta, a_pay))
            db.commit()
            db.close()

            adapter = AntigravityAdapter(SourceRoot(ag), version="2.37.0")
            found = list(adapter.discover_project((str(proj),)))
            from peters_mcp.agent_history_antigravity_native import capture
            obs, proj_res = capture(adapter, found[0])
            self.assertEqual([m.text for m in proj_res.messages], ["Explicit user prompt"])
            self.assertEqual(obs.state, "partial")
            self.assertIn("unverified_source_omitted", proj_res.warnings)
            self.assertIn("unfinished_messages_omitted", proj_res.warnings)

    def test_user_request_envelope_unwrapping_and_verbatim_preservation(self):
        with tempfile.TemporaryDirectory(prefix="v060-ag-wrap-", dir="/private/tmp") as td:
            tdp = Path(td)
            os.chmod(tdp, 0o700)
            proj = tdp / "demo-project"
            proj.mkdir()
            ag = self._make_ag_root(tdp, user_version=3)
            cid = "33333333-4444-5555-6666-777777777777"

            conn = sqlite3.connect(ag / "conversation_summaries.db")
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (cid, "Envelope Thread", 4, "2026-12-03T15:10:00Z", json.dumps([f"file://{proj}"]), "", 0, "", ""),
            )
            conn.commit()
            conn.close()

            logs = ag / "brain" / cid / ".system_generated" / "logs"
            logs.mkdir(parents=True)
            rows = [
                # 0: Standard wrapped user request with ADDITIONAL_METADATA containing editor state
                {
                    "step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
                    "created_at": "2026-12-03T15:10:01Z",
                    "content": "<USER_REQUEST>\nReal user question\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nOpen file: /Users/alice/private.md\n</ADDITIONAL_METADATA>",
                },
                # 1: User typed literal </USER_REQUEST> inside wrapped body
                {
                    "step_index": 1, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
                    "created_at": "2026-12-03T15:10:02Z",
                    "content": "<USER_REQUEST>\nPlease inspect </USER_REQUEST> tag handling\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nhidden\n</ADDITIONAL_METADATA>",
                },
                # 2: Wrapped empty attachment-only message -> must become clean attachment placeholder
                {
                    "step_index": 2, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
                    "created_at": "2026-12-03T15:10:03Z",
                    "content": "<USER_REQUEST>\n\n</USER_REQUEST>\n<ADDITIONAL_METADATA>open-doc</ADDITIONAL_METADATA>",
                    "media": [{"mime_type": "image/png", "uri": "file:///Users/alice/img.png"}],
                },
                # 3: Plain unwrapped user prose mentioning <USER_REQUEST> mid-sentence
                {
                    "step_index": 3, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
                    "created_at": "2026-12-03T15:10:04Z",
                    "content": "How does <USER_REQUEST> work?",
                },
                # 4: Multi-line Comments on artifact URI prefix + wrapped body + USER_SETTINGS_CHANGE footer
                {
                    "step_index": 4, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
                    "created_at": "2026-12-03T15:10:05Z",
                    "content": "Comments on artifact URI: file:///Users/alice/plan.md\nLine 1 comment\n<USER_REQUEST>\nLooks great, ship it.\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nmeta\n</ADDITIONAL_METADATA>\n<USER_SETTINGS_CHANGE>\nsetting=1\n</USER_SETTINGS_CHANGE>",
                },
                # 5: Artifact approval with empty <USER_REQUEST> must emit [User approved artifact] and start turn:5
                {
                    "step_index": 5, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
                    "created_at": "2026-12-03T15:10:06Z",
                    "content": "Comments on artifact URI: file:///Users/alice/plan.md\n\nThe user has approved this document.\n\n<USER_REQUEST>\n\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nmeta\n</ADDITIONAL_METADATA>",
                },
                # 6: Subsequent assistant reply must belong to turn:5
                {
                    "step_index": 6, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
                    "created_at": "2026-12-03T15:10:07Z",
                    "content": "Proceeding with approved plan.",
                },
            ]
            (logs / "transcript_full.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

            adapter = AntigravityAdapter(SourceRoot(ag), version="2.37.0")
            thread = list(adapter.discover_project((str(proj),)))[0]
            proj_res = adapter.snapshot(thread)
            self.assertEqual([m.text for m in proj_res.messages], [
                "Real user question",
                "Please inspect </USER_REQUEST> tag handling",
                "[Attachment-only user message: 1 attachment(s); image/png]",
                "How does <USER_REQUEST> work?",
                "Looks great, ship it.",
                "[User approved artifact]",
                "Proceeding with approved plan.",
            ])
            self.assertEqual(proj_res.messages[5].turn_id, "turn:5")
            self.assertEqual(proj_res.messages[6].turn_id, "turn:5")
            for m in proj_res.messages:
                self.assertNotIn("ADDITIONAL_METADATA", m.text)
                self.assertNotIn("/Users/alice", m.text)

    def test_mixed_or_malformed_workspace_uris_and_excluded_related_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="v060-ag-ws-", dir="/private/tmp") as td:
            tdp = Path(td)
            os.chmod(tdp, 0o700)
            proj = tdp / "demo-project"
            proj.mkdir()
            ag = self._make_ag_root(tdp, user_version=3)
            cid_mixed = "44444444-5555-6666-7777-888888888888"
            cid_corrupt = "55555555-6666-7777-8888-999999999999"

            conn = sqlite3.connect(ag / "conversation_summaries.db")
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (cid_mixed, "Mixed WS", 1, "2026-12-03T15:10:00Z", json.dumps([f"file://{proj}", "vscode-remote://ssh/other"]), "", 0, "", ""),
            )
            conn.execute(
                "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (cid_corrupt, "Corrupt WS", 1, "2026-12-03T15:10:00Z", "NOT-VALID-JSON", "", 0, "", ""),
            )
            conn.commit()
            conn.close()

            logs = ag / "brain" / cid_mixed / ".system_generated" / "logs"
            logs.mkdir(parents=True)
            (logs / "transcript_full.jsonl").write_text(
                json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T15:10:01Z", "content": "hi"}) + "\n",
                encoding="utf-8",
            )

            adapter = AntigravityAdapter(SourceRoot(ag), version="2.37.0")
            found = list(adapter.discover_project((str(proj),)))
            self.assertEqual(len(found), 1)
            self.assertFalse(found[0].context_complete)
            self.assertFalse(adapter.project_partition_complete)
            self.assertIn("coverage_unverified", adapter.warnings)
            proj_res = adapter.snapshot(found[0])
            self.assertFalse(proj_res.context_complete)
            with self.assertRaises(AccessError) as ctx:
                adapter.snapshot_for_inheritance(found[0], excluded_related={cid_mixed})
            self.assertEqual(ctx.exception.code, "unauthorized")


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

            # 5. Live unrelated git repo AND live non-git directory are NEVER stolen via git continuity!
            self.assertIsNone(gidx.match_by_git_continuity(str(other_repo), ["https://github.com/example-org/demo-repo.git"], [sha]))
            live_nongit = tdp / "live-unrelated-nongit"
            live_nongit.mkdir()
            self.assertIsNone(gidx.match_by_git_continuity(str(live_nongit), ["https://github.com/example-org/demo-repo.git"], [sha]))

            # 5b. Multi-cwd Codex rollout with an unattributed missing secondary cwd MUST fail closed!
            codex_home_multi = tdp / "codex_home_multi"
            sdir_m = codex_home_multi / "sessions" / "2026" / "12" / "03"
            sdir_m.mkdir(parents=True)
            tid_m = "01a88888-1111-7222-8333-444444444444"
            roll_m = sdir_m / f"rollout-2026-12-03T10-00-00-{tid_m}.jsonl"
            unattributed_missing = str(tdp / "foreign-deleted-workspace")
            roll_m.write_text(
                "\n".join([
                    json.dumps({
                        "type": "session_meta",
                        "timestamp": "2026-12-03T10:00:00Z",
                        "payload": {
                            "id": tid_m,
                            "cwd": str(repo),
                            "timestamp": "2026-12-03T10:00:00Z",
                            "git": {"commit_hash": sha, "repository_url": "https://github.com/example-org/demo-repo.git"},
                        },
                    }),
                    json.dumps({
                        "type": "turn_context",
                        "timestamp": "2026-12-03T10:00:01Z",
                        "payload": {"turn_id": "t1", "cwd": unattributed_missing},
                    }),
                    json.dumps({
                        "type": "response_item",
                        "timestamp": "2026-12-03T10:00:02Z",
                        "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "cross-context"}]},
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            sdb_m = sqlite3.connect(codex_home_multi / "state_5.sqlite")
            sdb_m.execute(
                "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, "
                "updated_at INTEGER, archived INTEGER, created_at INTEGER, git_sha TEXT, git_branch TEXT, git_origin_url TEXT)"
            )
            sdb_m.execute(
                "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (tid_m, str(roll_m), str(repo), "Multi-cwd foreign", 1796350000, 0, 1796340000, sha, "main", ""),
            )
            sdb_m.commit()
            sdb_m.close()
            hcfg_m = tdp / "history-access-multi.json"
            hcfg_m.write_text(json.dumps({
                "version": 2, "codex_home": str(codex_home_multi), "state_db": "state_5.sqlite",
                "inherit_projects": True, "threads": [], "denied_threads": [],
            }), encoding="utf-8")
            hist_m = HistoryAccess(hcfg_m, catalog.projects, catalog=catalog)
            self.assertEqual(hist_m.find_codex_threads(project_id="demo-repo")["threads"], [])
            with self.assertRaises(AccessError):
                hist_m.read_codex_thread(thread_id=tid_m)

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

    def test_cross_project_shared_git_ambiguity_fails_closed_and_relocated_remove_preserves_turns(self):
        with tempfile.TemporaryDirectory(prefix="v060-r3-wt-", dir="/private/tmp") as td:
            tdp = Path(td).resolve()
            ra, rb = tdp / "repo-a", tdp / "repo-b"
            ra.mkdir()
            self._git(ra, "init")
            self._git(ra, "config", "user.email", "t@example.com")
            self._git(ra, "config", "user.name", "T")
            (ra / "a.txt").write_text("a\n", encoding="utf-8")
            self._git(ra, "add", "a.txt")
            self._git(ra, "commit", "-m", "shared")
            self._git(ra, "remote", "add", "origin", "https://github.com/example-org/shared-repo.git")
            sha_shared = self._git(ra, "rev-parse", "HEAD")

            # Clone ra -> rb so BOTH authorized projects share sha_shared & origin!
            subprocess.check_call(["git", "clone", "-q", str(ra), str(rb)])
            self._git(rb, "remote", "set-url", "origin", "https://github.com/example-org/shared-repo.git")

            # Unique commit on ra and unique commit + remote on rb
            (ra / "only-a.txt").write_text("only-a\n", encoding="utf-8")
            self._git(ra, "add", "only-a.txt")
            self._git(ra, "commit", "-m", "unique-a")
            sha_unique = self._git(ra, "rev-parse", "HEAD")

            self._git(rb, "config", "user.email", "t@example.com")
            self._git(rb, "config", "user.name", "T")
            (rb / "only-b.txt").write_text("only-b\n", encoding="utf-8")
            self._git(rb, "add", "only-b.txt")
            self._git(rb, "commit", "-m", "unique-b")
            sha_unique_b = self._git(rb, "rev-parse", "HEAD")

            cfg = tdp / "projects.json"
            cfg.write_text(json.dumps({"projects": [
                {"id": "proj-a", "name": "A", "root": str(ra)},
                {"id": "proj-b", "name": "B", "root": str(rb)},
            ]}), encoding="utf-8")
            cat = Catalog.from_config(cfg)
            gidx = ProjectGitIndex(cat, cat.repositories.discover_all())
            gone = str(tdp / "deleted-wt")
            # Shared commit & shared remote MUST fail closed as ambiguous EVEN when project_id="proj-a" is passed!
            self.assertIsNone(gidx.match_by_git_continuity(gone, [], [sha_shared], project_id="proj-a"))
            self.assertIsNone(gidx.match_by_git_continuity(gone, ["https://github.com/example-org/shared-repo.git"], [], project_id="proj-a"))
            # Contradictory commit evidence (proj-a + proj-b in either order) MUST fail closed!
            self.assertIsNone(gidx.match_by_git_continuity(gone, [], [sha_unique, sha_unique_b], project_id="proj-a"))
            self.assertIsNone(gidx.match_by_git_continuity(gone, [], [sha_unique_b, sha_unique], project_id="proj-a"))
            # Unique commit only in proj-a matches proj-a and fails closed for proj-b!
            self.assertEqual(gidx.match_by_git_continuity(gone, [], [sha_unique], project_id="proj-a")["project_id"], "proj-a")
            self.assertIsNone(gidx.match_by_git_continuity(gone, [], [sha_unique], project_id="proj-b"))

            # Real worktree add -> move -> new turns -> remove:
            # 1) With positive per-context Git evidence (state_5.sqlite cwd=wt_new + git_sha=sha_unique): readable!
            # 2) Without positive evidence for deleted wt_new: fails closed with association_unverified!
            wt_old, wt_new = tdp / "wt-old", tdp / "wt-new"
            self._git(ra, "worktree", "add", "-b", "feat/reloc", str(wt_old))
            self._git(ra, "worktree", "move", str(wt_old), str(wt_new))
            self._git(ra, "worktree", "remove", str(wt_new))
            self.assertFalse(wt_old.exists())
            self.assertFalse(wt_new.exists())

            codex_home = tdp / "codex_reloc"
            sdir = codex_home / "sessions" / "2026" / "12" / "04"
            sdir.mkdir(parents=True)
            tid = "01a77777-1111-7222-8333-444444444444"
            roll = sdir / f"rollout-2026-12-04T00-00-00-{tid}.jsonl"
            roll.write_text(
                "\n".join([
                    json.dumps({"type": "session_meta", "timestamp": "2026-12-04T00:00:00Z",
                                "payload": {"id": tid, "cwd": str(wt_old), "timestamp": "2026-12-04T00:00:00Z",
                                            "git": {"commit_hash": sha_unique}}}),
                    json.dumps({"type": "turn_context", "timestamp": "2026-12-04T00:00:01Z",
                                "payload": {"turn_id": "t1", "cwd": str(wt_old)}}),
                    json.dumps({"type": "response_item", "timestamp": "2026-12-04T00:00:02Z",
                                "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Turn 1"}]}}),
                    json.dumps({"type": "turn_context", "timestamp": "2026-12-04T00:01:01Z",
                                "payload": {"turn_id": "t2", "cwd": str(wt_new)}}),
                    json.dumps({"type": "response_item", "timestamp": "2026-12-04T00:01:02Z",
                                "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Turn 2 after move"}]}}),
                ]) + "\n",
                encoding="utf-8",
            )
            sdb = sqlite3.connect(codex_home / "state_5.sqlite")
            sdb.execute(
                "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, "
                "updated_at INTEGER, archived INTEGER, created_at INTEGER, git_sha TEXT, git_branch TEXT, git_origin_url TEXT)"
            )
            sdb.execute(
                "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (tid, str(roll), str(wt_new), "Relocated with sqlite git proof", 1796350000, 0, 1796340000, sha_unique, "feat/reloc", ""),
            )
            sdb.commit()
            sdb.close()
            hcfg = tdp / "hcfg.json"
            hcfg.write_text(json.dumps({
                "version": 2, "codex_home": str(codex_home), "state_db": "state_5.sqlite",
                "inherit_projects": True, "threads": [], "denied_threads": [],
            }), encoding="utf-8")
            hist = HistoryAccess(hcfg, cat.projects, catalog=cat)
            found = hist.find_codex_threads(project_id="proj-a")["threads"]
            self.assertEqual([t["thread_id"] for t in found], [tid])
            read = hist.read_codex_thread(thread_id=tid)
            self.assertEqual([e["text"] for e in read["entries"]], ["Turn 1", "Turn 2 after move"])

            # Without positive provenance for deleted wt_new (sqlite still points only at wt_old): MUST fail closed with association_unverified!
            sdb = sqlite3.connect(codex_home / "state_5.sqlite")
            sdb.execute("UPDATE threads SET cwd = ? WHERE id = ?", (str(wt_old), tid))
            sdb.commit()
            sdb.close()
            hist_unv = HistoryAccess(hcfg, cat.projects, catalog=cat)
            with self.assertRaises(AccessError) as ctx_unv:
                hist_unv.read_codex_thread(thread_id=tid)
            self.assertEqual(ctx_unv.exception.code, "association_unverified")

            # Same-project sparse fork after parent worktree removal: BOTH parent (2) and child (4) remain readable!
            wt_parent = tdp / "wt-parent-fork"
            self._git(ra, "worktree", "add", "-b", "feat/parent-fork", str(wt_parent))
            p_id = "01a77777-2222-7222-8333-444444444441"
            c_id = "01a77777-2222-7222-8333-444444444442"
            p_roll = sdir / f"rollout-2026-12-04T00-02-00-{p_id}.jsonl"
            p_lines = [
                json.dumps({"type": "session_meta", "timestamp": "2026-12-04T00:02:00Z",
                            "payload": {"id": p_id, "cwd": str(wt_parent), "timestamp": "2026-12-04T00:02:00Z",
                                        "git": {"commit_hash": sha_unique}}}),
                json.dumps({"type": "turn_context", "timestamp": "2026-12-04T00:02:01Z",
                            "payload": {"turn_id": "p1", "cwd": str(wt_parent)}}),
                json.dumps({"type": "response_item", "timestamp": "2026-12-04T00:02:02Z",
                            "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Parent Q"}]}}),
                json.dumps({"type": "response_item", "timestamp": "2026-12-04T00:02:03Z",
                            "payload": {"type": "message", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "Parent A"}]}}),
            ]
            p_raw = ("\n".join(p_lines) + "\n").encode("utf-8")
            p_roll.write_bytes(p_raw)
            c_roll = sdir / f"rollout-2026-12-04T00-03-00-{c_id}.jsonl"
            c_roll.write_text(
                "\n".join([
                    json.dumps({"type": "session_meta", "timestamp": "2026-12-04T00:03:00Z",
                                "payload": {"id": c_id, "cwd": str(ra), "timestamp": "2026-12-04T00:03:00Z",
                                            "forked_from_id": p_id,
                                            "history_base": {"thread_id": p_id, "end_ordinal_exclusive": len(p_lines), "end_byte_offset": len(p_raw)}}}),
                    json.dumps({"type": "turn_context", "timestamp": "2026-12-04T00:03:01Z",
                                "payload": {"turn_id": "c1", "cwd": str(ra)}}),
                    json.dumps({"type": "response_item", "timestamp": "2026-12-04T00:03:02Z",
                                "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Child Q"}]}}),
                    json.dumps({"type": "response_item", "timestamp": "2026-12-04T00:03:03Z",
                                "payload": {"type": "message", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "Child A"}]}}),
                ]) + "\n",
                encoding="utf-8",
            )
            sdb = sqlite3.connect(codex_home / "state_5.sqlite")
            sdb.execute("DELETE FROM threads WHERE id = ?", (tid,))
            sdb.execute("INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (p_id, str(p_roll), str(wt_parent), "Parent", 1796350100, 0, 1796340100, sha_unique, "feat/parent-fork", ""))
            sdb.execute("INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (c_id, str(c_roll), str(ra), "Child", 1796350200, 0, 1796340200, sha_unique, "main", ""))
            sdb.commit()
            sdb.close()
            # Remove parent worktree legally -> BOTH Parent (2 msgs) and Child (4 msgs) stay readable!
            self._git(ra, "worktree", "remove", str(wt_parent))
            hist_fork = HistoryAccess(hcfg, cat.projects, catalog=cat)
            found_fork = sorted(t["thread_id"] for t in hist_fork.find_codex_threads(project_id="proj-a")["threads"])
            self.assertEqual(found_fork, sorted([p_id, c_id]))
            self.assertEqual([e["text"] for e in hist_fork.read_codex_thread(thread_id=p_id)["entries"]], ["Parent Q", "Parent A"])
            self.assertEqual([e["text"] for e in hist_fork.read_codex_thread(thread_id=c_id)["entries"]], ["Parent Q", "Parent A", "Child Q", "Child A"])

            # Same-project fork whose removed parent lacks Git proof: child MUST fail closed with
            # association_unverified (NOT silently disappear under coverage_complete=True)!
            p_nogit_lines = [
                json.dumps({"type": "session_meta", "timestamp": "2026-12-04T00:02:00Z",
                            "payload": {"id": p_id, "cwd": str(wt_parent), "timestamp": "2026-12-04T00:02:00Z"}}),
                *p_lines[1:],
            ]
            p_roll.write_text("\n".join(p_nogit_lines) + "\n", encoding="utf-8")
            sdb = sqlite3.connect(codex_home / "state_5.sqlite")
            sdb.execute("UPDATE threads SET git_sha = '', git_origin_url = '' WHERE id = ?", (p_id,))
            sdb.commit()
            sdb.close()
            from peters_mcp.agent_history import AgentHistoryCore
            from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
            from peters_mcp.agent_history_generation import initialize_store
            from peters_mcp.agent_history_policy import AgentPolicy
            from peters_mcp.fs_identity import persistent_identity
            ctrl_f = tdp / "ctrl_fork"
            ctrl_f.mkdir(mode=0o700)
            os.chmod(codex_home, 0o700)
            doc_f = {
                "version": 2,
                "projects": [{"id": "proj-a", "name": "A", "root": str(ra), "directory_identity": persistent_identity(ra)}],
                "sources": {
                    "codex": {
                        "adapter": "codex", "root": str(codex_home), "format": "state_5",
                        "enabled": True, "instance_id": "cx-inst", "root_identity": persistent_identity(codex_home),
                    }
                },
                "legacy_history": {"codex_home": str(codex_home), "state_db": "state_5.sqlite", "tool_evidence": []},
            }
            st_f = initialize_store(ctrl_f / "gen")
            pvf, dgf = preview_activation(doc_f)
            activate_preview(st_f, pvf, dgf, initial=True)
            descf = ctrl_f / "policy.json"
            write_descriptor(descf, st_f)
            polf = AgentPolicy(descf, mode="v2")
            polf.scratch = ctrl_f / "scratch"
            polf.scratch.mkdir(mode=0o700)
            catf = Catalog.from_policy(polf)
            legf = HistoryAccess(None, catalog=catf, unified_policy=polf)
            self.addCleanup(legf.close)
            coref = AgentHistoryCore(polf, catf, legf, b"f" * 32)
            gen_f = coref._find("proj-a", "", "", "codex", "", 10, "b" * 64, "local")
            try:
                while True:
                    next(gen_f)
            except StopIteration as done_f:
                res_f = done_f.value
            self.assertEqual(res_f["threads"], [])
            self.assertFalse(res_f["coverage_complete"], res_f["coverage"])
            self.assertIn("association_unverified", res_f["coverage"][0]["warnings"])
            self.assertEqual(res_f["coverage"][0].get("unverified_project_candidates"), 1)


class ParameterErgonomicsTests(unittest.TestCase):
    def test_source_and_agent_alias_normalization_and_thread_ref_hint(self):
        from peters_mcp.agent_history_service import _normalize_agent_filter, _normalize_source_filter

        self.assertEqual(_normalize_source_filter("AntiGravity"), "antigravity")
        self.assertEqual(_normalize_source_filter("anti-gravity"), "antigravity")
        self.assertEqual(_normalize_source_filter(" AG "), "antigravity")
        self.assertEqual(_normalize_source_filter("Codex"), "codex")
        self.assertEqual(_normalize_source_filter("DeepSeek_Harness"), "deepseek")
        self.assertEqual(_normalize_source_filter("deepseek"), "deepseek")
        self.assertEqual(_normalize_agent_filter("DeepSeek_Harness"), "deepseek_harness")
        self.assertEqual(_normalize_agent_filter("deepseek"), "deepseek_harness")
        self.assertEqual(_normalize_agent_filter("AntiGravity"), "antigravity")
        self.assertEqual(_normalize_source_filter(""), "")


class StaticExceptionAndFindRevalidationTests(unittest.TestCase):
    def _drain(self, gen):
        try:
            while True:
                next(gen)
        except StopIteration as done:
            return done.value

    def test_v2_static_exception_pin_vs_monotonic_find_revalidation_and_deepseek_filter(self):
        from peters_mcp.agent_history import AgentHistoryCore
        from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
        from peters_mcp.agent_history_generation import initialize_store
        from peters_mcp.agent_history_policy import AgentPolicy
        from peters_mcp.agent_history_service import AgentHistoryService
        from peters_mcp.fs_identity import persistent_identity

        with tempfile.TemporaryDirectory(prefix="v060-r2-e2e-", dir="/private/tmp") as td:
            base = Path(td).resolve()
            os.chmod(base, 0o700)
            proj = base / "proj-outer"
            excluded_dir = proj / "private"
            ag_root = base / "ag-root"
            ds_root = base / "ds-root"
            codex_root = base / "codex-root"
            control = base / "control"
            for d in (proj, excluded_dir, ag_root / "brain", ag_root / "conversations", ds_root, codex_root / "sessions", control):
                d.mkdir(parents=True, mode=0o700)

            cid_live = "66666666-7777-8888-9999-aaaaaaaaaaaa"
            cid_pinned = "77777777-8888-9999-aaaa-bbbbbbbbbbbb"
            cid_excl = "88888888-9999-aaaa-bbbb-cccccccccccc"
            conn = sqlite3.connect(ag_root / "conversation_summaries.db")
            conn.execute(
                "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, "
                "last_modified_time TEXT, workspace_uris TEXT, parent_conversation_id TEXT, nesting_depth INTEGER, project_id TEXT)"
            )
            for cid, title, ws in (
                (cid_live, "Live Inherited Thread", [proj.as_uri()]),
                (cid_pinned, "Static Pinned Thread", [proj.as_uri()]),
                (cid_excl, "Excluded Subtree Thread", [excluded_dir.as_uri()]),
            ):
                conn.execute(
                    "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, '', 0, '')",
                    (cid, title, "2026-12-03T16:00:00Z", json.dumps(ws)),
                )
            conn.commit()
            conn.close()

            def _write_ag_log(cid, items):
                p = ag_root / "brain" / cid / ".system_generated" / "logs"
                p.mkdir(parents=True, exist_ok=True)
                f = p / "transcript_full.jsonl"
                f.write_text("\n".join(json.dumps(x) for x in items) + "\n", encoding="utf-8")
                return f

            live_log = _write_ag_log(cid_live, [
                {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:01Z", "content": "<USER_REQUEST>\nHello live\n</USER_REQUEST>\n<ADDITIONAL_METADATA>x</ADDITIONAL_METADATA>"},
                {"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-03T16:00:02Z", "content": "Live reply 1"},
            ])
            pinned_log = _write_ag_log(cid_pinned, [
                {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:01Z", "content": "Pinned original"},
            ])
            _write_ag_log(cid_excl, [
                {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:01Z", "content": "Secret excluded"},
            ])

            # DeepSeek v4 session in proj (2-level layout: <_project_key(cwd)>/<session-id>/session.v4.jsonl.zstd)
            from peters_mcp.agent_history_deepseek import _project_key
            from tests.test_agent_history_deepseek import assistant as ds_assistant, event as ds_event, frame as ds_frame, header as ds_header, user as ds_user
            ds_id = "ds-session-001"
            ds_dir = ds_root / _project_key(str(proj)) / ds_id
            ds_dir.mkdir(parents=True, mode=0o700)
            (ds_dir / "session.v4.jsonl.zstd").write_bytes(
                ds_frame(ds_header(ds_id, str(proj)))
                + ds_frame(
                    ds_event(0, "turn/start", {"turn": 1}),
                    ds_user(1, "DeepSeek query"),
                    ds_assistant(2, "DeepSeek answer"),
                    ds_event(3, "turn/end", {"turn": 1, "reason": {"kind": "completed"}}),
                )
            )

            # Compute exact static exception pin for cid_pinned
            ag_adapter = AntigravityAdapter(SourceRoot(ag_root), "2.37.0")
            pinned_snap = ag_adapter.snapshot(ag_adapter.describe(cid_pinned))
            doc = {
                "version": 2,
                "projects": [{
                    "id": "outer",
                    "name": "Outer",
                    "root": str(proj),
                    "exclude": ["private"],
                    "directory_identity": persistent_identity(proj),
                }],
                "sources": {
                    "antigravity": {
                        "adapter": "antigravity",
                        "root": str(ag_root),
                        "format": "2.37.0",
                        "enabled": True,
                        "instance_id": "ag-inst",
                        "root_identity": persistent_identity(ag_root),
                        "exceptions": {
                            cid_pinned: {
                                "project_id": "outer",
                                "source_identity": pinned_snap.identity,
                                "source_revision": pinned_snap.revision,
                                "project_fingerprint": "",  # filled below after catalog discovery
                            }
                        },
                    },
                    "deepseek": {
                        "adapter": "deepseek_harness",
                        "root": str(ds_root),
                        "format": "0.2.2-rc.3",
                        "enabled": True,
                        "instance_id": "ds-inst",
                        "root_identity": persistent_identity(ds_root),
                    },
                },
                "legacy_history": None,
            }
            # Determine project_fingerprint via Catalog
            tmp_cfg = base / "tmp-cat.json"
            tmp_cfg.write_text(json.dumps({"projects": [{"id": "outer", "name": "Outer", "root": str(proj), "exclude": ["private"]}]}), encoding="utf-8")
            fp = Catalog.from_config(tmp_cfg).repositories.discover_all()["outer"]["fingerprint"]
            doc["sources"]["antigravity"]["exceptions"][cid_pinned]["project_fingerprint"] = fp

            store = initialize_store(control / "generations")
            pv, dg = preview_activation(doc)
            epoch1 = activate_preview(store, pv, dg, initial=True)
            desc = control / "policy.json"
            write_descriptor(desc, store)

            pol = AgentPolicy(desc, mode="v2")
            pol.scratch = base / "scratch"
            pol.scratch.mkdir(mode=0o700)
            cat = Catalog.from_policy(pol)
            legacy = HistoryAccess(None, catalog=cat, unified_policy=pol)
            self.addCleanup(legacy.close)
            core = AgentHistoryCore(pol, cat, legacy, b"k" * 32)
            actor = "a" * 64

            # 1. Outer exclude rule blocks cid_excl; cid_live + cid_pinned both visible!
            res = self._drain(core._find("outer", "", "", "antigravity", "", 20, actor, "local"))
            titles = {t["title"] for t in res["threads"]}
            self.assertEqual(titles, {"Live Inherited Thread", "Static Pinned Thread"})

            # 2. Mutating cid_pinned violates the exact static exception cut -> rejected!
            with open(pinned_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-03T16:01:00Z", "content": "Unapproved expansion"}) + "\n")
            res_after_pin_change = self._drain(core._find("outer", "", "", "antigravity", "", 20, actor, "local"))
            self.assertEqual([t["title"] for t in res_after_pin_change["threads"]], ["Live Inherited Thread"])

            # 2b. Legacy v0.5.x paired static exception (transcript.jsonl + transcript_full.jsonl)
            # preserves exact paired identity/revision cut and rejects mutation on EITHER file!
            cid_paired = "99999999-aaaa-bbbb-cccc-dddddddddddd"
            with sqlite3.connect(ag_root / "conversation_summaries.db") as c2:
                c2.execute(
                    "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, '', 0, '')",
                    (cid_paired, "Paired Static Pin", "2026-12-03T16:00:00Z", json.dumps([proj.as_uri()])),
                )
                c2.commit()
            p_dir = ag_root / "brain" / cid_paired / ".system_generated" / "logs"
            p_dir.mkdir(parents=True, exist_ok=True)
            compact_log = p_dir / "transcript.jsonl"
            full_log = p_dir / "transcript_full.jsonl"
            compact_log.write_text(
                json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:01Z", "content": "Paired user"}) + "\n"
                + json.dumps({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-03T16:00:02Z", "content": "trunc...", "truncated_fields": ["content"]}) + "\n",
                encoding="utf-8",
            )
            full_log.write_text(
                json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:01Z", "content": "Paired user"}) + "\n"
                + json.dumps({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-03T16:00:02Z", "content": "Full paired assistant reply"}) + "\n"
                + json.dumps({"step_index": 2, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:03Z", "content": "", "media": [{"mime_type": "image/png", "uri": "file:///Users/alice/x.png"}]}) + "\n"
                + json.dumps({"step_index": 3, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "CLEARED", "created_at": "2026-12-03T16:00:04Z", "content": "Cleared not in v059 static cut"}) + "\n"
                + json.dumps({"step_index": 4, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:05Z", "content": "Uncommitted tail without newline"}),
                encoding="utf-8",
            )
            paired_id, paired_rev = ag_adapter.paired_exception_pin(ag_adapter.describe(cid_paired))
            doc["sources"]["antigravity"]["exceptions"][cid_paired] = {
                "project_id": "outer",
                "source_identity": paired_id,
                "source_revision": paired_rev,
                "project_fingerprint": fp,
            }
            pv2, dg2 = preview_activation(doc, previous=(pv["document"], epoch1))
            activate_preview(store, pv2, dg2)
            res_paired = self._drain(core._find("outer", "Paired Static Pin", "", "antigravity", "", 10, actor, "local"))
            self.assertEqual([t["title"] for t in res_paired["threads"]], ["Paired Static Pin"])
            rd_paired = self._drain(core._read(res_paired["threads"][0]["thread_ref"], "all", "", "", 10, 4000, actor, "local"))
            self.assertEqual([e["text"] for e in rd_paired["entries"]], ["Paired user", "Full paired assistant reply"])
            # Mutate compact transcript -> paired pin MUST fail closed!
            with open(compact_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 2, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:05Z", "content": "Extra"}) + "\n")
            res_paired_mut = self._drain(core._find("outer", "Paired Static Pin", "", "antigravity", "", 10, actor, "local"))
            self.assertEqual(res_paired_mut["threads"], [])

            # 2c. Single compact-only static cut MUST omit records marked truncated_fields=["content"]
            # and record truncated_content_omitted (matching v0.5.9 single-log static semantics).
            cid_trunc = "99999999-aaaa-bbbb-cccc-eeeeeeeeeeee"
            with sqlite3.connect(ag_root / "conversation_summaries.db") as c3:
                c3.execute(
                    "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, '', 0, '')",
                    (cid_trunc, "Truncated Single Static", "2026-12-03T16:00:00Z", json.dumps([proj.as_uri()])),
                )
                c3.commit()
            t_dir = ag_root / "brain" / cid_trunc / ".system_generated" / "logs"
            t_dir.mkdir(parents=True, exist_ok=True)
            (t_dir / "transcript.jsonl").write_text(
                json.dumps({"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:01Z", "content": "Short question"}) + "\n"
                + json.dumps({"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-03T16:00:02Z", "content": "Truncated preview...", "truncated_fields": ["content"]}) + "\n",
                encoding="utf-8",
            )
            trunc_snap = ag_adapter.snapshot(ag_adapter.describe(cid_trunc), legacy_static_cut=True)
            self.assertEqual([m.text for m in trunc_snap.messages], ["Short question"])
            self.assertIn("truncated_content_omitted", trunc_snap.warnings)

            # 3. Monotonic append on cid_live passes find revalidation cleanly!
            prepared = self._drain(core._find("outer", "Hello live", "", "antigravity", "", 10, actor, "local"))
            with open(live_log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"step_index": 2, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:02:00Z", "content": "Appended message"}) + "\n")
            reval = self._drain(core.revalidate_result_iter("find_agent_threads", {"actor": actor, "policy_actor": "local"}, prepared))
            self.assertEqual(reval["status"], "ready")

            # 4. In-place edit of earlier message on cid_live MUST raise restart_required during find revalidation!
            prepared2 = self._drain(core._find("outer", "Hello live", "", "antigravity", "", 10, actor, "local"))
            _write_ag_log(cid_live, [
                {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE", "created_at": "2026-12-03T16:00:01Z", "content": "EDITED EARLIER MESSAGE"},
                {"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE", "created_at": "2026-12-03T16:00:02Z", "content": "Live reply 1"},
            ])
            with self.assertRaises(AccessError) as ctx_edit:
                self._drain(core.revalidate_result_iter("find_agent_threads", {"actor": actor, "policy_actor": "local"}, prepared2))
            self.assertEqual(ctx_edit.exception.code, "restart_required")

            # 5. DeepSeek canonical agent="deepseek_harness", agent="deepseek", and source_id="deepseek" ALL work via AgentHistoryService!
            service = AgentHistoryService(pol, legacy, local=True)
            service.start()
            self.addCleanup(service.close)
            for kwargs in (
                {"source_id": "deepseek"},
                {"agent": "deepseek_harness"},
                {"agent": "deepseek"},
                {"source_id": "deepseek", "agent": "deepseek_harness"},
            ):
                with self.subTest(**kwargs):
                    out = service.find_agent_threads(project_id="outer", **kwargs)
                    self.assertEqual(out["status"], "ready", out)
                    self.assertEqual(len(out["threads"]), 1, out)
                    self.assertEqual(out["threads"][0]["agent"], "deepseek_harness")


if __name__ == "__main__":
    unittest.main()
