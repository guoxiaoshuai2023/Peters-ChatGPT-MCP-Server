"""Regression tests for v0.6.1 local private path and file:// URI redaction.

Verifies:
1. _safe_text() redacts file:///Users/demo/..., file://localhost/Users/demo/...,
   uppercase FILE:///Users/demo/..., markdown [label](file:///Users/demo/...),
   bare /Users/demo/..., //Users/demo/..., and all configured _LOCAL_PREFIXES
   (/Users, /home, /private/var, /Volumes) to [REDACTED LOCAL PATH].
2. Normal web URLs (https://..., http://...), lowercase API paths (/users/...),
   and relative paths (../Users/demo/...) are NOT falsely redacted.
3. Visible assistant text and UI-visible task completion notifications remain
   intact (only the local private file:// log path is redacted), preserving
   message count, pagination, and turn fidelity.
"""

from __future__ import annotations

import unittest

from peters_mcp.agent_history import _safe_text
from peters_mcp.agent_history_source import Message, Projection, Thread


class TestV061LocalPathRedaction(unittest.TestCase):
    def test_file_uri_variants_are_redacted(self):
        cases = [
            (
                "Log: file:///Users/demo/.agent/brain/thread-1/.system_generated/tasks/task-1.log",
                "Log: [REDACTED LOCAL PATH]",
            ),
            (
                "See [report.md](file:///Users/demo/My%20Workspace/private/report.md#L1-L20) for details.",
                "See [report.md]([REDACTED LOCAL PATH]) for details.",
            ),
            (
                "Host path file://localhost/Users/demo/secret.txt and FILE:///home/alice/.config/log.txt",
                "Host path [REDACTED LOCAL PATH] and [REDACTED LOCAL PATH]",
            ),
            (
                "Temp file:///private/var/folders/ab/cd/T/run.log and file:///Volumes/Work/notes.md",
                "Temp [REDACTED LOCAL PATH] and [REDACTED LOCAL PATH]",
            ),
            (
                "Bare /Users/demo/repo/file.py and double-slash //Users/demo/repo/other.py",
                "Bare [REDACTED LOCAL PATH] and double-slash [REDACTED LOCAL PATH]",
            ),
            (
                "Inline `file:///Users/demo/.agent/logs/out.log` and <file:///Users/demo/.agent/a.log>",
                "Inline `[REDACTED LOCAL PATH]` and <[REDACTED LOCAL PATH]>",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                safe = _safe_text(raw)
                self.assertEqual(safe, expected)
                self.assertNotIn("/Users/", safe)
                self.assertNotIn("/home/", safe)
                self.assertNotIn("/private/var/", safe)
                self.assertNotIn("/Volumes/", safe)
                self.assertNotIn("demo", safe)

    def test_web_urls_and_relative_paths_are_preserved(self):
        text = (
            "PR https://github.com/example-org/example-repo/pull/18 and "
            "https://example.com/Users/demo/avatar.png and "
            "https://home/example/dashboard and http://Volumes/status and "
            "GET /users/profile and relative ../Users/demo/readme.md and ./home/example/index.html"
        )
        self.assertEqual(_safe_text(text), text)

    def test_visible_notification_keeps_prose_and_redacts_only_private_log_path(self):
        notification_body = (
            "Task finished cleanly on https://github.com/example-org/repo/actions/runs/123.\n"
            "Summary: 12/12 checks passed.\n"
            "Log: file:///Users/demo/.agent/brain/sess-1/.system_generated/tasks/task-99.log\n"
            "Next step: proceed to verification."
        )
        safe = _safe_text(notification_body)
        self.assertIn("https://github.com/example-org/repo/actions/runs/123", safe)
        self.assertIn("Summary: 12/12 checks passed.", safe)
        self.assertIn("Log: [REDACTED LOCAL PATH]", safe)
        self.assertIn("Next step: proceed to verification.", safe)
        self.assertNotIn("demo", safe)
        self.assertNotIn(".agent/brain", safe)

    def test_normal_messages_without_local_paths_are_byte_identical(self):
        plain = "All 6 authorized projects passed discovery with 0 errors and 100% fidelity."
        self.assertEqual(_safe_text(plain), plain)

    def test_projection_messages_preserve_count_positions_and_turns_with_redaction(self):
        from peters_mcp.agent_history import AgentHistoryCore

        class _DummyPolicy:
            mode = "v2"
            version = 2

        core = AgentHistoryCore(_DummyPolicy(), None, None, b"0" * 32)
        thread = Thread(
            native_id="thread-1",
            agent="antigravity",
            title="Check file:///Users/demo/private/title.md",
            updated_at="2026-12-04T00:00:00Z",
        )
        projection = Projection(
            messages=(
                Message(role="user", text="Run check", position="step:1", turn_id="t1"),
                Message(
                    role="assistant",
                    text=(
                        "Check complete.\n"
                        "Report: [notes.md](file:///Users/demo/Workspace/notes.md)\n"
                        "Log: file:///Users/demo/.agent/brain/id/.system_generated/tasks/t1.log"
                    ),
                    position="step:2",
                    turn_id="t1",
                ),
                Message(
                    role="assistant",
                    text="Visible follow-up notification without local paths.",
                    position="step:3",
                    turn_id="t1",
                ),
            ),
            identity="id-1",
            revision="rev-1",
            title=thread.title,
            latest_turn_id="t1",
        )
        record = core._record("antigravity", thread, projection, "ctx", ("antigravity", "thread-1"), "antigravity")
        self.assertEqual(len(record.entries), 3)
        self.assertEqual([e.position for e in record.entries], ["step:1", "step:2", "step:3"])
        self.assertEqual([e.turn_id for e in record.entries], ["t1", "t1", "t1"])
        self.assertEqual(record.title, "Check [REDACTED LOCAL PATH]")
        self.assertEqual(
            record.entries[1].text,
            "Check complete.\nReport: [notes.md]([REDACTED LOCAL PATH])\nLog: [REDACTED LOCAL PATH]",
        )
        self.assertEqual(record.entries[2].text, "Visible follow-up notification without local paths.")


if __name__ == "__main__":
    unittest.main()
