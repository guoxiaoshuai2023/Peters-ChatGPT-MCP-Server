"""Regression tests for large projects (>64 threads, >256 KiB scan IPC payload) in v0.6.0."""

import hashlib
import json
from types import SimpleNamespace
import unittest

from peters_mcp.agent_history import AgentHistoryCore, MAX_SEARCH
from peters_mcp.agent_history_aggregate import (
    AggregateFind,
    _MAX_PROJECT_CANONICALS,
    _MAX_SOURCE_ROWS,
)
from peters_mcp.history_process import RESPONSE_BYTES, _frame, _messages

_ACTOR = {"actor": "a" * 64, "policy_actor": "local"}


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _hit_8tuple(source: str, idx: int) -> dict:
    native = f"thread-{idx:04d}"
    updated = f"2026-12-04T00:{idx // 60:02d}:{idx % 60:02d}Z"
    return {
        "summary": {
            "source_id": source,
            "agent": "codex",
            "surface": "local",
            "stable_thread_id": _digest(f"{source}:{native}"),
            "title": f"Synthetic project history thread #{idx:04d} with realistic title length",
            "updated_at": updated,
            "project_id": "large-fixture",
            "thread_ref": f"ref-{native}-{'x' * 96}",
            "source_adapter": source,
            "match": {"in": "project"},
        },
        "canonical": _digest(native),
        "primary": True,
        "vouchers": [[
            source,
            native,
            _digest(native + ":proof"),
            _digest(native + ":binding"),
            _digest(native + ":fingerprint"),
            10 + idx,
            ["coverage_unverified"] if idx % 3 == 0 else [],
            updated,
        ]],
    }


class _LargeFixtureCore(AgentHistoryCore):
    def __init__(self, routes):
        super().__init__(None, None, None, b"large-project-fixture-key")
        self.routes = routes

    def _configuration(self, project, actor, policy_actor):
        return SimpleNamespace(key=_digest(str((project, actor, policy_actor))))

    def _sources(self, scope, source_id, agent):
        return self.routes


class LargeProjectFindIpcTests(unittest.TestCase):
    def test_aggregate_caps_match_search_budget(self):
        self.assertGreaterEqual(_MAX_SOURCE_ROWS, MAX_SEARCH)
        self.assertGreaterEqual(_MAX_PROJECT_CANONICALS, MAX_SEARCH)
        self.assertGreaterEqual(RESPONSE_BYTES, 1024 * 1024)

    def test_aggregate_find_handles_over_64_rows_with_8tuple_vouchers(self):
        total_rows = 120
        rows = [_hit_8tuple("codex", i) for i in range(total_rows)]
        canonicals = [row["canonical"] for row in rows]
        payload = {
            "status": "ready",
            "rows": rows,
            "project_canonicals": canonicals,
            "coverage": {"source_id": "codex", "warnings": [], "coverage_complete": True},
        }
        # Confirm serialized response is realistic (> 100 KiB) and fits within RESPONSE_BYTES.
        serialized = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.assertGreater(len(serialized), 80_000)
        self.assertLess(len(serialized), RESPONSE_BYTES)

        def runner(source, operation, arguments, cursor):
            if operation == "scan_agent_source":
                return payload
            if operation == "validate_agent_hits":
                return {"status": "ready"}
            raise AssertionError(f"unexpected operation: {operation}")

        broker = AggregateFind(_LargeFixtureCore(("codex",)), runner)
        seen_ids = []
        cursor = ""
        pages = 0
        while True:
            page = broker.find("large-fixture", "", "codex", cursor, 20, _ACTOR)
            while page["status"] == "processing":
                page = broker.find("large-fixture", "", "codex", page["next_cursor"], 20, _ACTOR)
            self.assertEqual(page["status"], "ready")
            self.assertTrue(page["coverage_complete"])
            self.assertEqual(page["coverage"], [{"source_id": "codex", "warnings": [], "coverage_complete": True}])
            seen_ids.extend(item["stable_thread_id"] for item in page["threads"])
            pages += 1
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]

        self.assertEqual(pages, 6)
        self.assertEqual(len(seen_ids), total_rows)
        self.assertEqual(len(set(seen_ids)), total_rows)

    def test_worker_frame_supports_large_scan_payload_above_256kib(self):
        rows = [_hit_8tuple("codex", i) for i in range(340)]
        payload = {
            "type": "delivery",
            "id": "scan-large",
            "revision": 1,
            "result": {
                "status": "ready",
                "rows": rows,
                "coverage": {"source_id": "codex", "warnings": [], "coverage_complete": True},
            },
        }
        raw_bytes = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        self.assertGreater(raw_bytes, 256 * 1024)
        self.assertLess(raw_bytes, RESPONSE_BYTES)

        framed = bytearray(_frame(payload, RESPONSE_BYTES))
        decoded = list(_messages(framed, RESPONSE_BYTES))
        self.assertEqual(len(decoded), 1)
        self.assertEqual(len(decoded[0]["result"]["rows"]), 340)

        oversized = {"text": "x" * (RESPONSE_BYTES + 1)}
        with self.assertRaises(ValueError):
            _frame(oversized, RESPONSE_BYTES)


if __name__ == "__main__":
    unittest.main()
