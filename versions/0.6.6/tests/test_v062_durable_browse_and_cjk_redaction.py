"""Regression tests for v0.6.2:
1. Issue #22: CJK / non-ASCII adjacent local paths and file:// URIs are redacted cleanly
   while preserving surrounding prose, CJK punctuation, normal web URLs, and relative paths.
2. Issue #23 + P2-1: Lazy page-by-page browse (both explicit source_id and cross-source
   AggregateFind k-way refill) discovers >250 compressed Codex threads without hitting
   MAX_BROWSE_SECONDS / MAX_BODY_SCAN_BYTES / 256-row truncation or emitting resource_exhausted,
   while preserving exact ordering, mid-pagination revocation fail-closed, and bounded IPC.
3. Issue #23 supplementary: Cooperative & cached git_continuity warming yields between
   repos and shares the scope-bound ProjectGitIndex across transient reads so moved-worktree
   reads avoid repeated git forks and step timeouts under macOS Background QoS.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import unittest
from unittest import mock

try:
    import compression.zstd as zstd_mod  # Python 3.14+
except ImportError:
    import backports.zstd as zstd_mod  # Python 3.12

from peters_mcp.agent_history import AgentHistoryCore, _safe_text
from peters_mcp.agent_history_aggregate import AggregateFind
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.agent_history_service import AgentHistoryService
from peters_mcp.agent_history_source import Message, Projection, Thread
from peters_mcp.catalog import Catalog, Project
from peters_mcp.git_continuity import ProjectGitIndex
from peters_mcp.history import HistoryAccess


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), *args],
        stderr=subprocess.DEVNULL,
        text=True,
    ).strip()


def _init_repo(repo: Path, remote_url: str = "https://github.com/example/large-proj.git") -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "demo@example.com")
    _git(repo, "config", "user.name", "Demo")
    (repo / "README.md").write_text("# Synthetic Large Repo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial")
    _git(repo, "remote", "add", "origin", remote_url)
    return _git(repo, "rev-parse", "HEAD")


def _write_codex_rollout(
    codex_home: Path,
    tid: str,
    cwd: str,
    idx: int,
    *,
    archived: bool = False,
    compressed: bool = True,
    git_sha: str = "",
    git_url: str = "",
) -> Path:
    subdir = codex_home / ("archived_sessions" if archived else "sessions/2026/12/05")
    subdir.mkdir(parents=True, exist_ok=True)
    ts = f"2026-12-05T{idx // 3600:02d}:{(idx % 3600) // 60:02d}:{idx % 60:02d}Z"
    meta_payload = {"id": tid, "timestamp": ts, "cwd": cwd}
    if git_sha or git_url:
        meta_payload["git"] = {
            **({"commit_hash": git_sha} if git_sha else {}),
            **({"repository_url": git_url} if git_url else {}),
        }
    lines = [
        json.dumps({"timestamp": ts, "type": "session_meta", "payload": meta_payload}),
        json.dumps({
            "timestamp": ts,
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "user",
                "content": [{"type": "input_text", "text": f"Synthetic question for thread {idx:03d}"}],
            },
        }),
        json.dumps({
            "timestamp": ts,
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "assistant",
                "phase": "final_answer",
                "content": [{"type": "output_text", "text": f"Synthetic answer for thread {idx:03d}"}],
            },
        }),
    ]
    raw = ("\n".join(lines) + "\n").encode("utf-8")
    if compressed:
        path = subdir / f"rollout-2026-12-05T00-00-00-{tid}.jsonl.zst"
        path.write_bytes(zstd_mod.compress(raw))
    else:
        path = subdir / f"rollout-2026-12-05T00-00-00-{tid}.jsonl"
        path.write_bytes(raw)
    return path


def _build_codex_state_db(codex_home: Path, rows: list[tuple]) -> Path:
    db_path = codex_home / "state_5.sqlite"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                rollout_path TEXT NOT NULL,
                cwd TEXT NOT NULL,
                title TEXT,
                name TEXT,
                updated_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                archived INTEGER NOT NULL DEFAULT 0,
                git_sha TEXT,
                git_origin_url TEXT
            )
            """
        )
        conn.executemany(
            "INSERT INTO threads (id, rollout_path, cwd, title, name, updated_at, created_at, archived, git_sha, git_origin_url) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()
    return db_path


class TestV062CjkLocalPathRedaction(unittest.TestCase):
    def test_cjk_and_unicode_adjacent_local_paths_and_file_uris_are_redacted(self):
        cases = [
            (
                "你可以先阅读/Users/alice/Documents/work/2026-10-19/report.md 然后继续",
                "你可以先阅读[REDACTED LOCAL PATH] 然后继续",
            ),
            (
                "还有就是/Users/alice/Documents/kb 这个是我整理的方法论",
                "还有就是[REDACTED LOCAL PATH] 这个是我整理的方法论",
            ),
            (
                "请查看file:///Users/alice/Documents/work/report.md",
                "请查看[REDACTED LOCAL PATH]",
            ),
            (
                "请查看file://localhost/Users/alice/work/report.md，然后继续",
                "请查看[REDACTED LOCAL PATH]，然后继续",
            ),
            (
                "（见/Users/alice/我的文档/report.md）与「FILE:///home/demo/notes.md」",
                "（见[REDACTED LOCAL PATH]）与「[REDACTED LOCAL PATH]」",
            ),
            (
                "路径：/Users/alice/a.md；日志：/private/var/folders/ab/cd/T/run.log！",
                "路径：[REDACTED LOCAL PATH]；日志：[REDACTED LOCAL PATH]！",
            ),
            (
                "確認/Users/demo/project/file.py と 📌/Volumes/Work/data.json",
                "確認[REDACTED LOCAL PATH] と 📌[REDACTED LOCAL PATH]",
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
                self.assertNotIn("alice", safe)
                self.assertNotIn("demo", safe)

    def test_web_urls_relative_paths_and_cjk_prose_remain_intact(self):
        samples = [
            "见 https://github.com/example/repo/issues/1 与 docs/guide.md 说明",
            "参考 https://example.com/Users/alice/profile 和 src/Users/demo/file.py",
            "链接 https://例子.测试/Users/demo/index.html。",
            "文档 https://example.org/文档/Users/demo/index.html。",
            "参阅 `文档/Users/demo/index.html`。",
            "相对路径 ../Users/alice/readme.md 与 ./home/demo/index.html 与 my_file:///Users/alice/a.md",
            "正常中文句子，包含标点（括号）、书名号《规范》与引号「内容」。",
        ]
        for text in samples:
            with self.subTest(text=text):
                self.assertEqual(_safe_text(text), text)
        # Ensure inline code with leading local path or file:// still redacts!
        self.assertEqual(_safe_text("运行 `/Users/alice/work.sh` 即可"), "运行 `[REDACTED LOCAL PATH]` 即可")
        self.assertEqual(_safe_text("查看 `file:///Users/alice/work.md`"), "查看 `[REDACTED LOCAL PATH]`")
        self.assertEqual(_safe_text("查看 `cat /Users/alice/work.md`"), "查看 `cat [REDACTED LOCAL PATH]`")
        self.assertEqual(_safe_text("查看 `打开file:///Users/alice/work.md`"), "查看 `打开[REDACTED LOCAL PATH]`")

    def test_record_iter_redacts_cjk_adjacent_title_and_messages_without_dropping(self):
        class _DummyPolicy:
            mode = "v2"
            version = 2

        core = AgentHistoryCore(_DummyPolicy(), None, None, b"0" * 32)
        thread = Thread(
            native_id="cjk-thread-1",
            agent="codex",
            title="审阅/Users/alice/Documents/spec.md，并整理要点",
            updated_at="2026-12-05T07:00:00Z",
        )
        proj = Projection(
            messages=(
                Message("user", "你可以先阅读/Users/alice/Documents/work/report.md，再看file:///Users/alice/kb/a.md。", "record:1", "2026-12-05T07:00:00Z", "t1"),
                Message("assistant", "已查看，参考 https://github.com/example/repo/issues/22 与 docs/guide.md。", "record:2", "2026-12-05T07:00:01Z", "t1"),
            ),
            revision="rev-1",
            identity="id-1",
            latest_turn_id="t1",
        )
        rec = core._record("codex", thread, proj, "ctx", ("codex", "cjk-thread-1"), "codex")
        self.assertEqual(rec.title, "审阅[REDACTED LOCAL PATH]，并整理要点")
        self.assertEqual(len(rec.entries), 2)
        self.assertEqual(
            rec.entries[0].text,
            "你可以先阅读[REDACTED LOCAL PATH]，再看[REDACTED LOCAL PATH]。",
        )
        self.assertIn("https://github.com/example/repo/issues/22", rec.entries[1].text)
        self.assertIn("docs/guide.md", rec.entries[1].text)

    def test_space_containing_local_paths_are_redacted_completely(self):
        cases = [
            (
                "请读取 /Users/alice/Example MCP Workspace/private/run-01/origin/handoff.md，按其中的最小补丁处理。",
                "请读取 [REDACTED LOCAL PATH]，按其中的最小补丁处理。",
            ),
            (
                "私有正式回执 /Users/alice/Example MCP Workspace/private/run-01/origin/report.md。",
                "私有正式回执 [REDACTED LOCAL PATH]。",
            ),
            (
                "见/Users/alice/Library/Mobile Documents/com~apple~CloudDocs/Ops-State/state.json，完成",
                "见[REDACTED LOCAL PATH]，完成",
            ),
            (
                "Config at /Users/alice/Library/Application Support/Code/User/settings.json done",
                "Config at [REDACTED LOCAL PATH] done",
            ),
            (
                "Nested /Users/alice/My Workspace/Sub Folder/Nested Dir/file.md end",
                "Nested [REDACTED LOCAL PATH] end",
            ),
            (
                'Quoted nested "/Users/alice/My Workspace/Sub Folder/nested dir/file.md" end',
                'Quoted nested "[REDACTED LOCAL PATH]" end',
            ),
            (
                '目录是 "/Users/alice/Research and Development"。',
                '目录是 "[REDACTED LOCAL PATH]"。',
            ),
            (
                "查看 `/Users/alice/Research and Development/spec.md` 说明",
                "查看 `[REDACTED LOCAL PATH]` 说明",
            ),
            (
                "目录「/Users/alice/Project Notes」。",
                "目录「[REDACTED LOCAL PATH]」。",
            ),
            (
                "参考（/Users/alice/Project Notes）即可",
                "参考（[REDACTED LOCAL PATH]）即可",
            ),
            (
                '请查看"/Users/alice/Research and Development/spec.md"并确认',
                '请查看"[REDACTED LOCAL PATH]"并确认',
            ),
            (
                "请查看`/Users/alice/Research and Development/spec.md`并确认",
                "请查看`[REDACTED LOCAL PATH]`并确认",
            ),
            (
                "请读取 /Users/alice/my workspace/private/handoff.md，按说明处理。",
                "请读取 [REDACTED LOCAL PATH]，按说明处理。",
            ),
            (
                "Review /Users/alice/notes/release draft.md when ready.",
                "Review [REDACTED LOCAL PATH] when ready.",
            ),
            (
                "请先读 /Users/alice/Team 研究/notes.md，再按说明处理。",
                "请先读 [REDACTED LOCAL PATH]，再按说明处理。",
            ),
            (
                "Link [doc](file:///Users/alice/Example MCP Workspace/private/notes.md) ready",
                "Link [doc]([REDACTED LOCAL PATH]) ready",
            ),
            (
                "File /Users/alice/Documents/Final Report 2026.pdf is attached",
                "File [REDACTED LOCAL PATH] is attached",
            ),
            (
                'REPO="/Users/alice/Example MCP Workspace"',
                'REPO="[REDACTED LOCAL PATH]"',
            ),
            (
                "运行 `/Users/alice/Example MCP Workspace` 即可",
                "运行 `[REDACTED LOCAL PATH]` 即可",
            ),
            (
                "运行 `/Users/alice/Example MCP Workspace/bin/tool --check` 即可",
                "运行 `[REDACTED LOCAL PATH] --check` 即可",
            ),
            (
                "目录 /Users/alice/我的 项目/汇报 文档.md，请查收",
                "目录 [REDACTED LOCAL PATH]，请查收",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                safe = _safe_text(raw)
                self.assertEqual(safe, expected)
                self.assertNotIn("alice", safe)
                self.assertNotIn("Workspace", safe)
                self.assertNotIn("handoff.md", safe)
                self.assertNotIn("report.md", safe)
                self.assertNotIn("CloudDocs", safe)

    def test_space_containing_local_path_redaction_does_not_eat_trailing_prose(self):
        cases = [
            (
                "Check /Users/alice/app and see https://example.com/a/b",
                "Check [REDACTED LOCAL PATH] and see https://example.com/a/b",
            ),
            (
                "Check /Users/alice/app and check CI/CD status",
                "Check [REDACTED LOCAL PATH] and check CI/CD status",
            ),
            (
                "Check /Users/alice/app CI/CD status",
                "Check [REDACTED LOCAL PATH] CI/CD status",
            ),
            (
                "读取 /Users/alice/app 的 1/2 进度",
                "读取 [REDACTED LOCAL PATH] 的 1/2 进度",
            ),
            (
                "Compare /Users/alice/a.md vs /Users/alice/b.md",
                "Compare [REDACTED LOCAL PATH] vs [REDACTED LOCAL PATH]",
            ),
            (
                "cmd --path /Users/alice/app --flag a/b",
                "cmd --path [REDACTED LOCAL PATH] --flag a/b",
            ),
            (
                "See /Users/alice/app, then open repo/file.py",
                "See [REDACTED LOCAL PATH] then open repo/file.py",
            ),
            (
                "See /Users/alice/app/file.md (v0.6.2/PR)",
                "See [REDACTED LOCAL PATH] (v0.6.2/PR)",
            ),
            (
                "/Users/alice/app\ndocs/guide.md",
                "[REDACTED LOCAL PATH]\ndocs/guide.md",
            ),
            (
                "cat /Users/alice/My Workspace/README.md | grep foo",
                "cat [REDACTED LOCAL PATH] | grep foo",
            ),
            (
                '"/Users/alice/a" and "/Users/alice/b"',
                '"[REDACTED LOCAL PATH]" and "[REDACTED LOCAL PATH]"',
            ),
            (
                '"/Users/alice/app is ready"',
                '"[REDACTED LOCAL PATH] is ready"',
            ),
            (
                "See /Users/alice/app v0.6.2 now",
                "See [REDACTED LOCAL PATH] v0.6.2 now",
            ),
            (
                "Status /Users/alice/app 4.5/5 today.",
                "Status [REDACTED LOCAL PATH] 4.5/5 today.",
            ),
            (
                "Review /Users/alice/app alongside docs/guide.md for details.",
                "Review [REDACTED LOCAL PATH] alongside docs/guide.md for details.",
            ),
            (
                "核对 /Users/alice/app 以及 docs/guide.md 中的说明。",
                "核对 [REDACTED LOCAL PATH] 以及 docs/guide.md 中的说明。",
            ),
            (
                "Compare /Users/alice/app mirroring docs/guide.md now.",
                "Compare [REDACTED LOCAL PATH] mirroring docs/guide.md now.",
            ),
            (
                "参考（/Users/alice/app，见说明）即可",
                "参考（[REDACTED LOCAL PATH]，见说明）即可",
            ),
            (
                "参考（/Users/alice/app 与其他说明）即可",
                "参考（[REDACTED LOCAL PATH] 与其他说明）即可",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(_safe_text(raw), expected)

    def test_spaced_local_path_redaction_stays_linear_on_single_long_line(self):
        import time

        # Single line with 2,000 unclosed quotes + local paths (would be quadratic with naive line scans).
        chunk = '"/Users/alice/item ' + ("word " * 10)
        line = chunk * 2000
        t0 = time.monotonic()
        safe = _safe_text(line)
        elapsed = time.monotonic() - t0
        self.assertNotIn("/Users/alice/", safe)
        self.assertEqual(safe.count("[REDACTED LOCAL PATH]"), 2000)
        self.assertLess(elapsed, 2.0, f"Expected linear-time redaction, took {elapsed:.3f}s")


class TestV062DurableLargeProjectBrowse(unittest.TestCase):
    def _build_large_codex_fixture(self, root: Path, total_threads: int = 260):
        repo = root / "project-large"
        sha = _init_repo(repo)
        codex_home = root / "codex_home"
        codex_home.mkdir(parents=True, exist_ok=True)
        rows = []
        base_ts = 1_765_000_000
        for i in range(total_threads):
            tid = f"019c0000-0000-7000-8000-{i:012x}"
            archived = i < 34
            compressed = i < (total_threads - 18)
            rollout = _write_codex_rollout(
                codex_home,
                tid,
                str(repo.resolve()),
                i,
                archived=archived,
                compressed=compressed,
                git_sha=sha,
                git_url="https://github.com/example/large-proj.git",
            )
            ts = base_ts + i * 10
            rows.append((
                tid,
                str(rollout),
                str(repo.resolve()),
                f"Large project thread #{i:03d}",
                None,
                ts,
                ts - 5,
                1 if archived else 0,
                sha,
                "https://github.com/example/large-proj.git",
            ))
        _build_codex_state_db(codex_home, rows)

        cfg_path = root / "history-access.json"
        cfg_path.write_text(
            json.dumps({
                "version": 2,
                "codex_home": str(codex_home),
                "state_db": "state_5.sqlite",
                "inherit_projects": True,
                "denied_threads": [],
                "threads": [],
            }),
            encoding="utf-8",
        )
        agent_cfg = root / "agent-history-access.json"
        agent_cfg.write_text(
            json.dumps({"version": 1, "sources": {}}),
            encoding="utf-8",
        )
        catalog = Catalog([Project(id="project-large", name="Project Large", root=repo)])
        legacy = HistoryAccess(cfg_path, {"project-large"}, catalog)
        policy = AgentPolicy(agent_cfg)
        core = AgentHistoryCore(policy, catalog, legacy, b"k" * 32)
        return repo, codex_home, cfg_path, policy, catalog, legacy, core

    def _run_find(self, core: AgentHistoryCore, **kwargs):
        return core._drain_iter(core.operation_iter("find_agent_threads", kwargs))

    def test_explicit_codex_browse_discovers_all_260_compressed_threads_lazily(self):
        total = 260
        with tempfile.TemporaryDirectory(prefix="v062-large-browse-") as td:
            root = Path(td).resolve()
            _, _, _, _, _, _, core = self._build_large_codex_fixture(root, total_threads=total)
            actor = "a" * 64
            load_calls = 0
            orig_load = core._load

            def counting_load(*args, **kwargs):
                nonlocal load_calls
                load_calls += 1
                return (yield from orig_load(*args, **kwargs))

            core._load = counting_load

            # Page 1 should ONLY load ~21 threads (limit + 1 lookahead), NOT all 260!
            page1 = self._run_find(
                core,
                project_id="project-large",
                query="",
                agent="",
                source_id="codex",
                cursor="",
                limit=20,
                actor=actor,
                policy_actor="local",
            )
            self.assertEqual(page1["status"], "ready")
            self.assertTrue(page1["has_more"])
            self.assertTrue(page1["coverage_complete"])
            self.assertEqual(len(page1["threads"]), 20)
            self.assertLessEqual(load_calls, 22)

            seen_ids = [t["stable_thread_id"] for t in page1["threads"]]
            seen_titles = [t["title"] for t in page1["threads"]]
            cursor = page1["next_cursor"]
            pages = 1
            while cursor:
                page = self._run_find(
                    core,
                    project_id="project-large",
                    query="",
                    agent="",
                    source_id="codex",
                    cursor=cursor,
                    limit=20,
                    actor=actor,
                    policy_actor="local",
                )
                self.assertEqual(page["status"], "ready")
                self.assertTrue(page["coverage_complete"], page["coverage"])
                for cov in page["coverage"]:
                    self.assertNotIn("resource_exhausted", cov["warnings"])
                seen_ids.extend(t["stable_thread_id"] for t in page["threads"])
                seen_titles.extend(t["title"] for t in page["threads"])
                pages += 1
                if not page["has_more"]:
                    self.assertIsNone(page["next_cursor"])
                    break
                cursor = page["next_cursor"]

            self.assertEqual(pages, 13)
            self.assertEqual(len(seen_ids), total)
            self.assertEqual(len(set(seen_ids)), total)
            # Confirm newest-first descending order from #259 down to #000.
            self.assertEqual(seen_titles[0], f"Large project thread #{total - 1:03d}")
            self.assertEqual(seen_titles[-1], "Large project thread #000")

    def test_per_page_time_budget_continues_via_cursor_without_resource_exhausted(self):
        with tempfile.TemporaryDirectory(prefix="v062-soft-page-") as td:
            root = Path(td).resolve()
            _, _, _, _, _, _, core = self._build_large_codex_fixture(root, total_threads=25)
            actor = "b" * 64
            orig_advance = core._advance_browse

            def tight_advance(session, scope, target_count, **kwargs):
                kwargs["page_seconds"] = 0.0
                return (yield from orig_advance(session, scope, target_count, **kwargs))

            core._advance_browse = tight_advance

            seen = []
            cursor = ""
            while True:
                page = self._run_find(
                    core,
                    project_id="project-large",
                    query="",
                    agent="",
                    source_id="codex",
                    cursor=cursor,
                    limit=10,
                    actor=actor,
                    policy_actor="local",
                )
                self.assertEqual(page["status"], "ready")
                self.assertTrue(page["coverage_complete"], page["coverage"])
                self.assertGreaterEqual(len(page["threads"]), 1)
                seen.extend(t["stable_thread_id"] for t in page["threads"])
                if not page["has_more"]:
                    break
                cursor = page["next_cursor"]

            self.assertEqual(len(seen), 25)
            self.assertEqual(len(set(seen)), 25)

    def test_mid_pagination_revocation_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="v062-revoke-") as td:
            root = Path(td).resolve()
            _, _, cfg_path, _, _, _, core = self._build_large_codex_fixture(root, total_threads=30)
            actor = "c" * 64
            page1 = self._run_find(
                core,
                project_id="project-large",
                query="",
                agent="",
                source_id="codex",
                cursor="",
                limit=10,
                actor=actor,
                policy_actor="local",
            )
            self.assertTrue(page1["has_more"])
            # Revoke inheritance in config before Page 2 -> must immediately fail closed!
            doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            doc["inherit_projects"] = False
            cfg_path.write_text(json.dumps(doc), encoding="utf-8")
            from peters_mcp.catalog import AccessError
            with self.assertRaises(AccessError) as ctx:
                self._run_find(
                    core,
                    project_id="project-large",
                    query="",
                    agent="",
                    source_id="codex",
                    cursor=page1["next_cursor"],
                    limit=10,
                    actor=actor,
                    policy_actor="local",
                )
            self.assertEqual(ctx.exception.code, "restart_required")

    def test_aggregate_kway_lazy_browse_exceeds_old_256_row_cap(self):
        total = 280
        with tempfile.TemporaryDirectory(prefix="v062-agg-kway-") as td:
            root = Path(td).resolve()
            _, _, _, _, _, _, core = self._build_large_codex_fixture(root, total_threads=total)
            caller = {"actor": "d" * 64, "policy_actor": "local"}

            def runner(source, operation, cursor, arguments):
                args = {**arguments, "cursor": cursor}
                res = core._drain_iter(core.operation_iter(operation, args))
                return json.loads(json.dumps(res, ensure_ascii=False))

            broker = AggregateFind(core, runner)
            seen_ids = []
            seen_titles = []
            cursor = ""
            while True:
                page = broker.find("project-large", "", "", cursor, 20, caller)
                while page["status"] == "processing":
                    page = broker.find("project-large", "", "", page["next_cursor"], 20, caller)
                self.assertEqual(page["status"], "ready")
                self.assertTrue(page["coverage_complete"], page["coverage"])
                for cov in page["coverage"]:
                    self.assertNotIn("resource_exhausted", cov["warnings"])
                seen_ids.extend(t["stable_thread_id"] for t in page["threads"])
                seen_titles.extend(t["title"] for t in page["threads"])
                if not page["has_more"]:
                    self.assertIsNone(page["next_cursor"])
                    break
                cursor = page["next_cursor"]

            self.assertEqual(len(seen_ids), total)
            self.assertEqual(len(set(seen_ids)), total)
            self.assertEqual(seen_titles[0], f"Large project thread #{total - 1:03d}")
            self.assertEqual(seen_titles[-1], "Large project thread #000")

    def test_supervised_service_discovers_260_compressed_codex_threads_end_to_end(self):
        total = 260
        with tempfile.TemporaryDirectory(prefix="v062-svc-260-") as td:
            root = Path(td).resolve()
            _, _, _, policy, _, legacy, _ = self._build_large_codex_fixture(root, total_threads=total)
            svc = AgentHistoryService(policy, legacy, local=True)
            try:
                seen_ids = []
                cursor = ""
                while True:
                    page = svc.find_agent_threads("project-large", query="", source_id="codex", cursor=cursor, limit=20)
                    while page["status"] == "processing":
                        page = svc.find_agent_threads("project-large", query="", source_id="codex", cursor=page["next_cursor"], limit=20)
                    self.assertEqual(page["status"], "ready")
                    self.assertTrue(page["coverage_complete"], page["coverage"])
                    seen_ids.extend(t["stable_thread_id"] for t in page["threads"])
                    if not page["has_more"]:
                        break
                    cursor = page["next_cursor"]
                self.assertEqual(len(seen_ids), total)
                self.assertEqual(len(set(seen_ids)), total)
            finally:
                svc.close()

    def test_aggregate_kway_interleaved_two_sources_global_descending_order(self):
        from types import SimpleNamespace

        def _make_hit(source: str, idx: int, ts_sec: int) -> dict:
            native = f"{source}-thread-{idx:04d}"
            updated = f"2026-12-05T{ts_sec // 3600:02d}:{(ts_sec % 3600) // 60:02d}:{ts_sec % 60:02d}Z"
            digest = lambda s: hashlib.sha256(s.encode()).hexdigest()
            return {
                "summary": {
                    "source_id": source,
                    "agent": source,
                    "surface": "local",
                    "stable_thread_id": digest(f"{source}:{native}"),
                    "title": f"{source} #{idx:04d}",
                    "updated_at": updated,
                    "project_id": "p-interleave",
                    "thread_ref": f"ref-{native}",
                    "source_adapter": source,
                    "match": {"in": "project"},
                },
                "canonical": digest(native),
                "primary": True,
                "vouchers": [[source, native, digest(native + ":p")]],
            }

        # Interleaved timestamps across 2 sources: 150 codex + 70 antigravity = 220 total.
        codex_hits = [_make_hit("codex", i, 10000 - i * 3) for i in range(150)]
        ag_hits = [_make_hit("antigravity", i, 9999 - i * 5) for i in range(70)]
        by_source = {"codex": codex_hits, "antigravity": ag_hits}

        class _Core(AgentHistoryCore):
            def __init__(self):
                super().__init__(None, None, None, b"kway-key" * 4)

            def _configuration(self, project, actor, policy_actor):
                return SimpleNamespace(key=hashlib.sha256(str((project, actor, policy_actor)).encode()).hexdigest())

            def _sources(self, scope, source_id, agent):
                return ("antigravity", "codex")

        chunk_size = 30
        scan_calls = []

        def runner(source, operation, cursor, arguments):
            if operation == "scan_agent_source":
                off = arguments.get("browse_offset", 0)
                scan_calls.append((source, off))
                full = by_source[source]
                chunk = full[off : off + chunk_size]
                nxt = off + len(chunk)
                has_more = nxt < len(full)
                return {
                    "status": "ready",
                    "rows": chunk,
                    "coverage": {"source_id": source, "warnings": [], "coverage_complete": True},
                    "source_has_more": has_more,
                    "next_browse_offset": nxt if has_more else None,
                }
            if operation == "validate_agent_hits":
                return {"status": "ready"}
            raise AssertionError(operation)

        broker = AggregateFind(_Core(), runner)
        caller = {"actor": "e" * 64, "policy_actor": "local"}
        seen = []
        cursor = ""
        while True:
            page = broker.find("p-interleave", "", "", cursor, 20, caller)
            while page["status"] == "processing":
                page = broker.find("p-interleave", "", "", page["next_cursor"], 20, caller)
            self.assertEqual(page["status"], "ready")
            self.assertTrue(page["coverage_complete"])
            seen.extend((t["updated_at"], t["stable_thread_id"]) for t in page["threads"])
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]

        expected = sorted(
            [(h["summary"]["updated_at"], h["summary"]["stable_thread_id"]) for h in codex_hits + ag_hits],
            reverse=True,
        )
        self.assertEqual(seen, expected)
        self.assertGreater(len(scan_calls), 2)

    def test_aggregate_linked_non_primary_canonical_resolves_without_duplicate_or_skip(self):
        from types import SimpleNamespace

        digest = lambda s: hashlib.sha256(s.encode()).hexdigest()

        def _hit(source: str, native: str, title: str, ts: str, *, primary: bool, canonical_key: str) -> dict:
            return {
                "summary": {
                    "source_id": source,
                    "agent": source,
                    "surface": "local",
                    "stable_thread_id": digest(f"{source}:{native}"),
                    "title": title,
                    "updated_at": ts,
                    "project_id": "p-link",
                    "thread_ref": f"ref-{source}-{native}",
                    "source_adapter": source,
                    "match": {"in": "project"},
                },
                "canonical": digest(canonical_key),
                "primary": primary,
                "vouchers": [[source, native, digest(native + ":p")]],
            }

        codeg_hits = [
            _hit("codeg", "cg-link", "Recent linked session", "2026-12-05T10:10:00Z", primary=False, canonical_key="shared-1"),
            _hit("codeg", "cg-a", "Codeg A", "2026-12-05T10:08:00Z", primary=True, canonical_key="cg-a"),
            _hit("codeg", "cg-b", "Codeg B", "2026-12-05T10:06:00Z", primary=True, canonical_key="cg-b"),
            _hit("codeg", "cg-c", "Codeg C", "2026-12-05T10:04:00Z", primary=True, canonical_key="cg-c"),
        ]
        codex_hits = [
            _hit("codex", "cx-a", "Codex A", "2026-12-05T10:09:00Z", primary=True, canonical_key="cx-a"),
            _hit("codex", "cx-b", "Codex B", "2026-12-05T10:07:00Z", primary=True, canonical_key="cx-b"),
            _hit("codex", "cx-c", "Codex C", "2026-12-05T10:05:00Z", primary=True, canonical_key="cx-c"),
            _hit("codex", "cx-d", "Codex D", "2026-12-05T10:03:00Z", primary=True, canonical_key="cx-d"),
            _hit("codex", "cx-e", "Codex E", "2026-12-05T10:02:00Z", primary=True, canonical_key="cx-e"),
            _hit("codex", "cx-f", "Codex F", "2026-12-05T10:01:00Z", primary=True, canonical_key="cx-f"),
            _hit("codex", "cx-orig", "Canonical original", "2026-12-05T10:00:00Z", primary=True, canonical_key="shared-1"),
        ]

        class _Core(AgentHistoryCore):
            def __init__(self):
                super().__init__(None, None, None, b"link-key" * 4)

            def _configuration(self, project, actor, policy_actor):
                return SimpleNamespace(key=digest(str((project, actor, policy_actor))))

            def _sources(self, scope, source_id, agent):
                return ("codeg", "codex")

        def runner(source, operation, cursor, arguments):
            if operation == "scan_agent_source":
                off = arguments.get("browse_offset", 0)
                if source == "codeg":
                    return {
                        "status": "ready",
                        "rows": codeg_hits,
                        "coverage": {"source_id": "codeg", "warnings": [], "coverage_complete": True},
                        "source_has_more": False,
                        "next_browse_offset": None,
                    }
                chunk = codex_hits[off : off + 4]
                nxt = off + len(chunk)
                has_more = nxt < len(codex_hits)
                return {
                    "status": "ready",
                    "rows": chunk,
                    "coverage": {"source_id": "codex", "warnings": [], "coverage_complete": True},
                    "source_has_more": has_more,
                    "next_browse_offset": nxt if has_more else None,
                }
            if operation == "validate_agent_hits":
                return {"status": "ready"}
            raise AssertionError(operation)

        broker = AggregateFind(_Core(), runner)
        caller = {"actor": "f" * 64, "policy_actor": "local"}
        titles = []
        cursor = ""
        while True:
            page = broker.find("p-link", "", "", cursor, 3, caller)
            while page["status"] == "processing":
                page = broker.find("p-link", "", "", page["next_cursor"], 3, caller)
            self.assertEqual(page["status"], "ready")
            self.assertTrue(page["coverage_complete"])
            titles.extend(t["title"] for t in page["threads"])
            if not page["has_more"]:
                break
            cursor = page["next_cursor"]

        self.assertEqual(
            titles,
            [
                "Codex A", "Codeg A", "Codex B", "Codeg B", "Codex C",
                "Codeg C", "Codex D", "Codex E", "Codex F", "Canonical original",
            ],
        )

    def test_aggregate_omitted_indivisible_row_preserves_incomplete_coverage_after_refill(self):
        from types import SimpleNamespace
        from peters_mcp import agent_history_aggregate as agg_mod

        digest = lambda s: hashlib.sha256(s.encode()).hexdigest()
        total = 130
        all_hits = []
        for i in range(total):
            native = f"cx-{i:04d}"
            sec = 20000 - i * 10
            ts = f"2026-12-05T{sec // 3600:02d}:{(sec % 3600) // 60:02d}:{sec % 60:02d}Z"
            all_hits.append({
                "summary": {
                    "source_id": "codex",
                    "agent": "codex",
                    "surface": "local",
                    "stable_thread_id": digest(f"codex:{native}"),
                    "title": f"Row #{i:03d}",
                    "updated_at": ts,
                    "project_id": "p-omit",
                    "thread_ref": f"ref-{native}",
                    "source_adapter": "codex",
                    "match": {"in": "project"},
                },
                "canonical": digest(native),
                "primary": True,
                "vouchers": [["codex", native, digest(native + ":p")]],
            })

        class _Core(AgentHistoryCore):
            def __init__(self):
                super().__init__(None, None, None, b"omit-key" * 4)

            def _configuration(self, project, actor, policy_actor):
                return SimpleNamespace(key=digest(str((project, actor, policy_actor))))

            def _sources(self, scope, source_id, agent):
                return ("codex",)

        now = [0.0]

        def fake_monotonic():
            return now[0]

        def runner(source, operation, cursor, arguments):
            if operation == "scan_agent_source":
                off = arguments.get("browse_offset", 0)
                chunk = all_hits[off : off + 64]
                nxt = off + len(chunk)
                has_more = nxt < len(all_hits)
                return {
                    "status": "ready",
                    "rows": chunk,
                    "coverage": {"source_id": "codex", "warnings": [], "coverage_complete": True},
                    "source_has_more": has_more,
                    "next_browse_offset": nxt if has_more else None,
                }
            if operation == "validate_agent_hits":
                vouchers = json.loads(arguments["vouchers"])
                if any(v[1] == "cx-0000" for v in vouchers):
                    now[0] += 100.0
                    return {"status": "processing", "next_cursor": "slow-row"}
                return {"status": "ready"}
            raise AssertionError(operation)

        with mock.patch.object(agg_mod.time, "monotonic", side_effect=fake_monotonic):
            broker = AggregateFind(_Core(), runner)
            caller = {"actor": "a" * 64, "policy_actor": "local"}
            delivered = []
            last_page = None
            cursor = ""
            while True:
                page = broker.find("p-omit", "", "", cursor, 2, caller)
                while page["status"] == "processing":
                    page = broker.find("p-omit", "", "", page["next_cursor"], 2, caller)
                self.assertEqual(page["status"], "ready")
                delivered.extend(t["title"] for t in page["threads"])
                last_page = page
                if not page["has_more"]:
                    break
                cursor = page["next_cursor"]

        self.assertEqual(len(delivered), total - 1)
        self.assertEqual(len(set(delivered)), total - 1)
        self.assertNotIn("Row #000", delivered)
        self.assertFalse(last_page["coverage_complete"])
        self.assertIn("resource_exhausted", last_page["coverage"][0]["warnings"])


class TestV062CooperativeGitContinuity(unittest.TestCase):
    def test_git_metadata_warming_yields_and_deduplicates_worktree_remotes(self):
        with tempfile.TemporaryDirectory(prefix="v062-git-warm-") as td:
            root = Path(td).resolve()
            repo = root / "repo-main"
            _init_repo(repo, remote_url="https://github.com/example/shared-repo.git")
            wt2 = root / "repo-wt2"
            _git(repo, "worktree", "add", "-b", "wt-branch", str(wt2))

            catalog = Catalog([Project(id="p1", name="P1", root=repo)])
            snapshots = catalog.repositories.discover_all()
            idx = ProjectGitIndex(catalog, snapshots)

            remote_calls = []
            from peters_mcp import git_continuity as gc

            orig_remotes = gc._git_remote_urls

            def spy_remotes(path):
                remote_calls.append(str(path))
                return orig_remotes(path)

            with mock.patch.object(gc, "_git_remote_urls", side_effect=spy_remotes):
                checkpoints = list(idx.ensure_git_metadata_loaded_iter())

            # Both worktrees share one common_dir, so git remote -v runs only ONCE!
            self.assertEqual(len(remote_calls), 1)
            self.assertGreaterEqual(len(checkpoints), 2)
            # Second call is a no-op.
            self.assertEqual(list(idx.ensure_git_metadata_loaded_iter()), [])

    def test_git_metadata_warming_resumes_cleanly_after_mid_scan_cancellation(self):
        with tempfile.TemporaryDirectory(prefix="v062-git-resume-") as td:
            root = Path(td).resolve()
            repo = root / "repo-main"
            sha = _init_repo(repo, remote_url="https://github.com/example/resume-repo.git")
            wt2 = root / "repo-wt2"
            _git(repo, "worktree", "add", "-b", "wt-resume", str(wt2))

            catalog = Catalog([Project(id="p1", name="P1", root=repo)])
            snapshots = catalog.repositories.discover_all()
            idx = ProjectGitIndex(catalog, snapshots)

            # Cancel immediately after first scanning checkpoint.
            gen = idx.ensure_git_metadata_loaded_iter()
            first = next(gen)
            self.assertEqual(first, {"phase": "scanning"})
            gen.close()

            # Retry on same index must still complete loading and match migrated worktree!
            resumed = list(idx.ensure_git_metadata_loaded_iter())
            self.assertGreaterEqual(len(resumed), 2)
            matched = idx.match_by_git_continuity(
                str((root / "deleted-wt").resolve()),
                git_origin_urls=("https://github.com/example/resume-repo.git",),
                git_shas=(sha,),
                project_id="p1",
            )
            self.assertIsNotNone(matched)
            self.assertEqual(matched["project_id"], "p1")

    def test_transient_projection_shares_git_index_cache_for_moved_worktree_reads(self):
        with tempfile.TemporaryDirectory(prefix="v062-git-cache-") as td:
            root = Path(td).resolve()
            repo = root / "repo-main"
            sha = _init_repo(repo, remote_url="https://github.com/example/moved-wt.git")
            old_wt = str((root / "deleted-old-wt").resolve())
            codex_home = root / "codex_home"
            codex_home.mkdir()
            tids = [f"019d0000-0000-7000-8000-{i:012x}" for i in range(3)]
            rows = []
            for i, tid in enumerate(tids):
                rpath = _write_codex_rollout(
                    codex_home, tid, old_wt, i, compressed=True,
                    git_sha=sha, git_url="https://github.com/example/moved-wt.git",
                )
                rows.append((
                    tid, str(rpath), old_wt, f"Moved WT thread {i}", None,
                    1_765_000_000 + i, 1_765_000_000 + i, 0,
                    sha, "https://github.com/example/moved-wt.git",
                ))
            _build_codex_state_db(codex_home, rows)
            cfg_path = root / "history-access.json"
            cfg_path.write_text(
                json.dumps({
                    "version": 2,
                    "codex_home": str(codex_home),
                    "state_db": "state_5.sqlite",
                    "inherit_projects": True,
                    "denied_threads": [],
                    "threads": [],
                }),
                encoding="utf-8",
            )
            catalog = Catalog([Project(id="p1", name="P1", root=repo)])
            legacy = HistoryAccess(cfg_path, {"p1"}, catalog)

            from peters_mcp import git_continuity as gc

            remote_calls = 0
            orig_remotes = gc._git_remote_urls

            def spy_remotes(path):
                nonlocal remote_calls
                remote_calls += 1
                return orig_remotes(path)

            with mock.patch.object(gc, "_git_remote_urls", side_effect=spy_remotes):
                config = legacy._configuration()
                meta = legacy._metadata(config, project_id="p1")
                self.assertEqual(len(meta), 3)
                for tid in tids:
                    # Fresh config per single-thread read, same scope!
                    read_cfg = legacy._configuration()
                    read_cfg["_scan_only"] = True
                    proj, snap, grant = legacy._drain(legacy.transient_projection_iter(read_cfg, meta[tid]))
                    self.assertEqual(grant["project_id"], "p1")
                    self.assertEqual(len(proj["messages"]), 2)

            # Metadata loaded ONCE across all 3 separate single-thread reads!
            self.assertEqual(remote_calls, 1)


if __name__ == "__main__":
    unittest.main()
