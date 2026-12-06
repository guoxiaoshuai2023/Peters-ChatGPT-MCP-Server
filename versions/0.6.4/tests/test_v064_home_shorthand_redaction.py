"""Regression tests for v0.6.4 Issue #22 follow-up:
Home-anchored shorthand paths (`~/...`) redact cleanly across bare prose,
CJK-adjacent text, inline code, paired delimiters, space-containing segments,
CLI/env assignments, POSIX PATH lists, and end-to-end AgentHistoryCore
projections while preserving non-path tilde syntax, bare `~/` with punctuation,
relative paths, web URLs, and linear-time bounds.
"""

from __future__ import annotations

import time
import unittest

from peters_mcp.agent_history import AgentHistoryCore, _safe_text
from peters_mcp.agent_history_source import Message, Projection, Thread


class TestV064HomeShorthandPathRedaction(unittest.TestCase):
    def test_issue_22_comment_home_shorthand_reproducers(self):
        cases = [
            (
                "工作树位于 ~/.codex/worktrees/ab12/repo，请核查。",
                "工作树位于 [REDACTED LOCAL PATH]，请核查。",
            ),
            (
                "配置在 ~/Library/Application Support/ExampleApp/config.json 中。",
                "配置在 [REDACTED LOCAL PATH] 中。",
            ),
            (
                "目录 ~/Documents/project/notes.md 已更新。",
                "目录 [REDACTED LOCAL PATH] 已更新。",
            ),
            (
                "查看 `~/.codex/worktrees/ab12/repo` 与 `~/Documents/project/notes.md`。",
                "查看 `[REDACTED LOCAL PATH]` 与 `[REDACTED LOCAL PATH]`。",
            ),
            (
                "配置 `~/Library/Application Support/ExampleApp/config.json` 与 `~/Library/Application Support/ExampleApp`。",
                "配置 `[REDACTED LOCAL PATH]` 与 `[REDACTED LOCAL PATH]`。",
            ),
            (
                "普通命令 `HOME=~/workspace` 与 `ENV=prod`。",
                "普通命令 `HOME=[REDACTED LOCAL PATH]` 与 `ENV=prod`。",
            ),
            (
                "变量 HOME=~/Documents/work 与 `--config=~/Library/Application Support/app.toml --dry-run`。",
                "变量 HOME=[REDACTED LOCAL PATH] 与 `--config=[REDACTED LOCAL PATH] --dry-run`。",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                safe = _safe_text(raw)
                self.assertEqual(safe, expected)
                self.assertNotIn("~/.codex", safe)
                self.assertNotIn("~/Library", safe)
                self.assertNotIn("~/Documents", safe)
                self.assertNotIn("~/workspace", safe)

    def test_general_home_shorthand_delimiters_spacing_and_path_lists(self):
        cases = [
            (
                "查看~/.codex/config.toml，完成",
                "查看[REDACTED LOCAL PATH]，完成",
            ),
            (
                "路径:~/Documents/report.md，完成",
                "路径:[REDACTED LOCAL PATH]，完成",
            ),
            (
                "同步 `host:~/data.json` 到远端",
                "同步 `host:[REDACTED LOCAL PATH]` 到远端",
            ),
            (
                "目录「~/Research and Development/notes.md」与（~/My Folder/Report Final.pdf）。",
                "目录「[REDACTED LOCAL PATH]」与（[REDACTED LOCAL PATH]）。",
            ),
            (
                "中文目录 ~/文档/计划.md 与 ~/.中文配置/app.toml。",
                "中文目录 [REDACTED LOCAL PATH] 与 [REDACTED LOCAL PATH]。",
            ),
            (
                "点段路径 ~/./foo/bar.txt 与 ~/../shared/notes.md。",
                "点段路径 [REDACTED LOCAL PATH] 与 [REDACTED LOCAL PATH]。",
            ),
            (
                "文件 ~/My Report.pdf 和 ~/Library/Application Support/Code/User/settings.json。",
                "文件 [REDACTED LOCAL PATH] 和 [REDACTED LOCAL PATH]。",
            ),
            (
                "命令 `cp ~/My Dir/a.md ~/Other Dir/b.md` 与 `~/a.md ~/b.md`",
                "命令 `cp [REDACTED LOCAL PATH] [REDACTED LOCAL PATH]` 与 `[REDACTED LOCAL PATH] [REDACTED LOCAL PATH]`",
            ),
            (
                "环境 `A=~/My Dir B=~/Other Dir/doc.md` 说明",
                "环境 `A=[REDACTED LOCAL PATH] B=[REDACTED LOCAL PATH]` 说明",
            ),
            (
                "对比 /Users/alice/app ~/Documents/b.md 与 /Users/alice/My Dir ~/Documents/c.md",
                "对比 [REDACTED LOCAL PATH] [REDACTED LOCAL PATH] 与 [REDACTED LOCAL PATH] Dir [REDACTED LOCAL PATH]",
            ),
            (
                "日志 ~/logs/2026-12-06T10:30:00.jsonl 与 ~/app.py:42。",
                "日志 [REDACTED LOCAL PATH] 与 [REDACTED LOCAL PATH]。",
            ),
            (
                "挂载 `-v ~/work:/workspace:ro` 与 `-v ~/work:~/dest`",
                "挂载 `-v [REDACTED LOCAL PATH]:/workspace:ro` 与 `-v [REDACTED LOCAL PATH]:[REDACTED LOCAL PATH]`",
            ),
            (
                "运行 `PATH=~/bin:/usr/bin:~/My Tools/bin` 验证",
                "运行 `PATH=[REDACTED LOCAL PATH]:/usr/bin:[REDACTED LOCAL PATH]` 验证",
            ),
            (
                "运行 `PATH=\"~/Library/Application Support/bin:/usr/bin:$PATH\"` 验证",
                "运行 `PATH=\"[REDACTED LOCAL PATH]:/usr/bin:$PATH\"` 验证",
            ),
            (
                "export PATH=\"${PATH:-~/probe/bin}:/usr/bin\"",
                "export PATH=\"${PATH:-[REDACTED LOCAL PATH]}:/usr/bin\"",
            ),
            (
                "export WORKDIR=\"${HOME:-~/My Docs/project}\"",
                "export WORKDIR=\"${HOME:-[REDACTED LOCAL PATH]}\"",
            ),
            (
                "PATH=\"$(dirname '~/My Tools/bin'):~/bin:bin::/usr/bin\"",
                "PATH=\"$(dirname '[REDACTED LOCAL PATH]'):[REDACTED LOCAL PATH]:bin::/usr/bin\"",
            ),
            (
                "多余斜杠 ~//Documents/a.md 与单字符 ~/a 与末尾斜杠 ~/dir/",
                "多余斜杠 [REDACTED LOCAL PATH] 与单字符 [REDACTED LOCAL PATH] 与末尾斜杠 [REDACTED LOCAL PATH]",
            ),
            (
                "参数 (~/.zshrc) 与 \"~/Library/Application Support/My App\"",
                "参数 ([REDACTED LOCAL PATH]) 与 \"[REDACTED LOCAL PATH]\"",
            ),
            (
                "变量 `WORKDIR=~/app is ready` 说明",
                "变量 `WORKDIR=[REDACTED LOCAL PATH] is ready` 说明",
            ),
            (
                "`cat ~/Documents/notes.md; echo ready`",
                "`cat [REDACTED LOCAL PATH]; echo ready`",
            ),
            (
                "`ls ~/Documents&&echo done`",
                "`ls [REDACTED LOCAL PATH]&&echo done`",
            ),
            (
                "`cat ~/Documents/notes.md|wc -l`",
                "`cat [REDACTED LOCAL PATH]|wc -l`",
            ),
            (
                "`cat ~/Documents/notes.md||echo fail` 与 `ls ~/Documents& echo bg` 与 `cat ~/Documents/notes.md&>/dev/null`",
                "`cat [REDACTED LOCAL PATH]||echo fail` 与 `ls [REDACTED LOCAL PATH]& echo bg` 与 `cat [REDACTED LOCAL PATH]&>/dev/null`",
            ),
            (
                "`cat /Users/alice/notes.md; echo ready` 与 `ls /Users/alice/dir&&echo done` 与 `cat /Users/alice/notes.md|wc -l`",
                "`cat [REDACTED LOCAL PATH]; echo ready` 与 `ls [REDACTED LOCAL PATH]&&echo done` 与 `cat [REDACTED LOCAL PATH]|wc -l`",
            ),
            (
                "`cat ~/R&D/notes.md` 与 `cat /Users/alice/R&D/notes.md`",
                "`cat [REDACTED LOCAL PATH]` 与 `cat [REDACTED LOCAL PATH]`",
            ),
            (
                "`--config=\"~/Library/Application Support/Example Tool/config.toml\"`",
                "`--config=\"[REDACTED LOCAL PATH]\"`",
            ),
            (
                "`cat ~/Library/Application\\ Support/Example\\ Tool/config.toml; echo ok`",
                "`cat [REDACTED LOCAL PATH]; echo ok`",
            ),
            (
                "`cp ~/My\\ Workspace/file.md ~/Other\\ Workspace/dest.md`",
                "`cp [REDACTED LOCAL PATH] [REDACTED LOCAL PATH]`",
            ),
            (
                "`cat ~/Documents/a.md;cat ~/Documents/b.md&&cat ~/Documents/c.md|wc -l`",
                "`cat [REDACTED LOCAL PATH];cat [REDACTED LOCAL PATH]&&cat [REDACTED LOCAL PATH]|wc -l`",
            ),
            (
                '`open "~/Work;Archive/report.md"` 与 `open "/Users/alice/Work;Archive/report.md"`',
                '`open "[REDACTED LOCAL PATH]"` 与 `open "[REDACTED LOCAL PATH]"`',
            ),
            (
                '`open "~/Work|Archive/report.md"` 与 `open \'/Users/alice/Work|Archive/report.md\'`',
                '`open "[REDACTED LOCAL PATH]"` 与 `open \'[REDACTED LOCAL PATH]\'`',
            ),
            (
                '`open "~/Work&&Archive/report.md"` 与 `open "~/My Dir/Work;Archive/report.md"`',
                '`open "[REDACTED LOCAL PATH]"` 与 `open "[REDACTED LOCAL PATH]"`',
            ),
            (
                r"`cat ~/Reports/2026\;Forecast.txt` 与 `cat ~/Reports/2026\|Forecast.txt` 与 `cat ~/Reports/2026\&\&Forecast.txt`",
                "`cat [REDACTED LOCAL PATH]` 与 `cat [REDACTED LOCAL PATH]` 与 `cat [REDACTED LOCAL PATH]`",
            ),
            (
                r"`cat ~/Reports/2026\;Forecast.txt; echo done` 与 `cat ~/Reports/foo\\; echo ready`",
                "`cat [REDACTED LOCAL PATH]; echo done` 与 `cat [REDACTED LOCAL PATH]; echo ready`",
            ),
            (
                '`sh -c "~/script.sh; echo ready"` 与 `sh -c "~/script.sh && echo ok"`',
                '`sh -c "[REDACTED LOCAL PATH]; echo ready"` 与 `sh -c "[REDACTED LOCAL PATH] && echo ok"`',
            ),
            (
                '`cd "~/Documents/Notes; Archive"` 与 `cd "/Users/alice/Documents/A | B"` 与 `cd "~/Documents/A && B"`',
                '`cd "[REDACTED LOCAL PATH]"` 与 `cd "[REDACTED LOCAL PATH]"` 与 `cd "[REDACTED LOCAL PATH]"`',
            ),
            (
                "`cd '/Users/alice/Documents/A & B'` 与 `cd \"~/Documents/A; Team/Folder\"`",
                "`cd '[REDACTED LOCAL PATH]'` 与 `cd \"[REDACTED LOCAL PATH]\"`",
            ),
            (
                '`sh -c "~/script.sh; cat docs/guide.md"` 与 `sh -c "~/script.sh;pwd"` 与 `sh -c "~/script.sh | cat docs/guide.md"`',
                '`sh -c "[REDACTED LOCAL PATH]; cat docs/guide.md"` 与 `sh -c "[REDACTED LOCAL PATH];pwd"` 与 `sh -c "[REDACTED LOCAL PATH] | cat docs/guide.md"`',
            ),
            (
                '`bash -lc "~/My Scripts/run.sh; cat docs/guide.md"` 与 `/bin/sh -ce "~/script.sh&&echo ok"` 与 `eval "~/script.sh; echo ok"`',
                '`bash -lc "[REDACTED LOCAL PATH]; cat docs/guide.md"` 与 `/bin/sh -ce "[REDACTED LOCAL PATH]&&echo ok"` 与 `eval "[REDACTED LOCAL PATH]; echo ok"`',
            ),
            (
                "`sh -c 'open \"~/Documents/Notes; Archive\"; echo ready'`",
                "`sh -c 'open \"[REDACTED LOCAL PATH]\"; echo ready'`",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                safe = _safe_text(raw)
                self.assertEqual(safe, expected)
                self.assertNotIn("~/", safe)

    def test_non_path_tildes_bare_home_punctuation_urls_and_relative_paths_preserved(self):
        preserved = [
            "数值范围 10~20，约 ~50%，耗时 ~30s，比例 ~1/2，日期 ~2026/12。",
            "标识符 com~apple~CloudDocs 与 `com~apple~CloudDocs`。",
            "网页链接 https://example.com/~alice/docs 与 `https://example.com/~alice/docs`。",
            "网页波浪段 https://example.com/~/docs 与 `https://example.com/~/docs` 与 https://例子.测试/~/公开。",
            "网页查询参数 https://example.com/a?x=1&y=2;z=3 与 `https://example.com/a?x=1&y=2;z=3`。",
            "赋值网页 URL=https://example.com/~/docs 与 `URL=https://example.com/~/docs`。",
            "相对路径 docs/guide.md 与 `docs/guide.md` 与 docs/~/guide.md 与 `docs/~/guide.md`。",
            "孤立家目录符号 cd ~/ && ls，以及 `~/`、`~//`、`~///`、路径 ~/。",
            "孤立家目录接英文标点 cd ~/, then run; cd ~/; ls; home is ~/.; is it ~/? go to ~/! ~/&& echo ok ~/|cat。",
            "省略号与纯点 home is ~/... 与 ~/.. 保留。",
            "非边界波浪 foo~/bar、10~/20、~~/bar、a.b~/c、s3://bucket/~/key。",
            "行内普通波浪 `~50%` 与 `~alice/docs` 与 `ENV=prod`。",
        ]
        for raw in preserved:
            with self.subTest(raw=raw):
                self.assertEqual(_safe_text(raw), raw)

    def test_projection_redacts_home_shorthand_in_title_and_messages_without_dropping(self):
        class _DummyPolicy:
            mode = "v2"
            version = 2

        core = AgentHistoryCore(_DummyPolicy(), None, None, b"0" * 32)
        thread = Thread(
            native_id="home-shorthand-thread",
            agent="codex",
            title="核查 `cat ~/.codex/worktrees/ab12/repo/a.md; echo ready` 变更",
            updated_at="2026-12-06T12:00:00Z",
        )
        projection = Projection(
            messages=(
                Message(
                    role="user",
                    text="请核对 `~/Library/Application Support/Example/config.json` 与 `ls ~/Documents&&echo done` 与 docs/guide.md。",
                    position="step:1",
                    turn_id="t1",
                ),
                Message(
                    role="assistant",
                    text="已核对 `cat ~/Documents/notes.md|wc -l`、`open \"~/Work;Archive/report.md\"` 与 `cat ~/Reports/2026\\;Forecast.txt`，约 ~50% 变更见 https://example.com/~alice/docs。",
                    position="step:2",
                    turn_id="t1",
                ),
            ),
            identity="id-v064",
            revision="rev-v064",
            title=thread.title,
            latest_turn_id="t1",
        )
        record = core._record("codex", thread, projection, "ctx", ("codex", "home-shorthand-thread"), "codex")
        self.assertEqual(record.title, "核查 `cat [REDACTED LOCAL PATH]; echo ready` 变更")
        self.assertEqual(len(record.entries), 2)
        self.assertEqual([e.position for e in record.entries], ["step:1", "step:2"])
        self.assertEqual([e.turn_id for e in record.entries], ["t1", "t1"])
        self.assertEqual(
            record.entries[0].text,
            "请核对 `[REDACTED LOCAL PATH]` 与 `ls [REDACTED LOCAL PATH]&&echo done` 与 docs/guide.md。",
        )
        self.assertEqual(
            record.entries[1].text,
            "已核对 `cat [REDACTED LOCAL PATH]|wc -l`、`open \"[REDACTED LOCAL PATH]\"` 与 `cat [REDACTED LOCAL PATH]`，约 ~50% 变更见 https://example.com/~alice/docs。",
        )
        self.assertNotIn("~/.codex", record.title)
        self.assertNotIn("~/Library", record.entries[0].text)
        self.assertNotIn("~/Documents", record.entries[1].text)

    def test_home_shorthand_redaction_stays_linear(self):
        cases = [
            ("`WORKDIR=~/item " + ("word " * 10)) * 2000,
            "~" + ("/" * 50000) + " end",
            "~/a " * 5000,
            "~/" * 20000,
        ]
        for idx, line in enumerate(cases):
            with self.subTest(case=idx):
                t0 = time.monotonic()
                safe = _safe_text(line)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 2.0, f"Case {idx} took {elapsed:.3f}s")
                if idx == 0:
                    self.assertEqual(safe.count("[REDACTED LOCAL PATH]"), 2000)
                elif idx == 1:
                    self.assertEqual(safe, line)
                elif idx == 2:
                    self.assertEqual(safe.count("[REDACTED LOCAL PATH]"), 5000)


if __name__ == "__main__":
    unittest.main()
