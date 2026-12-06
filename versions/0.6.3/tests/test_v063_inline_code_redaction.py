"""Regression tests for v0.6.3 Issue #22 follow-up:
Inline-code assignments, CLI flags, colon-delimited local paths, and space-containing
delimited assignments redact cleanly while preserving genuine relative paths, web URLs,
and non-file URI schemes in bounded linear time.
"""

from __future__ import annotations

import time
import unittest

from peters_mcp.agent_history import _safe_text


class TestV063InlineCodeLocalPathRedaction(unittest.TestCase):
    def test_issue_22_followup_reproducer_and_controls(self):
        cases = [
            ("变量 `HOME=/Users/alice` 说明", "变量 `HOME=[REDACTED LOCAL PATH]` 说明"),
            (
                "变量 `WORKDIR=/Users/alice/Documents/project` 说明",
                "变量 `WORKDIR=[REDACTED LOCAL PATH]` 说明",
            ),
            (
                "配置 `--root=/Users/alice/data` 说明",
                "配置 `--root=[REDACTED LOCAL PATH]` 说明",
            ),
            ("变量 HOME=/Users/alice 说明", "变量 HOME=[REDACTED LOCAL PATH] 说明"),
            ("相对路径 `docs/Users/demo/guide.md` 应保留", "相对路径 `docs/Users/demo/guide.md` 应保留"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(_safe_text(raw), expected)

    def test_general_inline_code_and_colon_local_path_boundaries(self):
        cases = [
            (
                "运行 `PATH=/usr/bin:/Users/alice/bin:/usr/local/bin` 验证",
                "运行 `PATH=/usr/bin:[REDACTED LOCAL PATH]:/usr/local/bin` 验证",
            ),
            (
                "运行 `PATH=/Users/alice/bin:/Users/alice/tools:/usr/bin` 验证",
                "运行 `PATH=[REDACTED LOCAL PATH]:[REDACTED LOCAL PATH]:/usr/bin` 验证",
            ),
            (
                "运行 `PATH=/usr/bin:/Users/alice/My Bin:/usr/local/bin` 验证",
                "运行 `PATH=/usr/bin:[REDACTED LOCAL PATH]:/usr/local/bin` 验证",
            ),
            (
                "运行 `PATH=/Users/alice/bin:$PATH` 与 `-v /Users/alice/work:/workspace:ro`",
                "运行 `PATH=[REDACTED LOCAL PATH]:$PATH` 与 `-v [REDACTED LOCAL PATH]:/workspace:ro`",
            ),
            (
                "`PATH=/Users/alice/My Tools:/Users/alice/Research and Development:/usr/bin`",
                "`PATH=[REDACTED LOCAL PATH]:[REDACTED LOCAL PATH]:/usr/bin`",
            ),
            (
                "`PATH=\"/Users/alice/My Tools:/Users/alice/Research and Development:/usr/bin\"`",
                "`PATH=\"[REDACTED LOCAL PATH]:[REDACTED LOCAL PATH]:/usr/bin\"`",
            ),
            (
                "`PATH=/Users/alice/bin:bin:tools/bin:/usr/bin`",
                "`PATH=[REDACTED LOCAL PATH]:bin:tools/bin:/usr/bin`",
            ),
            (
                "`PATH=/Users/alice/bin:node_modules/.bin:$PATH`",
                "`PATH=[REDACTED LOCAL PATH]:node_modules/.bin:$PATH`",
            ),
            (
                "`PATH=/Users/alice/bin::/usr/bin`",
                "`PATH=[REDACTED LOCAL PATH]::/usr/bin`",
            ),
            (
                "目录「PATH=/Users/alice/My Tools:node_modules/.bin:/Users/alice/Research and Development:/usr/bin」",
                "目录「PATH=[REDACTED LOCAL PATH]:node_modules/.bin:[REDACTED LOCAL PATH]:/usr/bin」",
            ),
            (
                "PATH=/Users/alice/bin:/usr/bin Log: /Users/alice/logs/2026-12-05T10:30:00.jsonl",
                "PATH=[REDACTED LOCAL PATH]:/usr/bin Log: [REDACTED LOCAL PATH]",
            ),
            (
                "`PATH=\"/Applications/Example Tool/bin:/Users/alice/Research and Development/bin:/usr/bin\"`",
                "`PATH=\"/Applications/Example Tool/bin:[REDACTED LOCAL PATH]:/usr/bin\"`",
            ),
            (
                "`PATH=\"/Applications/Example Tool/bin:/Users/alice/bin:bin:/usr/bin\"`",
                "`PATH=\"/Applications/Example Tool/bin:[REDACTED LOCAL PATH]:bin:/usr/bin\"`",
            ),
            (
                "`PATH=\"/opt/example/toolchains/cross-platform/development-kits/2026/stable/x86_64/bin:/Users/alice/Research and Development/bin:/usr/bin\"`",
                "`PATH=\"/opt/example/toolchains/cross-platform/development-kits/2026/stable/x86_64/bin:[REDACTED LOCAL PATH]:/usr/bin\"`",
            ),
            (
                "`PATH=\"Example Project/bin:/Users/alice/Research and Development/bin:/usr/bin\"`",
                "`PATH=\"Example Project/bin:[REDACTED LOCAL PATH]:/usr/bin\"`",
            ),
            (
                "`PATH=/Applications/Example Tool/bin:/Users/alice/Research and Development/bin:node_modules/.bin:/usr/bin`",
                "`PATH=/Applications/Example Tool/bin:[REDACTED LOCAL PATH]:node_modules/.bin:/usr/bin`",
            ),
            (
                "目录「PATH=Example Project/bin:/Users/alice/Research and Development/bin:bin:/usr/bin」。",
                "目录「PATH=Example Project/bin:[REDACTED LOCAL PATH]:bin:/usr/bin」。",
            ),
            (
                "export PATH=\"/Applications/Example Tool/bin:/Users/alice/Research and Development/bin:$PATH\" && echo ok",
                "export PATH=\"/Applications/Example Tool/bin:[REDACTED LOCAL PATH]:$PATH\" && echo ok",
            ),
            (
                "export PATH=\"${PATH:-/Users/alice/probe/bin}:/usr/bin\"",
                "export PATH=\"${PATH:-[REDACTED LOCAL PATH]}:/usr/bin\"",
            ),
            (
                "export PATH=\"${PATH:-/Users/alice/Research and Development/bin}:/usr/bin\"",
                "export PATH=\"${PATH:-[REDACTED LOCAL PATH]}:/usr/bin\"",
            ),
            (
                "PATH=\"$(dirname /Users/alice/probe/bin):$PATH\"",
                "PATH=\"$(dirname [REDACTED LOCAL PATH]):$PATH\"",
            ),
            (
                "PATH=\"$(dirname '/Users/alice/Research and Development/bin'):$PATH\"",
                "PATH=\"$(dirname '[REDACTED LOCAL PATH]'):$PATH\"",
            ),
            (
                "PATH=${PATH}:/Users/alice/SDK:bin::/usr/bin",
                "PATH=${PATH}:[REDACTED LOCAL PATH]:bin::/usr/bin",
            ),
            (
                "PATH=\"${PATH}\":/Users/alice/SDK:bin::/usr/bin",
                "PATH=\"${PATH}\":[REDACTED LOCAL PATH]:bin::/usr/bin",
            ),
            (
                "PATH=\"${PATH}\":\"/Users/alice/Research and Development/bin\":bin::/usr/bin",
                "PATH=\"${PATH}\":\"[REDACTED LOCAL PATH]\":bin::/usr/bin",
            ),
            (
                "`PATH=\"${PATH}\":/Users/alice/SDK:bin::/usr/bin`",
                "`PATH=\"${PATH}\":[REDACTED LOCAL PATH]:bin::/usr/bin`",
            ),
            (
                "PATH=\"${PATH:-$(dirname /Users/alice/probe/bin)}:/Users/alice/SDK:bin::/usr/bin\"",
                "PATH=\"${PATH:-$(dirname [REDACTED LOCAL PATH])}:[REDACTED LOCAL PATH]:bin::/usr/bin\"",
            ),
            (
                "PATH=\"$(dirname ${HOME:-/Users/alice/probe/bin}):/Users/alice/SDK:bin::/usr/bin\"",
                "PATH=\"$(dirname ${HOME:-[REDACTED LOCAL PATH]}):[REDACTED LOCAL PATH]:bin::/usr/bin\"",
            ),
            (
                "PATH=${PATH:-$(dirname /Users/alice/probe/bin)}:/Users/alice/SDK:bin::/usr/bin",
                "PATH=${PATH:-$(dirname [REDACTED LOCAL PATH])}:[REDACTED LOCAL PATH]:bin::/usr/bin",
            ),
            (
                "PATH=\"${PATH:-$(dirname \"/Users/alice/Research and Development/bin\")}:/Users/alice/SDK:bin::/usr/bin\"",
                "PATH=\"${PATH:-$(dirname \"[REDACTED LOCAL PATH]\")}:[REDACTED LOCAL PATH]:bin::/usr/bin\"",
            ),
            (
                "参数「WORKDIR=/Users/alice/Research and Development」。",
                "参数「WORKDIR=[REDACTED LOCAL PATH]」。",
            ),
            (
                "参数『--root=/Users/alice/My Project --dry-run』与（目录:/Users/alice/Research and Development）。",
                "参数『--root=[REDACTED LOCAL PATH] --dry-run』与（目录:[REDACTED LOCAL PATH]）。",
            ),
            (
                "日志 /Users/alice/logs/2026-12-05T10:30:00.jsonl 与 /Users/alice/app.py:42。",
                "日志 [REDACTED LOCAL PATH] 与 [REDACTED LOCAL PATH]。",
            ),
            (
                "路径:/Users/alice/report.md，完成",
                "路径:[REDACTED LOCAL PATH]，完成",
            ),
            (
                "同步 `host:/Users/alice/data.json` 到远端",
                "同步 `host:[REDACTED LOCAL PATH]` 到远端",
            ),
            (
                "链接 `URL=file:///Users/alice/notes.md` 有效",
                "链接 `URL=[REDACTED LOCAL PATH]` 有效",
            ),
            (
                "配置 `WORKDIR=/Users/alice/Research and Development` 说明",
                "配置 `WORKDIR=[REDACTED LOCAL PATH]` 说明",
            ),
            (
                "命令 `--root=/Users/alice/My Project --verbose` 说明",
                "命令 `--root=[REDACTED LOCAL PATH] --verbose` 说明",
            ),
            (
                "环境 `A=/Users/alice/My Dir B=/Users/alice/Other Dir/doc.md` 说明",
                "环境 `A=[REDACTED LOCAL PATH] B=[REDACTED LOCAL PATH]` 说明",
            ),
            (
                "环境 `A=/Users/alice/a B=/Users/alice/b` 说明",
                "环境 `A=[REDACTED LOCAL PATH] B=[REDACTED LOCAL PATH]` 说明",
            ),
            (
                "命令 `HOME=/Users/alice && echo ok` 说明",
                "命令 `HOME=[REDACTED LOCAL PATH] && echo ok` 说明",
            ),
            (
                "参数 `(/Users/alice/a.md)` 与 `\"/Users/alice/Research and Development\"`",
                "参数 `([REDACTED LOCAL PATH])` 与 `\"[REDACTED LOCAL PATH]\"`",
            ),
            (
                "变量 `HOME=/Users/alice/app is ready` 说明",
                "变量 `HOME=[REDACTED LOCAL PATH] is ready` 说明",
            ),
            (
                "变量 `VOL=/Volumes/Work Drive/archive` 与 `TMP=/private/var/folders/ab/cd/T/run.log`",
                "变量 `VOL=[REDACTED LOCAL PATH]` 与 `TMP=[REDACTED LOCAL PATH]`",
            ),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                safe = _safe_text(raw)
                self.assertEqual(safe, expected)
                self.assertNotIn("/Users/alice", safe)
                self.assertNotIn("/Volumes/Work", safe)
                self.assertNotIn("/private/var/", safe)

    def test_relative_paths_web_urls_and_non_file_schemes_preserved(self):
        preserved = [
            "相对路径 `docs/Users/demo/guide.md` 与 `文档/Users/demo/index.html`。",
            "相对路径 `my-dir/Users/demo/guide.md` 与 `../Users/alice/readme.md` 与 `./home/demo/index.html`。",
            "锚点 `v1.0/Users/demo/guide.md#section` 与 `@scope/Users/demo/pkg.json`。",
            "赋值相对路径 `DOC=docs/Users/demo/guide.md` 与 `URL=https://example.com/Users/alice`。",
            "网页链接 `https://example.org/文档/Users/demo/index.html` 与 https://例子.测试/Users/demo/index.html。",
            "非 file 协议 my_file:///Users/alice/a.md 与 `my_file:///Users/alice/a.md` 与 s3://Users/demo/bucket/key。",
            "普通命令 `HOME=~/workspace` 与 `ENV=prod`。",
        ]
        for raw in preserved:
            with self.subTest(raw=raw):
                self.assertEqual(_safe_text(raw), raw)

    def test_inline_code_assignment_redaction_stays_linear(self):
        chunk = "`WORKDIR=/Users/alice/item " + ("word " * 10)
        line = chunk * 2000
        t0 = time.monotonic()
        safe = _safe_text(line)
        elapsed = time.monotonic() - t0
        self.assertNotIn("/Users/alice/", safe)
        self.assertEqual(safe.count("[REDACTED LOCAL PATH]"), 2000)
        self.assertLess(elapsed, 2.0, f"Expected linear-time redaction, took {elapsed:.3f}s")


if __name__ == "__main__":
    unittest.main()
