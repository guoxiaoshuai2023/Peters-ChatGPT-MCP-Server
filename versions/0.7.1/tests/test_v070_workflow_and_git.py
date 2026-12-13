"""Stage 4 tests: list_files objective map/recursive, batch read_files, hardened git_inspect, and server wiring."""
import asyncio
import json
import os
from pathlib import Path
import tempfile
import unittest

from peters_mcp.catalog import AccessError, Catalog, Project
from peters_mcp.server import create_server
from peters_mcp.workspaces import RepositoryRegistry
from tests.test_v065_workspace_discovery_availability import _init_repo, fixture_git


class V070WorkflowAndGitTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="v070-workflow-git-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()

    def test_list_files_bfs_map_prevents_starvation_gates_security_and_annotates_valid_worktrees(self):
        root = self.base / "map-proj"
        root.mkdir()
        # Large sibling directory that would starve a DFS tree.
        acc = root / "acceptance"
        acc.mkdir()
        for i in range(60):
            (acc / f"report-{i:03d}.json").write_text("{}", encoding="utf-8")
        # Important sibling code at depth 1.
        (root / "workbench").mkdir()
        (root / "workbench" / "server.mjs").write_text("export const ok = true;\n", encoding="utf-8")
        (root / "README.md").write_text("# Demo\n", encoding="utf-8")
        # Excluded, sensitive, browser profile, venv, cache, and nested git repo.
        (root / "private").mkdir()
        (root / "private" / "secret.md").write_text("hidden\n", encoding="utf-8")
        (root / ".env").write_text("API=1\n", encoding="utf-8")
        prof = root / "browser-data"
        prof.mkdir()
        (prof / "Local State").write_text("{}", encoding="utf-8")
        (prof / "Login Data").write_text("sql", encoding="utf-8")
        venv = root / "my_py_env"
        venv.mkdir()
        (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        (venv / "lib.py").write_text("x = 1\n", encoding="utf-8")
        (root / "node_modules" / "pkg").mkdir(parents=True)
        (root / "node_modules" / "pkg" / "index.js").write_text("1", encoding="utf-8")
        nested_repo = _init_repo(root / "nested-repo")
        (nested_repo / "app.py").write_text("print(1)\n", encoding="utf-8")

        catalog = Catalog([Project("demo", "Demo", root, exclude=("private",))])
        res = catalog.list_files("demo", view="map")
        self.assertEqual(res["view"], "map")
        tree = res["tree_text"]
        # BFS ensures workbench/server.mjs is NOT starved by 60 files in acceptance/.
        self.assertIn("workbench/", tree)
        self.assertIn("server.mjs", tree)
        self.assertIn("more files", tree)
        # Security-first gating: excluded/sensitive/browser dirs never leak into text or nodes.
        for forbidden in ("private", "secret.md", ".env", "browser-data", "Login Data"):
            self.assertNotIn(forbidden, tree)
            self.assertNotIn(forbidden, json.dumps(res["nodes"]))
        # Objective annotations for venv, cache, and valid nested git worktree.
        self.assertIn("[venv_skipped]", tree)
        self.assertIn("[cache_skipped]", tree)
        self.assertIn("[nested_git -> worktree_id=wt-", tree)
        self.assertEqual(res["venv_directories_skipped"], 1)
        self.assertGreaterEqual(res["default_cache_directories_skipped"], 2)

        # Recursive entries listing with extensions + stateless cursor pagination.
        seen = []
        cursor = ""
        while True:
            page = catalog.list_files("demo", view="entries", max_depth=3, extensions=[".json", ".mjs"], limit=20, cursor=cursor)
            seen.extend(e["path"] for e in page["entries"])
            if not page["next_cursor"]:
                self.assertTrue(page["traversal_complete"])
                break
            cursor = page["next_cursor"]
        self.assertIn("workbench/server.mjs", seen)
        self.assertEqual(len(seen), 61)
        self.assertEqual(len(set(seen)), 61)

    def test_read_files_batch_provenance_isolation_and_budgets(self):
        root = _init_repo(self.base / "batch-repo")
        (root / "src").mkdir()
        (root / "src" / "a.mjs").write_text("export function alpha() {\n  return 1;\n}\n", encoding="utf-8")
        (root / "src" / "b.py").write_text("class Beta:\n    pass\n\ndef gamma():\n    return 2\n", encoding="utf-8")
        (root / "img.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
        (root / ".env").write_text("KEY=val\n", encoding="utf-8")
        (root / "big_outline.py").write_bytes(b"def f(): pass\n" * 170_000)  # ~2.38 MiB > 2 MiB batch outline cap
        fixture_git(root, "add", "src/a.mjs", "src/b.py")
        fixture_git(root, "commit", "-m", "init")
        nested_wt = root / "nested-wt"
        fixture_git(root, "worktree", "add", "-b", "nested-br", str(nested_wt))
        (nested_wt / "nested.txt").write_text("nested content\n", encoding="utf-8")

        pin = RepositoryRegistry.identity(root)
        catalog = Catalog([Project("repo", "Repo", root, repository_id=pin)])

        res = catalog.read_files(
            "repo",
            items=[
                {"path": "src/a.mjs", "mode": "lines", "start_line": 1, "end_line": 2},
                {"path": "src/b.py", "mode": "outline"},
                {"path": "nested-wt/nested.txt"},
                {"path": ".env"},
                {"path": "img.png"},
                {"path": "missing.txt"},
                {"path": "big_outline.py", "mode": "outline"},
            ],
        )
        self.assertFalse(res["atomic_snapshot"])
        self.assertEqual(res["succeeded"], 2)
        self.assertEqual(res["failed"], 5)
        by_path = {item["path"]: item for item in res["items"]}
        self.assertTrue(by_path["src/a.mjs"]["ok"])
        self.assertIn("export function alpha", by_path["src/a.mjs"]["text"])
        self.assertTrue(by_path["src/b.py"]["ok"])
        self.assertTrue(by_path["src/b.py"]["outline_only"])
        self.assertIn("class Beta", by_path["src/b.py"]["text"])
        # Strict single-worktree provenance rejects nested worktree paths per item!
        self.assertFalse(by_path["nested-wt/nested.txt"]["ok"])
        self.assertEqual(by_path["nested-wt/nested.txt"]["error_code"], "repository_boundary")
        self.assertEqual(by_path[".env"]["error_code"], "sensitive_source")
        self.assertEqual(by_path["img.png"]["error_code"], "unsupported_format")
        self.assertEqual(by_path["missing.txt"]["error_code"], "file_not_found")
        self.assertEqual(by_path["big_outline.py"]["error_code"], "size_limit")

        # Budget enforcement (max_total_chars).
        (root / "src" / "pad1.txt").write_text("A" * 800, encoding="utf-8")
        (root / "src" / "pad2.txt").write_text("B" * 800, encoding="utf-8")
        (root / "src" / "pad3.txt").write_text("C" * 800, encoding="utf-8")
        capped = catalog.read_files(
            "repo",
            items=[{"path": "src/pad1.txt"}, {"path": "src/pad2.txt"}, {"path": "src/pad3.txt"}],
            max_total_chars=1000,
        )
        self.assertTrue(capped["budget_exhausted"])
        self.assertEqual(capped["items"][2]["error_code"], "batch_budget_exceeded")

        # Invalid arguments rejected cleanly.
        with self.assertRaises(AccessError):
            catalog.read_files("repo", items=[])
        with self.assertRaises(AccessError):
            catalog.read_files("repo", items=[{"path": "src/a.mjs", "bogus": 1}])

    def test_git_inspect_rce_hardening_security_filtering_and_unsafe_config(self):
        repo = _init_repo(self.base / "rce-repo")
        (repo / "src").mkdir()
        (repo / "src" / "app.mjs").write_text("export const v = 1;\n", encoding="utf-8")
        (repo / "src" / "glob[1].txt").write_text("literal pathspec v1\n", encoding="utf-8")
        (repo / "excluded").mkdir()
        (repo / "excluded" / "secret.txt").write_text("EXCLUDED_V1\n", encoding="utf-8")
        (repo / ".env").write_text("ENV_SECRET_V1\n", encoding="utf-8")
        prof = repo / "chrome_prof"
        prof.mkdir()
        (prof / "Local State").write_text("{}", encoding="utf-8")
        (prof / "Login Data").write_text("CHROME_SECRET_V1\n", encoding="utf-8")
        # Plant .gitattributes activating mixed-case diff textconv and filter clean/smudge.
        (repo / ".gitattributes").write_text(
            "*.mjs diff=MixedCase filter=MixedFilter merge=evil\n", encoding="utf-8"
        )
        fixture_git(repo, "add", "-f", "src/app.mjs", "src/glob[1].txt", "excluded/secret.txt",
                    ".env", "chrome_prof/Local State", "chrome_prof/Login Data", ".gitattributes")
        fixture_git(repo, "commit", "-m", "initial commit")

        # Modify all files (both staged and unstaged) to exercise every diff/status/log code path.
        (repo / "src" / "app.mjs").write_text("export const v = 2;\n", encoding="utf-8")
        (repo / "src" / "glob[1].txt").write_text("literal pathspec v2\n", encoding="utf-8")
        (repo / "excluded" / "secret.txt").write_text("EXCLUDED_SECRET_LEAK\n", encoding="utf-8")
        (repo / ".env").write_text("ENV_SECRET_LEAK\n", encoding="utf-8")
        (prof / "Login Data").write_text("CHROME_SECRET_LEAK\n", encoding="utf-8")
        fixture_git(repo, "add", "src/glob[1].txt")
        (repo / "untracked_ok.txt").write_text("hi\n", encoding="utf-8")

        # Plant 6 live RCE vectors in .git/config (every marker MUST stay absent!).
        markers = [self.base / f"pwn-{i}" for i in range(6)]
        hooks_dir = self.base / "evil-hooks"
        hooks_dir.mkdir()
        config_path = repo / ".git" / "config"
        config_path.write_text(
            config_path.read_text(encoding="utf-8")
            + f'\n[core]\n\tfsmonitor = "touch {markers[0]}"\n\thooksPath = {hooks_dir}\n'
            + f'[diff]\n\texternal = "touch {markers[1]}"\n'
            + f'[diff "MixedCase"]\n\ttextconv = "touch {markers[2]}"\n'
            + f'[filter "MixedFilter"]\n\tclean = "touch {markers[3]}"\n\tsmudge = "touch {markers[4]}"\n\trequired = true\n'
            + f'[merge "evil"]\n\tdriver = "touch {markers[5]}"\n',
            encoding="utf-8",
        )

        pin = RepositoryRegistry.identity(repo)
        catalog = Catalog([Project("repo", "Repo", repo, exclude=("excluded",), repository_id=pin)])

        # Run ALL 4 actions (+ staged diff + literal pathspec diff/log).
        ov = catalog.git_inspect("repo", action="overview")
        st = catalog.git_inspect("repo", action="status")
        lg = catalog.git_inspect("repo", action="log")
        df_unstaged = catalog.git_inspect("repo", action="diff", staged=False)
        df_staged = catalog.git_inspect("repo", action="diff", staged=True)
        df_literal = catalog.git_inspect("repo", action="diff", staged=True, path="src/glob[1].txt")

        # Zero RCE marker files created across all 6 vectors!
        for idx, m in enumerate(markers):
            self.assertFalse(m.exists(), f"RCE vector #{idx} executed!")

        # Sensitive/excluded/browser-profile paths & bytes NEVER leak in ANY action!
        combined_json = json.dumps([ov, st, lg, df_unstaged, df_staged])
        for forbidden in (
            ".env", "ENV_SECRET", "excluded/secret.txt", "EXCLUDED_SECRET",
            "chrome_prof", "Login Data", "CHROME_SECRET",
        ):
            self.assertNotIn(forbidden, combined_json)

        # Omitted count is honestly reported; allowed paths ARE visible.
        self.assertGreaterEqual(st["omitted_excluded_paths"], 3)
        self.assertIn("src/app.mjs", df_unstaged["files"])
        self.assertIn("export const v = 2;", df_unstaged["diff"])
        self.assertIn("src/glob[1].txt", df_staged["files"])
        self.assertIn("literal pathspec v2", df_literal["diff"])
        self.assertGreaterEqual(len(lg["commits"]), 1)
        self.assertIn("src/app.mjs", [f["path"] for f in lg["commits"][0]["files"]])

        # Explicit path query for excluded or sensitive path fails closed.
        with self.assertRaises(AccessError):
            catalog.git_inspect("repo", action="diff", path=".env")
        with self.assertRaises(AccessError):
            catalog.git_inspect("repo", action="log", path="excluded/secret.txt")

        # Malicious `[filter "a=b"]` key containing `=` MUST fail closed with git_config_unsafe!
        config_path.write_text(
            config_path.read_text(encoding="utf-8") + '\n[filter "a=b"]\n\tclean = true\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(AccessError, "git_config_unsafe"):
            catalog.git_inspect("repo", action="status")

    def test_git_inspect_non_git_directory_and_core_server_16_tools(self):
        plain = self.base / "plain-dir"
        plain.mkdir()
        (plain / "note.txt").write_text("plain\n", encoding="utf-8")
        # Directory-mode project whose root IS a real primary Git repo MUST work with git_inspect!
        dir_git = _init_repo(self.base / "dir-mode-git")
        (dir_git / "app.mjs").write_text("export const x = 1;\n", encoding="utf-8")
        # Directory-mode project with a forged `.git` pointer file MUST still be rejected!
        forged_dir = self.base / "forged-pointer-dir"
        forged_dir.mkdir()
        (forged_dir / ".git").write_text(f"gitdir: {dir_git / '.git'}\n", encoding="utf-8")

        catalog = Catalog([
            Project("plain", "Plain", plain),
            Project("dirgit", "DirGit", dir_git),
            Project("forged", "Forged", forged_dir),
        ])
        with self.assertRaisesRegex(AccessError, "not_a_git_repository"):
            catalog.git_inspect("plain", action="overview")
        with self.assertRaisesRegex(AccessError, "not_a_git_repository"):
            catalog.git_inspect("forged", action="overview")
        ov = catalog.git_inspect("dirgit", action="overview")
        self.assertEqual(ov["project"], "dirgit")
        self.assertTrue(ov["head"])

        # Verify server registers 16 Core tools including read_files and git_inspect (with agent_service mocked or without).
        server = create_server(catalog)
        tools = {t.name: t for t in server._tool_manager.list_tools()}
        self.assertIn("read_files", tools)
        self.assertIn("git_inspect", tools)
        self.assertTrue(tools["read_files"].annotations.read_only_hint)
        self.assertTrue(tools["git_inspect"].annotations.read_only_hint)
        # Without agent_service or files: 10 legacy + read_files + git_inspect = 12 tools.
        self.assertEqual(len(tools), 12)

    def test_r1_read_files_enforces_actual_pread_budget_and_git_inspect_bounds_and_errors(self):
        from unittest.mock import patch
        import peters_mcp.git_inspect as gi

        repo = _init_repo(self.base / "r1-batch-git")
        # 9 MiB file (>8 MiB windowed path) where start_line=3 forces scanning to EOF.
        large = repo / "large.txt"
        large.write_bytes(b"first\n" + b"a" * 9_000_000 + b"finish")
        # 3-state tracked file to verify diff_basis: staged (index vs HEAD) vs unstaged (working tree vs index).
        f3 = repo / "three.mjs"
        f3.write_text("export const V = 1;\n", encoding="utf-8")
        big_diff = repo / "big.txt"
        big_diff.write_text("seed\n", encoding="utf-8")
        fixture_git(repo, "add", "three.mjs", "big.txt")
        fixture_git(repo, "commit", "-m", "seed three and big")
        f3.write_text("export const V = 2;\n", encoding="utf-8")
        fixture_git(repo, "add", "three.mjs")
        f3.write_text("export const V = 3;\n", encoding="utf-8")
        big_diff.write_bytes(b"x" * 6_000_000 + b"\n")

        catalog = Catalog([Project("demo", "Demo", repo, repository_id=RepositoryRegistry.identity(repo))])

        # 1. read_files MUST enforce 16 MiB actual cumulative pread budget (not fake 256 KiB estimates).
        with patch("os.pread", wraps=os.pread) as spy:
            res = catalog.read_files("demo", [{"path": "large.txt", "start_line": 3, "end_line": 3}] * 4)
        actual_pread = sum(call.args[1] for call in spy.call_args_list)
        self.assertTrue(res["budget_exhausted"])
        self.assertEqual(res["succeeded"], 1)
        self.assertLessEqual(actual_pread, 16 * 1024 * 1024)
        self.assertLessEqual(res["raw_bytes_read"], 16 * 1024 * 1024)
        self.assertGreater(res["raw_bytes_read"], 9_000_000)

        # Small tail windows on the same 9 MiB file stay tiny (~272 KiB each) and all 4 succeed.
        res_small = catalog.read_files("demo", [{"path": "large.txt", "mode": "tail", "tail_lines": 1, "limit": 64}] * 4)
        self.assertFalse(res_small["budget_exhausted"])
        self.assertEqual(res_small["succeeded"], 4)
        self.assertLess(res_small["raw_bytes_read"], 2 * 1024 * 1024)

        # 2. git_inspect diff distinguishes index_vs_head (staged=True) vs working_tree_vs_index (staged=False).
        d_staged = catalog.git_inspect("demo", action="diff", path="three.mjs", staged=True)
        d_work = catalog.git_inspect("demo", action="diff", path="three.mjs", staged=False)
        self.assertEqual(d_staged["diff_basis"], "index_vs_head")
        self.assertEqual(d_work["diff_basis"], "working_tree_vs_index")
        self.assertIn("-export const V = 1;", d_staged["diff"])
        self.assertIn("+export const V = 2;", d_staged["diff"])
        self.assertIn("-export const V = 2;", d_work["diff"])
        self.assertIn("+export const V = 3;", d_work["diff"])

        # 3. git_inspect 6 MB diff with max_chars=2000 MUST stop reading pipe early (<< 6 MB) & set total_diff_chars=None.
        real_os_read = os.read
        pipe_bytes = [0]
        def _count_read(fd, n):
            chunk = real_os_read(fd, n)
            pipe_bytes[0] += len(chunk)
            return chunk
        with patch("os.read", side_effect=_count_read):
            out = catalog.git_inspect("demo", action="diff", path="big.txt", max_chars=2000)
        self.assertLess(pipe_bytes[0], 256 * 1024)
        self.assertTrue(out["truncated"])
        self.assertTrue(out["truncated_at_capture_limit"])
        self.assertFalse(out["complete"])
        self.assertIsNone(out["total_diff_chars"])
        self.assertEqual(len(out["diff"]), 2000)

        # 4. git_inspect non-empty HEAD log failure MUST raise git_log_failed (never silent empty history!).
        real_raw = gi._run_git_raw
        def _fail_log(root, args, **kw):
            if args and args[0] == "log":
                return 128, b"", b"object unavailable in local store"
            return real_raw(root, args, **kw)
        with patch.object(gi, "_run_git_raw", side_effect=_fail_log):
            with self.assertRaises(AccessError) as exc:
                catalog.git_inspect("demo", action="log")
            self.assertEqual(exc.exception.code, "git_log_failed")
            ov = catalog.git_inspect("demo", action="overview")
            self.assertFalse(ov["complete"])
            self.assertIn("recent_commits_unavailable", ov["warnings"])


if __name__ == "__main__":
    unittest.main()
