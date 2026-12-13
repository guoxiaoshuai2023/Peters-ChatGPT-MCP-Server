"""Stage 3 adversarial & regression tests for Engines 1-4 (ScopedTopologyReceipt, Search, Discovery, Concurrency)."""
import asyncio
from dataclasses import replace
import hashlib
import json
import logging
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.catalog import AccessError, Catalog, Project
from peters_mcp.file_context import ExportActor
from peters_mcp.file_discovery import FileDiscovery, FileSources
from peters_mcp.file_export import ExportConfig, ExportLimits, FileExportService, PROFILE_ID
from peters_mcp.file_export_tools import FileExportTools, PROTOCOL, _Exchange, _current_exchange, _current_protocol
from peters_mcp.fs_identity import persistent_identity
from peters_mcp.private_roots import PrivateRootRegistry
from peters_mcp.project_guard import local_tool_scope
from peters_mcp.workspaces import RepositoryRegistry, ScopedTopologyReceipt
from tests.test_v065_workspace_discovery_availability import _dir_project, _init_repo, fixture_git


class V070ScopedTopologyAndSearchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="v070-perf-scope-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()

    def _activate_v2(self, projects_doc):
        import sqlite3
        control = self.base / "control-v2"
        control.mkdir(exist_ok=True, mode=0o700)
        ag_root = self.base / "ag-src"
        ag_root.mkdir(exist_ok=True, mode=0o700)
        codex_home = self.base / "codex-src"
        codex_home.mkdir(exist_ok=True, mode=0o700)
        with sqlite3.connect(codex_home / "state_5.sqlite") as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, "
                "updated_at INTEGER, archived INTEGER, created_at INTEGER, git_sha TEXT, git_branch TEXT, git_origin_url TEXT)"
            )
            db.commit()
        doc = {
            "version": 2,
            "projects": projects_doc,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity",
                    "root": str(ag_root),
                    "format": "2.33.0",
                    "enabled": True,
                    "instance_id": "antigravity",
                    "root_identity": persistent_identity(ag_root),
                    "denied_threads": [],
                    "exceptions": {},
                    "path_aliases": [],
                    "links": {},
                    "link_instances": {},
                },
                "codex": {
                    "adapter": "codex",
                    "root": str(codex_home),
                    "format": "local",
                    "enabled": True,
                    "instance_id": "codex",
                    "root_identity": persistent_identity(codex_home),
                    "denied_threads": [],
                },
            },
            "legacy_history": {
                "codex_home": str(codex_home),
                "state_db": "state_5.sqlite",
                "tool_evidence": [],
            },
        }
        store = initialize_store(control / "generations")
        pv, dg = preview_activation(doc, previous=None)
        activate_preview(store, pv, dg, initial=True)
        desc = control / "policy.json"
        write_descriptor(desc, store)
        return store, desc

    def test_scoped_topology_reverse_own_catches_excluded_overlap_and_head_commit(self):
        proj_a = _init_repo(self.base / "proj-a")
        (proj_a / "README.md").write_text("hello v070\n", encoding="utf-8")
        (proj_a / "excluded").mkdir()
        (proj_a / "excluded" / "secret.txt").write_text("excluded\n", encoding="utf-8")
        fixture_git(proj_a, "add", "README.md")
        fixture_git(proj_a, "commit", "-m", "initial")

        # Create a large directory-mode sibling project (60 subdirs) so proj-a selects reverse_own.
        proj_big = self.base / "proj-big"
        proj_big.mkdir()
        for i in range(60):
            (proj_big / f"bucket-{i:02d}").mkdir()
        inner_repo = _init_repo(proj_big / "inner-repo")

        repo_pin = RepositoryRegistry.identity(proj_a)
        _store, desc = self._activate_v2([
            {
                "id": "proj-a",
                "name": "Proj A",
                "root": str(proj_a),
                "allow_hidden": [],
                "exclude": ["excluded"],
                "candidate_directory": None,
                "repository_id": repo_pin,
            },
            _dir_project("proj-big", proj_big),
        ])
        policy = AgentPolicy(desc, mode="v2")
        catalog = Catalog.from_policy(policy)

        # Warm scoped discovery and verify reverse_own was selected for proj-a.
        with local_tool_scope(catalog):
            res1 = catalog.read_file("proj-a", "README.md")
            self.assertEqual(res1["text"], "hello v070\n")
            head1 = res1["working_directory"]["head"]
        with catalog.repositories._cache_lock:
            scoped_entries = list(catalog.repositories._scoped_proof_cache.values())
        self.assertTrue(scoped_entries)
        receipt, _ = scoped_entries[0]
        self.assertIsInstance(receipt, ScopedTopologyReceipt)
        self.assertEqual(receipt.strategy, "reverse_own")
        self.assertLess(len(receipt.reverse_witnesses), 60)

        # 1. Ordinary commit on proj-a MUST immediately invalidate head_refs and report new HEAD.
        (proj_a / "README.md").write_text("hello v070 updated\n", encoding="utf-8")
        fixture_git(proj_a, "add", "README.md")
        fixture_git(proj_a, "commit", "-m", "second")
        with local_tool_scope(catalog):
            res2 = catalog.read_file("proj-a", "README.md")
            head2 = res2["working_directory"]["head"]
        self.assertNotEqual(head1, head2)

        # 2. Adversarial overlap inside proj-a's EXCLUDED directory MUST immediately be caught!
        overlap_wt = proj_a / "excluded" / "sneaky-wt"
        fixture_git(inner_repo, "worktree", "add", "-b", "sneaky", str(overlap_wt))
        try:
            with local_tool_scope(catalog):
                with self.assertRaises(AccessError):
                    catalog.read_file("proj-a", "README.md")
        finally:
            fixture_git(inner_repo, "worktree", "remove", "--force", str(overlap_wt))

        # 3. Clean recovery after removing overlap.
        with local_tool_scope(catalog):
            self.assertEqual(catalog.read_file("proj-a", "README.md")["text"], "hello v070 updated\n")

        # 4. Adversarial forged gitdir inside a brand-new repo in proj-big pointing to proj-a's parent
        #    (no .git marker there) MUST NOT falsely conflict proj-a — both discover_all and discover_for_project agree.
        rogue = _init_repo(proj_big / "bucket-01" / "rogue")
        fake_wt_admin = rogue / ".git" / "worktrees" / "fake"
        fake_wt_admin.mkdir(parents=True)
        (fake_wt_admin / "gitdir").write_text(str(self.base / ".git") + "\n", encoding="utf-8")
        (fake_wt_admin / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        with local_tool_scope(catalog):
            full_a = catalog.repositories.discover_all()["proj-a"]
            self.assertEqual(full_a["worktrees"][0]["state"], "valid")
        with local_tool_scope(catalog):
            res3 = catalog.read_file("proj-a", "README.md")
            self.assertEqual(res3["working_directory"]["state"], "valid")

    def test_search_modes_unicode_lossless_encoding_and_stateless_pagination(self):
        root = self.base / "search-proj"
        root.mkdir()
        (root / "src").mkdir()
        (root / "src" / "server.mjs").write_text(
            "export function read() { return 1; }\n"
            "const thread = read_file();\n"
            "const again = read();\n",
            encoding="utf-8",
        )
        # Tricky Unicode casefold-to-ASCII code points: Kelvin K, long-s ſ, sharp-s ß, ligature ﬁ, CJK.
        (root / "src" / "unicode.txt").write_text(
            "temperature 300K\n"
            "old ſcript\n"
            "Straße\n"
            "oﬃce ﬁle\n"
            "项目证据获取\n",
            encoding="utf-8",
        )
        # UTF-16LE BOM & PEP 263 ISO-8859-1 files.
        (root / "src" / "utf16.txt").write_bytes(b"\xff\xfe" + "AlphaToken\nBetaToken\n".encode("utf-16-le"))
        (root / "src" / "legacy.py").write_bytes(b"# -*- coding: iso-8859-1 -*-\ncafe = 'caf\xe9_marker'\n")
        # Custom-named PEP 405 virtualenv must be skipped by default, searchable with include_caches=True.
        venv = root / "custom_env"
        venv.mkdir()
        (venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        (venv / "site.py").write_text("venv_only_needle = 1\n", encoding="utf-8")
        # Multi-file matches for Order-2 cursor pagination.
        for name in ("a.txt", "b.txt", "sub/c.txt"):
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("page_hit one\npage_hit two\n", encoding="utf-8")

        catalog = Catalog([Project("demo", "Demo", root)])

        # Regex mode MUST be rejected (Owner Decision #3).
        with self.assertRaisesRegex(AccessError, "match_mode"):
            catalog.search("demo", "read.*", match_mode="regex")

        # Word mode matches `read()` (lines 1 and 3), NOT `thread` or `read_file` (line 2).
        word_res = catalog.search("demo", "read", match_mode="word", extensions=[".mjs"], context_lines=1)
        self.assertEqual([m["line"] for m in word_res["matches"]], [1, 3])
        self.assertEqual(word_res["matches"][0]["path"], "src/server.mjs")
        self.assertIn("after", word_res["matches"][0])

        # any_literal matches multiple literals in one pass.
        any_res = catalog.search("demo", "AlphaToken|café_marker|项目证据", match_mode="any_literal", output_mode="files")
        self.assertEqual({r["path"] for r in any_res["files"]}, {"src/utf16.txt", "src/legacy.py", "src/unicode.txt"})

        # Unicode lossless case-insensitive recall across Kelvin, long-s, sharp-s, ligatures.
        for q in ("300k", "script", "strasse", "office", "file", "项目证据"):
            with self.subTest(query=q):
                hits = catalog.search("demo", q, path_glob="unicode.txt", case_sensitive=False)["matches"]
                self.assertEqual(len(hits), 1, f"Missing Unicode casefold match for {q!r}")

        # Output mode count.
        cnt = catalog.search("demo", "page_hit", output_mode="count")
        self.assertEqual(cnt["total_matches"], 6)
        self.assertEqual(cnt["matching_files"], 3)

        # PEP 405 virtualenv skipped by default, included with include_caches=True, directly readable.
        no_venv = catalog.search("demo", "venv_only_needle")
        self.assertEqual(no_venv["matches"], [])
        self.assertGreaterEqual(no_venv["venv_directories_skipped"], 1)
        self.assertFalse(no_venv["complete"])
        with_venv = catalog.search("demo", "venv_only_needle", include_caches=True)
        self.assertEqual(len(with_venv["matches"]), 1)
        self.assertIn("venv_only_needle", catalog.read_file("demo", "custom_env/site.py")["text"])

        # Stateless Order-2 cursor pagination with limit=1 across mid-file and cross-file boundaries.
        collected = []
        cursor = ""
        pages = 0
        while True:
            page = catalog.search("demo", "page_hit", limit=1, cursor=cursor)
            pages += 1
            for m in page["matches"]:
                collected.append((m["path"], m["line"]))
            if not page["next_cursor"]:
                self.assertTrue(page["traversal_complete"])
                break
            cursor = page["next_cursor"]
            self.assertLess(pages, 12)
        self.assertEqual(collected, [
            ("a.txt", 1), ("a.txt", 2),
            ("b.txt", 1), ("b.txt", 2),
            ("sub/c.txt", 1), ("sub/c.txt", 2),
        ])
        # Tampered cursor fails closed.
        with self.assertRaisesRegex(AccessError, "cursor_invalid"):
            catalog.search("demo", "page_hit", limit=1, cursor="tampered.00000000000000000000000000000000")


class V070AsyncConcurrencyAndAuditTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="v070-export-conc-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / "proj"
        self.root.mkdir()
        for i in range(12):
            (self.root / f"doc-{i:02d}.txt").write_text(f"doc {i}\n", encoding="utf-8")
        self.control = self.base / "control"
        self.control.mkdir(mode=0o700)
        self.spool = self.base / "spool"
        self.registry = PrivateRootRegistry(self.control, allowed_roots=[self.spool])
        self.registry.initialize()
        self.registry.register_pending(self.spool, read_roots=[self.root])
        self.registry.activate(self.spool, read_roots=[self.root])
        self.catalog = Catalog([Project("proj", "Proj", self.root)], private_registry=self.registry)
        self.service = FileExportService(
            self.catalog,
            ExportConfig(True, self.spool, min_free_bytes=0),
            limits=ExportLimits(close_seconds=0.2),
        )
        self.service.start()
        self.addAsyncCleanup(self._close_service)
        self.actor = ExportActor(hashlib.sha256(b"actor-conc").hexdigest(), 10**12, 10**12)

    async def _close_service(self):
        await asyncio.to_thread(self.service.close, 1)

    async def test_four_concurrent_find_files_zero_busy_and_safe_audit_log(self):
        records = []

        class Capture(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        logger = logging.getLogger("test.v070.discovery.audit")
        logger.setLevel(logging.INFO)
        logger.propagate = False
        handler = Capture()
        logger.addHandler(handler)
        self.addCleanup(lambda: logger.removeHandler(handler))

        tools = FileExportTools(self.service, audit=logger)
        p_tok = _current_protocol.set(PROTOCOL)
        e_tok = _current_exchange.set(_Exchange(self.service, 1))
        try:
            async def run_one():
                res = await self.service.find_files(self.actor, "proj", "main", limit=5)
                tools._audit_discovery(True, elapsed_ms=1, value=res)
                return res

            results = await asyncio.gather(*(run_one() for _ in range(4)))
        finally:
            _current_exchange.reset(e_tok)
            _current_protocol.reset(p_tok)

        for res in results:
            self.assertEqual(len(res["files"]), 5)
            self.assertTrue(res["has_more"])
        self.assertEqual(len(records), 4)
        for line in records:
            row = json.loads(line)
            self.assertEqual(row["component"], "original_export")
            self.assertEqual(row["tool"], "find_files")
            self.assertTrue(row["ok"])
            self.assertNotIn("doc-", line)
            self.assertNotIn(str(self.base), line)


if __name__ == "__main__":
    unittest.main()
