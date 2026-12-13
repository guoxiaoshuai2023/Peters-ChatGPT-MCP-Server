"""Stage 1 & Stage 2 regressions: hardened security boundaries, hybrid text detection,
deterministic encoding pipeline (no heuristic GB18030 guessing), and bounded >8 MiB streaming.
"""

import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest

from peters_mcp.catalog import AccessError, Catalog, MAX_FILE_BYTES, MAX_STREAM_FILE_BYTES, Project
from peters_mcp.file_context import ExportActor
from peters_mcp.file_discovery import FileDiscovery, FileSources
from peters_mcp.file_targets import FileTargets, TargetError
from peters_mcp.private_roots import PrivateRootRegistry


class V070SecurityAndTextTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="v070-sec-text-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / "repo"
        self.root.mkdir()
        self.control = self.base / "control"
        self.control.mkdir(mode=0o700)
        self.spool = self.base / "spool"
        self.registry = PrivateRootRegistry(self.control, allowed_roots=[self.spool])
        self.registry.initialize()
        self.registry.register_pending(self.spool, read_roots=[self.root])
        self.registry.activate(self.spool, read_roots=[self.root])
        self.catalog = Catalog([Project("demo", "Synthetic Demo", self.root)], private_registry=self.registry)
        self.targets = FileTargets(self.catalog)
        self.actor = ExportActor(hashlib.sha256(b"actor-sec").hexdigest(), 10**12, 10**12)
        self.sources = FileSources(self.catalog)
        self.discovery = FileDiscovery(self.sources, lock=threading.RLock(), instance_id="v070-sec")

    def write_bytes(self, rel: str, data: bytes) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def write_text(self, rel: str, text: str, encoding: str = "utf-8") -> Path:
        return self.write_bytes(rel, text.encode(encoding))

    # --- Stage 1: Hardened Security Boundaries ---

    def test_chrome_and_firefox_profiles_blocked_across_catalog_discovery_and_targets(self):
        # Synthetic Chrome profile under .local (normal .local logs must remain readable!)
        self.write_text(".local/cad-logs/run1.log", "ordinary synthetic log\n")
        self.write_text(".local/chrome-manual/Local State", '{"profile":{}}')
        self.write_text(".local/chrome-manual/Default/Preferences", '{"account":{}}')
        self.write_text(".local/chrome-manual/Default/Secure Preferences", '{"mac":{}}')
        self.write_bytes(".local/chrome-manual/Default/Cookies", b"SQLite format 3\x00" + b"\x00" * 32)
        self.write_text(".local/chrome-manual/Default/ordinary_notes.txt", "nested inside profile")
        # Standalone Chrome profile subdir without parent Local State
        self.write_text("sub/profile_copy/Preferences", '{"x":1}')
        self.write_bytes("sub/profile_copy/Login Data", b"SQLite format 3\x00")
        self.write_text("sub/profile_copy/readme.md", "hidden inside profile copy")
        # Synthetic Firefox profile
        self.write_bytes("ff_prof/key4.db", b"SQLite format 3\x00")
        self.write_text("ff_prof/prefs.js", 'user_pref("a", 1);')

        # Ordinary .local log remains readable & listed
        self.assertIn("ordinary synthetic log", self.catalog.read_file("demo", ".local/cad-logs/run1.log")["text"])
        local_entries = [e["path"] for e in self.catalog.list_files("demo", ".local")["entries"]]
        self.assertEqual(local_entries, [".local/cad-logs"])

        # Every file inside Chrome/Firefox profiles is blocked in Catalog, FileDiscovery, and FileTargets
        blocked = (
            ".local/chrome-manual/Local State",
            ".local/chrome-manual/Default/Preferences",
            ".local/chrome-manual/Default/Secure Preferences",
            ".local/chrome-manual/Default/Cookies",
            ".local/chrome-manual/Default/ordinary_notes.txt",
            "sub/profile_copy/Preferences",
            "sub/profile_copy/readme.md",
            "ff_prof/prefs.js",
        )
        for rel in blocked:
            with self.subTest(rel=rel):
                with self.assertRaises(AccessError):
                    self.catalog.read_file("demo", rel)
                with self.sources.scope(self.actor, "demo", "main") as scope:
                    with self.assertRaises(AccessError):
                        scope.inspect(rel)
        # FileTargets blocks writing into existing browser profile dir
        with self.assertRaises(TargetError) as exc:
            self.targets.inspect("demo", "main", ".local/chrome-manual/Default/new_file.txt")
        self.assertEqual(exc.exception.code, "protected_path")

        # Neither search nor find_files leaks browser profile files
        self.assertEqual(self.catalog.search("demo", "ordinary_notes")["matches"], [])
        self.assertEqual(self.catalog.search("demo", "hidden inside profile")["matches"], [])
        found_paths = {f["path"] for f in self.discovery.find(self.actor, "demo", "main")["files"]}
        self.assertEqual(found_paths, {".local/cad-logs/run1.log"})

    def test_new_sensitive_patterns_and_env_variants_blocked_uniformly(self):
        blocked = (
            ".envrc",
            ".direnv/cache.txt",
            "prod.env",
            "config/staging.env",
            "mobile/defaultSigning.keystore",
            "certs/apns.p8",
            "certs/app.jks",
            "vault.kdbx",
            "ssh/id_ecdsa",
            "ssh/id_rsa.pub",
            "keys/dev.ppk",
            "infra/terraform.tfstate",
            "infra/prod.tfvars",
            "app.secret",
            "playwright/storage_state.json",
            "playwright/auth_state_prod.json",
            "k8s/kubeconfig",
            "k8s/prod.kubeconfig",
            ".claude/.credentials.json",
            ".gemini/oauth_creds.json",
            ".gemini/google_accounts.json",
            ".codex/state_5.sqlite-wal",
            ".codex/state_5.sqlite-shm",
            ".codex/state_5.sqlite-journal",
            ".config/gcloud/credentials.db-wal",
            "service_account_prod.json",
            "service-account-key.json",
            "Local State",
            "Secure Preferences",
            "logins.json",
            "\uff0eenv",  # fullwidth dot -> NFKC '.env'
        )
        allowed = (
            ".env.example",
            ".env.sample",
            ".env.template",
            "app.example.env",
            "app.sample.env",
            "app.template.env",
            "docs/secrets-guide.md",
            "docs/credentials-model.md",
            ".codex/settings.json",
        )
        for rel in blocked:
            self.write_text(rel, "needle-secret")
            with self.subTest(blocked=rel):
                with self.assertRaises(AccessError):
                    self.catalog.read_file("demo", rel)
                with self.assertRaises(TargetError) as exc:
                    self.targets.inspect("demo", "main", rel)
                self.assertEqual(exc.exception.code, "protected_path")
        for rel in allowed:
            self.write_text(rel, "needle-safe")
            with self.subTest(allowed=rel):
                res = self.catalog.read_file("demo", rel)
                self.assertEqual(res["text"], "needle-safe")

    # --- Stage 2: Universal Hybrid Text, Deterministic Encoding & >8 MiB Streaming ---

    def test_universal_text_hybrid_accepts_mjs_cjs_liquid_svg_shebang_and_dual_mode(self):
        samples = {
            "workbench/server.mjs": "export async function startServer() { return 1; }\n",
            "scripts/watch.cjs": "module.exports = function watch() {};\n",
            "theme/hero.liquid": "{% assign title = 'hello' %}{{ title }}\n",
            "assets/icon.svg": '<svg xmlns="http://www.w3.org/2000/svg"></svg>\n',
            "patches/fix.diff": "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n",
            "SHA256SUMS": "deadbeef  file.tar.gz\n",
            "bin/tool": "#!/usr/bin/env python3\nprint('ok')\n",
            "cad/ascii.stl": "solid box\nendsolid box\n",
            "macos/info.plist": '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>\n',
            "sub/captions.srt": "1\n00:00:01,000 --> 00:00:02,000\nHello\n",
        }
        for rel, body in samples.items():
            self.write_text(rel, body)
            with self.subTest(rel=rel):
                res = self.catalog.read_file("demo", rel)
                self.assertEqual(res["text"], body)
                self.assertEqual(res["encoding"], "utf-8")
                self.assertTrue(res["exact_source"])
                self.assertFalse(res["lossy"])
                self.assertEqual(res["sha256"], hashlib.sha256(body.encode("utf-8")).hexdigest())

        # Binary files rejected by suffix or magic/NUL sniff (including NUL-free PDF and Git LFS stub)
        binaries = {
            "doc/nul_free.pdf": b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n",
            "media/lfs_stub.mp4": b"version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 100\n",
            "db/empty.sqlite-wal": b"",
            "cad/binary.stl": b"binary header" + b"\x00" * 100,
            "macos/bin.plist": b"bplist00\xd1\x01\x02",
            "unknown/no_ext_elf": b"\x7fELF\x02\x01\x01\x00",
            "unknown/no_ext_zip": b"PK\x03\x04\x14\x00\x00\x00",
        }
        for rel, raw in binaries.items():
            self.write_bytes(rel, raw)
            with self.subTest(binary=rel):
                with self.assertRaises(AccessError) as exc:
                    self.catalog.read_file("demo", rel)
                self.assertEqual(exc.exception.code, "unsupported_format")

    def test_deterministic_encoding_pipeline_no_gb18030_guessing(self):
        # 1. UTF-8 BOM
        bom_txt = "你好 UTF8-BOM\n"
        self.write_bytes("bom_utf8.txt", b"\xef\xbb\xbf" + bom_txt.encode("utf-8"))
        res = self.catalog.read_file("demo", "bom_utf8.txt")
        self.assertEqual(res["text"], bom_txt)
        self.assertEqual(res["encoding"], "utf-8-sig")
        self.assertEqual(res["encoding_basis"], "bom")

        # 2. UTF-16 LE BOM (contains NUL bytes, accepted via BOM stage!)
        u16_txt = "hello 世界 🚀\n"
        self.write_bytes("bom_u16.txt", u16_txt.encode("utf-16"))
        res = self.catalog.read_file("demo", "bom_u16.txt")
        self.assertEqual(res["text"], u16_txt)
        self.assertEqual(res["encoding"], "utf-16-le")
        self.assertEqual(res["encoding_basis"], "bom")

        # 3. Declared PEP 263 ISO-8859-1 & XML Big5
        iso_src = "# -*- coding: iso-8859-1 -*-\nname = 'caf\xe9'\n"
        self.write_bytes("declared_iso.py", iso_src.encode("iso-8859-1"))
        res = self.catalog.read_file("demo", "declared_iso.py")
        self.assertEqual(res["text"], iso_src)
        self.assertEqual(res["encoding"], "iso-8859-1")
        self.assertEqual(res["encoding_basis"], "declared_header")

        # 4. Undeclared GB18030 MUST fail honestly under auto (NO heuristic guessing!)
        gb_txt = "中文文档内容测试\n"
        self.write_bytes("undeclared_gb.md", gb_txt.encode("gb18030"))
        with self.assertRaises(AccessError) as exc:
            self.catalog.read_file("demo", "undeclared_gb.md")
        self.assertEqual(exc.exception.code, "unsupported_encoding")

        # Explicit gb18030 succeeds with honest metadata
        res_gb = self.catalog.read_file("demo", "undeclared_gb.md", encoding="gb18030")
        self.assertEqual(res_gb["text"], gb_txt)
        self.assertEqual(res_gb["encoding"], "gb18030")
        self.assertEqual(res_gb["encoding_basis"], "explicit")
        self.assertTrue(res_gb["exact_source"])
        self.assertFalse(res_gb["lossy"])

        # 5. Explicit lossy utf-8-replace marks lossy=True, exact_source=False, replacement_count>0
        mixed = b"hello " + b"\x80\xff" + " 世界\n".encode("utf-8")
        self.write_bytes("mixed_bad.log", mixed)
        with self.assertRaises(AccessError):
            self.catalog.read_file("demo", "mixed_bad.log")
        res_rep = self.catalog.read_file("demo", "mixed_bad.log", encoding="utf-8-replace")
        self.assertTrue(res_rep["lossy"])
        self.assertFalse(res_rep["exact_source"])
        self.assertEqual(res_rep["encoding"], "utf-8-replace")
        self.assertEqual(res_rep["encoding_basis"], "explicit_lossy")
        self.assertEqual(res_rep["replacement_count"], 2)
        self.assertEqual(res_rep["sha256"], hashlib.sha256(mixed).hexdigest())

    def test_line_range_tail_and_outline_modes(self):
        lines = [
            "import os\n",
            "class Alpha:\n",
            "    def run(self):\n",
            "        return 1\n",
            "\n",
            "def beta(x):\n",
            "    return x + 1\n",
        ]
        self.write_text("mod.py", "".join(lines))

        r_lines = self.catalog.read_file("demo", "mod.py", start_line=2, end_line=4)
        self.assertEqual(r_lines["first_line"], 2)
        self.assertEqual(r_lines["last_line"], 4)
        self.assertEqual(r_lines["total_lines"], 7)
        self.assertEqual(r_lines["text"], "".join(lines[1:4]))

        r_tail = self.catalog.read_file("demo", "mod.py", mode="tail", tail_lines=2)
        self.assertEqual(r_tail["first_line"], 6)
        self.assertEqual(r_tail["last_line"], 7)
        self.assertEqual(r_tail["text"], "".join(lines[5:]))

        r_out = self.catalog.read_file("demo", "mod.py", mode="outline")
        self.assertTrue(r_out["outline_only"])
        self.assertFalse(r_out["complete_source"])
        self.assertFalse(r_out["exact_source"])
        self.assertEqual(r_out["outline_basis"], "deterministic_line_regex_unverified_ast")
        self.assertIn("L2: class Alpha:", r_out["text"])
        self.assertIn("L3:     def run(self):", r_out["text"])
        self.assertIn("L6: def beta(x):", r_out["text"])

    def test_large_file_windowed_streaming_minified_line_and_utf16_surrogate_alignment(self):
        # 1. >8 MiB multi-line UTF-8 file (9.1 MiB)
        line = "line-payload-中文-0123456789abcdef\n"
        line_bytes = line.encode("utf-8")
        repeats = (MAX_FILE_BYTES // len(line_bytes)) + 5000
        large_path = self.root / "big.jsonl"
        with large_path.open("wb") as fh:
            block = line_bytes * 1000
            rem = repeats
            while rem > 0:
                n = min(1000, rem)
                fh.write(block if n == 1000 else line_bytes * n)
                rem -= n

        head_res = self.catalog.read_file("demo", "big.jsonl", limit=500)
        self.assertEqual(head_res["read_mode"], "windowed")
        self.assertIsNone(head_res["sha256"])
        self.assertEqual(head_res["hash_scope"], "window_only")
        self.assertTrue(head_res["file_fingerprint"].startswith("fp:"))
        self.assertEqual(len(head_res["window_sha256"]), 64)
        self.assertIsNotNone(head_res["next_byte_offset"])

        # Continuation via byte_offset & expected_fingerprint
        next_res = self.catalog.read_file(
            "demo", "big.jsonl", mode="bytes", byte_offset=head_res["next_byte_offset"],
            limit=500, expected_fingerprint=head_res["file_fingerprint"],
        )
        self.assertEqual(next_res["byte_offset"], head_res["next_byte_offset"])
        self.assertTrue(next_res["text"])

        # Tail mode on >8 MiB
        tail_res = self.catalog.read_file("demo", "big.jsonl", mode="tail", tail_lines=3, limit=500)
        self.assertEqual(tail_res["text"], line * 3)
        self.assertEqual(tail_res["window_sha256"], hashlib.sha256((line * 3).encode("utf-8")).hexdigest())

        # Lines mode on >8 MiB
        ln_res = self.catalog.read_file("demo", "big.jsonl", mode="lines", start_line=100, end_line=102, limit=500)
        self.assertEqual(ln_res["first_line"], 100)
        self.assertEqual(ln_res["last_line"], 102)
        self.assertEqual(ln_res["text"], line * 3)

        # 2. >8 MiB single-line minified JSON (0 newlines!) must NOT OOM and must set truncated_line=True
        mini_path = self.root / "minified.json"
        with mini_path.open("wb") as fh:
            fh.write(b'{"a":"' + b"x" * (MAX_FILE_BYTES + 20000) + b'"}')
        mini_res = self.catalog.read_file("demo", "minified.json", mode="lines", start_line=1, end_line=5, limit=1000)
        self.assertEqual(len(mini_res["text"]), 1000)
        self.assertTrue(mini_res["truncated_line"])
        self.assertIsNotNone(mini_res["next_byte_offset"])

        # 3. >8 MiB PDF tail-bypass attempt MUST be rejected by mandatory byte-0 head sniff!
        pdf_path = self.root / "sneaky_large.txt"
        with pdf_path.open("wb") as fh:
            fh.write(b"%PDF-1.7\n" + b"a" * (MAX_FILE_BYTES + 1000))
        with self.assertRaises(AccessError) as exc:
            self.catalog.read_file("demo", "sneaky_large.txt", mode="tail", tail_lines=5)
        self.assertEqual(exc.exception.code, "unsupported_format")

        # 4. >8 MiB UTF-16 LE BOM with surrogate pairs across 256 KiB boundary
        u16_path = self.root / "large_u16.txt"
        unit = "中文🚀".encode("utf-16-le")
        with u16_path.open("wb") as fh:
            fh.write(b"\xff\xfe")
            block = unit * 10000
            written = 2
            while written <= MAX_FILE_BYTES + 4096:
                fh.write(block)
                written += len(block)
        u16_head = self.catalog.read_file("demo", "large_u16.txt", mode="head", limit=1000)
        self.assertEqual(u16_head["encoding"], "utf-16-le")
        self.assertEqual(u16_head["byte_offset"], 2)
        self.assertIn("🚀", u16_head["text"])
        # Non-UTF-8 >8 MiB refuses tail & lines seeks cleanly
        with self.assertRaises(AccessError) as exc:
            self.catalog.read_file("demo", "large_u16.txt", mode="tail", tail_lines=5)
        self.assertEqual(exc.exception.code, "unsupported_seek")

    def test_utf8_replace_byte_exact_chaining_with_orphan_continuation_bytes(self):
        # Mix valid multibyte Chinese + orphan 0x80 + 0xFF bytes, chain small byte windows 0 -> EOF.
        raw = b"A\x80B\xff" + "中文测试".encode("utf-8") + b"\x80\x81Z"
        self.write_bytes("orphan.log", raw)
        # Also test via >8 MiB or <=8 MiB mode="bytes"
        reconstructed = []
        raw_bytes_total = 0
        pos = 0
        while True:
            page = self.catalog.read_file("demo", "orphan.log", mode="bytes", byte_offset=pos, limit=3, encoding="utf-8-replace")
            reconstructed.append(page["text"])
            raw_bytes_total += page["end_byte_offset"] - page["byte_offset"]
            if page["next_byte_offset"] is None:
                break
            self.assertGreater(page["next_byte_offset"], pos)
            pos = page["next_byte_offset"]
        self.assertEqual(raw_bytes_total, len(raw))
        self.assertEqual("".join(reconstructed), raw.decode("utf-8", errors="replace"))

    def test_r1_universal_newlines_lossless_long_line_tail_eof_casefold_and_late_pep263(self):
        # 1. Universal newlines (\r\n, \n, \r ONLY — never U+2028) match between search and read_file.
        samples = {
            "cr.js": (b"first\rkeytext\rlast\r", 2, 3),
            "lf.js": (b"first\nkeytext\nlast\n", 2, 3),
            "crlf.js": (b"first\r\nkeytext\r\nlast\r\n", 2, 3),
            "sep.mjs": ("first\u2028keytext\nlast\n".encode("utf-8"), 1, 2),
            "late.py": (b"# coding: cp1252\n" + b"# padding\n" * 900 + b'keytext = "caf\xe9"\n', 902, 902),
            "fold.liquid": (("ß" * 202 + "keytext").encode("utf-8"), 1, 1),
        }
        for name, (raw, _exp_ln, _exp_lines) in samples.items():
            self.write_bytes(name, raw)

        sres = self.catalog.search("demo", "keytext", limit=50)
        hits = {m["path"]: m for m in sres["matches"]}
        for name, (_raw, exp_ln, exp_lines) in samples.items():
            full = self.catalog.read_file("demo", name)
            self.assertEqual(full["total_lines"], exp_lines, name)
            self.assertIn(name, hits, name)
            self.assertEqual(hits[name]["line"], exp_ln, name)
            self.assertIn("keytext", hits[name]["snippet"], name)
            reread = self.catalog.read_file("demo", name, start_line=exp_ln, end_line=exp_ln, limit=64000)
            self.assertIn("keytext", reread["text"], name)

        # 2. Long-line lossless continuation via next_offset / next_byte_offset (next_start_line is None!).
        self.write_bytes("module.mjs", b"start\n" + b"a" * 80000 + b"LASTMARK\nend")
        p1 = self.catalog.read_file("demo", "module.mjs", mode="lines", start_line=2, limit=2048)
        self.assertTrue(p1["truncated_line"])
        self.assertTrue(p1["truncated"])
        self.assertIsNone(p1["next_start_line"])
        self.assertEqual(p1["next_offset"], 6 + 2048)
        self.assertEqual(p1["next_byte_offset"], 6 + 2048)
        # Resume via offset all the way through LASTMARK without dropping a single character.
        collected = [p1["text"]]
        off = p1["next_offset"]
        while off is not None:
            nxt = self.catalog.read_file("demo", "module.mjs", offset=off, limit=40000)
            collected.append(nxt["text"])
            off = nxt["next_offset"]
        self.assertEqual("".join(collected), "a" * 80000 + "LASTMARK\nend")

        # 3. Exact EOF without trailing newline hitting limit MUST NOT falsely report truncated_line.
        self.write_bytes("cut.py", b"A" * 500 + b"\n" + b"B" * 499 + b"\nTAIL")
        expected = [
            (500, 1, None, True),
            (501, 1, 2, False),
            (502, 2, None, True),
            (1004, 3, None, True),
            (1005, 3, None, False),
        ]
        for lim, exp_last, exp_next_ln, exp_trunc in expected:
            r = self.catalog.read_file("demo", "cut.py", mode="lines", limit=lim)
            self.assertEqual(
                (r["last_line"], r["next_start_line"], r["truncated_line"]),
                (exp_last, exp_next_ln, exp_trunc),
                f"limit={lim}",
            )

        # 4. tail_lines=1 on a long line marks truncated=True and truncated_line=True on both <=8 MiB and >8 MiB.
        self.write_bytes("short.txt", b"first\n" + b"a" * 2048 + b"finish")
        self.write_bytes("large.txt", b"first\n" + b"a" * (MAX_FILE_BYTES + 600_000) + b"finish")
        for fn in ("short.txt", "large.txt"):
            t = self.catalog.read_file("demo", fn, mode="tail", tail_lines=1, limit=256)
            self.assertEqual(len(t["text"]), 256, fn)
            self.assertTrue(t["text"].endswith("finish"), fn)
            self.assertTrue(t["truncated"], fn)
            self.assertTrue(t["truncated_line"], fn)


if __name__ == "__main__":
    unittest.main()
