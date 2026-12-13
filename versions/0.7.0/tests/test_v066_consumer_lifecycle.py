"""v0.6.6 regression tests: AST domain isolation, lazy --check, PETERS_MCP_WORK_DIR, manifest v2 & deterministic tarball."""
from contextlib import redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from peters_mcp import _canonical, _version, cloudflare, cloudflare_auth, history_redaction
from peters_mcp.agent_history import _digest as ah_digest, _safe_text as ah_safe_text
from peters_mcp.candidates import DEFAULT_DIRECTORY as cand_default_dir
from peters_mcp.catalog import AccessError, Catalog
from peters_mcp.history import ID_PATTERN as hist_id_pattern
from peters_mcp.history_projection import sanitize as proj_sanitize
from tools.build_file_release import (
    DOMAIN_KEYS,
    BuildError,
    build,
    canonical_tool_schema_digest,
    pack_tarball,
    verify,
)

VERSION_ROOT = Path(__file__).resolve().parent.parent
BUILD_SPEC_PATH = VERSION_ROOT / "BUILD_SPEC.json"

FORBIDDEN_HISTORY_MODULES = frozenset({
    "peters_mcp/agent_history.py",
    "peters_mcp/agent_history_admin.py",
    "peters_mcp/agent_history_aggregate.py",
    "peters_mcp/agent_history_antigravity.py",
    "peters_mcp/agent_history_antigravity_native.py",
    "peters_mcp/agent_history_codeg.py",
    "peters_mcp/agent_history_deepseek.py",
    "peters_mcp/agent_history_path_migration.py",
    "peters_mcp/agent_history_service.py",
    "peters_mcp/git_continuity.py",
    "peters_mcp/history.py",
    "peters_mcp/history_process.py",
    "peters_mcp/history_projection.py",
    "peters_mcp/history_redaction.py",
    "peters_mcp/history_scan.py",
    "peters_mcp/history_source.py",
})
FILE_CAPABILITY_DOMAINS = (
    "project_files_read",
    "candidate_markdown",
    "native_file_save",
    "original_file_export",
    "chunked_file_export",
)


def _write_valid_access(path: Path) -> Path:
    path.write_text(json.dumps({
        "team_domain": "https://test-team.cloudflareaccess.com",
        "audience": "a" * 64,
        "public_hostname": "mcp.example.com",
        "allowed_emails": ["owner@example.com"],
    }), encoding="utf-8")
    return path


def _copy_selected_source(dst: Path, includes: list[str]) -> None:
    for rel in includes:
        src_file = VERSION_ROOT / rel
        dst_file = dst / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_file, dst_file)


class V066DecouplingAndManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = json.loads(BUILD_SPEC_PATH.read_text(encoding="utf-8"))
        cls.temp = tempfile.TemporaryDirectory(prefix="v066-lifecycle-class-")
        cls.base_out = Path(cls.temp.name).resolve() / "base-release"
        cls.base_result = build(
            VERSION_ROOT,
            cls.base_out,
            cls.spec["include"],
            snapshot_id=cls.spec["snapshot_id"],
        )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_reexports_preserve_backward_compatibility(self):
        self.assertEqual(_version.VERSION, self.spec["release_version"])
        self.assertIs(cloudflare.AccessSettings, cloudflare_auth.AccessSettings)
        self.assertIs(cloudflare.AccessVerifier, cloudflare_auth.AccessVerifier)
        self.assertIs(cloudflare.AccessMiddleware, cloudflare_auth.AccessMiddleware)
        self.assertIs(ah_digest, _canonical._digest)
        self.assertIs(hist_id_pattern, _canonical.ID_PATTERN)
        self.assertEqual(cand_default_dir, _canonical.DEFAULT_DIRECTORY)
        self.assertIs(ah_safe_text, history_redaction._safe_text)
        self.assertIs(proj_sanitize, history_redaction.sanitize)
        self.assertIs(AccessError, _canonical.AccessError)

    def test_build_spec_matches_live_manifest_v2_and_zero_history_leakage(self):
        cand = self.base_result["candidate"]
        rb = self.base_result["rollback"]

        self.assertEqual(cand["format_version"], 1)
        self.assertEqual(cand["manifest_schema_version"], 2)
        self.assertEqual(cand["release_version"], self.spec["release_version"])
        self.assertEqual(cand["source_content_fingerprint"], self.spec["source_content_fingerprint"])
        self.assertEqual(cand["content_fingerprint"], self.spec["candidate_fingerprint"])
        self.assertEqual(rb["content_fingerprint"], self.spec["rollback_fingerprint"])
        self.assertEqual(cand["code_fingerprint"], self.spec["code_fingerprint"])
        self.assertEqual(cand["requirements_sha256"], self.spec["requirements_sha256"])
        self.assertEqual(cand["server_wiring_digest"], self.spec["server_wiring_digest"])
        self.assertEqual(cand["history_core_digest"], self.spec["history_core_digest"])
        self.assertEqual(cand["export_protocol_digest"], self.spec["export_protocol_digest"])
        self.assertEqual(cand["tool_schema_digests"], self.spec["tool_schema_digests"])
        self.assertEqual(cand["domain_code_digests"], self.spec["domain_code_digests"])
        self.assertEqual(cand["domain_code_modules"], self.spec["domain_code_modules"])

        self.assertEqual(set(cand["domain_code_digests"]), DOMAIN_KEYS)
        self.assertEqual(set(cand["domain_code_modules"]), DOMAIN_KEYS)
        self.assertEqual(set(cand["tool_schema_digests"]), {"core", "save", "full"})

        # core_auth MUST be a pure 3-module leaf (no catalog.py or workspaces.py leakage).
        self.assertEqual(
            cand["domain_code_modules"]["core_auth"],
            [
                "peters_mcp/_canonical.py",
                "peters_mcp/cloudflare_auth.py",
                "peters_mcp/file_context.py",
            ],
        )
        self.assertNotIn("peters_mcp/catalog.py", cand["domain_code_modules"]["core_auth"])
        self.assertNotIn("peters_mcp/workspaces.py", cand["domain_code_modules"]["core_auth"])

        # Version module must never leak into any domain closure.
        for domain, paths in cand["domain_code_modules"].items():
            self.assertNotIn("peters_mcp/_version.py", paths, f"_version leaked into {domain}")

        # All 5 file capability domains must have 0 history/redaction leakage,
        # and non-candidate file domains must have 0 candidates.py leakage.
        for domain in FILE_CAPABILITY_DOMAINS:
            mods = set(cand["domain_code_modules"][domain])
            self.assertEqual(mods & FORBIDDEN_HISTORY_MODULES, set(), f"History leak in {domain}")
            if domain != "candidate_markdown":
                self.assertNotIn("peters_mcp/candidates.py", mods, f"Candidate leak in {domain}")
        self.assertIn("peters_mcp/candidates.py", cand["domain_code_modules"]["candidate_markdown"])
        self.assertIn("peters_mcp/history_redaction.py", cand["domain_code_modules"]["non_public_content_redaction"])
        self.assertIn("peters_mcp/history_redaction.py", cand["domain_code_modules"]["agent_history"])

    def _build_mutated(self, mutate_fn):
        with tempfile.TemporaryDirectory(prefix="v066-mutate-") as tmp:
            root = Path(tmp).resolve()
            src = root / "src"
            src.mkdir()
            _copy_selected_source(src, self.spec["include"])
            mutate_fn(src)
            out = root / "out"
            return build(src, out, self.spec["include"], snapshot_id=self.spec["snapshot_id"])["candidate"]

    def test_redaction_only_mutation_isolates_non_history_and_history_core(self):
        base = self.base_result["candidate"]

        def mutate_redaction(src: Path):
            p = src / "peters_mcp/history_redaction.py"
            p.write_text(p.read_text(encoding="utf-8") + "\n# synthetic redaction tweak\n", encoding="utf-8")

        mutated = self._build_mutated(mutate_redaction)
        self.assertNotEqual(
            mutated["domain_code_digests"]["non_public_content_redaction"],
            base["domain_code_digests"]["non_public_content_redaction"],
        )
        self.assertNotEqual(
            mutated["domain_code_digests"]["agent_history"],
            base["domain_code_digests"]["agent_history"],
        )
        # History core dispatch, server wiring, tool schemas, and all other 9 domains stay identical.
        self.assertEqual(mutated["history_core_digest"], base["history_core_digest"])
        self.assertEqual(mutated["server_wiring_digest"], base["server_wiring_digest"])
        self.assertEqual(mutated["tool_schema_digests"], base["tool_schema_digests"])
        for dom in DOMAIN_KEYS - {"non_public_content_redaction", "agent_history"}:
            self.assertEqual(mutated["domain_code_digests"][dom], base["domain_code_digests"][dom], dom)

    def test_version_only_bump_does_not_mutate_server_wiring_domains_or_tool_schemas(self):
        base = self.base_result["candidate"]

        def mutate_version(src: Path):
            (src / "peters_mcp/_version.py").write_text('VERSION = "0.6.7"\n', encoding="utf-8")

        mutated = self._build_mutated(mutate_version)
        self.assertEqual(mutated["release_version"], "0.6.7")
        self.assertEqual(mutated["server_wiring_digest"], base["server_wiring_digest"])
        self.assertEqual(mutated["history_core_digest"], base["history_core_digest"])
        self.assertEqual(mutated["tool_schema_digests"], base["tool_schema_digests"])
        self.assertEqual(mutated["domain_code_digests"], base["domain_code_digests"])

    def test_core_catalog_and_workspaces_mutations_stay_tier1_and_invalidate_dependent_domains(self):
        base = self.base_result["candidate"]
        for rel in ("peters_mcp/catalog.py", "peters_mcp/workspaces.py"):
            with self.subTest(rel=rel):
                def mutate(src: Path, target=rel):
                    p = src / target
                    p.write_text(p.read_text(encoding="utf-8") + "\n# synthetic core mutation\n", encoding="utf-8")

                mutated = self._build_mutated(mutate)
                # All 10 dependent domains invalidate fail-closed.
                for dom in DOMAIN_KEYS - {"core_auth"}:
                    self.assertNotEqual(
                        mutated["domain_code_digests"][dom],
                        base["domain_code_digests"][dom],
                        f"{dom} failed to invalidate on {rel} mutation",
                    )
                # Tier 2 triggers stay invariant so catalog/workspaces bugfixes stay tier1_core (NOT tier2_major).
                self.assertEqual(mutated["domain_code_digests"]["core_auth"], base["domain_code_digests"]["core_auth"])
                self.assertEqual(mutated["export_protocol_digest"], base["export_protocol_digest"])
                self.assertEqual(mutated["requirements_sha256"], base["requirements_sha256"])
                self.assertEqual(mutated["tool_schema_digests"], base["tool_schema_digests"])
                self.assertEqual(mutated["server_wiring_digest"], base["server_wiring_digest"])

    def test_export_wire_protocol_mutation_changes_export_protocol_digest(self):
        base = self.base_result["candidate"]

        def mutate_export(src: Path):
            p = src / "peters_mcp/file_export.py"
            p.write_text(p.read_text(encoding="utf-8") + "\n# synthetic export protocol mutation\n", encoding="utf-8")

        mutated = self._build_mutated(mutate_export)
        self.assertNotEqual(mutated["export_protocol_digest"], base["export_protocol_digest"])
        self.assertNotEqual(
            mutated["domain_code_digests"]["original_file_export"],
            base["domain_code_digests"]["original_file_export"],
        )
        self.assertNotEqual(
            mutated["domain_code_digests"]["chunked_file_export"],
            base["domain_code_digests"]["chunked_file_export"],
        )
        self.assertEqual(mutated["domain_code_digests"]["core_auth"], base["domain_code_digests"]["core_auth"])
        self.assertEqual(mutated["domain_code_digests"]["project_files_read"], base["domain_code_digests"]["project_files_read"])

    def test_p1_02_history_deny_and_antigravity_projection_invalidate_security_domains(self):
        base = self.base_result["candidate"]

        # 1. History deny enforcement mutation (agent_history.py) MUST invalidate revocation_and_denied_threads
        #    while keeping 3-leaf core_auth and all 5 file capability domains invariant.
        def mutate_history_deny(src: Path):
            p = src / "peters_mcp/agent_history.py"
            txt = p.read_text(encoding="utf-8")
            marker = "if thread.native_id in source.denied or ancestors & source.denied:"
            self.assertIn(marker, txt)
            p.write_text(txt.replace(marker, marker + "  # stricter deny check", 1), encoding="utf-8")

        m_deny = self._build_mutated(mutate_history_deny)
        self.assertNotEqual(
            m_deny["domain_code_digests"]["revocation_and_denied_threads"],
            base["domain_code_digests"]["revocation_and_denied_threads"],
        )
        self.assertNotEqual(m_deny["domain_code_digests"]["agent_history"], base["domain_code_digests"]["agent_history"])
        self.assertNotEqual(m_deny["history_core_digest"], base["history_core_digest"])
        self.assertEqual(m_deny["domain_code_digests"]["core_auth"], base["domain_code_digests"]["core_auth"])
        self.assertEqual(m_deny["export_protocol_digest"], base["export_protocol_digest"])
        for file_dom in FILE_CAPABILITY_DOMAINS:
            self.assertEqual(m_deny["domain_code_digests"][file_dom], base["domain_code_digests"][file_dom], file_dom)

        # 2. AntiGravity public-role projection mutation (agent_history_antigravity.py) MUST invalidate
        #    non_public_content_redaction while keeping 3-leaf core_auth and all 5 file capability domains invariant.
        def mutate_ag_projection(src: Path):
            p = src / "peters_mcp/agent_history_antigravity.py"
            txt = p.read_text(encoding="utf-8")
            marker = "if kind == 'USER_INPUT' and source == 'USER_EXPLICIT':"
            self.assertIn(marker, txt)
            p.write_text(txt.replace(marker, marker + "  # stricter role check", 1), encoding="utf-8")

        m_ag = self._build_mutated(mutate_ag_projection)
        self.assertNotEqual(
            m_ag["domain_code_digests"]["non_public_content_redaction"],
            base["domain_code_digests"]["non_public_content_redaction"],
        )
        self.assertNotEqual(m_ag["domain_code_digests"]["agent_history"], base["domain_code_digests"]["agent_history"])
        self.assertNotEqual(m_ag["history_core_digest"], base["history_core_digest"])
        self.assertEqual(m_ag["domain_code_digests"]["core_auth"], base["domain_code_digests"]["core_auth"])
        self.assertEqual(m_ag["export_protocol_digest"], base["export_protocol_digest"])
        for file_dom in FILE_CAPABILITY_DOMAINS:
            self.assertEqual(m_ag["domain_code_digests"][file_dom], base["domain_code_digests"][file_dom], file_dom)

        # Verify revocation_and_denied_threads includes real deny code but excludes history_redaction.py
        # so pure redaction patches still isolate cleanly as tier0_patch.
        self.assertIn("peters_mcp/agent_history.py", base["domain_code_modules"]["revocation_and_denied_threads"])
        self.assertIn("peters_mcp/history.py", base["domain_code_modules"]["revocation_and_denied_threads"])
        self.assertNotIn("peters_mcp/history_redaction.py", base["domain_code_modules"]["revocation_and_denied_threads"])
        self.assertIn("peters_mcp/agent_history_antigravity.py", base["domain_code_modules"]["non_public_content_redaction"])
        self.assertIn("peters_mcp/agent_history_antigravity_native.py", base["domain_code_modules"]["non_public_content_redaction"])
        self.assertIn("peters_mcp/agent_history_codeg.py", base["domain_code_modules"]["non_public_content_redaction"])
        self.assertIn("peters_mcp/agent_history_deepseek.py", base["domain_code_modules"]["non_public_content_redaction"])

    def test_p1_01_default_verify_rejects_forged_v2_metadata_with_unchanged_payload(self):
        with tempfile.TemporaryDirectory(prefix="v066-p1-01-") as tmp:
            root = Path(tmp).resolve()
            built = build(VERSION_ROOT, root / "rel", self.spec["include"], snapshot_id=self.spec["snapshot_id"])
            cand_dir = root / "rel" / "candidate"
            rb_manifest = built["rollback"]
            manifest_path = cand_dir / "manifest.json"
            orig_bytes = manifest_path.read_bytes()
            orig_manifest = json.loads(orig_bytes)

            # Default CLI --verify (no opt-in flags) succeeds on clean candidate.
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
            ok_proc = subprocess.run(
                [sys.executable, "-B", str(VERSION_ROOT / "tools/build_file_release.py"), "--verify", str(cand_dir)],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)

            def assert_default_verify_fails(mutated_manifest, label):
                manifest_path.write_text(json.dumps(mutated_manifest, sort_keys=True), encoding="utf-8")
                try:
                    with self.subTest(case=label):
                        with self.assertRaises(BuildError):
                            verify(cand_dir)
                finally:
                    manifest_path.write_bytes(orig_bytes)

            # 1. Forged candidate carrying rollback native_file_save digest (payload bytes unchanged).
            m1 = json.loads(orig_bytes)
            m1["domain_code_digests"]["native_file_save"] = rb_manifest["domain_code_digests"]["native_file_save"]
            assert_default_verify_fails(m1, "rollback_native_file_save_digest")

            # 2. Forged truncated domain_code_modules with recomputed matching digest (must be caught by default AST check).
            m2 = json.loads(orig_bytes)
            m2["domain_code_modules"]["project_files_read"] = ["peters_mcp/catalog.py"]
            row_map = {r["path"]: r for r in m2["files"]}
            m2["domain_code_digests"]["project_files_read"] = hashlib.sha256(
                json.dumps([row_map["peters_mcp/catalog.py"]], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            ).hexdigest()
            assert_default_verify_fails(m2, "forged_ast_modules_and_digest")

            # 3. Forged tool_schema_digests["full"] (valid 64-hex, payload bytes unchanged; caught by default schema probe).
            m3 = json.loads(orig_bytes)
            m3["tool_schema_digests"]["full"] = "0" * 64
            assert_default_verify_fails(m3, "forged_tool_schema_full_digest")

            # Also confirm CLI --verify fails on forged tool_schema_digests["full"] with no extra flags!
            manifest_path.write_text(json.dumps(m3, sort_keys=True), encoding="utf-8")
            try:
                bad_proc = subprocess.run(
                    [sys.executable, "-B", str(VERSION_ROOT / "tools/build_file_release.py"), "--verify", str(cand_dir)],
                    capture_output=True, text=True, env=env, timeout=30,
                )
                self.assertNotEqual(bad_proc.returncode, 0)
            finally:
                manifest_path.write_bytes(orig_bytes)

            # 4. Incomplete tool_schema_digests (1-entry map).
            m4 = json.loads(orig_bytes)
            m4["tool_schema_digests"] = {"core": orig_manifest["tool_schema_digests"]["core"]}
            assert_default_verify_fails(m4, "incomplete_tool_schema_map")

            # 5. Missing export_protocol_digest or missing domain key.
            m5 = json.loads(orig_bytes)
            m5.pop("export_protocol_digest")
            assert_default_verify_fails(m5, "missing_export_protocol_digest")

            m6 = json.loads(orig_bytes)
            m6["domain_code_digests"].pop("core_auth")
            m6["domain_code_modules"].pop("core_auth")
            assert_default_verify_fails(m6, "missing_core_auth_domain")

            # 6. Downgrade attack: stripping manifest_schema_version & v2 fields on v0.6.6 bundle.
            m7 = json.loads(orig_bytes)
            for k in ("manifest_schema_version", "release_version", "code_fingerprint",
                      "requirements_sha256", "server_wiring_digest", "history_core_digest",
                      "export_protocol_digest", "tool_schema_digests", "domain_code_digests",
                      "domain_code_modules"):
                m7.pop(k, None)
            assert_default_verify_fails(m7, "stripped_v2_downgrade")

            self.assertEqual(verify(cand_dir)["content_fingerprint"], self.spec["candidate_fingerprint"])

    def test_file_tools_mutation_invalidates_native_file_save_fail_closed(self):
        base = self.base_result["candidate"]

        def mutate_file_tools(src: Path):
            p = src / "peters_mcp/file_tools.py"
            p.write_text(p.read_text(encoding="utf-8") + "\n# synthetic file_tools mutation\n", encoding="utf-8")

        mutated = self._build_mutated(mutate_file_tools)
        self.assertNotEqual(
            mutated["domain_code_digests"]["native_file_save"],
            base["domain_code_digests"]["native_file_save"],
        )
        for unaffected in ("project_files_read", "candidate_markdown", "agent_history",
                           "core_auth", "non_public_content_redaction"):
            self.assertEqual(
                mutated["domain_code_digests"][unaffected],
                base["domain_code_digests"][unaffected],
                unaffected,
            )

    def test_tool_schema_digests_detect_one_byte_instructions_and_schema_changes(self):
        base = self.base_result["candidate"]

        # 1. 1-byte change in server.instructions mutates all three tiers (core/save/full) & server_wiring_digest.
        def mutate_instructions(src: Path):
            p = src / "peters_mcp/server.py"
            txt = p.read_text(encoding="utf-8")
            marker = "Start with list_projects,"
            self.assertIn(marker, txt)
            p.write_text(txt.replace(marker, "Start with list_projects!", 1), encoding="utf-8")

        m_inst = self._build_mutated(mutate_instructions)
        self.assertNotEqual(m_inst["server_wiring_digest"], base["server_wiring_digest"])
        for tier in ("core", "save", "full"):
            self.assertNotEqual(m_inst["tool_schema_digests"][tier], base["tool_schema_digests"][tier], tier)

        # 2. 1-byte change in a full-only export tool description mutates ONLY tier full.
        def mutate_export_tool_doc(src: Path):
            p = src / "peters_mcp/file_export_tools.py"
            txt = p.read_text(encoding="utf-8")
            marker = "Find original files by metadata."
            if marker in txt:
                p.write_text(txt.replace(marker, "Find original files by metadata!", 1), encoding="utf-8")
            else:
                p.write_text(txt.replace("PROTOCOL = '2026-07-28'", "PROTOCOL = '2026-07-29'", 1), encoding="utf-8")

        m_exp = self._build_mutated(mutate_export_tool_doc)
        self.assertEqual(m_exp["tool_schema_digests"]["core"], base["tool_schema_digests"]["core"])
        self.assertEqual(m_exp["tool_schema_digests"]["save"], base["tool_schema_digests"]["save"])
        self.assertNotEqual(m_exp["tool_schema_digests"]["full"], base["tool_schema_digests"]["full"])

    def test_canonical_tool_schema_digest_helper_is_order_independent(self):
        t1 = {"name": "b_tool", "description": "desc", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}
        t2 = {"name": "a_tool", "description": "desc", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False}}
        d1 = canonical_tool_schema_digest("hello", None, [t1, t2])
        d2 = canonical_tool_schema_digest("hello", None, [t2, t1])
        d3 = canonical_tool_schema_digest("hello!", None, [t1, t2])
        self.assertEqual(d1, d2)
        self.assertNotEqual(d1, d3)

    def test_deterministic_tarball_reproducibility_and_verify_with_or_without_work(self):
        with tempfile.TemporaryDirectory(prefix="v066-tarball-") as tmp:
            root = Path(tmp).resolve()
            out_a = root / "build-a"
            out_b = root / "build-b"
            build(VERSION_ROOT, out_a, self.spec["include"], snapshot_id=self.spec["snapshot_id"])
            build(VERSION_ROOT, out_b, self.spec["include"], snapshot_id=self.spec["snapshot_id"])

            tb_a = root / "peters-mcp-v0.6.6-a.tar.gz"
            tb_b = root / "peters-mcp-v0.6.6-b.tar.gz"
            sums = root / "SHA256SUMS"
            res_a = pack_tarball(out_a / "candidate", tb_a, sha256sums_path=sums)
            res_b = pack_tarball(out_b / "candidate", tb_b)

            self.assertEqual(res_a["tarball_sha256"], res_b["tarball_sha256"])
            self.assertEqual(res_a["tarball_bytes"], res_b["tarball_bytes"])
            self.assertEqual(tb_a.read_bytes(), tb_b.read_bytes())
            self.assertEqual(sums.read_text(encoding="ascii"), f"{res_a['tarball_sha256']}  {tb_a.name}\n")

            with tarfile.open(tb_a, "r:gz") as tar:
                members = tar.getmembers()
                names = [m.name for m in members]
                self.assertIn("manifest.json", names)
                self.assertIn("run_release.py", names)
                for m in members:
                    self.assertEqual(m.uid, 0)
                    self.assertEqual(m.gid, 0)
                    self.assertEqual(m.uname, "")
                    self.assertEqual(m.gname, "")
                    self.assertEqual(m.mtime, 0)
                    if m.isdir():
                        self.assertEqual(m.mode, 0o755)
                    elif m.name == "run_release.py":
                        self.assertEqual(m.mode, 0o755)
                    else:
                        self.assertEqual(m.mode, 0o644)

                extracted = root / "extracted"
                extracted.mkdir(mode=0o700)
                tar.extractall(extracted, filter="data")

            # Clean immutable dir (no work/) verifies with both allow_work=True and allow_work=False.
            verified = verify(extracted, allow_work=False, verify_ast=True)
            self.assertEqual(verified["content_fingerprint"], self.spec["candidate_fingerprint"])
            self.assertEqual(verify(extracted, allow_work=True)["content_fingerprint"], self.spec["candidate_fingerprint"])

            # Legacy runtime dir with real non-symlink work/ verifies with allow_work=True, rejected with allow_work=False.
            work_dir = extracted / "work"
            work_dir.mkdir(mode=0o700)
            (work_dir / "remote-audit.jsonl").write_text('{"event":"ok"}\n', encoding="utf-8")
            self.assertEqual(verify(extracted, allow_work=True)["content_fingerprint"], self.spec["candidate_fingerprint"])
            with self.assertRaises(BuildError):
                verify(extracted, allow_work=False)

            # Symlinked work/ or regular-file work MUST fail closed even with allow_work=True.
            shutil.rmtree(work_dir)
            outside = root / "outside-work"
            outside.mkdir(mode=0o700)
            work_dir.symlink_to(outside)
            with self.assertRaises(BuildError):
                verify(extracted, allow_work=True)
            work_dir.unlink()
            work_dir.write_text("not a dir", encoding="utf-8")
            with self.assertRaises(BuildError):
                verify(extracted, allow_work=True)
            work_dir.unlink()

            # Tampering domain_code_modules + recomputing digest MUST be caught by verify_ast=True.
            manifest_path = extracted / "manifest.json"
            tampered = json.loads(manifest_path.read_text(encoding="utf-8"))
            tampered["domain_code_modules"]["project_files_read"] = ["peters_mcp/catalog.py"]
            row_map = {r["path"]: r for r in tampered["files"]}
            tampered["domain_code_digests"]["project_files_read"] = hashlib.sha256(
                json.dumps([row_map["peters_mcp/catalog.py"]], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            ).hexdigest()
            manifest_path.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(BuildError):
                verify(extracted, allow_work=False, verify_ast=True)


class V066LazyCheckAndWorkDirTests(unittest.TestCase):
    def test_lazy_check_does_not_import_heavy_server_or_asgi_packages(self):
        with tempfile.TemporaryDirectory(prefix="v066-lazy-check-") as tmp:
            root = Path(tmp).resolve()
            proj = root / "project"
            proj.mkdir()
            access = _write_valid_access(root / "access.json")
            projects = root / "projects.json"
            projects.write_text(json.dumps({
                "projects": [{"id": "synthetic", "name": "Synthetic", "root": str(proj)}]
            }), encoding="utf-8")
            work_dir = root / "work"
            work_dir.mkdir(mode=0o700)

            probe = (
                "import json, sys\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "from peters_mcp.cloudflare import main\n"
                "sys.argv = ['cloudflare', '--access-config', sys.argv[2], '--config', sys.argv[3], '--check']\n"
                "main()\n"
                "heavy = ('mcp', 'uvicorn', 'starlette', 'anyio', 'jwt')\n"
                "loaded = sorted(m for m in sys.modules if m in heavy or any(m.startswith(h + '.') for h in heavy))\n"
                "print('LOADED_HEAVY=' + json.dumps(loaded))\n"
            )
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PETERS_MCP_WORK_DIR"] = str(work_dir)
            proc = subprocess.run(
                [sys.executable, "-B", "-c", probe, str(VERSION_ROOT), str(access), str(projects)],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Access configuration valid. No server or tunnel started.", proc.stdout)
            marker = "LOADED_HEAVY="
            line = next(l for l in proc.stdout.splitlines() if l.startswith(marker))
            self.assertEqual(json.loads(line[len(marker):]), [])

    def test_work_dir_validation_rules(self):
        with tempfile.TemporaryDirectory(prefix="v066-workdir-") as tmp:
            root = Path(tmp).resolve()
            repo = root / "repo"
            repo.mkdir()
            subprocess.run(["/usr/bin/git", "init", "-q", str(repo)], check=True, capture_output=True)
            subprocess.run(["/usr/bin/git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["/usr/bin/git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "README.md").write_text("hello\n", encoding="utf-8")
            subprocess.run(["/usr/bin/git", "-C", str(repo), "add", "README.md"], check=True)
            subprocess.run(["/usr/bin/git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
            wt = root / "linked-wt"
            subprocess.run(["/usr/bin/git", "-C", str(repo), "worktree", "add", "-q", "-b", "feat-wt", str(wt)], check=True)

            projects_cfg = root / "projects.json"
            projects_cfg.write_text(json.dumps({
                "projects": [{"id": "repo", "name": "Repo", "root": str(repo)}]
            }), encoding="utf-8")
            catalog = Catalog.from_config(projects_cfg)

            base = root / "runtime"
            base.mkdir(mode=0o700)

            # 1. Unset env -> defaults to base / "work"
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("PETERS_MCP_WORK_DIR", None)
                resolved, explicit = cloudflare.resolve_work_dir(base, catalog)
                self.assertEqual(resolved, base / "work")
                self.assertFalse(explicit)

            # 2. Valid canonical non-symlink 0700 dir outside all project/worktree/spool roots
            good_work = root / "external-work"
            good_work.mkdir(mode=0o700)
            os.chmod(good_work, 0o700)
            resolved, explicit = cloudflare.resolve_work_dir(base, catalog, raw_env=str(good_work))
            self.assertEqual(resolved, good_work)
            self.assertTrue(explicit)

            # 3. Invalid paths: empty, relative, missing, regular file, symlink, loose perms
            loose_dir = root / "loose-work"
            loose_dir.mkdir(mode=0o755)
            os.chmod(loose_dir, 0o755)

            sym_dir = root / "sym-work"
            sym_dir.symlink_to(good_work)

            reg_file = root / "reg-file"
            reg_file.write_text("x", encoding="utf-8")
            os.chmod(reg_file, 0o600)

            parent_sym = root / "sym-parent"
            parent_sym.symlink_to(root)

            for bad in ("", "relative/work", str(root / "missing"), str(loose_dir),
                        str(sym_dir), str(reg_file), str(parent_sym / "external-work"),
                        str(good_work / ".." / "external-work")):
                with self.subTest(bad=bad), self.assertRaises(AccessError) as caught:
                    cloudflare.resolve_work_dir(base, catalog, raw_env=bad)
                self.assertEqual(caught.exception.code, "work_dir_invalid")

            # 4. Overlap rejections: inside project, equal to project, parent of project, inside linked worktree, inside spool
            in_repo = repo / "work-inside"
            in_repo.mkdir(mode=0o700)
            os.chmod(in_repo, 0o700)

            in_wt = wt / "work-in-wt"
            in_wt.mkdir(mode=0o700)
            os.chmod(in_wt, 0o700)

            spool = root / "spool"
            spool.mkdir(mode=0o700)
            os.chmod(spool, 0o700)
            ctrl = root / "ctrl"
            ctrl.mkdir(mode=0o700)
            os.chmod(ctrl, 0o700)
            fake_registry = type("Reg", (), {"control_dir": ctrl, "allowed_roots": frozenset({spool})})()

            os.chmod(root, 0o700)
            for overlap_path in (in_repo, in_wt, root, spool, ctrl):
                with self.subTest(overlap=str(overlap_path)), self.assertRaises(AccessError) as caught:
                    cloudflare.resolve_work_dir(base, catalog, private_registry=fake_registry, raw_env=str(overlap_path))
                self.assertEqual(caught.exception.code, "work_dir_overlap")

    def test_work_dir_wired_into_both_audit_dir_and_export_protected_paths(self):
        with tempfile.TemporaryDirectory(prefix="v066-workdir-wiring-") as tmp:
            root = Path(tmp).resolve()
            proj = root / "proj"
            proj.mkdir()
            access = _write_valid_access(root / "access.json")
            projects = root / "projects.json"
            projects.write_text(json.dumps({
                "projects": [{"id": "synthetic", "name": "Synthetic", "root": str(proj)}]
            }), encoding="utf-8")

            work_dir = root / "isolated-work"
            work_dir.mkdir(mode=0o700)
            os.chmod(work_dir, 0o700)

            captured = {}

            def fake_load_export_service(path, catalog, history=None, *, files=None,
                                         protected_paths=(), inspection_only=False, chunked_config_path=None):
                captured["protected_paths"] = tuple(protected_paths)
                return None

            def fake_build_app(catalog, settings, audit=None, *args, **kwargs):
                if audit is not None:
                    audit.info(json.dumps({"event": "synthetic_audit_probe"}))
                return object()

            def fake_uvicorn_run(app, **kwargs):
                captured["uvicorn_called"] = True

            import uvicorn as real_uvicorn

            with patch.dict(os.environ, {"PETERS_MCP_WORK_DIR": str(work_dir)}, clear=False), \
                 patch("peters_mcp.file_export.load_export_service", side_effect=fake_load_export_service), \
                 patch.object(cloudflare, "build_app", side_effect=fake_build_app), \
                 patch.object(real_uvicorn, "run", side_effect=fake_uvicorn_run), \
                 patch.object(sys, "argv", ["cloudflare", "--access-config", str(access), "--config", str(projects)]):
                cloudflare.main()

            self.assertTrue(captured.get("uvicorn_called"))
            self.assertIn(work_dir, captured["protected_paths"])
            audit_file = work_dir / "remote-audit.jsonl"
            self.assertTrue(audit_file.is_file())
            self.assertIn("synthetic_audit_probe", audit_file.read_text(encoding="utf-8"))

            # Verify --check fails closed with stage=work_dir on invalid PETERS_MCP_WORK_DIR.
            bad_work = root / "bad-0755"
            bad_work.mkdir(mode=0o755)
            os.chmod(bad_work, 0o755)
            err = io.StringIO()
            with patch.dict(os.environ, {"PETERS_MCP_WORK_DIR": str(bad_work)}, clear=False), \
                 patch.object(sys, "argv", ["cloudflare", "--access-config", str(access), "--config", str(projects), "--check"]), \
                 redirect_stderr(err):
                with self.assertRaises(SystemExit) as caught:
                    cloudflare.main()
            self.assertEqual(caught.exception.code, 2)
            self.assertIn('"stage": "work_dir"', err.getvalue())
            self.assertIn('"error_code": "work_dir_invalid"', err.getvalue())


if __name__ == "__main__":
    unittest.main()
