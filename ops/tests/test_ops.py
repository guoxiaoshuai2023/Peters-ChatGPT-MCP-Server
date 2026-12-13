"""Comprehensive synthetic unit, v1/v2 parity, invalidation, iCloud fault, and security tests for ops/."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ops.acceptance import (
    compute_dashboard_model,
    load_state_bundle,
    validate_acceptance_record,
    write_acceptance_record,
)
from ops.common import atomic_write_json, sha256_canonical, verify_runtime_payload, with_self_sha256
from ops.inspect_host import inspect_host, validate_host_probe_attestation, verify_profile_write_boundaries
from ops.mcp_ops import main as ops_cli_main, refresh_host_ops, render_host_ops
from ops.releases import (
    check_host_release,
    classify_upgrade_tier,
    compute_unmapped_code_digests,
    has_complete_v2_digests,
    load_releases,
    validate_releases_against_repo,
)
from ops.render_dashboard import render_html, write_dashboard_outputs


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Synthetic Tester",
            "GIT_AUTHOR_EMAIL": "tester@example.com",
            "GIT_COMMITTER_NAME": "Synthetic Tester",
            "GIT_COMMITTER_EMAIL": "tester@example.com",
        },
    )


def _init_git_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-b", "main")
    (path / "README.md").write_text("# Synthetic Repo\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-m", "initial")


def _write_json(path: Path, doc: dict, mode: int = 0o600) -> Path:
    atomic_write_json(path, doc, mode=mode)
    return path


class OpsVisibilityAndGovernanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_root = tempfile.TemporaryDirectory(prefix="peters-ops-test-runtime-")
        cls.runtime_parent = Path(cls._tmp_root.name).resolve()
        cls.releases_doc = load_releases(REPO_ROOT / "RELEASES.json")
        stable_ver = cls.releases_doc["current_stable"]
        src = REPO_ROOT / cls.releases_doc["releases"][stable_ver]["version_dir"]
        spec = json.loads((src / "BUILD_SPEC.json").read_text(encoding="utf-8"))
        out = cls.runtime_parent / "built"
        cmd = [
            sys.executable,
            "-B",
            str(src / "tools" / "build_file_release.py"),
            "--source",
            str(src),
            "--output",
            str(out),
            "--snapshot-id",
            spec["snapshot_id"],
        ]
        for item in spec["include"]:
            cmd.extend(["--include", item])
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        cls.candidate_dir = out / "candidate"
        cls.candidate_fp = spec["candidate_fingerprint"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp_root.cleanup()

    def _copy_runtime(self, dst: Path) -> Path:
        shutil.copytree(self.candidate_dir, dst)
        return dst

    def _make_access_config(self, base: Path) -> Path:
        return _write_json(
            base / "access.json",
            {
                "team_domain": "https://synthetic-team.cloudflareaccess.com",
                "audience": "a" * 64,
                "public_hostname": "mcp-synthetic.example.com",
                "allowed_emails": ["owner@example.com"],
            },
        )

    def _make_file_configs(self, base: Path, *, save_enabled: bool, export_enabled: bool, chunked_enabled: bool):
        ctrl = base / "priv-infra" / "control"
        spool = base / "priv-infra" / "spool"
        exp_spool = base / "priv-infra" / "exp-spool"
        for d in (ctrl, spool, exp_spool):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        file_cfg = _write_json(
            base / "original-files.json",
            {
                "version": 1,
                "enabled": save_enabled,
                "control_directory": str(ctrl),
                "spool_roots": [str(spool)] if save_enabled else [],
                "sources": {"files.example.com": None} if save_enabled else {},
                "special_exceptions": [],
                "min_free_bytes": 0,
                "max_workers": 1,
            },
        )
        export_cfg = _write_json(
            base / "original-exports.json",
            {
                "version": 1,
                "enabled": export_enabled,
                "spool_root": str(exp_spool),
                "profile_id": "chatgpt-web-gpt56sol-high-mcp-resource-20261003-v1",
                "max_file_bytes": 12_659_780,
                "min_free_bytes": 0,
            },
        )
        chunked_cfg = _write_json(
            base / "chunked-exports.json",
            {
                "version": 1,
                "enabled": chunked_enabled,
                "max_file_bytes": 30_000_000,
                "min_free_bytes": 0,
                "protocol_version": "raw-parts-v1",
            },
        )
        return file_cfg, export_cfg, chunked_cfg

    def _build_v2_fixture(self, base: Path, *, extra_exclude: list[str] | None = None, add_third_project: bool = False):
        rt = self._copy_runtime(base / "runtime")
        proj_a = base / "workspaces" / "proj-a"
        _init_git_repo(proj_a / "private" / "repo")
        (proj_a / "private" / "secret.txt").write_text("hidden\n", encoding="utf-8")
        proj_b = base / "workspaces" / "proj-b"
        _init_git_repo(proj_b)

        src_root = base / "sources"
        for name in ("codex", "antigravity", "codeg", "deepseek"):
            (src_root / name).mkdir(parents=True, exist_ok=True)
            os.chmod(src_root / name, 0o700)

        projects = [
            {
                "id": "proj-a",
                "name": "Outer Project A",
                "root": str(proj_a.resolve()),
                "exclude": list(extra_exclude) if extra_exclude is not None else ["private", "!private/repo"],
            },
            {
                "id": "proj-b",
                "name": "Repo Project B",
                "root": str(proj_b.resolve()),
                "exclude": [],
            },
        ]
        if add_third_project:
            proj_c = base / "workspaces" / "proj-c"
            proj_c.mkdir(parents=True, exist_ok=True)
            projects.append({
                "id": "proj-c",
                "name": "Project C",
                "root": str(proj_c.resolve()),
                "exclude": [],
            })

        doc = {
            "version": 2,
            "projects": projects,
            "sources": {
                "codex": {
                    "adapter": "codex",
                    "root": str((src_root / "codex").resolve()),
                    "format": "public-jsonl-stream-v4",
                    "enabled": True,
                    "instance_id": "codex-main",
                    "denied_threads": [],
                },
                "antigravity": {
                    "adapter": "antigravity",
                    "root": str((src_root / "antigravity").resolve()),
                    "format": None,
                    "enabled": True,
                    "instance_id": "ag-main",
                    "denied_threads": [],
                },
                "codeg": {
                    "adapter": "codeg",
                    "root": str((src_root / "codeg").resolve()),
                    "format": "0.45.0",
                    "enabled": False,
                    "instance_id": "codeg-main",
                    "denied_threads": [],
                },
                "deepseek": {
                    "adapter": "deepseek_harness",
                    "root": str((src_root / "deepseek").resolve()),
                    "format": "0.2.2-rc.3",
                    "enabled": True,
                    "instance_id": "ds-main",
                    "denied_threads": [],
                },
            },
            "legacy_history": {
                "codex_home": str((src_root / "codex").resolve()),
                "state_db": "state_5.sqlite",
                "tool_evidence": [],
            },
        }
        cand_path = _write_json(base / "v2-candidate.json", doc)
        (base / "serving-v2").mkdir(parents=True, exist_ok=True)
        os.chmod(base / "serving-v2", 0o700)
        store_dir = base / "serving-v2" / "generations-state"
        desc_path = base / "serving-v2" / "policy.json"
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(rt)}
        preview_out = subprocess.check_output(
            [
                sys.executable, "-B", "-m", "peters_mcp.agent_history_admin",
                "preview", "--initialize", str(store_dir), "--descriptor", str(desc_path),
                "--document", str(cand_path),
            ],
            cwd=str(rt),
            env=env,
            text=True,
        )
        prev = json.loads(preview_out)
        prev_path = _write_json(base / "v2-preview.json", prev)
        subprocess.run(
            [
                sys.executable, "-B", "-m", "peters_mcp.agent_history_admin",
                "activate", "--initialize", str(store_dir), "--descriptor", str(desc_path),
                "--preview", str(prev_path), "--preview-sha256", prev["sha256"],
            ],
            cwd=str(rt),
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        access_cfg = self._make_access_config(base)
        file_cfg, _, _ = self._make_file_configs(base, save_enabled=False, export_enabled=False, chunked_enabled=False)
        argv = [
            sys.executable, "-B", str(rt / "run_release.py"),
            "--access-config", str(access_cfg),
            "--file-config", str(file_cfg),
            "--file-inspection-only",
            "--port", "8766",
            "--history-policy-mode", "v2",
            "--agent-history-config", str(desc_path),
        ]
        return rt, desc_path, argv

    def _build_v1_fixture(self, base: Path):
        rt = self._copy_runtime(base / "runtime")
        proj_a = base / "workspaces" / "proj-a"
        _init_git_repo(proj_a)
        proj_b = base / "workspaces" / "proj-b"
        proj_b.mkdir(parents=True, exist_ok=True)

        src_root = base / "sources"
        for name in ("codex", "antigravity", "codeg", "deepseek"):
            (src_root / name).mkdir(parents=True, exist_ok=True)
            os.chmod(src_root / name, 0o700)

        projects_cfg = _write_json(
            base / "projects.json",
            {
                "projects": [
                    {"id": "proj-a", "name": "V1 Repo A", "root": str(proj_a.resolve()), "exclude": ["private"]},
                    {"id": "proj-b", "name": "V1 Dir B", "root": str(proj_b.resolve()), "exclude": []},
                ]
            },
        )
        # Codex v1: explicit thread only for proj-a (NOT inherit_projects)
        history_cfg = _write_json(
            base / "history-access.json",
            {
                "version": 2,
                "codex_home": str((src_root / "codex").resolve()),
                "state_db": "state_5.sqlite",
                "inherit_projects": False,
                "threads": [{"id": "01999999-aaaa-7bbb-8ccc-111111111111", "project_id": "proj-a"}],
                "denied_threads": [],
            },
        )
        # Agent v1: antigravity enabled+inherit for actor -> proj-a only; deepseek disabled
        actor_hex = "b" * 64
        agent_cfg = _write_json(
            base / "agent-history-access.json",
            {
                "version": 1,
                "sources": {
                    "antigravity": {
                        "adapter": "antigravity",
                        "root": str((src_root / "antigravity").resolve()),
                        "enabled": True,
                        "inherit_projects": True,
                        "actors": {actor_hex: ["proj-a"]},
                        "threads": {},
                        "denied_threads": [],
                    },
                    "deepseek": {
                        "adapter": "deepseek_harness",
                        "root": str((src_root / "deepseek").resolve()),
                        "format": "0.2.2-rc.3",
                        "enabled": False,
                        "inherit_projects": False,
                        "actors": {},
                        "threads": {},
                        "denied_threads": [],
                    },
                },
            },
        )
        access_cfg = self._make_access_config(base)
        file_cfg, export_cfg, chunked_cfg = self._make_file_configs(
            base, save_enabled=True, export_enabled=True, chunked_enabled=True
        )
        argv = [
            sys.executable, "-B", str(rt / "run_release.py"),
            "--access-config", str(access_cfg),
            "--config", str(projects_cfg),
            "--history-config", str(history_cfg),
            "--agent-history-config", str(agent_cfg),
            "--history-policy-mode", "v1",
            "--file-config", str(file_cfg),
            "--file-export-config", str(export_cfg),
            "--chunked-export-config", str(chunked_cfg),
            "--port", "8767",
        ]
        return rt, argv

    def test_01_releases_json_matches_frozen_build_specs(self) -> None:
        errors = validate_releases_against_repo(REPO_ROOT)
        self.assertEqual(errors, [])
        self.assertEqual(self.releases_doc["current_stable"], "0.7.1")
        self.assertEqual(self.releases_doc["acceptance_contract_version"], "v2")
        ent_071 = self.releases_doc["releases"]["0.7.1"]
        self.assertEqual(ent_071["status"], "approved_production")
        self.assertEqual(ent_071["recommended_rollback_version"], "0.7.0")
        self.assertEqual(ent_071["l4_frozen_commit"], "774821ec060173b5a2dda2a2f35dc9495ae13356")
        self.assertIsNone(ent_071["git_main_commit"])
        self.assertTrue(has_complete_v2_digests(ent_071))
        self.assertEqual(set(ent_071["tool_schema_digests"].keys()), {"core", "save", "full"})
        self.assertEqual(self.releases_doc["releases"]["0.7.0"]["status"], "frozen_rollback_supported")
        self.assertEqual(self.releases_doc["releases"]["0.6.8"]["status"], "frozen_rollback_supported")
        self.assertEqual(self.releases_doc["releases"]["0.6.7"]["status"], "frozen_rollback_supported")
        self.assertEqual(self.releases_doc["releases"]["0.6.6"]["status"], "frozen_rollback_supported")
        self.assertEqual(self.releases_doc["releases"]["0.6.5"]["status"], "frozen_rollback_supported")

    def test_02_inspect_v2_and_v1_unified_schema_and_overlap_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-v2v1-") as td:
            root = Path(td).resolve()
            state_dir = root / "icloud-state"
            out_dir = root / "local-view"
            state_dir.mkdir()
            out_dir.mkdir()

            # v2 host
            rt2, _, argv2 = self._build_v2_fixture(root / "host-v2")
            prof2 = {
                "host_id": "host-v2",
                "display_name": "Synthetic V2 Host",
                "chatgpt_plugin_name": "Synthetic V2 Plugin",
                "runtime_dir": str(rt2),
                "python_bin": sys.executable,
                "state_dir": str(state_dir),
                "output_dir": str(out_dir),
            }
            snap2 = inspect_host(prof2, direct_argv=argv2, skip_live_service_checks=True)
            self.assertTrue(snap2["health"]["ok"], snap2["health"])
            self.assertTrue(snap2["runtime"]["runtime_binding_verified"])
            self.assertEqual(snap2["policy"]["mode"], "v2")
            self.assertEqual(snap2["runtime"]["content_fingerprint"], self.candidate_fp)
            self.assertEqual(len(snap2["projects"]), 2)
            self.assertTrue(snap2["project_sources"]["proj-a"]["codex"]["authorized"])
            self.assertTrue(snap2["project_sources"]["proj-a"]["antigravity"]["authorized"])
            self.assertFalse(snap2["project_sources"]["proj-a"]["codeg"]["authorized"])
            self.assertFalse(snap2["capabilities"]["native_file_save"]["enabled"])
            self.assertEqual(snap2["capabilities"]["native_file_save"]["mode"], "inspection_only")
            self.assertFalse(snap2["capabilities"]["original_file_export"]["enabled"])

            # v1 host
            rt1, argv1 = self._build_v1_fixture(root / "host-v1")
            prof1 = {
                "host_id": "host-v1",
                "display_name": "Synthetic V1 Host",
                "chatgpt_plugin_name": "Synthetic V1 Plugin",
                "runtime_dir": str(rt1),
                "python_bin": sys.executable,
                "state_dir": str(state_dir),
                "output_dir": str(out_dir),
            }
            snap1 = inspect_host(prof1, direct_argv=argv1, skip_live_service_checks=True)
            self.assertTrue(snap1["health"]["ok"], snap1["health"])
            self.assertEqual(snap1["policy"]["mode"], "v1")
            self.assertTrue(snap1["project_sources"]["proj-a"]["codex"]["authorized"])
            self.assertEqual(snap1["project_sources"]["proj-a"]["codex"]["grant_mode"], "v1_explicit_threads_only")
            self.assertFalse(snap1["project_sources"]["proj-b"]["codex"]["authorized"])
            self.assertTrue(snap1["project_sources"]["proj-a"]["antigravity"]["authorized"])
            self.assertFalse(snap1["project_sources"]["proj-b"]["antigravity"]["authorized"])
            self.assertTrue(snap1["capabilities"]["native_file_save"]["enabled"])
            self.assertTrue(snap1["capabilities"]["original_file_export"]["enabled"])
            self.assertTrue(snap1["capabilities"]["chunked_file_export"]["enabled"])
            # v1 projects without candidate_directory must NOT appear in candidate_markdown!
            self.assertFalse(snap1["capabilities"]["candidate_markdown"]["enabled"])
            self.assertEqual(snap1["capabilities"]["candidate_markdown"]["authorized_project_ids"], [])

            # Security guard: refuse if state_dir overlaps an authorized project root!
            bad_prof = dict(prof2, state_dir=str((root / "host-v2" / "workspaces" / "proj-a" / "nested-state").resolve()))
            with self.assertRaises(RuntimeError) as cm:
                inspect_host(bad_prof, direct_argv=argv2, skip_live_service_checks=True, write_snapshot=True)
            self.assertIn("overlaps_authorized_worktree:proj-a", str(cm.exception))

            # Runtime payload drift detection (.DS_Store) -> fails closed BEFORE importing runtime!
            (rt2 / ".DS_Store").write_bytes(b"junk")
            snap_dirty = inspect_host(prof2, direct_argv=argv2, skip_live_service_checks=True, write_snapshot=False)
            self.assertFalse(snap_dirty["health"]["ok"])
            self.assertIn("runtime_payload_unverified", snap_dirty["health"]["issues"])
            self.assertIn("runtime_probe_skipped_unverified", snap_dirty["health"]["issues"])

    def test_03_anti_fake_green_granular_invalidation_and_failure_override(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-state-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            rt, _, argv = self._build_v2_fixture(root / "h1")
            prof = {
                "host_id": "host-a",
                "display_name": "Host A",
                "runtime_dir": str(rt),
                "python_bin": sys.executable,
                "state_dir": str(state_dir),
                "output_dir": str(out_dir),
            }
            snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            now = datetime.now(timezone.utc)
            rt_fp = snap["runtime"]["content_fingerprint"]
            pol_fp = snap["policy"]["host_security_boundary_digest"]
            scope_a_ag = snap["project_sources"]["proj-a"]["antigravity"]["item_scope_digest"]
            scope_b_ag = snap["project_sources"]["proj-b"]["antigravity"]["item_scope_digest"]
            scope_a_ds = snap["project_sources"]["proj-a"]["deepseek"]["item_scope_digest"]
            cap_files_fp = snap["capabilities"]["project_files_read"]["capability_scope_digest"]

            # 1) Developer self-check MUST NOT turn cell green
            write_acceptance_record(state_dir, {
                "host_id": "host-a",
                "target_type": "repo_agent",
                "project_id": "proj-a",
                "source_id": "codex",
                "verdict": "passed_real",
                "evidence_tier": "real_chatgpt_business",
                "verifier_role": "developer_self_check",
                "verified_by": "dev-agent",
                "verified_at_utc": (now - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "verified_runtime_fingerprint": rt_fp,
                "verified_policy_digest": pol_fp,
                "verified_item_scope_digest": snap["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                "sample_summary": "dev self check",
                "report_path": "private/dev-note.md",
            })

            # 2) passed_real with l4_isolated MUST be rejected at validation time
            with self.assertRaises(ValueError):
                validate_acceptance_record({
                    "host_id": "host-a",
                    "target_type": "repo_agent",
                    "project_id": "proj-a",
                    "source_id": "antigravity",
                    "verdict": "passed_real",
                    "evidence_tier": "l4_isolated",
                    "verifier_role": "independent",
                    "verified_by": "codex",
                    "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "verified_runtime_fingerprint": rt_fp,
                    "verified_policy_digest": pol_fp,
                    "verified_item_scope_digest": scope_a_ag,
                    "sample_summary": "synthetic",
                    "report_path": "private/l4.md",
                })

            # 3) Legitimate independent passed_real for proj-a x antigravity & proj-b x antigravity
            for pid, sfp in (("proj-a", scope_a_ag), ("proj-b", scope_b_ag)):
                write_acceptance_record(state_dir, {
                    "host_id": "host-a",
                    "target_type": "repo_agent",
                    "project_id": pid,
                    "source_id": "antigravity",
                    "verdict": "passed_real",
                    "evidence_tier": "real_chatgpt_business",
                    "verifier_role": "independent",
                    "verified_by": "codex",
                    "verified_at_utc": (now - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "verified_runtime_fingerprint": rt_fp,
                    "verified_policy_digest": pol_fp,
                    "verified_item_scope_digest": sfp,
                    "sample_summary": "2 pages / 10 messages",
                    "report_path": "private/l5-report.md",
                })
            # 4) Controlled sample for proj-a x deepseek (stays passed_controlled, NOT passed_real)
            write_acceptance_record(state_dir, {
                "host_id": "host-a",
                "target_type": "repo_agent",
                "project_id": "proj-a",
                "source_id": "deepseek",
                "verdict": "passed_controlled",
                "evidence_tier": "real_chatgpt_controlled",
                "verifier_role": "independent",
                "verified_by": "codex",
                "verified_at_utc": (now - timedelta(minutes=4)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "verified_runtime_fingerprint": rt_fp,
                "verified_policy_digest": pol_fp,
                "verified_item_scope_digest": scope_a_ds,
                "sample_summary": "controlled sample verified",
                "report_path": "private/l5-controlled.md",
            })
            # 5) Representative capability verification ONLY on proj-a
            write_acceptance_record(state_dir, {
                "host_id": "host-a",
                "target_type": "capability",
                "capability_id": "project_files_read",
                "verdict": "passed_real",
                "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent",
                "verified_by": "codex",
                "verified_at_utc": (now - timedelta(minutes=3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "verified_runtime_fingerprint": rt_fp,
                "verified_policy_digest": pol_fp,
                "verified_item_scope_digest": cap_files_fp,
                "tested_projects": ["proj-a"],
                "sample_summary": "read_file + search verified on proj-a",
                "report_path": "private/l5-cap.md",
            })
            # 6) Negative security check passed on current full_policy_digest
            write_acceptance_record(state_dir, {
                "host_id": "host-a",
                "target_type": "negative_security",
                "check_id": "unauthorized_project_isolation",
                "verdict": "passed_controlled",
                "evidence_tier": "real_chatgpt_controlled",
                "verifier_role": "independent",
                "verified_by": "codex",
                "verified_at_utc": (now - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "verified_runtime_fingerprint": rt_fp,
                "verified_policy_digest": pol_fp,
                "sample_summary": "unauth project denied",
                "report_path": "private/l5-sec.md",
            })

            bundle = load_state_bundle(state_dir, materialize_icloud=False)
            # Inject a 0-hit MCP probe on proj-b x codex to prove 0 MCP hits NEVER becomes verified_no_sample
            bundle["snapshots"]["host-a"]["project_sources"]["proj-b"]["codex"]["mcp_probe"] = {
                "mcp_thread_count": 0,
                "coverage_complete": True,
                "state": "complete",
                "warnings": [],
                "unverified_project_candidates": 0,
            }
            # Inject incomplete coverage on proj-b x deepseek -> must become coverage_unconfirmed
            bundle["snapshots"]["host-a"]["project_sources"]["proj-b"]["deepseek"]["mcp_probe"] = {
                "mcp_thread_count": 0,
                "coverage_complete": False,
                "state": "resource_exhausted",
                "warnings": ["resource_exhausted"],
                "unverified_project_candidates": 2,
            }

            model = compute_dashboard_model(bundle, self.releases_doc, now_utc=now)
            h = model["hosts"][0]
            self.assertEqual(h["matrix"]["proj-a"]["codex"]["status"], "unverified")
            self.assertEqual(len(h["matrix"]["proj-a"]["codex"]["developer_notes"]), 1)
            self.assertEqual(h["matrix"]["proj-a"]["antigravity"]["status"], "passed_real")
            self.assertEqual(h["matrix"]["proj-b"]["antigravity"]["status"], "passed_real")
            self.assertEqual(h["matrix"]["proj-a"]["deepseek"]["status"], "passed_controlled")
            self.assertEqual(h["matrix"]["proj-a"]["codeg"]["status"], "not_authorized")
            self.assertEqual(h["matrix"]["proj-b"]["codex"]["status"], "unverified")  # NOT verified_no_sample!
            self.assertEqual(h["matrix"]["proj-b"]["deepseek"]["status"], "coverage_unconfirmed")
            self.assertEqual(h["capabilities"]["project_files_read"]["acceptance_status"], "passed_real")
            self.assertEqual(h["capabilities"]["project_files_read"]["tested_projects"], ["proj-a"])
            self.assertEqual(h["capabilities"]["project_files_read"]["authorized_project_ids"], ["proj-a", "proj-b"])

            # 7) Newer failure overrides earlier passed_real on same version/scope!
            write_acceptance_record(state_dir, {
                "host_id": "host-a",
                "target_type": "repo_agent",
                "project_id": "proj-a",
                "source_id": "antigravity",
                "verdict": "failed",
                "failure_reason": "mcp_missing_native_session",
                "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent",
                "verified_by": "codex",
                "verified_at_utc": (now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "verified_runtime_fingerprint": rt_fp,
                "verified_policy_digest": pol_fp,
                "verified_item_scope_digest": scope_a_ag,
                "sample_summary": "native session exists but MCP returned 0",
                "report_path": "private/l5-fail.md",
            })
            model_fail = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            self.assertEqual(model_fail["hosts"][0]["matrix"]["proj-a"]["antigravity"]["status"], "failed")
            self.assertEqual(model_fail["hosts"][0]["matrix"]["proj-a"]["antigravity"]["failure_reason"], "mcp_missing_native_session")

            # 8) Granular invalidation: change ONLY proj-a's exclude rule -> proj-a + negative_security go stale,
            #    while UNTOUCHED proj-b x antigravity stays passed_real!
            #    First test with a modified proj-a scope in a new snapshot (keep proj-b identical)
            snap_mod = json.loads((state_dir / "hosts" / "host-a" / "snapshot.json").read_text(encoding="utf-8"))
            snap_mod["snapshot_seq"] += 1
            snap_mod["policy"]["full_policy_digest"] = "c" * 64
            snap_mod["policy"]["host_security_boundary_digest"] = "c" * 64
            snap_mod["project_sources"]["proj-a"]["deepseek"]["item_scope_digest"] = "d" * 64
            atomic_write_json(state_dir / "hosts" / "host-a" / "snapshot.json", with_self_sha256(snap_mod))
            model_mod = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            hm = model_mod["hosts"][0]
            self.assertEqual(hm["matrix"]["proj-a"]["deepseek"]["status"], "stale")
            self.assertEqual(hm["matrix"]["proj-b"]["antigravity"]["status"], "passed_real")
            sec_unauth = next(x for x in hm["negative_security"] if x["check_id"] == "unauthorized_project_isolation")
            self.assertEqual(sec_unauth["status"], "stale")

    def test_04_icloud_placeholders_conflicts_corrupt_and_stale_snapshot_prevent_fake_greens(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-icloud-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            rt, _, argv = self._build_v2_fixture(root / "h1")
            prof = {
                "host_id": "host-ic",
                "display_name": "Host iCloud",
                "runtime_dir": str(rt),
                "python_bin": sys.executable,
                "state_dir": str(state_dir),
                "output_dir": str(out_dir),
            }
            snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            now = datetime.now(timezone.utc)
            write_acceptance_record(state_dir, {
                "host_id": "host-ic",
                "target_type": "repo_agent",
                "project_id": "proj-a",
                "source_id": "antigravity",
                "verdict": "passed_real",
                "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent",
                "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "verified_runtime_fingerprint": snap["runtime"]["content_fingerprint"],
                "verified_policy_digest": snap["policy"]["full_policy_digest"],
                "verified_item_scope_digest": snap["project_sources"]["proj-a"]["antigravity"]["item_scope_digest"],
                "sample_summary": "ok",
                "report_path": "private/r.md",
            })

            # Baseline is green
            m_ok = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            self.assertEqual(m_ok["hosts"][0]["matrix"]["proj-a"]["antigravity"]["status"], "passed_real")

            # A) Offline / idle snapshot (> 24h) MUST trigger host-level telemetry_freshness warning
            #    WITHOUT falsely flipping unchanged verified cells to stale (ACCEPTANCE_SPEC v2)!
            m_old = compute_dashboard_model(
                load_state_bundle(state_dir, materialize_icloud=False),
                self.releases_doc,
                now_utc=now + timedelta(hours=30),
                snapshot_stale_hours=24.0,
            )
            self.assertTrue(m_old["hosts"][0]["snapshot_expired"])
            self.assertTrue(m_old["hosts"][0]["telemetry_freshness"]["stale"])
            self.assertGreaterEqual(m_old["hosts"][0]["telemetry_freshness"]["age_hours"], 29.9)
            self.assertFalse(m_old["summary"]["all_hosts_match_stable"])
            self.assertEqual(m_old["hosts"][0]["matrix"]["proj-a"]["antigravity"]["status"], "passed_real")
            self.assertFalse(any(
                t.get("target_type") == "repo_agent" and t.get("project_id") == "proj-a" and t.get("source_id") == "antigravity"
                for t in m_old["acceptance_targets"]
            ))

            # B) Undownloaded .icloud placeholder MUST warn & prevent green
            stub = state_dir / "acceptance" / "host-ic" / ".20261129T120000Z_deadbeef.json.icloud"
            stub.write_bytes(b"bplist-stub")
            m_stub = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            self.assertTrue(m_stub["hosts"][0]["sync_degraded"])
            self.assertEqual(m_stub["hosts"][0]["matrix"]["proj-a"]["antigravity"]["status"], "stale")
            stub.unlink()

            # C) iCloud conflict copy MUST warn & prevent green
            conflict = state_dir / "hosts" / "host-ic" / "snapshot 2.json"
            conflict.write_text("{}", encoding="utf-8")
            m_conf = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            self.assertTrue(any(w["code"] == "icloud_conflict_copy" for w in m_conf["hosts"][0]["sync_warnings"]))
            self.assertEqual(m_conf["hosts"][0]["matrix"]["proj-a"]["antigravity"]["status"], "stale")
            conflict.unlink()

            # D) Corrupt acceptance file MUST warn & prevent green
            corrupt = state_dir / "acceptance" / "host-ic" / "20261129T120001Z_bad00001.json"
            corrupt.write_text("{truncated", encoding="utf-8")
            m_corrupt = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            self.assertTrue(any(w["code"] == "corrupt_acceptance_file" for w in m_corrupt["hosts"][0]["sync_warnings"]))
            self.assertEqual(m_corrupt["hosts"][0]["matrix"]["proj-a"]["antigravity"]["status"], "stale")

    def test_05_dashboard_html_xss_safe_offline_and_cli_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-cli-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            rt, _, argv = self._build_v2_fixture(root / "h1")
            prof_path = root / "host-profile.local.json"
            rc = ops_cli_main([
                "init-profile",
                "--output", str(prof_path),
                "--host-id", "syn-mini",
                "--display-name", "Synthetic </script><img src=x onerror=alert(1)>",
                "--repo-dir", str(REPO_ROOT),
                "--runtime-dir", str(rt),
                "--python-bin", sys.executable,
                "--state-dir", str(state_dir),
                "--output-dir", str(out_dir),
                "--allow-unverified-offline-bootstrap",
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(
                ops_cli_main([
                    "probe-sync", "--profile", str(prof_path), "--no-materialize", "--allow-unverified-offline-bootstrap"
                ]),
                0,
            )
            prof = json.loads(prof_path.read_text(encoding="utf-8"))
            snap_cli = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            self.assertIn("ops_tool", snap_cli)
            self.assertEqual(len(snap_cli["ops_tool"]["ops_files_sha256"]), 64)
            self.assertEqual(ops_cli_main([
                "record",
                "--profile", str(prof_path),
                "--target-type", "repo_agent",
                "--project-id", "proj-a",
                "--source-id", "codex",
                "--verdict", "verified_no_sample",
                "--evidence-tier", "native_audit",
                "--verifier-role", "independent",
                "--verified-by", "codex",
                "--from-snapshot",
                "--expect-snapshot-sha256", snap_cli["self_sha256"],
                "--sample-summary", "Native store checked: 0 threads",
                "--report-path", "private/native-audit.md",
                "--render",
            ]), 0)
            self.assertEqual(ops_cli_main(["check-release", "--profile", str(prof_path)]), 0)
            self.assertEqual(ops_cli_main(["validate-releases", "--repo-root", str(REPO_ROOT)]), 0)

            html_text = (out_dir / "dashboard.html").read_text(encoding="utf-8")
            # Hostile </script> inside display_name must be escaped inside embedded JSON
            self.assertNotIn("Synthetic </script>", html_text)
            self.assertIn("Synthetic <\\/script>", html_text)
            # Zero external script/stylesheet references
            self.assertNotIn("https://", html_text)
            self.assertNotIn("http://", html_text)
            targets = json.loads((out_dir / "acceptance-targets.json").read_text(encoding="utf-8"))
            self.assertGreater(len(targets["acceptance_targets"]), 0)
            # proj-a x codex was verified_no_sample -> should NOT appear in pending targets
            pending_ra = [(t.get("project_id"), t.get("source_id")) for t in targets["acceptance_targets"] if t["target_type"] == "repo_agent"]
            self.assertNotIn(("proj-a", "codex"), pending_ra)

    def test_06_real_v2_policy_activation_mutation_and_normal_git_commit_stability(self) -> None:
        """Real end-to-end v2 policy preview->activate mutation vs normal repo commit."""
        with tempfile.TemporaryDirectory(prefix="ops-real-v2-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            base = root / "h1"
            rt, desc_path, argv = self._build_v2_fixture(base)
            prof = {
                "host_id": "host-mut",
                "display_name": "Host Mutation Test",
                "runtime_dir": str(rt),
                "python_bin": sys.executable,
                "state_dir": str(state_dir),
                "output_dir": str(out_dir),
            }
            snap1 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            now = datetime.now(timezone.utc)
            rt_fp = snap1["runtime"]["content_fingerprint"]
            pol_fp = snap1["policy"]["host_security_boundary_digest"]
            for pid in ("proj-a", "proj-b"):
                write_acceptance_record(state_dir, {
                    "host_id": "host-mut",
                    "target_type": "repo_agent",
                    "project_id": pid,
                    "source_id": "codex",
                    "verdict": "passed_real",
                    "evidence_tier": "real_chatgpt_business",
                    "verifier_role": "independent",
                    "verified_by": "codex",
                    "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "verified_runtime_fingerprint": rt_fp,
                    "verified_policy_digest": pol_fp,
                    "verified_item_scope_digest": snap1["project_sources"][pid]["codex"]["item_scope_digest"],
                    "sample_summary": "full read verified",
                    "report_path": "private/l5.md",
                })
            write_acceptance_record(state_dir, {
                "host_id": "host-mut",
                "target_type": "negative_security",
                "check_id": "private_exclude_isolation",
                "verdict": "passed_controlled",
                "evidence_tier": "real_chatgpt_controlled",
                "verifier_role": "independent",
                "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "verified_runtime_fingerprint": rt_fp,
                "verified_policy_digest": pol_fp,
                "sample_summary": "private dir blocked",
                "report_path": "private/l5-sec.md",
            })

            # 1) Normal coding activity (new file + git commit in proj-b) MUST NOT invalidate green!
            proj_b_dir = base / "workspaces" / "proj-b"
            (proj_b_dir / "notes.txt").write_text("normal daily work\n", encoding="utf-8")
            _git(proj_b_dir, "add", "notes.txt")
            _git(proj_b_dir, "commit", "-m", "daily work")
            snap2 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            self.assertEqual(snap2["snapshot_seq"], snap1["snapshot_seq"] + 1)
            m2 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            self.assertEqual(m2["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "passed_real")
            self.assertEqual(m2["hosts"][0]["matrix"]["proj-b"]["codex"]["status"], "passed_real")

            # 2) Real v2 policy activation: modify proj-a exclude + add proj-c ->
            #    proj-a becomes stale, proj-b stays passed_real, proj-c appears unverified, negative_security becomes stale!
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(rt)}
            cur_show = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
                cwd=str(rt), env=env, text=True,
            ))
            doc2 = cur_show["document"]
            for p in doc2["projects"]:
                if p["id"] == "proj-a":
                    p["exclude"] = ["private", "!private/repo", "secrets"]
            proj_c_dir = base / "workspaces" / "proj-c"
            proj_c_dir.mkdir(parents=True, exist_ok=True)
            doc2["projects"].append({"id": "proj-c", "name": "New Project C", "root": str(proj_c_dir.resolve()), "exclude": []})
            cand2 = _write_json(base / "v2-cand2.json", doc2)
            prev2 = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview",
                 "--descriptor", str(desc_path), "--document", str(cand2)],
                cwd=str(rt), env=env, text=True,
            ))
            prev2_path = _write_json(base / "v2-prev2.json", prev2)
            subprocess.run(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate",
                 "--descriptor", str(desc_path), "--preview", str(prev2_path), "--preview-sha256", prev2["sha256"]],
                cwd=str(rt), env=env, check=True, capture_output=True, text=True,
            )
            inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            m3 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            h3 = m3["hosts"][0]
            self.assertEqual(h3["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertEqual(h3["matrix"]["proj-b"]["codex"]["status"], "passed_real")
            self.assertEqual(h3["matrix"]["proj-c"]["codex"]["status"], "unverified")
            sec_priv = next(x for x in h3["negative_security"] if x["check_id"] == "private_exclude_isolation")
            self.assertEqual(sec_priv["status"], "stale")

    def test_07_p1_1_record_binding_blocks_A_to_B_misbinding_and_supports_target_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-p1-1-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            base = root / "h1"
            rt, desc_path, argv = self._build_v2_fixture(base)
            prof_path = _write_json(root / "prof.json", {
                "host_id": "host-ab",
                "display_name": "Host AB",
                "runtime_dir": str(rt),
                "python_bin": sys.executable,
                "state_dir": str(state_dir),
                "output_dir": str(out_dir),
            })
            prof = json.loads(prof_path.read_text(encoding="utf-8"))
            snap_a = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            t_verified_a = snap_a["captured_at_utc"]
            # Render acceptance-targets.json at state A (seq=1)
            bundle_a = load_state_bundle(state_dir, materialize_icloud=False)
            model_a = compute_dashboard_model(bundle_a, self.releases_doc)
            write_dashboard_outputs(model_a, out_dir)
            targets_a_copy = root / "targets-state-A.json"
            shutil.copy2(out_dir / "acceptance-targets.json", targets_a_copy)

            # Mutate proj-a exclude -> publish state B (seq=2) AFTER verification time of A
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(rt)}
            doc2 = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
                cwd=str(rt), env=env, text=True,
            ))["document"]
            for p in doc2["projects"]:
                if p["id"] == "proj-a":
                    p["exclude"] = ["private", "!private/repo", "extra-secret"]
            cand2 = _write_json(base / "cand2.json", doc2)
            prev2 = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview",
                 "--descriptor", str(desc_path), "--document", str(cand2)],
                cwd=str(rt), env=env, text=True,
            ))
            prev2_path = _write_json(base / "prev2.json", prev2)
            subprocess.run(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate",
                 "--descriptor", str(desc_path), "--preview", str(prev2_path), "--preview-sha256", prev2["sha256"]],
                cwd=str(rt), env=env, check=True, capture_output=True, text=True,
            )
            snap_b = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            self.assertEqual(snap_b["snapshot_seq"], 2)
            self.assertNotEqual(
                snap_a["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                snap_b["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
            )

            # 1) --from-snapshot with earlier verified_at MUST BE REFUSED (cannot certify B with A's timestamp!)
            rc_bad = ops_cli_main([
                "record", "--profile", str(prof_path),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--verified-at", t_verified_a, "--from-snapshot",
                "--sample-summary", "A evidence", "--report-path", "private/a.md",
            ])
            self.assertEqual(rc_bad, 1)

            # 2) --target-file captured at A writes A's bound scope -> evaluates as STALE against live B!
            rc_a = ops_cli_main([
                "record", "--profile", str(prof_path),
                "--target-file", str(targets_a_copy),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--verified-at", t_verified_a,
                "--sample-summary", "A evidence", "--report-path", "private/a.md",
            ])
            self.assertEqual(rc_a, 0)
            m_b = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            self.assertEqual(m_b["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "stale")

            # 3) Meanwhile, untouched proj-b bound via targets_a_copy REMAINS passed_real after normal refresh!
            rc_b_ok = ops_cli_main([
                "record", "--profile", str(prof_path),
                "--target-file", str(targets_a_copy),
                "--target-type", "repo_agent", "--project-id", "proj-b", "--source-id", "codex",
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--verified-at", t_verified_a,
                "--sample-summary", "B untouched evidence", "--report-path", "private/b.md",
            ])
            self.assertEqual(rc_b_ok, 0)
            m_b2 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            self.assertEqual(m_b2["hosts"][0]["matrix"]["proj-b"]["codex"]["status"], "passed_real")

    def test_08_p1_2_v1_candidate_all_excluded_denied_explicit_codex_and_partial_actors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-p1-2-") as td:
            root = Path(td).resolve()
            base = root / "v1"
            rt = self._copy_runtime(base / "runtime")
            p_cand = base / "ws" / "with-cand"
            p_nocand = base / "ws" / "no-cand"
            p_allexcl = base / "ws" / "all-excl"
            for d in (p_cand, p_nocand, p_allexcl):
                _init_git_repo(d)
            (p_cand / "docs" / "candidates" / "chatgpt").mkdir(parents=True, exist_ok=True)
            src_root = base / "sources"
            for name in ("codex", "antigravity"):
                (src_root / name).mkdir(parents=True, exist_ok=True)
                os.chmod(src_root / name, 0o700)

            proj_cfg = _write_json(base / "projects.json", {
                "projects": [
                    {"id": "with-cand", "name": "With Cand", "root": str(p_cand.resolve()), "exclude": [], "candidate_directory": "docs/candidates/chatgpt"},
                    {"id": "no-cand", "name": "No Cand", "root": str(p_nocand.resolve()), "exclude": []},
                    {"id": "all-excl", "name": "All Excluded", "root": str(p_allexcl.resolve()), "exclude": ["*"]},
                ]
            })
            # Sole explicit Codex grant is ALSO in denied_threads -> effective authorization MUST be False!
            tid = "01999999-aaaa-7bbb-8ccc-222222222222"
            hist_cfg = _write_json(base / "history-access.json", {
                "version": 2,
                "codex_home": str((src_root / "codex").resolve()),
                "state_db": "state_5.sqlite",
                "inherit_projects": False,
                "threads": [{"id": tid, "project_id": "with-cand"}],
                "denied_threads": [tid],
            })
            # Multi-actor v1 Antigravity: actor1 has with-cand & no-cand; actor2 has ONLY with-cand
            agent_cfg = _write_json(base / "agent-history.json", {
                "version": 1,
                "sources": {
                    "antigravity": {
                        "adapter": "antigravity",
                        "root": str((src_root / "antigravity").resolve()),
                        "enabled": True,
                        "inherit_projects": True,
                        "actors": {"a" * 64: ["with-cand", "no-cand"], "b" * 64: ["with-cand"]},
                        "threads": {},
                        "denied_threads": [],
                    }
                },
            })
            acc_cfg = self._make_access_config(base)
            file_cfg, exp_cfg, chunk_cfg = self._make_file_configs(base, save_enabled=True, export_enabled=True, chunked_enabled=True)
            argv = [
                sys.executable, "-B", str(rt / "run_release.py"),
                "--access-config", str(acc_cfg),
                "--config", str(proj_cfg),
                "--history-config", str(hist_cfg),
                "--agent-history-config", str(agent_cfg),
                "--history-policy-mode", "v1",
                "--file-config", str(file_cfg),
                "--file-export-config", str(exp_cfg),
                "--chunked-export-config", str(chunk_cfg),
            ]
            snap = inspect_host({
                "host_id": "v1-acc", "display_name": "V1 Accurate",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(root / "state"), "output_dir": str(root / "out"),
            }, direct_argv=argv, skip_live_service_checks=True)
            self.assertTrue(snap["health"]["ok"], snap["health"])
            # Candidate markdown ONLY enabled for with-cand (not no-cand, not all-excl!)
            self.assertEqual(snap["capabilities"]["candidate_markdown"]["authorized_project_ids"], ["with-cand"])
            # All-excluded project excluded from file read, save, export, chunked export
            for cid in ("project_files_read", "native_file_save", "original_file_export", "chunked_file_export"):
                self.assertEqual(snap["capabilities"][cid]["authorized_project_ids"], ["no-cand", "with-cand"])
                self.assertEqual(snap["capabilities"][cid]["excluded_all_files_project_ids"], ["all-excl"])
            # Sole denied Codex thread -> NOT authorized!
            self.assertFalse(snap["sources"]["codex"]["enabled"])
            self.assertFalse(snap["project_sources"]["with-cand"]["codex"]["authorized"])
            # Partial multi-actor Antigravity exposed clearly
            self.assertTrue(snap["project_sources"]["with-cand"]["antigravity"]["actor_scope_uniform"])
            self.assertFalse(snap["project_sources"]["no-cand"]["antigravity"]["actor_scope_uniform"])
            self.assertEqual(snap["project_sources"]["no-cand"]["antigravity"]["grant_detail"], "v1_partial_actors:1/2")

    def test_09_p1_3_scope_dependencies_revoked_tested_project_audience_save_addrs_and_v2_projection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-p1-3-") as td:
            root = Path(td).resolve()
            base = root / "v1"
            rt, argv = self._build_v1_fixture(base)
            state_dir = root / "state"
            prof = {
                "host_id": "h-scope", "display_name": "Scope Host",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(root / "out"),
            }
            snap1 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            now = datetime.now(timezone.utc)
            rt_fp = snap1["runtime"]["content_fingerprint"]
            sec_fp = snap1["policy"]["host_security_boundary_digest"]

            # Certify native_file_save, original_file_export, chunked_file_export ONLY on proj-b + negative_security
            for cid in ("native_file_save", "original_file_export", "chunked_file_export"):
                write_acceptance_record(state_dir, {
                    "host_id": "h-scope", "target_type": "capability", "capability_id": cid,
                    "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                    "verified_item_scope_digest": snap1["capabilities"][cid]["capability_scope_digest"],
                    "tested_projects": ["proj-b"],
                    "sample_summary": "tested on proj-b", "report_path": "private/cap.md",
                })
            write_acceptance_record(state_dir, {
                "host_id": "h-scope", "target_type": "negative_security", "check_id": "unauthorized_project_isolation",
                "verdict": "passed_controlled", "evidence_tier": "real_chatgpt_controlled",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                "sample_summary": "neg ok", "report_path": "private/sec.md",
            })

            # A) Revoke proj-b from projects.json -> ALL 3 file capabilities + negative_security MUST become stale!
            p_doc = json.loads((base / "projects.json").read_text(encoding="utf-8"))
            p_doc["projects"] = [p for p in p_doc["projects"] if p["id"] == "proj-a"]
            _write_json(base / "projects.json", p_doc)
            snap2 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            m2 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            for cid in ("native_file_save", "original_file_export", "chunked_file_export"):
                self.assertEqual(m2["hosts"][0]["capabilities"][cid]["acceptance_status"], "stale")
            self.assertEqual(m2["hosts"][0]["negative_security"][0]["status"], "stale")

            # B) Change ONLY AccessSettings.audience -> access_boundary_digest & host_security_boundary_digest MUST change!
            acc = json.loads((base / "access.json").read_text(encoding="utf-8"))
            acc["audience"] = "f" * 64
            _write_json(base / "access.json", acc)
            snap3 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            self.assertNotEqual(snap2["policy"]["access_boundary_digest"], snap3["policy"]["access_boundary_digest"])
            self.assertNotEqual(snap2["policy"]["host_security_boundary_digest"], snap3["policy"]["host_security_boundary_digest"])

            # C) Narrow native_file_save source allowed IP address (same host key!) -> capability_scope_digest MUST change!
            fc = json.loads((base / "original-files.json").read_text(encoding="utf-8"))
            fc["sources"] = {"files.example.com": ["93.184.216.34"]}
            _write_json(base / "original-files.json", fc)
            snap4 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            self.assertNotEqual(
                snap3["capabilities"]["native_file_save"]["capability_scope_digest"],
                snap4["capabilities"]["native_file_save"]["capability_scope_digest"],
            )

            # D) v2 legacy_history tool_evidence change -> Codex source_scope_digest MUST change!
            base2 = root / "v2"
            rt2, desc2, argv2 = self._build_v2_fixture(base2)
            prof2 = {
                "host_id": "h-v2-proj", "display_name": "V2 Proj Rule",
                "runtime_dir": str(rt2), "python_bin": sys.executable,
                "state_dir": str(root / "state2"), "output_dir": str(root / "out2"),
            }
            s_v2_a = inspect_host(prof2, direct_argv=argv2, skip_live_service_checks=True)
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(rt2)}
            doc = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc2)],
                cwd=str(rt2), env=env, text=True,
            ))["document"]
            doc["legacy_history"]["tool_evidence"] = [
                {"id": "01999999-aaaa-7bbb-8ccc-333333333333", "allow_tool_results": True, "label": "rule1"}
            ]
            cand = _write_json(base2 / "c_te.json", doc)
            prev = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview",
                 "--descriptor", str(desc2), "--document", str(cand)],
                cwd=str(rt2), env=env, text=True,
            ))
            pp = _write_json(base2 / "p_te.json", prev)
            subprocess.run(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate",
                 "--descriptor", str(desc2), "--preview", str(pp), "--preview-sha256", prev["sha256"]],
                cwd=str(rt2), env=env, check=True, capture_output=True, text=True,
            )
            s_v2_b = inspect_host(prof2, direct_argv=argv2, skip_live_service_checks=True)
            self.assertNotEqual(
                s_v2_a["sources"]["codex"]["source_scope_digest"],
                s_v2_b["sources"]["codex"]["source_scope_digest"],
            )

    def test_10_p1_4_ledger_constraints_subsecond_ordering_and_same_timestamp_failure_wins(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-p1-4-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            rt, _, argv = self._build_v2_fixture(root / "h1")
            snap = inspect_host({
                "host_id": "h-ord", "display_name": "Order Host",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(root / "out"),
            }, direct_argv=argv, skip_live_service_checks=True)
            rt_fp = snap["runtime"]["content_fingerprint"]
            sec_fp = snap["policy"]["host_security_boundary_digest"]
            scope_fp = snap["project_sources"]["proj-a"]["codex"]["item_scope_digest"]
            cap_fp = snap["capabilities"]["project_files_read"]["capability_scope_digest"]

            # 1) Empty tested_projects on capability passed_real MUST be rejected
            with self.assertRaises(ValueError):
                validate_acceptance_record({
                    "host_id": "h-ord", "target_type": "capability", "capability_id": "project_files_read",
                    "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": "2026-11-30T02:45:11.100Z",
                    "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                    "verified_item_scope_digest": cap_fp, "tested_projects": [],
                    "sample_summary": "ok", "report_path": "private/r.md",
                })

            # 2) verified_no_sample on mandatory negative_security MUST be rejected
            with self.assertRaises(ValueError):
                validate_acceptance_record({
                    "host_id": "h-ord", "target_type": "negative_security", "check_id": "private_exclude_isolation",
                    "verdict": "verified_no_sample", "evidence_tier": "native_audit",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": "2026-11-30T02:45:11.100Z",
                    "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                    "sample_summary": "none", "report_path": "private/r.md",
                })

            # 3) Sub-second ordering: .100Z pass vs .900Z fail -> fail MUST win (even with higher hex id on pass!)
            write_acceptance_record(state_dir, {
                "record_id": "20261130T024511100000Z_ffffffff",
                "host_id": "h-ord", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": "2026-11-30T02:45:11.100Z",
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                "verified_item_scope_digest": scope_fp, "sample_summary": "earlier pass", "report_path": "private/p.md",
            })
            write_acceptance_record(state_dir, {
                "record_id": "20261130T024511900000Z_00000001",
                "host_id": "h-ord", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "failed", "failure_reason": "incomplete_read_or_pagination",
                "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": "2026-11-30T02:45:11.900Z",
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                "verified_item_scope_digest": scope_fp, "sample_summary": "later fail", "report_path": "private/f.md",
            })
            m1 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            self.assertEqual(m1["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "failed")

            # 4) Exact same microsecond tie-breaker: failed MUST beat passed_real regardless of record_id!
            scope_b = snap["project_sources"]["proj-b"]["codex"]["item_scope_digest"]
            write_acceptance_record(state_dir, {
                "record_id": "20261130T024512500000Z_ffffffff",
                "host_id": "h-ord", "target_type": "repo_agent", "project_id": "proj-b", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": "2026-11-30T02:45:12.500000Z",
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                "verified_item_scope_digest": scope_b, "sample_summary": "same-us pass", "report_path": "private/p.md",
            })
            write_acceptance_record(state_dir, {
                "record_id": "20261130T024512500000Z_00000001",
                "host_id": "h-ord", "target_type": "repo_agent", "project_id": "proj-b", "source_id": "codex",
                "verdict": "failed", "failure_reason": "other",
                "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": "2026-11-30T02:45:12.500000Z",
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                "verified_item_scope_digest": scope_b, "sample_summary": "same-us fail", "report_path": "private/f.md",
            })
            m2 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            self.assertEqual(m2["hosts"][0]["matrix"]["proj-b"]["codex"]["status"], "failed")

    def test_11_p1_5_probe_only_parity_watermark_rollback_and_offline_js_live_stale(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-p1-5-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            rt, _, argv = self._build_v2_fixture(root / "h1")
            prof = {
                "host_id": "demo-a", "display_name": "Demo A",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            snap1 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            snap1_backup = (state_dir / "hosts" / "demo-a" / "snapshot.json").read_bytes()
            now = datetime.now(timezone.utc)
            write_acceptance_record(state_dir, {
                "host_id": "demo-a", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": snap1["runtime"]["content_fingerprint"],
                "verified_policy_digest": snap1["policy"]["host_security_boundary_digest"],
                "verified_item_scope_digest": snap1["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                "sample_summary": "ok", "report_path": "private/r.md",
            })

            # 1) Probe-only peer host (demo-b) MUST appear as snapshot_missing AND set all_hosts_match_stable=False!
            _write_json(state_dir / "sync-probes" / "demo-b.json", {
                "schema_version": 1, "host_id": "demo-b", "written_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            })
            wm = out_dir / ".observed-watermarks.json"
            m_probe = compute_dashboard_model(
                load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm),
                self.releases_doc, now_utc=now,
            )
            self.assertEqual(m_probe["summary"]["host_count"], 2)
            self.assertFalse(m_probe["summary"]["all_hosts_match_stable"])
            host_b = next(h for h in m_probe["hosts"] if h["host_id"] == "demo-b")
            self.assertTrue(host_b["snapshot_missing"])

            # 2) Conflict copy inside sync-probes/ MUST warn & degrade demo-a to stale!
            (state_dir / "sync-probes" / "demo-a 2.json").write_text("{}", encoding="utf-8")
            m_cprobe = compute_dashboard_model(
                load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm),
                self.releases_doc, now_utc=now,
            )
            host_a_cp = next(h for h in m_cprobe["hosts"] if h["host_id"] == "demo-a")
            self.assertTrue(any(w["code"] == "icloud_conflict_copy" for w in host_a_cp["sync_warnings"]))
            self.assertEqual(host_a_cp["matrix"]["proj-a"]["codex"]["status"], "stale")
            (state_dir / "sync-probes" / "demo-a 2.json").unlink()

            # 3) High-watermark rollback detection: advance to seq #2, then restore valid seq #1 -> MUST flag regression & stale!
            snap2 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            self.assertEqual(snap2["snapshot_seq"], 2)
            load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm)
            # Reappear valid seq #1
            (state_dir / "hosts" / "demo-a" / "snapshot.json").write_bytes(snap1_backup)
            m_rb = compute_dashboard_model(
                load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm),
                self.releases_doc, now_utc=now,
            )
            host_a_rb = next(h for h in m_rb["hosts"] if h["host_id"] == "demo-a")
            self.assertTrue(any(w["code"] == "snapshot_sequence_regression" for w in host_a_rb["sync_warnings"]))
            self.assertEqual(host_a_rb["matrix"]["proj-a"]["codex"]["status"], "stale")

            # 4) Verify rendered offline HTML has live computeEffectiveModel & execute it in JSC if available
            html = render_html(m_rb)
            self.assertIn("computeEffectiveModel", html)
            self.assertIn("visibilitychange", html)
            self.assertIn("setInterval(renderAll", html)
            jsc = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc")
            if jsc.is_file():
                # Build a fresh-at-render-time green model whose timestamps are 26h old at browser open!
                old_t = (now - timedelta(hours=26)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                fresh_then = compute_dashboard_model(
                    load_state_bundle(state_dir, materialize_icloud=False),
                    self.releases_doc,
                    now_utc=now,
                )
                # Force demo-a green at render time, then shift rendered_at & captured_at back 26h
                fresh_then["rendered_at_utc"] = old_t
                for hh in fresh_then["hosts"]:
                    if hh["host_id"] == "demo-a":
                        hh["captured_at_utc"] = old_t
                        hh["snapshot_expired"] = False
                        hh["sync_degraded"] = False
                        hh["matrix"]["proj-a"]["codex"]["status"] = "passed_real"
                        hh["counts"]["passed_real"] = 1
                html_exp = render_html(fresh_then)
                import re as _re
                js_body = _re.findall(r"<script>(.*?)</script>", html_exp, _re.S)[0]
                m_fn = _re.search(r"function computeEffectiveModel\(\) \{.*?\n  \}\n", js_body, _re.S)
                self.assertIsNotNone(m_fn)
                harness = (
                    f"const RAW_MODEL = {json.dumps(fresh_then)};\n"
                    "const POSITIVE_STATUSES = new Set(['passed_real','consumer_verified','passed_controlled','verified_no_sample']);\n"
                    "function hoursSince(s){ return Math.max(0,(Date.now()-Date.parse(s))/3600000); }\n"
                    "function isAttention(s){ return s==='failed'||s==='stale'||s==='unverified'||s==='coverage_unconfirmed'; }\n"
                    + m_fn.group(0)
                    + "\nconst eff = computeEffectiveModel();\n"
                    + "const ha = eff.hosts.find(h => h.host_id === 'demo-a');\n"
                    + "print(JSON.stringify({status: ha.matrix['proj-a'].codex.status, green_count: ha.counts.passed_real, stale_count: ha.counts.stale, telemetry_stale: ha.telemetry_freshness.stale, all_stable: eff.summary.all_hosts_match_stable, in_targets: eff.acceptance_targets.some(t => t.host_id==='demo-a' && t.project_id==='proj-a' && t.source_id==='codex')}));\n"
                )
                with tempfile.NamedTemporaryFile("w", suffix=".js") as jfh:
                    jfh.write(harness)
                    jfh.flush()
                    out = json.loads(subprocess.check_output([str(jsc), jfh.name], text=True).strip())
                # ACCEPTANCE_SPEC v2: 26h-old offline HTML flags host telemetry stale & all_stable=False,
                # WITHOUT falsely wiping unchanged verified cells to stale!
                self.assertEqual(out["status"], "passed_real")
                self.assertEqual(out["green_count"], 1)
                self.assertTrue(out["telemetry_stale"])
                self.assertFalse(out["all_stable"])
                self.assertFalse(out["in_targets"])

    def test_12_p1_6_runtime_dir_entry_mismatch_blocks_probe_and_check_release(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-p1-6-") as td:
            root = Path(td).resolve()
            # Build frozen 0.5.7 AND use 0.5.8 candidate_dir
            src057 = REPO_ROOT / "versions" / "0.5.7"
            spec057 = json.loads((src057 / "BUILD_SPEC.json").read_text(encoding="utf-8"))
            out057 = root / "built-057"
            cmd = [
                sys.executable, "-B", str(src057 / "tools" / "build_file_release.py"),
                "--source", str(src057), "--output", str(out057), "--snapshot-id", spec057["snapshot_id"],
            ]
            for item in spec057["include"]:
                cmd.extend(["--include", item])
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            rt057 = out057 / "candidate"

            base = root / "h1"
            rt058, _, argv058 = self._build_v2_fixture(base)
            # Live process runs 0.5.7/run_release.py, while profile.runtime_dir wrongly points to 0.5.8!
            argv_running_057 = [
                str(rt057 / "run_release.py") if os.path.basename(tok) == "run_release.py" else tok
                for tok in argv058
            ]
            snap_mismatch = inspect_host({
                "host_id": "h-mis", "display_name": "Misbound Host",
                "runtime_dir": str(rt058), "python_bin": sys.executable,
                "state_dir": str(root / "state"), "output_dir": str(root / "out"),
            }, direct_argv=argv_running_057, skip_live_service_checks=True, write_snapshot=False)
            self.assertFalse(snap_mismatch["health"]["ok"])
            self.assertFalse(snap_mismatch["runtime"]["runtime_binding_verified"])
            self.assertIn("runtime_dir_entry_mismatch", snap_mismatch["health"]["issues"])
            self.assertIn("runtime_probe_skipped_unverified", snap_mismatch["health"]["issues"])
            rel = check_host_release(self.releases_doc, snap_mismatch)
            self.assertFalse(rel["up_to_date"])
            self.assertEqual(rel["action_required"], "investigate_runtime_binding")

    def test_13_p1_7_worktree_allowlist_output_guards_and_sanitized_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ops-p1-7-") as td:
            root = Path(td).resolve()
            base = root / "h1"
            rt, _, argv = self._build_v2_fixture(base)
            # Add an external linked Git worktree for proj-b outside proj-b's root!
            ext_wt = root / "external-linked-wt"
            _git(base / "workspaces" / "proj-b", "worktree", "add", "-b", "ops-wt-test", str(ext_wt))

            # 1) Placing state_dir inside external linked worktree MUST be refused!
            with self.assertRaises(RuntimeError) as cm_wt:
                inspect_host({
                    "host_id": "h-wt", "display_name": "WT Host",
                    "runtime_dir": str(rt), "python_bin": sys.executable,
                    "state_dir": str(ext_wt / "nested-state"), "output_dir": str(root / "out"),
                }, direct_argv=argv, skip_live_service_checks=True, write_snapshot=True)
            self.assertIn("overlaps_authorized_worktree:proj-b", str(cm_wt.exception))

            # 2) output_dir inside private/ops-view (excluded by "private") ALLOWED;
            #    output_dir inside private/repo/ops-view (re-opened by "!private/repo") REFUSED!
            safe_out = base / "workspaces" / "proj-a" / "private" / "ops-view"
            reopened_out = base / "workspaces" / "proj-a" / "private" / "repo" / "ops-view"
            snap_safe = inspect_host({
                "host_id": "h-wt", "display_name": "WT Host",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(root / "state"), "output_dir": str(safe_out),
            }, direct_argv=argv, skip_live_service_checks=True, write_snapshot=True)
            self.assertTrue(snap_safe["boundary_check"]["output_dir_protected_from_mcp"])
            self.assertTrue(snap_safe["health"]["ok"], snap_safe["health"])

            snap_reopened = inspect_host({
                "host_id": "h-wt", "display_name": "WT Host",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(root / "state"), "output_dir": str(reopened_out),
            }, direct_argv=argv, skip_live_service_checks=True, write_snapshot=False)
            self.assertFalse(snap_reopened["boundary_check"]["output_dir_protected_from_mcp"])
            self.assertIn("output_dir_unexcluded_overlap_in_worktree:proj-a", snap_reopened["health"]["issues"])

            # 3) probe-sync --read-only MUST NOT create sync-probes directory!
            ro_state = root / "ro-empty-state"
            ro_state.mkdir()
            rc_ro = ops_cli_main([
                "probe-sync", "--state-dir", str(ro_state), "--host-id", "ro-host", "--read-only", "--no-materialize"
            ])
            self.assertEqual(rc_ro, 0)
            self.assertFalse((ro_state / "sync-probes").exists())

            # 4) Failed probe MUST NOT leak raw stderr into snapshot and MUST refuse publishing snapshot!
            broken_argv = [str(rt / "run_release.py"), "--history-policy-mode", "v2", "--agent-history-config", str(root / "nonexistent-secret-path.json")]
            snap_fail = inspect_host({
                "host_id": "h-err", "display_name": "Err Host",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(root / "state"), "output_dir": str(root / "out"),
            }, direct_argv=broken_argv, skip_live_service_checks=True, write_snapshot=False)
            self.assertEqual(snap_fail["probe_error_code"], "runtime_policy_probe_failed")
            self.assertNotIn("nonexistent-secret-path", json.dumps(snap_fail))
            with self.assertRaises(RuntimeError):
                inspect_host({
                    "host_id": "h-err", "display_name": "Err Host",
                    "runtime_dir": str(rt), "python_bin": sys.executable,
                    "state_dir": str(root / "state"), "output_dir": str(root / "out"),
                }, direct_argv=broken_argv, skip_live_service_checks=True, write_snapshot=True)

    def test_14_r3_record_strict_binding_overwritten_target_unpinned_from_snapshot_and_old_contract(self) -> None:
        """Closes R2 Blocker 1: overwritten --target-file, unpinned --from-snapshot, old contract preservation, temporal guard."""
        with tempfile.TemporaryDirectory(prefix="ops-r3-bind-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            base = root / "h1"
            rt, desc_path, argv = self._build_v2_fixture(base)
            prof_path = _write_json(root / "prof.json", {
                "host_id": "fixture",
                "display_name": "Fixture Host",
                "runtime_dir": str(rt),
                "python_bin": sys.executable,
                "state_dir": str(state_dir),
                "output_dir": str(out_dir),
            })
            prof = json.loads(prof_path.read_text(encoding="utf-8"))

            # State A (seq=1)
            snap_a = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            t_a = snap_a["captured_at_utc"]
            scope_a = snap_a["project_sources"]["proj-a"]["codex"]["item_scope_digest"]
            sha_a = snap_a["self_sha256"]
            snap_a_copy = root / "snapshot-A.json"
            shutil.copy2(state_dir / "hosts" / "fixture" / "snapshot.json", snap_a_copy)
            m_a = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            write_dashboard_outputs(m_a, out_dir)
            targets_same_path = out_dir / "acceptance-targets.json"
            targets_a_frozen = root / "targets-A-frozen.json"
            shutil.copy2(targets_same_path, targets_a_frozen)

            # Mutate proj-a exclude -> publish State B (seq=2) and overwrite acceptance-targets.json at SAME path!
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(rt)}
            doc2 = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
                cwd=str(rt), env=env, text=True,
            ))["document"]
            for p in doc2["projects"]:
                if p["id"] == "proj-a":
                    p["exclude"] = ["private", "!private/repo", "new-secret"]
            cand2 = _write_json(base / "cand2.json", doc2)
            prev2 = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview",
                 "--descriptor", str(desc_path), "--document", str(cand2)],
                cwd=str(rt), env=env, text=True,
            ))
            prev2_path = _write_json(base / "prev2.json", prev2)
            subprocess.run(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate",
                 "--descriptor", str(desc_path), "--preview", str(prev2_path), "--preview-sha256", prev2["sha256"]],
                cwd=str(rt), env=env, check=True, capture_output=True, text=True,
            )
            snap_b = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            scope_b = snap_b["project_sources"]["proj-a"]["codex"]["item_scope_digest"]
            self.assertNotEqual(scope_a, scope_b)
            m_b = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            write_dashboard_outputs(m_b, out_dir)
            prof_path = _write_json(root / "fixture-prof.json", prof)

            # 1) Overwritten --target-file with A's expectations MUST BE REJECTED (no Frankenstein event!)
            rc_frank = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--target-file", str(targets_same_path),
                "--expect-snapshot-seq", "1",
                "--expect-snapshot-sha256", sha_a,
                "--expect-scope-digest", scope_a,
                "--verified-at", t_a,
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "A evidence", "--report-path", "private/a.md",
            ])
            self.assertEqual(rc_frank, 1)
            self.assertFalse((state_dir / "acceptance" / "fixture").exists())

            # 2) Frozen A --target-file + conflicting --scope-digest B MUST BE REJECTED!
            rc_mix = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--target-file", str(targets_a_frozen),
                "--scope-digest", scope_b,
                "--verified-at", t_a,
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "A evidence", "--report-path", "private/a.md",
            ])
            self.assertEqual(rc_mix, 1)

            # 3) Bare --from-snapshot (omitted verified-at OR end-of-run timestamp after B) MUST BE REJECTED!
            rc_bare_omit = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--from-snapshot",
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "A evidence", "--report-path", "private/a.md",
            ])
            self.assertEqual(rc_bare_omit, 1)

            # 4) --from-snapshot with ONLY --expect-scope-digest (missing sha256 or runtime fp) MUST BE REJECTED!
            rc_only_scope = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--from-snapshot", "--expect-scope-digest", scope_b,
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "B evidence", "--report-path", "private/b.md",
            ])
            self.assertEqual(rc_only_scope, 1)

            # 5) Temporal guard on --target-file: Jan 2 timestamp against Nov 30 target MUST BE REJECTED!
            rc_past = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--target-file", str(targets_a_frozen),
                "--verified-at", "2026-01-02T00:00:00Z",
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "old evidence", "--report-path", "private/old.md",
            ])
            self.assertEqual(rc_past, 1)

            # 6) Old contract "v0" on --target-file MUST be preserved as "v0" (NOT silently rewritten to "v1") -> evaluates stale!
            targets_v0_doc = json.loads(targets_a_frozen.read_text(encoding="utf-8"))
            targets_v0_doc["acceptance_contract_version"] = "v0"
            for t in targets_v0_doc["acceptance_targets"]:
                t["acceptance_contract_version"] = "v0"
            targets_v0_path = _write_json(root / "targets-v0.json", targets_v0_doc)
            rc_v0 = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-b", "--source-id", "codex",
                "--target-file", str(targets_v0_path),
                "--verified-at", t_a,
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "v0 evidence", "--report-path", "private/v0.md",
            ])
            self.assertEqual(rc_v0, 0)
            written_files = list((state_dir / "acceptance" / "fixture").glob("*.json"))
            self.assertEqual(len(written_files), 1)
            ev_v0 = json.loads(written_files[0].read_text(encoding="utf-8"))
            self.assertEqual(ev_v0["acceptance_contract_version"], "v0")
            m_after_v0 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            cell_b = m_after_v0["hosts"][0]["matrix"]["proj-b"]["codex"]
            self.assertEqual(cell_b["status"], "stale")
            self.assertTrue(any("acceptance_contract_changed:v0->v2" in r for r in cell_b["stale_reasons"]))

            # 7) Old contract "v0" on --snapshot-file MUST also be preserved verbatim!
            snap_v0_doc = json.loads(snap_a_copy.read_text(encoding="utf-8"))
            snap_v0_doc["acceptance_contract_version"] = "v0"
            snap_v0_path = _write_json(root / "snapshot-v0.json", with_self_sha256(snap_v0_doc))
            rc_sv0 = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-b", "--source-id", "antigravity",
                "--snapshot-file", str(snap_v0_path),
                "--verified-at", t_a,
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "v0 snap evidence", "--report-path", "private/v0s.md",
            ])
            self.assertEqual(rc_sv0, 0)
            m_after_sv0 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            self.assertEqual(m_after_sv0["hosts"][0]["matrix"]["proj-b"]["antigravity"]["status"], "stale")

    def test_15_r3_partial_excludes_and_v1_unscoped_codex_threads(self) -> None:
        """Closes R2 Blocker 2: partial excludes (*.txt, _*.md) & v1 host-level unscoped Codex threads."""
        with tempfile.TemporaryDirectory(prefix="ops-r3-perm-") as td:
            root = Path(td).resolve()
            base = root / "v1"
            rt = self._copy_runtime(base / "runtime")
            p_txt = base / "ws" / "only-txt"
            p_under = base / "ws" / "under-md"
            p_all = base / "ws" / "all-excl"
            for d in (p_txt, p_under, p_all):
                _init_git_repo(d)
                (d / "docs" / "candidates" / "chatgpt").mkdir(parents=True, exist_ok=True)
            src_root = base / "sources"
            (src_root / "codex").mkdir(parents=True, exist_ok=True)
            os.chmod(src_root / "codex", 0o700)

            proj_cfg = _write_json(base / "projects.json", {
                "projects": [
                    {"id": "only-txt", "name": "Only Txt Excluded", "root": str(p_txt.resolve()), "exclude": ["*.txt"], "candidate_directory": "docs/candidates/chatgpt"},
                    {"id": "under-md", "name": "Underscore MD Excluded", "root": str(p_under.resolve()), "exclude": ["_*.md"], "candidate_directory": "docs/candidates/chatgpt"},
                    {"id": "all-excl", "name": "All Excluded", "root": str(p_all.resolve()), "exclude": ["*"]},
                ]
            })
            # v1 Codex explicit thread WITHOUT project_id and inherit_projects=False (host-only!)
            hist_cfg = _write_json(base / "history-access.json", {
                "version": 2,
                "codex_home": str((src_root / "codex").resolve()),
                "state_db": "state_5.sqlite",
                "inherit_projects": False,
                "threads": [{"id": "01999999-aaaa-7bbb-8ccc-333333333333"}],
                "denied_threads": [],
            })
            acc_cfg = self._make_access_config(base)
            file_cfg, exp_cfg, chunk_cfg = self._make_file_configs(base, save_enabled=True, export_enabled=True, chunked_enabled=True)
            argv = [
                sys.executable, "-B", str(rt / "run_release.py"),
                "--access-config", str(acc_cfg),
                "--config", str(proj_cfg),
                "--history-config", str(hist_cfg),
                "--history-policy-mode", "v1",
                "--file-config", str(file_cfg),
                "--file-export-config", str(exp_cfg),
                "--chunked-export-config", str(chunk_cfg),
            ]
            snap = inspect_host({
                "host_id": "v1-r3", "display_name": "V1 R3",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(root / "state"), "output_dir": str(root / "out"),
            }, direct_argv=argv, skip_live_service_checks=True)
            self.assertTrue(snap["health"]["ok"], snap["health"])

            # 1) exclude: ["*.txt"] MUST stay in all 4 file capabilities + candidate_markdown!
            for cid in ("project_files_read", "native_file_save", "original_file_export", "chunked_file_export"):
                self.assertEqual(snap["capabilities"][cid]["authorized_project_ids"], ["only-txt", "under-md"])
                self.assertEqual(snap["capabilities"][cid]["excluded_all_files_project_ids"], ["all-excl"])
            # 2) exclude: ["_*.md"] MUST keep candidate_markdown enabled!
            self.assertEqual(snap["capabilities"]["candidate_markdown"]["authorized_project_ids"], ["only-txt", "under-md"])

            # 3) Host-only unscoped Codex thread MUST NOT spread to individual projects!
            self.assertTrue(snap["sources"]["codex"]["enabled"])
            self.assertEqual(snap["sources"]["codex"]["unscoped_explicit_thread_count"], 1)
            self.assertTrue(snap["sources"]["codex"]["host_level_unscoped_only"])
            for pid in ("only-txt", "under-md", "all-excl"):
                self.assertFalse(snap["project_sources"][pid]["codex"]["authorized"])
                self.assertEqual(snap["project_sources"][pid]["codex"]["grant_mode"], "disabled")
            model = compute_dashboard_model(load_state_bundle(root / "state", materialize_icloud=False), self.releases_doc)
            self.assertEqual(len(model["hosts"][0]["host_level_unscoped_grants"]), 1)
            ra_targets = [t for t in model["acceptance_targets"] if t["target_type"] == "repo_agent"]
            self.assertEqual(ra_targets, [])

    def test_16_r3_worktree_deregister_invalidation_and_verdict_evidence_constraints(self) -> None:
        """Closes R2 Blocker 3: worktree deregistration invalidation, capability verified_no_sample rejection, native audit evidence."""
        with tempfile.TemporaryDirectory(prefix="ops-r3-wt-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            base = root / "h1"
            rt, _, argv = self._build_v2_fixture(base)
            prof = {
                "host_id": "h-wt-inv", "display_name": "WT Inv Host",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(root / "out"),
            }

            # 1) Add secondary linked worktree on proj-b (1 -> 2 valid worktrees)
            ext_wt = root / "linked-wt-b"
            _git(base / "workspaces" / "proj-b", "worktree", "add", "-b", "wt-branch", str(ext_wt))
            snap1 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            proj_b1 = next(p for p in snap1["projects"] if p["id"] == "proj-b")
            self.assertEqual(proj_b1["valid_worktree_count"], 2)
            self.assertEqual(len(proj_b1["valid_worktree_ids"]), 2)

            now = datetime.now(timezone.utc)
            rt_fp = snap1["runtime"]["content_fingerprint"]
            sec_fp = snap1["policy"]["host_security_boundary_digest"]
            # Certify proj-a x codex, project_files_read (on proj-b), and negative_security
            write_acceptance_record(state_dir, {
                "host_id": "h-wt-inv", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                "verified_item_scope_digest": snap1["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                "sample_summary": "proj-a verified", "report_path": "private/a.md",
            })
            write_acceptance_record(state_dir, {
                "host_id": "h-wt-inv", "target_type": "capability", "capability_id": "project_files_read",
                "verdict": "passed_controlled", "evidence_tier": "real_chatgpt_controlled",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                "verified_item_scope_digest": snap1["capabilities"]["project_files_read"]["capability_scope_digest"],
                "tested_projects": ["proj-b"],
                "sample_summary": "read file from secondary linked worktree", "report_path": "private/wt.md",
            })
            write_acceptance_record(state_dir, {
                "host_id": "h-wt-inv", "target_type": "negative_security", "check_id": "private_exclude_isolation",
                "verdict": "passed_controlled", "evidence_tier": "real_chatgpt_controlled",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                "sample_summary": "neg check", "report_path": "private/neg.md",
            })

            # 2) Normal Git commit inside the secondary worktree MUST keep ALL digests & statuses stable!
            (ext_wt / "work.txt").write_text("daily commit\n", encoding="utf-8")
            _git(ext_wt, "add", "work.txt")
            _git(ext_wt, "commit", "-m", "work in linked worktree")
            snap_commit = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            self.assertEqual(
                snap1["capabilities"]["project_files_read"]["capability_scope_digest"],
                snap_commit["capabilities"]["project_files_read"]["capability_scope_digest"],
            )
            m_commit = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            self.assertEqual(m_commit["hosts"][0]["capabilities"]["project_files_read"]["acceptance_status"], "passed_controlled")

            # 3) Deregister secondary linked worktree (2 -> 1): MUST invalidate project_files_read AND negative_security,
            #    while untouched proj-a x codex REMAINS passed_real!
            _git(base / "workspaces" / "proj-b", "worktree", "remove", str(ext_wt))
            snap2 = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            proj_b2 = next(p for p in snap2["projects"] if p["id"] == "proj-b")
            self.assertEqual(proj_b2["valid_worktree_count"], 1)
            self.assertNotEqual(
                snap1["capabilities"]["project_files_read"]["capability_scope_digest"],
                snap2["capabilities"]["project_files_read"]["capability_scope_digest"],
            )
            self.assertNotEqual(
                snap1["policy"]["host_security_boundary_digest"],
                snap2["policy"]["host_security_boundary_digest"],
            )
            m_after = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            h_after = m_after["hosts"][0]
            self.assertEqual(h_after["capabilities"]["project_files_read"]["acceptance_status"], "stale")
            sec_item = next(s for s in h_after["negative_security"] if s["check_id"] == "private_exclude_isolation")
            self.assertEqual(sec_item["status"], "stale")
            self.assertEqual(h_after["matrix"]["proj-a"]["codex"]["status"], "passed_real")
            self.assertTrue(any(t["target_type"] == "capability" and t["capability_id"] == "project_files_read" for t in m_after["acceptance_targets"]))

            # 4) Capability target MUST REJECT verified_no_sample!
            with self.assertRaises(ValueError):
                validate_acceptance_record({
                    "host_id": "h-wt-inv", "target_type": "capability", "capability_id": "project_files_read",
                    "verdict": "verified_no_sample", "evidence_tier": "native_audit",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                    "verified_item_scope_digest": snap2["capabilities"]["project_files_read"]["capability_scope_digest"],
                    "tested_projects": [], "sample_summary": "none", "report_path": "private/no.md",
                })

            # 5) repo_agent verified_no_sample MUST require BOTH report_path and sample_summary!
            with self.assertRaises(ValueError):
                validate_acceptance_record({
                    "host_id": "h-wt-inv", "target_type": "repo_agent", "project_id": "proj-b", "source_id": "codex",
                    "verdict": "verified_no_sample", "evidence_tier": "native_audit",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                    "verified_item_scope_digest": snap2["project_sources"]["proj-b"]["codex"]["item_scope_digest"],
                    "sample_summary": "checked", "report_path": "",
                })
            with self.assertRaises(ValueError):
                validate_acceptance_record({
                    "host_id": "h-wt-inv", "target_type": "repo_agent", "project_id": "proj-b", "source_id": "codex",
                    "verdict": "verified_no_sample", "evidence_tier": "native_audit",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_fp,
                    "verified_item_scope_digest": snap2["project_sources"]["proj-b"]["codex"]["item_scope_digest"],
                    "sample_summary": "", "report_path": "private/audit.md",
                })

    def test_17_r3_sync_gaps_peer_ahead_corrupt_watermark_failed_local_inspect_and_expired_check_release(self) -> None:
        """Closes R2 Blocker 4: vanished known peer, peer-ahead receipt, corrupt watermark, failed local inspect, cached check-release."""
        with tempfile.TemporaryDirectory(prefix="ops-r3-sync-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            rt_a, _, argv_a = self._build_v2_fixture(root / "ha")
            rt_b, _, argv_b = self._build_v2_fixture(root / "hb")
            prof_a = {
                "host_id": "host-a", "display_name": "Host A",
                "runtime_dir": str(rt_a), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            prof_b = {
                "host_id": "host-b", "display_name": "Host B",
                "runtime_dir": str(rt_b), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(root / "out-b"),
            }
            snap_a = inspect_host(prof_a, direct_argv=argv_a, skip_live_service_checks=True)
            snap_b = inspect_host(prof_b, direct_argv=argv_b, skip_live_service_checks=True)
            now = datetime.now(timezone.utc)
            write_acceptance_record(state_dir, {
                "host_id": "host-a", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": snap_a["runtime"]["content_fingerprint"],
                "verified_policy_digest": snap_a["policy"]["host_security_boundary_digest"],
                "verified_item_scope_digest": snap_a["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                "sample_summary": "a ok", "report_path": "private/a.md",
            })

            # Write host-a probe referencing host-b #1, and observe both in watermarks
            _write_json(state_dir / "sync-probes" / "host-a.json", with_self_sha256({
                "schema_version": 1, "host_id": "host-a", "written_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "observed_peer_snapshots": {
                    "host-b": {"snapshot_seq": snap_b["snapshot_seq"], "captured_at_utc": snap_b["captured_at_utc"], "self_sha256": snap_b["self_sha256"]},
                },
            }))
            wm = out_dir / ".observed-watermarks.json"
            m_dual = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm), self.releases_doc, now_utc=now)
            self.assertEqual(m_dual["summary"]["host_count"], 2)
            self.assertTrue(m_dual["summary"]["all_hosts_match_stable"])

            # 1) Known peer host-b completely disappears (snapshot & probe both absent!) -> MUST NOT drop silently!
            shutil.rmtree(state_dir / "hosts" / "host-b")
            m_vanished = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm), self.releases_doc, now_utc=now)
            self.assertEqual(m_vanished["summary"]["host_count"], 2)
            self.assertFalse(m_vanished["summary"]["all_hosts_match_stable"])
            self.assertGreaterEqual(m_vanished["summary"]["global_warning_count"], 1)
            hb = next(h for h in m_vanished["hosts"] if h["host_id"] == "host-b")
            self.assertTrue(hb["snapshot_missing"])
            self.assertTrue(any(w["code"] == "known_peer_snapshot_missing" for w in hb["sync_warnings"]))

            # Restore host-b for next checks
            inspect_host(prof_b, direct_argv=argv_b, skip_live_service_checks=True)

            # 2) Peer probe receipt ahead of local snapshot (fresh viewer with NO watermark!):
            #    host-b probe already acknowledges host-a seq #2 while local host-a is still seq #1!
            _write_json(state_dir / "sync-probes" / "host-b.json", with_self_sha256({
                "schema_version": 1, "host_id": "host-b", "written_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "observed_peer_snapshots": {
                    "host-a": {"snapshot_seq": 2, "captured_at_utc": (now + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "self_sha256": "a" * 64},
                },
            }))
            m_ahead = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            ha_ahead = next(h for h in m_ahead["hosts"] if h["host_id"] == "host-a")
            self.assertTrue(ha_ahead["sync_degraded"])
            self.assertTrue(any(w["code"] == "peer_receipt_ahead_of_local_snapshot" for w in ha_ahead["sync_warnings"]))
            self.assertEqual(ha_ahead["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertFalse(m_ahead["summary"]["all_hosts_match_stable"])
            (state_dir / "sync-probes" / "host-b.json").unlink()

            # 3) Corrupt watermark file MUST NOT silently reset; MUST degrade all hosts!
            wm.write_text("{corrupt-json", encoding="utf-8")
            m_cwm = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm), self.releases_doc, now_utc=now)
            self.assertTrue(any(w["code"] == "corrupt_watermark_file" for w in m_cwm["global_warnings"]))
            ha_cwm = next(h for h in m_cwm["hosts"] if h["host_id"] == "host-a")
            self.assertTrue(ha_cwm["sync_degraded"])
            self.assertEqual(ha_cwm["matrix"]["proj-a"]["codex"]["status"], "stale")
            wm.unlink()

            # 4) Recent failed local inspect (runtime polluted with .DS_Store) MUST refuse publish AND mark local status failed -> stale!
            (rt_a / ".DS_Store").write_bytes(b"junk")
            with self.assertRaises(RuntimeError):
                inspect_host(prof_a, direct_argv=argv_a, skip_live_service_checks=True, write_snapshot=True)
            m_fail_local = compute_dashboard_model(
                load_state_bundle(state_dir, materialize_icloud=False, local_status_path=out_dir / ".local-inspect-status.json"),
                self.releases_doc,
                now_utc=now + timedelta(seconds=10),
            )
            ha_fl = next(h for h in m_fail_local["hosts"] if h["host_id"] == "host-a")
            self.assertTrue(any(w["code"] == "recent_local_inspect_failed" for w in ha_fl["sync_warnings"]))
            self.assertEqual(ha_fl["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertFalse(ha_fl["release_check"]["up_to_date"])
            self.assertEqual(ha_fl["release_check"]["action_required"], "investigate_recent_local_inspect_failure")

            # 5) Cached check_host_release on a 26h-old healthy snapshot MUST report expired & NOT up_to_date!
            rel_old = check_host_release(
                self.releases_doc,
                snap_a,
                now_utc=now + timedelta(hours=26),
                snapshot_stale_hours=24.0,
                is_live_check=False,
            )
            self.assertTrue(rel_old["snapshot_expired"])
            self.assertFalse(rel_old["up_to_date"])
            self.assertEqual(rel_old["action_required"], "refresh_stale_snapshot_or_run_live")
            self.assertGreaterEqual(rel_old["snapshot_age_hours"], 25.9)

    def test_18_r3_live_binding_drift_ps_unavailable_and_cli_write_destination_guards(self) -> None:
        """Closes R2 Blockers 5 & 6: live cwd/ps drift & ps-unavailable block scope_verified; actual CLI destinations guarded."""
        with tempfile.TemporaryDirectory(prefix="ops-r3-live-") as td:
            root = Path(td).resolve()
            base = root / "h1"
            rt, _, argv = self._build_v2_fixture(base)
            state_dir = root / "state"
            out_dir = root / "out"
            plist_path = root / "com.synthetic.origin.plist"
            plist_path.write_bytes(plistlib.dumps({
                "Label": "com.synthetic.origin",
                "ProgramArguments": argv,
                "WorkingDirectory": str(rt),
                "ProcessType": "Background",
            }))
            prof = {
                "host_id": "live-h", "display_name": "Live Binding Host",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "origin_plist": str(plist_path), "origin_label": "com.synthetic.origin",
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            expected_args_str = " ".join(argv).strip()
            valid_lstart = (datetime.now() + timedelta(seconds=5)).strftime("%a %b %d %H:%M:%S %Y")

            # A) Matched live binding -> scope_verified=True, health.ok=True, 2 projects
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(valid_lstart, expected_args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                s_ok = inspect_host(prof, write_snapshot=True)
            self.assertTrue(s_ok["runtime"]["runtime_binding_verified"])
            self.assertTrue(s_ok["boundary_check"]["scope_verified"])
            self.assertTrue(s_ok["health"]["ok"], s_ok["health"])
            self.assertEqual(len(s_ok["projects"]), 2)

            # B) CWD drift -> scope_verified MUST be False, projects MUST be empty!
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(valid_lstart, expected_args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=root), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                s_cwd = inspect_host(prof, write_snapshot=False)
            self.assertFalse(s_cwd["runtime"]["runtime_binding_verified"])
            self.assertFalse(s_cwd["boundary_check"]["scope_verified"])
            self.assertEqual(s_cwd["projects"], [])
            self.assertFalse(s_cwd["health"]["ok"])
            self.assertIn("live_cwd_runtime_mismatch", s_cwd["health"]["issues"])
            self.assertIn("runtime_probe_skipped_unverified", s_cwd["health"]["issues"])

            # C) PS args drift -> scope_verified MUST be False, projects MUST be empty!
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(valid_lstart, expected_args_str + " --extra")), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                s_ps = inspect_host(prof, write_snapshot=False)
            self.assertFalse(s_ps["runtime"]["runtime_binding_verified"])
            self.assertFalse(s_ps["boundary_check"]["scope_verified"])
            self.assertEqual(s_ps["projects"], [])
            self.assertIn("plist_live_args_drift", s_ps["health"]["issues"])
            self.assertIn("runtime_probe_skipped_unverified", s_ps["health"]["issues"])

            # D) PS unavailable -> health.ok MUST be False AND scope_verified MUST be False!
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(None, None)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                s_nops = inspect_host(prof, write_snapshot=False)
            self.assertFalse(s_nops["runtime"]["runtime_binding_verified"])
            self.assertFalse(s_nops["boundary_check"]["scope_verified"])
            self.assertFalse(s_nops["health"]["ok"])
            self.assertEqual(s_nops["projects"], [])
            self.assertIn("live_ps_args_unverified", s_nops["health"]["issues"])

            # E) CLI --state-dir override pointing INSIDE authorized project MUST BE REFUSED even with a valid profile!
            prof_path = _write_json(root / "live-prof.json", prof)
            exposed_state = base / "workspaces" / "proj-b" / "evil-state"
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(valid_lstart, expected_args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                rc_evil_rec = ops_cli_main([
                    "record", "--profile", str(prof_path), "--state-dir", str(exposed_state),
                    "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                    "--verdict", "failed", "--evidence-tier", "native_audit",
                    "--verifier-role", "independent", "--verified-by", "codex",
                    "--runtime-fingerprint", s_ok["runtime"]["content_fingerprint"],
                    "--policy-digest", s_ok["policy"]["host_security_boundary_digest"],
                    "--scope-digest", s_ok["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                ])
                rc_evil_probe = ops_cli_main([
                    "probe-sync", "--profile", str(prof_path), "--state-dir", str(exposed_state), "--no-materialize",
                ])
            self.assertEqual(rc_evil_rec, 1)
            self.assertEqual(rc_evil_probe, 1)
            self.assertFalse(exposed_state.exists())

            # F) Profile-less render pointing --output-dir INSIDE authorized project (unexcluded) MUST BE REFUSED!
            exposed_out = base / "workspaces" / "proj-b" / "exposed-view"
            rc_prof_less = ops_cli_main([
                "render", "--state-dir", str(state_dir), "--output-dir", str(exposed_out), "--no-materialize",
            ])
            self.assertEqual(rc_prof_less, 1)
            self.assertFalse(exposed_out.exists())

            # G) Profile-based render MUST ALSO fail closed if live process CWD drifted from plist!
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(valid_lstart, expected_args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=root), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                rc_drift_render = ops_cli_main([
                    "render", "--profile", str(prof_path), "--output-dir", str(out_dir / "sub"), "--no-materialize",
                ])
            self.assertEqual(rc_drift_render, 1)

    def test_19_r4_mutable_canonical_paths_require_start_anchor_and_frozen_copies_work(self) -> None:
        """Closes R3 Finding 1: mutable acceptance-targets.json and snapshot.json require start-of-run pin."""
        with tempfile.TemporaryDirectory(prefix="ops-r4-mut-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            base = root / "h1"
            rt, desc_path, argv = self._build_v2_fixture(base)
            prof = {
                "host_id": "fixture", "display_name": "Fixture",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            snap_a = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            frozen_snap_a = root / "frozen-A-snapshot.json"
            shutil.copy2(state_dir / "hosts" / "fixture" / "snapshot.json", frozen_snap_a)
            m_a = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            write_dashboard_outputs(m_a, out_dir)
            frozen_targets_a = root / "frozen-A-targets.json"
            shutil.copy2(out_dir / "acceptance-targets.json", frozen_targets_a)

            # Mutate to state B and overwrite canonical out/acceptance-targets.json & state/hosts/fixture/snapshot.json
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(rt)}
            doc2 = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
                cwd=str(rt), env=env, text=True,
            ))["document"]
            for p in doc2["projects"]:
                if p["id"] == "proj-a":
                    p["exclude"] = ["private", "!private/repo", "mutated"]
            cand2 = _write_json(base / "c2.json", doc2)
            prev2 = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview",
                 "--descriptor", str(desc_path), "--document", str(cand2)],
                cwd=str(rt), env=env, text=True,
            ))
            pp2 = _write_json(base / "p2.json", prev2)
            subprocess.run(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate",
                 "--descriptor", str(desc_path), "--preview", str(pp2), "--preview-sha256", prev2["sha256"]],
                cwd=str(rt), env=env, check=True, capture_output=True, text=True,
            )
            snap_b = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            m_b = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            write_dashboard_outputs(m_b, out_dir)
            prof_path = _write_json(root / "fixture-prof.json", prof)
            t_end = (datetime.now(timezone.utc) + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

            # 1) Unpinned mutable out/acceptance-targets.json with completion time MUST BE REFUSED!
            rc1 = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--target-file", str(out_dir / "acceptance-targets.json"),
                "--verified-at", t_end,
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "A evidence", "--report-path", "private/a.md",
            ])
            self.assertEqual(rc1, 1)

            # 2) Unpinned mutable state/hosts/fixture/snapshot.json with completion time MUST BE REFUSED!
            rc2 = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--snapshot-file", str(state_dir / "hosts" / "fixture" / "snapshot.json"),
                "--verified-at", t_end,
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "A evidence", "--report-path", "private/a.md",
            ])
            self.assertEqual(rc2, 1)
            self.assertFalse((state_dir / "acceptance" / "fixture").exists())

            # 3) Frozen distinct copies with completion time SUCCEED and bind A -> evaluate stale under B!
            rc3 = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--target-file", str(frozen_targets_a),
                "--verified-at", t_end,
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "A evidence", "--report-path", "private/a.md",
            ])
            self.assertEqual(rc3, 0)
            m_chk = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            self.assertEqual(m_chk["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "stale")

            # 4) Mutable canonical target WITH matching --expect-snapshot-sha256 B succeeds cleanly!
            rc4 = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "fixture", "--state-dir", str(state_dir),
                "--target-type", "repo_agent", "--project-id", "proj-a", "--source-id", "codex",
                "--target-file", str(out_dir / "acceptance-targets.json"),
                "--expect-snapshot-sha256", snap_b["self_sha256"],
                "--verified-at", t_end,
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "B evidence", "--report-path", "private/b.md",
            ])
            self.assertEqual(rc4, 0)
            m_chk2 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            self.assertEqual(m_chk2["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "passed_real")

    def test_20_r4_current_scope_failure_never_masked_by_later_finishing_old_scope_test(self) -> None:
        """Closes R3 Finding 2: older-scope A record finishing later MUST NOT mask current-scope B failure."""
        with tempfile.TemporaryDirectory(prefix="ops-r4-mask-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            base = root / "h1"
            rt, desc_path, argv = self._build_v2_fixture(base)
            prof = {
                "host_id": "h-mask", "display_name": "Mask Test",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(root / "out"),
            }
            snap_a = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            scope_a = snap_a["project_sources"]["proj-a"]["codex"]["item_scope_digest"]
            rt_fp = snap_a["runtime"]["content_fingerprint"]
            sec_a = snap_a["policy"]["host_security_boundary_digest"]

            # Mutate proj-a -> state B
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(rt)}
            doc2 = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
                cwd=str(rt), env=env, text=True,
            ))["document"]
            for p in doc2["projects"]:
                if p["id"] == "proj-a":
                    p["exclude"] = ["private", "!private/repo", "delta"]
            cand2 = _write_json(base / "c2.json", doc2)
            prev2 = json.loads(subprocess.check_output(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview",
                 "--descriptor", str(desc_path), "--document", str(cand2)],
                cwd=str(rt), env=env, text=True,
            ))
            pp2 = _write_json(base / "p2.json", prev2)
            subprocess.run(
                [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate",
                 "--descriptor", str(desc_path), "--preview", str(pp2), "--preview-sha256", prev2["sha256"]],
                cwd=str(rt), env=env, check=True, capture_output=True, text=True,
            )
            snap_b = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            scope_b = snap_b["project_sources"]["proj-a"]["codex"]["item_scope_digest"]
            sec_b = snap_b["policy"]["host_security_boundary_digest"]
            now = datetime.now(timezone.utc)

            # 1) Current scope B FAILS at t+1s
            write_acceptance_record(state_dir, {
                "host_id": "h-mask", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "failed", "failure_reason": "mcp_missing_native_session",
                "evidence_tier": "real_chatgpt_business", "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": (now + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_b,
                "verified_item_scope_digest": scope_b,
                "sample_summary": "B failed", "report_path": "private/b-fail.md",
            })
            # 2) Older-scope A test finishes LATER at t+5s and records cleanly against A!
            write_acceptance_record(state_dir, {
                "host_id": "h-mask", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real",
                "evidence_tier": "real_chatgpt_business", "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": (now + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": rt_fp, "verified_policy_digest": sec_a,
                "verified_item_scope_digest": scope_a,
                "sample_summary": "A finished late", "report_path": "private/a-pass.md",
            })
            m = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now + timedelta(seconds=6))
            cell = m["hosts"][0]["matrix"]["proj-a"]["codex"]
            self.assertEqual(cell["status"], "failed")
            self.assertEqual(cell["failure_reason"], "mcp_missing_native_session")
            self.assertEqual(cell["latest_evidence"]["verified_item_scope_digest"], scope_b)
            self.assertEqual(len(cell["historical_evidence"]), 1)
            self.assertEqual(cell["historical_evidence"][0]["verified_item_scope_digest"], scope_a)

    def test_21_r4_exact_exclude_allowlist_and_startup_frozen_config_drift(self) -> None:
        """Closes R3 Finding 3: !allowlist candidate file, [a-z0-9]* exclude, and startup-frozen config drift."""
        with tempfile.TemporaryDirectory(prefix="ops-r4-perm-") as td:
            root = Path(td).resolve()
            base = root / "v1"
            rt = self._copy_runtime(base / "runtime")
            p_allow = base / "ws" / "md-allow"
            p_alpha = base / "ws" / "alpha-excl"
            p_star_re = base / "ws" / "star-reexcl"
            for d in (p_allow, p_alpha, p_star_re):
                _init_git_repo(d)
                (d / "docs" / "candidates" / "chatgpt").mkdir(parents=True, exist_ok=True)
            proj_cfg = _write_json(base / "projects.json", {
                "projects": [
                    {
                        "id": "md-allow", "name": "MD Approved Only", "root": str(p_allow.resolve()),
                        "exclude": ["*.md", "!docs/candidates/chatgpt/approved.md"],
                        "candidate_directory": "docs/candidates/chatgpt",
                    },
                    {
                        "id": "alpha-excl", "name": "Alnum Excluded", "root": str(p_alpha.resolve()),
                        "exclude": ["[a-z0-9]*"],
                    },
                    {
                        "id": "star-reexcl", "name": "Star Re-excluded", "root": str(p_star_re.resolve()),
                        "exclude": ["*", "!docs", "*"],
                    },
                ]
            })
            acc_cfg = self._make_access_config(base)
            file_cfg, exp_cfg, chunk_cfg = self._make_file_configs(base, save_enabled=False, export_enabled=False, chunked_enabled=False)
            argv = [
                sys.executable, "-B", str(rt / "run_release.py"),
                "--access-config", str(acc_cfg),
                "--config", str(proj_cfg),
                "--history-policy-mode", "v1",
                "--file-config", str(file_cfg),
                "--file-export-config", str(exp_cfg),
                "--chunked-export-config", str(chunk_cfg),
            ]
            plist_path = root / "v1.plist"
            plist_path.write_bytes(plistlib.dumps({
                "Label": "com.syn.v1", "ProgramArguments": argv, "WorkingDirectory": str(rt),
            }))
            prof = {
                "host_id": "v1-r4", "display_name": "V1 R4",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "origin_plist": str(plist_path), "origin_label": "com.syn.v1",
                "state_dir": str(root / "state"), "output_dir": str(root / "out"),
            }
            args_str = " ".join(argv).strip()
            # 1) Process started AFTER initial config write (all 3 disabled)
            start_utc = (datetime.now(timezone.utc) + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=777), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(start_utc, args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                s1 = inspect_host(prof, write_snapshot=False)
            self.assertTrue(s1["health"]["ok"], s1["health"])
            # md-allow MUST be in candidate_markdown (approved.md is carved out!)
            self.assertEqual(s1["capabilities"]["candidate_markdown"]["authorized_project_ids"], ["md-allow"])
            p_md = next(p for p in s1["projects"] if p["id"] == "md-allow")
            self.assertEqual(p_md["candidate_scope_mode"], "restricted_allowlist")
            # alpha-excl ([a-z0-9]*) MUST stay file-accessible (e.g. _shared.md readable!) while star-reexcl is all_excluded!
            self.assertEqual(s1["capabilities"]["project_files_read"]["authorized_project_ids"], ["alpha-excl", "md-allow"])
            self.assertEqual(s1["capabilities"]["project_files_read"]["excluded_all_files_project_ids"], ["star-reexcl"])

            # 2) Edit startup-frozen file configs to enabled=True AFTER process start time (without restart!)
            earlier_start = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            for p in (file_cfg, exp_cfg, chunk_cfg):
                doc = json.loads(p.read_text(encoding="utf-8"))
                doc["enabled"] = True
                if p == file_cfg:
                    doc["spool_roots"] = [str(base / "priv-infra" / "spool")]
                    doc["sources"] = {"files.example.com": None}
                _write_json(p, doc)
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=777), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(earlier_start, args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                s2 = inspect_host(prof, write_snapshot=False)
            self.assertFalse(s2["health"]["ok"])
            self.assertIn("startup_config_modified_after_process_start:file_config", s2["health"]["issues"])
            for cid in ("native_file_save", "original_file_export", "chunked_file_export"):
                self.assertEqual(s2["capabilities"][cid]["mode"], "disk_enabled_pending_restart")
                self.assertEqual(s2["capabilities"][cid]["live_activation_status"], "pending_restart_config_modified_after_start")
                self.assertFalse(s2["capabilities"][cid]["live_tool_registration_verified"])

            # 3) Unparseable process start time ("synthetic") MUST NOT claim startup-frozen capabilities as live "enabled"!
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=777), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=("synthetic", args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                s3 = inspect_host(prof, write_snapshot=False)
            for cid in ("native_file_save", "original_file_export", "chunked_file_export"):
                self.assertEqual(s3["capabilities"][cid]["mode"], "disk_configured_unverified")
                self.assertEqual(s3["capabilities"][cid]["live_activation_status"], "disk_configured_unverified_startup_time")

    def test_22_r4_remembered_peer_watermark_survives_delayed_or_reverted_peer_probe(self) -> None:
        """Closes R3 Finding 4: viewer remembers newer peer receipt even if probe vanishes or reverts."""
        with tempfile.TemporaryDirectory(prefix="ops-r4-peerwm-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            wm = root / "out" / ".observed-watermarks.json"
            rt_a, _, argv_a = self._build_v2_fixture(root / "ha")
            rt_b, _, argv_b = self._build_v2_fixture(root / "hb")
            prof_a = {
                "host_id": "demo-a", "display_name": "Demo A",
                "runtime_dir": str(rt_a), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(root / "out"),
            }
            prof_b = {
                "host_id": "demo-b", "display_name": "Demo B",
                "runtime_dir": str(rt_b), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(root / "out-b"),
            }
            snap_a1 = inspect_host(prof_a, direct_argv=argv_a, skip_live_service_checks=True)
            inspect_host(prof_b, direct_argv=argv_b, skip_live_service_checks=True)
            now = datetime.now(timezone.utc) + timedelta(seconds=1)
            write_acceptance_record(state_dir, {
                "host_id": "demo-a", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": snap_a1["runtime"]["content_fingerprint"],
                "verified_policy_digest": snap_a1["policy"]["host_security_boundary_digest"],
                "verified_item_scope_digest": snap_a1["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                "sample_summary": "a1 ok", "report_path": "private/a1.md",
            })

            # Build newer demo-a #2 (revoking proj-a codex) NOT YET delivered locally
            snap_a2 = json.loads(json.dumps(snap_a1))
            snap_a2["snapshot_seq"] = 2
            snap_a2["captured_at_utc"] = (now + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            snap_a2["project_sources"]["proj-a"]["codex"]["authorized"] = False
            snap_a2["project_sources"]["proj-a"]["codex"]["item_scope_digest"] = "e" * 64
            snap_a2 = with_self_sha256(snap_a2)

            probe_b_path = state_dir / "sync-probes" / "demo-b.json"
            def _write_probe(target_snap):
                _write_json(probe_b_path, with_self_sha256({
                    "schema_version": 1, "host_id": "demo-b",
                    "written_at_utc": (now + timedelta(seconds=3)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "observed_peer_snapshots": {
                        "demo-a": {
                            "snapshot_seq": target_snap["snapshot_seq"],
                            "captured_at_utc": target_snap["captured_at_utc"],
                            "self_sha256": target_snap["self_sha256"],
                        }
                    },
                }))

            # 1) Baseline: peer cites #1 -> green
            _write_probe(snap_a1)
            m1 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm), self.releases_doc, now_utc=now + timedelta(seconds=4))
            self.assertEqual(next(h for h in m1["hosts"] if h["host_id"] == "demo-a")["matrix"]["proj-a"]["codex"]["status"], "passed_real")
            self.assertTrue(m1["summary"]["all_hosts_match_stable"])

            # 2) Peer cites #2 -> stale AND remembered max_seq becomes 2!
            _write_probe(snap_a2)
            m2 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm), self.releases_doc, now_utc=now + timedelta(seconds=4))
            self.assertEqual(next(h for h in m2["hosts"] if h["host_id"] == "demo-a")["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertFalse(m2["summary"]["all_hosts_match_stable"])
            self.assertEqual(json.loads(wm.read_text(encoding="utf-8"))["hosts"]["demo-a"]["max_seq"], 2)

            # 3) Peer probe temporarily vanishes -> MUST STAY STALE (never flips back green!)
            probe_b_path.unlink()
            m3 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm), self.releases_doc, now_utc=now + timedelta(seconds=4))
            ha3 = next(h for h in m3["hosts"] if h["host_id"] == "demo-a")
            self.assertEqual(ha3["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertFalse(m3["summary"]["all_hosts_match_stable"])
            self.assertTrue(any(w["code"] == "remembered_peer_receipt_ahead_of_local_snapshot" for w in ha3["sync_warnings"]))

            # 4) Peer probe reverts to older #1 -> MUST STILL STAY STALE!
            _write_probe(snap_a1)
            m4 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm), self.releases_doc, now_utc=now + timedelta(seconds=4))
            self.assertEqual(next(h for h in m4["hosts"] if h["host_id"] == "demo-a")["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertFalse(m4["summary"]["all_hosts_match_stable"])

            # 5) Real demo-a #2 arrives -> resolves cleanly with 0 warnings!
            _write_json(state_dir / "hosts" / "demo-a" / "snapshot.json", snap_a2)
            _write_probe(snap_a2)
            m5 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm), self.releases_doc, now_utc=now + timedelta(seconds=4))
            ha5 = next(h for h in m5["hosts"] if h["host_id"] == "demo-a")
            self.assertEqual(ha5["sync_warnings"], [])
            self.assertEqual(ha5["matrix"]["proj-a"]["codex"]["status"], "not_authorized")
            self.assertTrue(m5["summary"]["all_hosts_match_stable"])

    def test_23_r4_failed_refresh_redraws_verified_dashboard_and_corrupt_local_marker_check_release(self) -> None:
        """Closes R3 Finding 5: failed refresh updates verified HTML/targets to stale; corrupt local marker fails check-release."""
        with tempfile.TemporaryDirectory(prefix="ops-r4-refresh-") as td:
            root = Path(td).resolve()
            base = root / "h1"
            rt, argv = self._build_v1_fixture(base)
            state_dir = root / "state"
            out_dir = root / "private-view"
            plist_path = root / "syn.plist"
            plist_path.write_bytes(plistlib.dumps({
                "Label": "com.syn.fix", "ProgramArguments": argv, "WorkingDirectory": str(rt), "ProcessType": "Background",
            }))
            prof_path = _write_json(root / "prof.json", {
                "host_id": "fixture", "display_name": "Fixture",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "origin_plist": str(plist_path), "origin_label": "com.syn.fix",
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            })
            args_str = " ".join(argv).strip()
            valid_lstart = (datetime.now() + timedelta(seconds=5)).strftime("%a %b %d %H:%M:%S %Y")

            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(valid_lstart, args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                self.assertEqual(ops_cli_main(["refresh", "--profile", str(prof_path), "--no-materialize"]), 0)
                snap = json.loads((state_dir / "hosts" / "fixture" / "snapshot.json").read_text(encoding="utf-8"))
                write_acceptance_record(state_dir, {
                    "host_id": "fixture", "target_type": "capability", "capability_id": "project_files_read",
                    "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "verified_runtime_fingerprint": snap["runtime"]["content_fingerprint"],
                    "verified_policy_digest": snap["policy"]["host_security_boundary_digest"],
                    "verified_item_scope_digest": snap["capabilities"]["project_files_read"]["capability_scope_digest"],
                    "tested_projects": ["proj-b"], "sample_summary": "ok", "report_path": "private/cap.md",
                })
                self.assertEqual(ops_cli_main(["render", "--profile", str(prof_path), "--no-materialize"]), 0)
                before_targets = json.loads((out_dir / "acceptance-targets.json").read_text(encoding="utf-8"))
                self.assertTrue(before_targets["summary"]["all_hosts_match_stable"])
                self.assertFalse(any(t.get("capability_id") == "project_files_read" for t in before_targets["acceptance_targets"]))

                # Pollute runtime -> failed refresh exits 1, does NOT overwrite shared snapshot, AND redraws verified local view to stale!
                (rt / ".DS_Store").write_bytes(b"junk")
                rc_fail = ops_cli_main(["refresh", "--profile", str(prof_path), "--no-materialize"])
                self.assertEqual(rc_fail, 1)
                after_targets = json.loads((out_dir / "acceptance-targets.json").read_text(encoding="utf-8"))
                self.assertFalse(after_targets["summary"]["all_hosts_match_stable"])
                self.assertTrue(any(t.get("capability_id") == "project_files_read" for t in after_targets["acceptance_targets"]))
                self.assertFalse(after_targets["hosts"][0]["local_inspect_status"]["last_attempt_ok"])

                # Unverified new output dir on failed refresh MUST NOT create any files!
                brand_new_out = root / "unverified-out"
                rc_fail2 = ops_cli_main(["refresh", "--profile", str(prof_path), "--output-dir", str(brand_new_out), "--no-materialize"])
                self.assertEqual(rc_fail2, 1)
                self.assertFalse(brand_new_out.exists())

            # Tamper .local-inspect-status.json (valid JSON, wrong self_sha256!) -> cached check-release MUST fail closed!
            st_path = out_dir / ".local-inspect-status.json"
            damaged = json.loads(st_path.read_text(encoding="utf-8"))
            damaged["last_error_codes"] = ["tampered"]
            st_path.write_text(json.dumps(damaged), encoding="utf-8")
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_chk = ops_cli_main(["check-release", "--profile", str(prof_path)])
            self.assertEqual(rc_chk, 0)
            chk_doc = json.loads(buf.getvalue())
            self.assertFalse(chk_doc["up_to_date"])
            self.assertTrue(chk_doc["recent_local_inspect_failed"])
            self.assertEqual(chk_doc["action_required"], "investigate_recent_local_inspect_failure")
            self.assertIn("corrupt_local_inspect_status", chk_doc["recent_local_inspect_error_codes"])

    def test_24_r4_offline_write_boundaries_fail_closed_per_host_excludes_and_v057_compat(self) -> None:
        """Closes R3 Finding 6 & v0.5.7 rollback probe compatibility."""
        with tempfile.TemporaryDirectory(prefix="ops-r4-off-") as td:
            root = Path(td).resolve()
            # 1) Empty state_dir without --allow-unverified-offline-bootstrap MUST fail closed on offline render/probe!
            empty_state = root / "empty-state"
            empty_state.mkdir()
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(empty_state), "--output-dir", str(root / "out1"), "--no-materialize"]),
                1,
            )
            self.assertFalse((root / "out1").exists())
            self.assertEqual(
                ops_cli_main(["probe-sync", "--state-dir", str(empty_state), "--host-id", "off-h", "--no-materialize"]),
                1,
            )
            self.assertFalse((empty_state / "sync-probes").exists())

            # 2) Per-host project_id isolation: host-x has proj "shared" with exclude=["private"],
            #    host-y has proj "shared" at a DIFFERENT root with exclude=[].
            #    Writing inside host-y's root/private MUST BE REFUSED (host-x exclude MUST NOT leak to host-y)!
            st_multi = root / "multi-state"
            root_x = root / "ws-x" / "shared"
            root_y = root / "ws-y" / "shared"
            root_x.mkdir(parents=True)
            root_y.mkdir(parents=True)
            for hid, proot, excl in (("host-x", root_x, ["private"]), ("host-y", root_y, [])):
                snap = with_self_sha256({
                    "schema_version": 1, "acceptance_contract_version": "v1", "snapshot_seq": 1,
                    "captured_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "host_id": hid, "display_name": hid,
                    "runtime": {"runtime_binding_verified": True, "verified_clean": True, "content_fingerprint": self.candidate_fp, "bundle_mode": "candidate"},
                    "policy": {"mode": "v1", "full_policy_digest": "a" * 64, "host_security_boundary_digest": "a" * 64},
                    "boundary_check": {"scope_verified": True, "state_dir_outside_all_worktrees": True, "output_dir_protected_from_mcp": True},
                    "projects": [{"id": "shared", "name": "Shared", "root": str(proot), "exclude": excl}],
                    "sources": {}, "project_sources": {}, "capabilities": {}, "health": {"ok": True, "issues": []},
                })
                _write_json(st_multi / "hosts" / hid / "snapshot.json", snap)
            # host-y's private/ is NOT excluded -> render into root_y/private/view MUST BE REFUSED!
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(st_multi), "--host-id", "host-x", "--output-dir", str(root_y / "private" / "view"), "--no-materialize"]),
                1,
            )
            self.assertFalse((root_y / "private" / "view").exists())
            # host-x's private/ IS excluded -> render into root_x/private/view with --host-id host-x IS ALLOWED!
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(st_multi), "--host-id", "host-x", "--output-dir", str(root_x / "private" / "view"), "--no-materialize"]),
                0,
            )

            # 3) Corrupt snapshot in state_dir MUST cause offline write boundary check to fail closed!
            (st_multi / "hosts" / "host-y" / "snapshot.json").write_text("{broken", encoding="utf-8")
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(st_multi), "--host-id", "host-x", "--output-dir", str(root / "safe-out"), "--no-materialize"]),
                1,
            )

            # 4) Official rollback package v0.5.7 compatibility check (built from frozen versions/0.5.7)
            src057 = REPO_ROOT / "versions" / "0.5.7"
            spec057 = json.loads((src057 / "BUILD_SPEC.json").read_text(encoding="utf-8"))
            out057 = root / "built-057"
            cmd = [
                sys.executable, "-B", str(src057 / "tools" / "build_file_release.py"),
                "--source", str(src057), "--output", str(out057), "--snapshot-id", spec057["snapshot_id"],
            ]
            for item in spec057["include"]:
                cmd.extend(["--include", item])
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            rt057 = out057 / "candidate"
            p057 = root / "ws057" / "proj-a"
            _init_git_repo(p057)
            cfg057 = _write_json(root / "p057.json", {"projects": [{"id": "proj-a", "name": "P57", "root": str(p057), "exclude": ["private"]}]})
            acc057 = self._make_access_config(root / "acc057")
            argv057 = [
                sys.executable, "-B", str(rt057 / "run_release.py"),
                "--access-config", str(acc057), "--config", str(cfg057), "--history-policy-mode", "v1",
            ]
            snap57 = inspect_host({
                "host_id": "h-057", "display_name": "Host 0.5.7",
                "runtime_dir": str(rt057), "python_bin": sys.executable,
                "state_dir": str(root / "state057"), "output_dir": str(root / "out057"),
            }, direct_argv=argv057, skip_live_service_checks=True)
            self.assertTrue(snap57["health"]["ok"], snap57["health"])
            self.assertTrue(snap57["boundary_check"]["scope_verified"])
            self.assertEqual(len(snap57["projects"]), 1)
            rel57 = check_host_release(self.releases_doc, snap57, is_live_check=True)
            self.assertEqual(rel57["live_version"], "0.5.7")
            self.assertEqual(rel57["action_required"], "upgrade_to_current_stable")

    def test_25_r5_same_sequence_digest_conflict_persists_until_higher_seq(self) -> None:
        """Closes R4 Finding 1: same-seq digest conflict stays degraded when probe vanishes or reverts until seq advances."""
        with tempfile.TemporaryDirectory(prefix="ops-r5-conflict-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            wm = root / "out" / ".observed-watermarks.json"
            rt_a, _, argv_a = self._build_v2_fixture(root / "ha")
            rt_b, _, argv_b = self._build_v2_fixture(root / "hb")
            prof_a = {
                "host_id": "demo-a", "display_name": "Demo A",
                "runtime_dir": str(rt_a), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(root / "out"),
            }
            prof_b = {
                "host_id": "demo-b", "display_name": "Demo B",
                "runtime_dir": str(rt_b), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(root / "out-b"),
            }
            snap_a1 = inspect_host(prof_a, direct_argv=argv_a, skip_live_service_checks=True)
            inspect_host(prof_b, direct_argv=argv_b, skip_live_service_checks=True)
            now = datetime.now(timezone.utc) + timedelta(seconds=1)
            write_acceptance_record(state_dir, {
                "host_id": "demo-a", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": snap_a1["runtime"]["content_fingerprint"],
                "verified_policy_digest": snap_a1["policy"]["host_security_boundary_digest"],
                "verified_item_scope_digest": snap_a1["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                "sample_summary": "a1 ok", "report_path": "private/a1.md",
            })

            # Conflicting same-seq (#1) fork with revoked scope & different self_sha256
            fork_a1 = json.loads(json.dumps(snap_a1))
            fork_a1["captured_at_utc"] = (now + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            fork_a1["project_sources"]["proj-a"]["codex"]["authorized"] = False
            fork_a1["project_sources"]["proj-a"]["codex"]["item_scope_digest"] = "d" * 64
            fork_a1 = with_self_sha256(fork_a1)
            self.assertNotEqual(fork_a1["self_sha256"], snap_a1["self_sha256"])

            # Authoritative seq #2 that resolves the seq #1 conflict
            snap_a2 = json.loads(json.dumps(fork_a1))
            snap_a2["snapshot_seq"] = 2
            snap_a2["captured_at_utc"] = (now + timedelta(seconds=3)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            snap_a2 = with_self_sha256(snap_a2)

            probe_b = state_dir / "sync-probes" / "demo-b.json"
            def _write_probe(target):
                _write_json(probe_b, with_self_sha256({
                    "schema_version": 1, "host_id": "demo-b",
                    "written_at_utc": (now + timedelta(seconds=4)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "observed_peer_snapshots": {
                        "demo-a": {
                            "snapshot_seq": target["snapshot_seq"],
                            "captured_at_utc": target["captured_at_utc"],
                            "self_sha256": target["self_sha256"],
                        }
                    },
                }))

            def _eval():
                m = compute_dashboard_model(
                    load_state_bundle(state_dir, materialize_icloud=False, watermark_path=wm),
                    self.releases_doc,
                    now_utc=now + timedelta(seconds=5),
                )
                ha = next(h for h in m["hosts"] if h["host_id"] == "demo-a")
                return m, ha

            # 1) Original consistent #1/D1 -> passed_real
            _write_probe(snap_a1)
            m1, ha1 = _eval()
            self.assertEqual(ha1["matrix"]["proj-a"]["codex"]["status"], "passed_real")
            self.assertTrue(m1["summary"]["all_hosts_match_stable"])

            # 2) Same-seq conflicting #1/D2 -> stale & conflict persisted in watermark!
            _write_probe(fork_a1)
            m2, ha2 = _eval()
            self.assertEqual(ha2["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertFalse(m2["summary"]["all_hosts_match_stable"])
            codes2 = [w["code"] for w in ha2["sync_warnings"]]
            self.assertEqual(codes2.count("peer_receipt_digest_conflict"), 1)
            wm_doc = json.loads(wm.read_text(encoding="utf-8"))
            self.assertEqual(wm_doc["hosts"]["demo-a"]["unresolved_conflicts"]["1"], sorted([snap_a1["self_sha256"], fork_a1["self_sha256"]]))

            # 3) Peer probe temporarily vanishes -> MUST STAY STALE!
            probe_b.unlink()
            m3, ha3 = _eval()
            self.assertEqual(ha3["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertFalse(m3["summary"]["all_hosts_match_stable"])
            self.assertIn("remembered_same_seq_digest_conflict", [w["code"] for w in ha3["sync_warnings"]])

            # 4) Older consistent #1/D1 probe returns -> MUST STILL STAY STALE!
            _write_probe(snap_a1)
            m4, ha4 = _eval()
            self.assertEqual(ha4["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertFalse(m4["summary"]["all_hosts_match_stable"])
            self.assertIn("remembered_same_seq_digest_conflict", [w["code"] for w in ha4["sync_warnings"]])

            # 5) Authoritative seq #2 arrives -> resolves conflict cleanly!
            _write_json(state_dir / "hosts" / "demo-a" / "snapshot.json", snap_a2)
            _write_probe(snap_a2)
            m5, ha5 = _eval()
            self.assertEqual(ha5["matrix"]["proj-a"]["codex"]["status"], "not_authorized")
            self.assertEqual(ha5["sync_warnings"], [])
            self.assertTrue(m5["summary"]["all_hosts_match_stable"])
            wm_doc5 = json.loads(wm.read_text(encoding="utf-8"))
            self.assertEqual(wm_doc5["hosts"]["demo-a"]["max_seq"], 2)
            self.assertNotIn("unresolved_conflicts", wm_doc5["hosts"]["demo-a"])

    def test_26_r5_case_insensitive_candidate_allowlist_qstar_all_excluded_and_unverified_union(self) -> None:
        """Closes R4 Finding 2: case-insensitive !Approved.MD allowlist, ?* universal exclude, and unverified union globs."""
        with tempfile.TemporaryDirectory(prefix="ops-r5-excl-") as td:
            root = Path(td).resolve()
            base = root / "h1"
            rt = self._copy_runtime(base / "runtime")
            p_case = base / "ws" / "case-allow"
            p_qstar = base / "ws" / "qstar-all"
            p_qallow = base / "ws" / "qstar-allow"
            p_union = base / "ws" / "union-unv"
            for p in (p_case, p_qstar, p_qallow, p_union):
                _init_git_repo(p)
                (p / "docs" / "candidates" / "chatgpt").mkdir(parents=True, exist_ok=True)
            proj_cfg = _write_json(base / "projects.json", {
                "projects": [
                    {
                        "id": "case-allow", "name": "Case Allow", "root": str(p_case.resolve()),
                        "exclude": ["*.md", "!docs/candidates/chatgpt/Approved.MD"],
                        "candidate_directory": "docs/candidates/chatgpt",
                    },
                    {
                        "id": "qstar-all", "name": "QStar All Excluded", "root": str(p_qstar.resolve()),
                        "exclude": ["?*"],
                    },
                    {
                        "id": "qstar-allow", "name": "QStar With Carveout", "root": str(p_qallow.resolve()),
                        "exclude": ["?*", "!README.md"],
                    },
                    {
                        "id": "union-unv", "name": "Union Unverified", "root": str(p_union.resolve()),
                        "exclude": ["[a-z]*", "[!a-z]*"],
                    },
                ]
            })
            acc_cfg = self._make_access_config(base)
            file_cfg, exp_cfg, chunk_cfg = self._make_file_configs(base, save_enabled=True, export_enabled=True, chunked_enabled=True)
            argv = [
                sys.executable, "-B", str(rt / "run_release.py"),
                "--access-config", str(acc_cfg),
                "--config", str(proj_cfg),
                "--history-policy-mode", "v1",
                "--file-config", str(file_cfg),
                "--file-export-config", str(exp_cfg),
                "--chunked-export-config", str(chunk_cfg),
            ]
            snap = inspect_host({
                "host_id": "v1-r5-excl", "display_name": "V1 R5 Excl",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(root / "state"), "output_dir": str(root / "out"),
            }, direct_argv=argv, skip_live_service_checks=True)
            by_id = {p["id"]: p for p in snap["projects"]}
            # 1) Case-insensitive !.../Approved.MD enables candidate_markdown (lowercase approved.md works natively!)
            self.assertTrue(by_id["case-allow"]["candidate_enabled"])
            self.assertEqual(by_id["case-allow"]["candidate_scope_mode"], "restricted_allowlist")
            self.assertIn("case-allow", snap["capabilities"]["candidate_markdown"]["authorized_project_ids"])
            # 2) ?* excludes ALL nonempty filenames across read/save/export/chunked!
            self.assertTrue(by_id["qstar-all"]["files_all_excluded"])
            self.assertEqual(by_id["qstar-all"]["files_scope_mode"], "all_excluded")
            for cid in ("project_files_read", "native_file_save", "original_file_export", "chunked_file_export"):
                self.assertNotIn("qstar-all", snap["capabilities"][cid]["authorized_project_ids"])
                self.assertIn("qstar-all", snap["capabilities"][cid]["excluded_all_files_project_ids"])
            # 3) ?* + !README.md remains file-accessible as restricted_allowlist
            self.assertFalse(by_id["qstar-allow"]["files_all_excluded"])
            self.assertEqual(by_id["qstar-allow"]["files_scope_mode"], "restricted_allowlist")
            self.assertIn("qstar-allow", snap["capabilities"]["project_files_read"]["authorized_project_ids"])
            # 4) Complex union ["[a-z]*", "[!a-z]*"] marks exclude_rules_unverified instead of claiming verified full scope!
            self.assertEqual(by_id["union-unv"]["files_scope_mode"], "exclude_rules_unverified")
            self.assertIn("union-unv", snap["capabilities"]["project_files_read"]["unverified_exclude_project_ids"])

    def test_27_r5_startup_frozen_same_second_ambiguous_both_directions_and_unverified_queue(self) -> None:
        """Closes R4 Finding 3: same-second ambiguity & both pending directions block fake greens & open-target listing."""
        with tempfile.TemporaryDirectory(prefix="ops-r5-startup-") as td:
            root = Path(td).resolve()
            base = root / "h1"
            rt, argv = self._build_v1_fixture(base)
            plist_path = root / "unit.plist"
            plist_path.write_bytes(plistlib.dumps({
                "Label": "com.syn.r5", "ProgramArguments": argv, "WorkingDirectory": str(rt),
            }))
            prof = {
                "host_id": "unit", "display_name": "Unit",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "origin_plist": str(plist_path), "origin_label": "com.syn.r5",
                "state_dir": str(root / "state"), "output_dir": str(root / "out"),
            }
            args_str = " ".join(argv).strip()
            flags = ("--file-config", "--file-export-config", "--chunked-export-config")
            cfg_paths = [Path(argv[argv.index(f) + 1]) for f in flags]
            acc_path = Path(argv[argv.index("--access-config") + 1])
            caps = ("native_file_save", "original_file_export", "chunked_file_export")

            epoch = int(datetime.now(timezone.utc).timestamp()) - 120
            lstart = datetime.fromtimestamp(epoch).strftime("%a %b %d %H:%M:%S %Y")
            os.utime(acc_path, (epoch - 5, epoch - 5))

            def _set_enabled(val: bool, mtime: float) -> None:
                for p in cfg_paths:
                    doc = json.loads(p.read_text(encoding="utf-8"))
                    doc["enabled"] = val
                    p.write_text(json.dumps(doc), encoding="utf-8")
                    os.utime(p, (mtime, mtime))

            def _inspect_and_model(prior_records: list[dict[str, Any]]):
                with mock.patch("ops.inspect_host._launchctl_pid", return_value=888), \
                     mock.patch("ops.inspect_host._ps_process_info", return_value=(lstart, args_str)), \
                     mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                     mock.patch("ops.inspect_host._http_probe", return_value=401):
                    snap = inspect_host(prof, write_snapshot=False)
                bundle = {"snapshots": {"unit": snap}, "records_by_host": {"unit": prior_records}, "host_warnings": {}, "sync_probes": {}, "global_warnings": []}
                model = compute_dashboard_model(bundle, self.releases_doc)
                return snap, model

            # 1) Baseline enabled BEFORE startup (-2s) -> clean & passed_controlled works
            _set_enabled(True, epoch - 2)
            snap_open, _ = _inspect_and_model([])
            self.assertTrue(snap_open["health"]["ok"])
            prior_recs = [
                validate_acceptance_record({
                    "record_id": f"prior-{cid}", "host_id": "unit", "target_type": "capability", "capability_id": cid,
                    "verdict": "passed_controlled", "evidence_tier": "real_chatgpt_controlled",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "acceptance_contract_version": snap_open["acceptance_contract_version"],
                    "verified_runtime_fingerprint": snap_open["runtime"]["content_fingerprint"],
                    "verified_policy_digest": snap_open["policy"]["host_security_boundary_digest"],
                    "verified_item_scope_digest": snap_open["capabilities"][cid]["capability_scope_digest"],
                    "tested_projects": ["proj-a"], "report_path": "fixture", "sample_summary": "prior controlled",
                })
                for cid in caps
            ]
            _, model_open = _inspect_and_model(prior_recs)
            for cid in caps:
                self.assertEqual(model_open["hosts"][0]["capabilities"][cid]["acceptance_status"], "passed_controlled")

            # 2) Same-second edit (epoch + 0.7) with enabled=True (models False->True same-second!)
            #    MUST NOT be healthy, MUST NOT revive passed_controlled, MUST NOT be in acceptance_targets!
            _set_enabled(True, epoch + 0.7)
            snap_ss_on, model_ss_on_empty = _inspect_and_model([])
            _, model_ss_on_hist = _inspect_and_model(prior_recs)
            self.assertFalse(snap_ss_on["health"]["ok"])
            self.assertIn("startup_config_same_second_ambiguous:file_config", snap_ss_on["health"]["issues"])
            queued_ss_on = {t["capability_id"] for t in model_ss_on_empty["acceptance_targets"] if t["target_type"] == "capability"}
            unv_ss_on = {u["capability_id"] for u in model_ss_on_empty["unverified_capabilities"]}
            for cid in caps:
                self.assertNotIn(cid, queued_ss_on)
                self.assertIn(cid, unv_ss_on)
                self.assertFalse(model_ss_on_empty["hosts"][0]["capabilities"][cid]["enabled"])
                self.assertEqual(model_ss_on_empty["hosts"][0]["capabilities"][cid]["acceptance_status"], "coverage_unconfirmed")
                self.assertEqual(model_ss_on_hist["hosts"][0]["capabilities"][cid]["acceptance_status"], "stale")

            # 3) Unambiguous +5s edit with enabled=True (False->True pending restart) -> NOT in acceptance_targets, IS in unverified_capabilities
            _set_enabled(True, epoch + 5)
            snap_lat_on, model_lat_on_empty = _inspect_and_model([])
            _, model_lat_on_hist = _inspect_and_model(prior_recs)
            self.assertFalse(snap_lat_on["health"]["ok"])
            queued_lat_on = {t["capability_id"] for t in model_lat_on_empty["acceptance_targets"] if t["target_type"] == "capability"}
            for cid in caps:
                self.assertNotIn(cid, queued_lat_on)
                self.assertEqual(model_lat_on_empty["hosts"][0]["capabilities"][cid]["mode"], "disk_enabled_pending_restart")
                self.assertEqual(model_lat_on_empty["hosts"][0]["capabilities"][cid]["acceptance_status"], "coverage_unconfirmed")
                self.assertEqual(model_lat_on_hist["hosts"][0]["capabilities"][cid]["acceptance_status"], "stale")

            # 4) Reverse direction True->False (both same-second +0.7s and +5s):
            #    MUST NOT silently become not_authorized; MUST surface in unverified_capabilities with distinct runtime policies!
            for rel_sec, exp_mode in ((0.7, "disk_disabled_startup_order_ambiguous"), (5.0, "disk_disabled_pending_restart")):
                _set_enabled(False, epoch + rel_sec)
                snap_off, model_off_empty = _inspect_and_model([])
                _, model_off_hist = _inspect_and_model(prior_recs)
                self.assertFalse(snap_off["health"]["ok"])
                unv_off = {u["capability_id"]: u for u in model_off_empty["unverified_capabilities"]}
                for cid in caps:
                    self.assertIn(cid, unv_off)
                    self.assertEqual(model_off_empty["hosts"][0]["capabilities"][cid]["mode"], exp_mode)
                    self.assertEqual(model_off_empty["hosts"][0]["capabilities"][cid]["acceptance_status"], "coverage_unconfirmed")
                    self.assertEqual(model_off_hist["hosts"][0]["capabilities"][cid]["acceptance_status"], "stale")
                self.assertEqual(unv_off["native_file_save"]["runtime_request_policy"], "runtime_rereads_disk_policy_write_not_enabled")
                self.assertEqual(unv_off["original_file_export"]["runtime_request_policy"], "runtime_rereads_disk_policy_export_disabled")
                self.assertEqual(unv_off["chunked_file_export"]["runtime_request_policy"], "runtime_rereads_disk_policy_export_disabled")

            # 5) Clean disabled BEFORE startup (-2s) -> not_authorized & healthy
            _set_enabled(False, epoch - 2)
            snap_dis, model_dis = _inspect_and_model(prior_recs)
            self.assertTrue(snap_dis["health"]["ok"])
            self.assertEqual(model_dis["unverified_capabilities"], [])
            for cid in caps:
                self.assertEqual(model_dis["hosts"][0]["capabilities"][cid]["acceptance_status"], "not_authorized")

    def test_28_r5_offline_write_local_host_attribution_and_missing_snapshot_fail_closed(self) -> None:
        """Closes R4 Finding 4: peer-only snapshots cannot authorize local offline writes; missing snapshots fail closed."""
        with tempfile.TemporaryDirectory(prefix="ops-r5-attr-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            peer_repo = root / "peer-ws" / "repo"
            local_repo = root / "local-ws" / "repo"
            peer_repo.mkdir(parents=True)
            local_repo.mkdir(parents=True)
            now_s = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

            def _mk_snap(hid: str, proot: Path) -> dict[str, Any]:
                return with_self_sha256({
                    "schema_version": 1, "acceptance_contract_version": "v1", "snapshot_seq": 1,
                    "captured_at_utc": now_s, "host_id": hid, "display_name": hid,
                    "runtime": {"runtime_binding_verified": True, "verified_clean": True, "content_fingerprint": self.candidate_fp, "bundle_mode": "candidate"},
                    "policy": {"mode": "v1", "full_policy_digest": "a" * 64, "host_security_boundary_digest": "a" * 64},
                    "boundary_check": {"scope_verified": True, "state_dir_outside_all_worktrees": True, "output_dir_protected_from_mcp": True},
                    "projects": [{"id": "repo", "name": "Repo", "root": str(proot), "exclude": []}],
                    "sources": {}, "project_sources": {}, "capabilities": {}, "health": {"ok": True, "issues": []},
                })

            # Only peer-host snapshot exists in state_dir (ZERO evidence for local-host!)
            _write_json(state_dir / "hosts" / "peer-host" / "snapshot.json", _mk_snap("peer-host", peer_repo))

            # 1) Offline probe-sync / record / init-profile / render for local-host (or unattributed) MUST ALL FAIL CLOSED!
            self.assertEqual(ops_cli_main(["probe-sync", "--state-dir", str(state_dir), "--host-id", "local-host", "--no-materialize"]), 1)
            self.assertFalse((state_dir / "sync-probes").exists())
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(state_dir), "--output-dir", str(root / "out-unattr"), "--no-materialize"]),
                1,
            )
            self.assertFalse((root / "out-unattr").exists())
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(state_dir), "--host-id", "local-host", "--output-dir", str(root / "out-local"), "--no-materialize"]),
                1,
            )
            self.assertFalse((root / "out-local").exists())
            self.assertEqual(
                ops_cli_main([
                    "record", "--state-dir", str(state_dir), "--host-id", "local-host",
                    "--target-type", "capability", "--capability-id", "project_files_read",
                    "--verdict", "coverage_unconfirmed", "--evidence-tier", "l4_isolated",
                    "--verifier-role", "independent", "--verified-by", "codex",
                    "--runtime-fingerprint", self.candidate_fp, "--policy-digest", "a" * 64, "--scope-digest", "b" * 64,
                ]),
                1,
            )
            self.assertFalse((state_dir / "acceptance").exists())

            # 2) Valid local .local-inspect-status.json bound to out_verified ALLOWS offline render into out_verified!
            out_verified = root / "out-verified"
            out_verified.mkdir()
            _write_json(out_verified / ".local-inspect-status.json", with_self_sha256({
                "schema_version": 1, "host_id": "local-host", "verified_output_dir": str(out_verified),
                "last_attempt_at_utc": now_s, "last_attempt_ok": True, "last_error_codes": [],
                "worktree_scopes": [{"project_id": "repo", "roots": [str(local_repo)], "exclude": []}],
            }))
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(state_dir), "--output-dir", str(out_verified), "--no-materialize"]),
                0,
            )

            # 3) Missing snapshot.json inside a peer host dir (e.g. .snapshot.json.icloud placeholder) MUST FAIL CLOSED!
            (state_dir / "hosts" / "missing-peer").mkdir(parents=True)
            (state_dir / "hosts" / "missing-peer" / ".snapshot.json.icloud").write_text("placeholder", encoding="utf-8")
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(state_dir), "--output-dir", str(out_verified), "--no-materialize"]),
                1,
            )
            shutil.rmtree(state_dir / "hosts" / "missing-peer")

            # 4) Corrupt .local-inspect-status.json WITHOUT signed local watermark/snapshot MUST FAIL CLOSED!
            (out_verified / ".local-inspect-status.json").write_text("{corrupt", encoding="utf-8")
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(state_dir), "--output-dir", str(out_verified), "--no-materialize"]),
                1,
            )

            # 5) Once local-host has a verified snapshot in state_dir AND signed local watermark in out_verified,
            #    offline degraded redraw succeeds EVEN with corrupt .local-inspect-status.json (inspect_flow recovery)!
            _write_json(state_dir / "hosts" / "local-host" / "snapshot.json", _mk_snap("local-host", local_repo))
            _write_json(out_verified / ".observed-watermarks.json", with_self_sha256({
                "schema_version": 1, "local_host_id": "local-host",
                "hosts": {"local-host": {"max_seq": 1, "max_captured_at_utc": now_s, "seq_digests": {"1": json.loads((state_dir / "hosts" / "local-host" / "snapshot.json").read_text())["self_sha256"]}}},
            }))
            self.assertEqual(
                ops_cli_main(["render", "--state-dir", str(state_dir), "--output-dir", str(out_verified), "--no-materialize"]),
                0,
            )

    def test_29_r6_cross_host_record_writer_attribution_and_localized_or_unparseable_ps_startup(self) -> None:
        """Closes R5 closeout items 1 & 2: remote record target != writer host, LC_ALL=C ps, & bidirectional unverified startup."""
        with tempfile.TemporaryDirectory(prefix="ops-r6-closeout-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            peer_repo = root / "peer-repo"
            writer_repo = root / "writer-repo"
            peer_repo.mkdir()
            writer_repo.mkdir()
            now_s = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

            peer_snap = with_self_sha256({
                "schema_version": 1, "acceptance_contract_version": "v1", "snapshot_seq": 1,
                "captured_at_utc": now_s, "host_id": "peer-fixture", "display_name": "Peer",
                "runtime": {"runtime_binding_verified": True, "verified_clean": True, "content_fingerprint": self.candidate_fp, "bundle_mode": "candidate"},
                "policy": {"mode": "v1", "full_policy_digest": "a" * 64, "host_security_boundary_digest": "a" * 64},
                "boundary_check": {"scope_verified": True, "state_dir_outside_all_worktrees": True, "output_dir_protected_from_mcp": True},
                "projects": [{"id": "peer-proj", "name": "Peer Proj", "root": str(peer_repo), "exclude": []}],
                "sources": {}, "project_sources": {}, "capabilities": {}, "health": {"ok": True, "issues": []},
            })
            _write_json(state_dir / "hosts" / "peer-fixture" / "snapshot.json", peer_snap)

            rec_base = [
                "record", "--state-dir", str(state_dir), "--host-id", "peer-fixture",
                "--target-type", "negative_security", "--check-id", "private_exclude_isolation",
                "--verdict", "coverage_unconfirmed", "--evidence-tier", "l4_isolated",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--runtime-fingerprint", self.candidate_fp, "--policy-digest", "a" * 64, "--scope-digest", "a" * 64,
            ]

            # 1a) Peer-only offline `record --host-id peer-fixture` (NO --profile, NO verified local output) MUST FAIL CLOSED!
            self.assertEqual(ops_cli_main(rec_base), 1)
            self.assertFalse((state_dir / "acceptance").exists())

            # 1b) Cross-host `record --host-id peer-fixture --render --output-dir <verified-local-out>` where local marker
            #     belongs to `writer-fixture` MUST SUCCEED without misattributing watermark local_host_id to `peer-fixture`!
            local_out = root / "verified-out"
            local_out.mkdir()
            _write_json(local_out / ".local-inspect-status.json", with_self_sha256({
                "schema_version": 1, "host_id": "writer-fixture", "verified_output_dir": str(local_out),
                "last_attempt_at_utc": now_s, "last_attempt_ok": True, "last_error_codes": [],
                "worktree_scopes": [{"project_id": "writer-proj", "roots": [str(writer_repo)], "exclude": []}],
            }))
            self.assertEqual(ops_cli_main([*rec_base, "--render", "--output-dir", str(local_out)]), 0)
            self.assertEqual(len(list((state_dir / "acceptance" / "peer-fixture").glob("*.json"))), 1)
            wm_doc = json.loads((local_out / ".observed-watermarks.json").read_text(encoding="utf-8"))
            self.assertNotEqual(wm_doc.get("local_host_id"), "peer-fixture")

            # 2a) Real `_ps_process_info(os.getpid())` under `LC_ALL=zh_CN.UTF-8` MUST still return parseable C-locale lstart!
            from ops.inspect_host import _parse_process_started_epoch, _ps_process_info
            with mock.patch.dict(os.environ, {"LC_ALL": "zh_CN.UTF-8", "LANG": "zh_CN.UTF-8"}):
                st_text, args_text = _ps_process_info(os.getpid())
            self.assertIsNotNone(st_text)
            self.assertIsNotNone(args_text)
            parsed_epoch, _ = _parse_process_started_epoch(st_text)
            self.assertIsNotNone(parsed_epoch, f"Failed to parse C-locale lstart under zh_CN.UTF-8: {st_text!r}")

            # 2b) Even when startup time is unparseable (e.g. localized/unknown string), BOTH disk-enabled AND
            #     disk-disabled startup-frozen capabilities MUST stay in unverified_capabilities (never silently not_authorized)
            #     and distinguish registration from new-save `write_not_enabled` runtime policy!
            base = root / "h-unp"
            rt, argv = self._build_v1_fixture(base)
            plist_path = root / "unp.plist"
            plist_path.write_bytes(plistlib.dumps({
                "Label": "com.syn.unp", "ProgramArguments": argv, "WorkingDirectory": str(rt),
            }))
            prof = {
                "host_id": "unit-unp", "display_name": "Unit Unp",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "origin_plist": str(plist_path), "origin_label": "com.syn.unp",
                "state_dir": str(root / "st-unp"), "output_dir": str(root / "out-unp"),
            }
            args_str = " ".join(argv).strip()
            flags = ("--file-config", "--file-export-config", "--chunked-export-config")
            cfg_paths = [Path(argv[argv.index(f) + 1]) for f in flags]
            caps = ("native_file_save", "original_file_export", "chunked_file_export")

            for disk_val in (False, True):
                for p in cfg_paths:
                    doc = json.loads(p.read_text(encoding="utf-8"))
                    doc["enabled"] = disk_val
                    p.write_text(json.dumps(doc), encoding="utf-8")
                with mock.patch("ops.inspect_host._launchctl_pid", return_value=999), \
                     mock.patch("ops.inspect_host._ps_process_info", return_value=("一 11/30 00:10:00 2026", args_str)), \
                     mock.patch("ops.inspect_host._live_process_cwd", return_value=rt), \
                     mock.patch("ops.inspect_host._http_probe", return_value=401):
                    snap = inspect_host(prof, write_snapshot=False)
                bundle = {"snapshots": {"unit-unp": snap}, "records_by_host": {}, "host_warnings": {}, "sync_probes": {}, "global_warnings": []}
                model = compute_dashboard_model(bundle, self.releases_doc)
                queued = {t["capability_id"] for t in model["acceptance_targets"] if t["target_type"] == "capability"}
                unv = {u["capability_id"]: u for u in model["unverified_capabilities"]}
                for cid in caps:
                    self.assertNotIn(cid, queued)
                    self.assertIn(cid, unv)
                    cobj = model["hosts"][0]["capabilities"][cid]
                    self.assertFalse(cobj["enabled"])
                    self.assertEqual(cobj["authorized_project_ids"], [])
                    self.assertEqual(cobj["acceptance_status"], "coverage_unconfirmed")
                    self.assertEqual(cobj["tool_registration_status"], "unverified_startup_time")
                self.assertEqual(unv["native_file_save"]["runtime_request_policy"], "runtime_rereads_disk_policy_write_not_enabled")
                if not disk_val:
                    self.assertIn("write_not_enabled", model["hosts"][0]["capabilities"]["native_file_save"]["detail"])

    def _make_v2_manifest_dict(self, tag: str = "a", **overrides) -> dict:
        def h(seed: str) -> str:
            return sha256_canonical(f"{tag}:{seed}")

        domains = {
            "core_auth": h("core_auth"),
            "project_files_read": h("project_files_read"),
            "candidate_markdown": h("candidate_markdown"),
            "native_file_save": h("native_file_save"),
            "original_file_export": h("original_file_export"),
            "chunked_file_export": h("chunked_file_export"),
            "agent_history": h("agent_history"),
            "unauthorized_project_isolation": h("unauthorized_project_isolation"),
            "private_exclude_isolation": h("private_exclude_isolation"),
            "revocation_and_denied_threads": h("revocation_and_denied_threads"),
            "non_public_content_redaction": h("non_public_content_redaction"),
        }
        dom_overrides = overrides.pop("domain_code_digests", None)
        if dom_overrides:
            domains.update(dom_overrides)
        schemas = {"14": h("schema14"), "18": h("schema18"), "27": h("schema27")}
        sch_overrides = overrides.pop("tool_schema_digests", None)
        if sch_overrides:
            schemas.update(sch_overrides)
        out = {
            "manifest_schema_version": 2,
            "content_fingerprint": h("content"),
            "code_fingerprint": h("code"),
            "requirements_sha256": h("reqs"),
            "server_wiring_digest": h("wiring"),
            "history_core_digest": h("hist_core"),
            "export_protocol_digest": h("export_proto"),
            "unmapped_entrypoints_digest": h("unmapped_ep"),
            "unmapped_other_code_digest": h("unmapped_other"),
            "tool_schema_digests": schemas,
            "domain_code_digests": domains,
        }
        out.update(overrides)
        return out

    def _make_signed_probe_attestation(self, snap: dict, *, upgrade_tier: str = "tier0_patch", **overrides) -> dict:
        rt = snap["runtime"]
        pol = snap["policy"]
        tier = rt.get("active_tool_tier") or "14"
        schemas = rt.get("tool_schema_digests") or {}
        obs_schema = schemas.get(tier) or ("e" * 64)
        enabled_sources = [k for k, v in (snap.get("sources") or {}).items() if v.get("enabled")]
        body = {
            "schema_version": 1,
            "host_id": snap["host_id"],
            "captured_at_utc": snap["captured_at_utc"],
            "pid": rt.get("pid"),
            "runtime_fingerprint": rt["content_fingerprint"],
            "host_security_boundary_digest": pol["host_security_boundary_digest"],
            "upgrade_tier": upgrade_tier,
            "probe_b1_ok": True,
            "probe_b2_ok": True,
            "external_https_401_ok": True,
            "external_mcp_401_ok": True,
            "external_oauth_discovery_ok": True,
            "tunnel_pid_preserved": True,
            "policy_preserved_untouched": True,
            "tool_tier": tier,
            "observed_tool_count": {"core": 16, "save": 20, "full": 29}[tier] if tier in {"core", "save", "full"} else int(tier),
            "observed_tool_schema_digest": obs_schema,
            "projects_checked": len(snap.get("projects") or []),
            "sources_checked": enabled_sources,
            "source_sample_states": {s: "absent" for s in enabled_sources},
            "scanned_message_bodies": 0,
            "redaction_leaks_found": 0,
            "negative_checks_passed": [
                "unauthorized_project_isolation",
                "private_exclude_isolation",
                "revocation_and_denied_threads",
            ],
            "all_passed": True,
        }
        body.update(overrides)
        return with_self_sha256(body)

    def test_30_b3_domain_code_digests_selective_invalidation_and_tier_escalation(self) -> None:
        """Gate B3: domain_code_digests selective invalidation, fail-closed core/schema escalation, and v1 fallback."""
        with tempfile.TemporaryDirectory(prefix="ops-b3-dom-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            rt, _, argv = self._build_v2_fixture(root / "h1")
            prof = {
                "host_id": "dom-host", "display_name": "Domain Host",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            base_snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            now = datetime.now(timezone.utc)
            m_v1 = self._make_v2_manifest_dict("base")

            def _snap_with_manifest(m: dict, seq: int) -> dict:
                s = json.loads(json.dumps(base_snap))
                s["snapshot_seq"] = seq
                s["runtime"].update({
                    "content_fingerprint": m["content_fingerprint"],
                    "manifest_schema_version": 2,
                    "code_fingerprint": m["code_fingerprint"],
                    "requirements_sha256": m["requirements_sha256"],
                    "server_wiring_digest": m["server_wiring_digest"],
                    "history_core_digest": m["history_core_digest"],
                    "export_protocol_digest": m["export_protocol_digest"],
                    "tool_schema_digests": m["tool_schema_digests"],
                    "active_tool_tier": "14",
                    "active_tool_schema_digest": m["tool_schema_digests"]["14"],
                    "domain_code_digests": m["domain_code_digests"],
                })
                return with_self_sha256(s)

            snap_base = _snap_with_manifest(m_v1, 1)
            sec_fp = snap_base["policy"]["host_security_boundary_digest"]
            cell_scope = snap_base["project_sources"]["proj-a"]["codex"]["item_scope_digest"]
            cap_pfr_scope = snap_base["capabilities"]["project_files_read"]["capability_scope_digest"]
            cap_cand_scope = snap_base["capabilities"]["candidate_markdown"]["capability_scope_digest"]

            # Write v2 independent passed_real records bound to base manifest digests
            def _v2_base_fields(dom_key: str) -> dict:
                return {
                    "verified_runtime_fingerprint": m_v1["content_fingerprint"],
                    "verified_policy_digest": sec_fp,
                    "verified_domain_code_digest": m_v1["domain_code_digests"][dom_key],
                    "verified_requirements_sha256": m_v1["requirements_sha256"],
                    "verified_tool_schema_digest": m_v1["tool_schema_digests"]["14"],
                    "verified_server_wiring_digest": m_v1["server_wiring_digest"],
                    "verified_core_auth_digest": m_v1["domain_code_digests"]["core_auth"],
                }

            write_acceptance_record(state_dir, {
                "host_id": "dom-host", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business", "verifier_role": "independent",
                "verified_by": "codex", "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_item_scope_digest": cell_scope, "sample_summary": "ok", "report_path": "private/r.md",
                **_v2_base_fields("agent_history"),
            })
            # Also write a legacy v1 record (NO domain digests) on proj-b x codex to verify fail-closed v1 fallback!
            write_acceptance_record(state_dir, {
                "host_id": "dom-host", "target_type": "repo_agent", "project_id": "proj-b", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business", "verifier_role": "independent",
                "verified_by": "codex", "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "acceptance_contract_version": "v1",
                "verified_runtime_fingerprint": m_v1["content_fingerprint"],
                "verified_policy_digest": sec_fp,
                "verified_item_scope_digest": snap_base["project_sources"]["proj-b"]["codex"]["item_scope_digest"],
                "sample_summary": "v1 ok", "report_path": "private/r-v1.md",
            })
            write_acceptance_record(state_dir, {
                "host_id": "dom-host", "target_type": "capability", "capability_id": "project_files_read",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business", "verifier_role": "independent",
                "verified_by": "codex", "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_item_scope_digest": cap_pfr_scope, "tested_projects": ["proj-a"],
                "sample_summary": "ok", "report_path": "private/r.md",
                **_v2_base_fields("project_files_read"),
            })
            write_acceptance_record(state_dir, {
                "host_id": "dom-host", "target_type": "capability", "capability_id": "candidate_markdown",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business", "verifier_role": "independent",
                "verified_by": "codex", "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_item_scope_digest": cap_cand_scope, "tested_projects": ["proj-a"],
                "sample_summary": "ok", "report_path": "private/r.md",
                **_v2_base_fields("candidate_markdown"),
            })
            for chk in ("unauthorized_project_isolation", "private_exclude_isolation", "revocation_and_denied_threads", "non_public_content_redaction"):
                write_acceptance_record(state_dir, {
                    "host_id": "dom-host", "target_type": "negative_security", "check_id": chk,
                    "verdict": "passed_real", "evidence_tier": "real_chatgpt_business", "verifier_role": "independent",
                    "verified_by": "codex", "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "sample_summary": "ok", "report_path": "private/r.md",
                    **_v2_base_fields(chk),
                })

            # 0) Baseline: BOTH v2 AND legacy v1 records evaluate passed_real on identical runtime!
            atomic_write_json(state_dir / "hosts" / "dom-host" / "snapshot.json", snap_base, mode=0o600)
            m0 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            h0 = m0["hosts"][0]
            self.assertEqual(h0["matrix"]["proj-a"]["codex"]["status"], "passed_real")
            self.assertEqual(h0["matrix"]["proj-b"]["codex"]["status"], "passed_real")
            self.assertEqual(h0["capabilities"]["project_files_read"]["acceptance_status"], "passed_real")

            # 1) Mutate ONLY history_redaction.py -> non_public_content_redaction + agent_history change (history_core_digest unchanged!)
            m_red = self._make_v2_manifest_dict(
                "base",
                content_fingerprint=sha256_canonical("redaction-patch-content"),
                code_fingerprint=sha256_canonical("redaction-patch-code"),
                domain_code_digests={
                    "non_public_content_redaction": sha256_canonical("redaction-new"),
                    "agent_history": sha256_canonical("hist-redaction-new"),
                },
            )
            tier_red = classify_upgrade_tier(m_v1, m_red)
            self.assertEqual(tier_red["tier"], "tier0_patch")
            self.assertEqual(tier_red["changed_domains"], ["agent_history", "non_public_content_redaction"])

            atomic_write_json(state_dir / "hosts" / "dom-host" / "snapshot.json", _snap_with_manifest(m_red, 2), mode=0o600)
            m1 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            h1 = m1["hosts"][0]
            # Untouched v2 file capabilities & 3 negative security checks STAY green!
            self.assertEqual(h1["capabilities"]["project_files_read"]["acceptance_status"], "passed_real")
            self.assertEqual(h1["capabilities"]["candidate_markdown"]["acceptance_status"], "passed_real")
            sec_by_id = {x["check_id"]: x for x in h1["negative_security"]}
            self.assertEqual(sec_by_id["unauthorized_project_isolation"]["status"], "passed_real")
            self.assertEqual(sec_by_id["private_exclude_isolation"]["status"], "passed_real")
            self.assertEqual(sec_by_id["revocation_and_denied_threads"]["status"], "passed_real")
            # Changed redaction + history domains invalidate!
            self.assertEqual(sec_by_id["non_public_content_redaction"]["status"], "stale")
            self.assertEqual(h1["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertTrue(any("domain_code_changed" in r for r in h1["matrix"]["proj-a"]["codex"]["stale_reasons"]))
            # Legacy v1 record (missing v2 domain digests) falls back fail-closed to runtime_version_changed!
            self.assertEqual(h1["matrix"]["proj-b"]["codex"]["status"], "stale")
            self.assertTrue(any("runtime_version_changed" in r for r in h1["matrix"]["proj-b"]["codex"]["stale_reasons"]))

            # 2) Mutate core catalog.py -> ALL dependent domains (including original/chunked export!) change,
            #    while core_auth and export_protocol_digest stay UNCHANGED -> MUST stay tier1_core (P0-OPS-1),
            #    AND every dependent domain (incl. export domains) still invalidates in acceptance!
            m_core = self._make_v2_manifest_dict(
                "base",
                content_fingerprint=sha256_canonical("core-patch-content"),
                history_core_digest=sha256_canonical("hist-core-new"),
                domain_code_digests={
                    d: sha256_canonical(f"core-new:{d}")
                    for d in (
                        "project_files_read", "candidate_markdown", "native_file_save",
                        "original_file_export", "chunked_file_export", "agent_history",
                        "unauthorized_project_isolation", "private_exclude_isolation",
                        "revocation_and_denied_threads", "non_public_content_redaction",
                    )
                },
            )
            tier_core = classify_upgrade_tier(m_v1, m_core)
            self.assertEqual(tier_core["tier"], "tier1_core")
            self.assertIn("original_file_export", tier_core["changed_domains"])
            self.assertIn("chunked_file_export", tier_core["changed_domains"])
            # Meanwhile mutating export_protocol_digest OR core_auth escalates to tier2_major!
            m_exp_proto = self._make_v2_manifest_dict(
                "base",
                content_fingerprint=sha256_canonical("exp-proto-content"),
                export_protocol_digest=sha256_canonical("export-proto-changed"),
                domain_code_digests={
                    "original_file_export": sha256_canonical("exp-new-orig"),
                    "chunked_file_export": sha256_canonical("exp-new-chunk"),
                },
            )
            tier_exp_proto = classify_upgrade_tier(m_v1, m_exp_proto)
            self.assertEqual(tier_exp_proto["tier"], "tier2_major")
            self.assertIn("export_protocol_digest_changed", tier_exp_proto["reasons"])
            # Fallback fail-closed when export_protocol_digest is absent and export domains change!
            m_v1_no_ep = {k: v for k, v in m_v1.items() if k != "export_protocol_digest"}
            m_core_no_ep = {k: v for k, v in m_core.items() if k != "export_protocol_digest"}
            self.assertEqual(classify_upgrade_tier(m_v1_no_ep, m_core_no_ep)["tier"], "tier2_major")

            atomic_write_json(state_dir / "hosts" / "dom-host" / "snapshot.json", _snap_with_manifest(m_core, 3), mode=0o600)
            m2 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            h2 = m2["hosts"][0]
            self.assertEqual(h2["capabilities"]["project_files_read"]["acceptance_status"], "stale")
            self.assertEqual(h2["capabilities"]["candidate_markdown"]["acceptance_status"], "stale")
            self.assertTrue(all(x["status"] == "stale" for x in h2["negative_security"]))

            # 2b) P1-OPS-2 fail-closed core_auth check:
            #     (a) Mutating core_auth invalidates project_files_read with core_auth_code_changed & Tier 2!
            m_auth = self._make_v2_manifest_dict(
                "base",
                content_fingerprint=sha256_canonical("auth-patch-content"),
                domain_code_digests={"core_auth": sha256_canonical("core-auth-changed")},
            )
            self.assertEqual(classify_upgrade_tier(m_v1, m_auth)["tier"], "tier2_major")
            atomic_write_json(state_dir / "hosts" / "dom-host" / "snapshot.json", _snap_with_manifest(m_auth, 30), mode=0o600)
            m_auth_mod = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            pfr_auth = m_auth_mod["hosts"][0]["capabilities"]["project_files_read"]
            self.assertEqual(pfr_auth["acceptance_status"], "stale")
            self.assertIn("core_auth_code_changed", pfr_auth["stale_reasons"])

            #     (b) A v2 record omitting verified_core_auth_digest MUST fall back fail-closed to runtime_version_changed!
            state_dir_no_auth = root / "state-no-auth"
            atomic_write_json(state_dir_no_auth / "hosts" / "dom-host" / "snapshot.json", _snap_with_manifest(m_red, 2), mode=0o600)
            write_acceptance_record(state_dir_no_auth, {
                "host_id": "dom-host", "target_type": "capability", "capability_id": "project_files_read",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business", "verifier_role": "independent",
                "verified_by": "codex", "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_v1["content_fingerprint"],
                "verified_policy_digest": sec_fp,
                "verified_item_scope_digest": cap_pfr_scope,
                "tested_projects": ["proj-a"],
                "verified_domain_code_digest": m_v1["domain_code_digests"]["project_files_read"],
                "verified_requirements_sha256": m_v1["requirements_sha256"],
                "verified_tool_schema_digest": m_v1["tool_schema_digests"]["14"],
                "verified_server_wiring_digest": m_v1["server_wiring_digest"],
                # intentionally omit verified_core_auth_digest!
                "sample_summary": "missing core_auth", "report_path": "private/r-noauth.md",
            })
            m_no_auth = compute_dashboard_model(load_state_bundle(state_dir_no_auth, materialize_icloud=False), self.releases_doc, now_utc=now)
            pfr_no_auth = m_no_auth["hosts"][0]["capabilities"]["project_files_read"]
            self.assertEqual(pfr_no_auth["acceptance_status"], "stale")
            self.assertTrue(any("runtime_version_changed" in r for r in pfr_no_auth["stale_reasons"]))

            # 3) Mutate tool_schema_digests -> Tier 2 escalation & ALL domains invalidate!
            m_schema = self._make_v2_manifest_dict(
                "base",
                content_fingerprint=sha256_canonical("schema-patch-content"),
                tool_schema_digests={"14": sha256_canonical("schema14-changed")},
            )
            tier_schema = classify_upgrade_tier(m_v1, m_schema)
            self.assertEqual(tier_schema["tier"], "tier2_major")
            self.assertIn("tool_schema_digests_changed", tier_schema["reasons"])
            atomic_write_json(state_dir / "hosts" / "dom-host" / "snapshot.json", _snap_with_manifest(m_schema, 4), mode=0o600)
            m3 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            h3 = m3["hosts"][0]
            self.assertEqual(h3["capabilities"]["project_files_read"]["acceptance_status"], "stale")
            self.assertTrue(any("tool_schema_digest_changed" in r for r in h3["capabilities"]["project_files_read"]["stale_reasons"]))

            # 4) Missing v2 digests or plist_changed -> fail-closed Tier 2!
            self.assertEqual(classify_upgrade_tier({"content_fingerprint": "a" * 64}, m_v1)["tier"], "tier2_major")
            self.assertEqual(classify_upgrade_tier(m_v1, m_v1, plist_changed=True)["tier"], "tier2_major")

    def test_31_b3_consumer_verified_anti_fake_green_and_release_canary_consolidation(self) -> None:
        """Gate B3: consumer_verified 5-condition rules, anti-fake-green, and 33->1 release_canary consolidation."""
        with tempfile.TemporaryDirectory(prefix="ops-b3-cons-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            rt, desc_path, argv = self._build_v2_fixture(root / "h1")
            prof = {
                "host_id": "mbp-cons", "display_name": "Consumer MBP", "host_role": "consumer",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            base_snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            now = datetime.now(timezone.utc)
            m_prev = self._make_v2_manifest_dict("prev")
            m_t0 = self._make_v2_manifest_dict(
                "prev",
                content_fingerprint=sha256_canonical("t0-approved-candidate"),
                code_fingerprint=sha256_canonical("t0-code"),
                domain_code_digests={
                    "non_public_content_redaction": sha256_canonical("t0-redaction"),
                    "agent_history": sha256_canonical("t0-history"),
                },
            )
            m_t1 = self._make_v2_manifest_dict(
                "prev",
                content_fingerprint=sha256_canonical("t1-approved-candidate"),
                code_fingerprint=sha256_canonical("t1-code"),
                history_core_digest=sha256_canonical("t1-hist-core"),
                domain_code_digests={
                    "agent_history": sha256_canonical("t1-history"),
                    "non_public_content_redaction": sha256_canonical("t1-redaction"),
                    "project_files_read": sha256_canonical("t1-pfr"),
                },
            )

            # Anti-fake-green: host_automated_contract_probe can NEVER mint passed_real/passed_controlled/verified_no_sample!
            sec_fp = base_snap["policy"]["host_security_boundary_digest"]
            cell_a_codex = base_snap["project_sources"]["proj-a"]["codex"]["item_scope_digest"]
            for bad_verdict in ("passed_real", "passed_controlled", "verified_no_sample"):
                with self.assertRaises(ValueError):
                    validate_acceptance_record({
                        "host_id": "mbp-cons", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                        "verdict": bad_verdict, "evidence_tier": "host_automated_contract_probe",
                        "verifier_role": "independent", "verified_by": "lifecycle-cli",
                        "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "verified_runtime_fingerprint": m_t0["content_fingerprint"],
                        "verified_policy_digest": sec_fp,
                        "verified_item_scope_digest": cell_a_codex,
                        "sample_summary": "auto probe", "report_path": "private/auto.md",
                    })

            # Seed independent passed_real records on m_prev for ALL authorized targets on mbp-cons
            # EXCEPT leave proj-b x deepseek with ONLY a developer_self_check (must stay unverified!)
            def _seed_v2(dom_key: str) -> dict:
                return {
                    "verified_runtime_fingerprint": m_prev["content_fingerprint"],
                    "verified_policy_digest": sec_fp,
                    "verified_domain_code_digest": m_prev["domain_code_digests"][dom_key],
                    "verified_requirements_sha256": m_prev["requirements_sha256"],
                    "verified_tool_schema_digest": m_prev["tool_schema_digests"]["14"],
                    "verified_server_wiring_digest": m_prev["server_wiring_digest"],
                    "verified_core_auth_digest": m_prev["domain_code_digests"]["core_auth"],
                }

            for proj in base_snap["projects"]:
                pid = proj["id"]
                for sid in ("codex", "antigravity", "deepseek"):
                    if pid == "proj-b" and sid == "deepseek":
                        # developer_self_check only -> MUST NEVER become consumer_verified or passed_real!
                        write_acceptance_record(state_dir, {
                            "host_id": "mbp-cons", "target_type": "repo_agent", "project_id": pid, "source_id": sid,
                            "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                            "verifier_role": "developer_self_check", "verified_by": "dev-agent",
                            "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                            "verified_item_scope_digest": base_snap["project_sources"][pid][sid]["item_scope_digest"],
                            "sample_summary": "dev check", "report_path": "private/dev.md",
                            **_seed_v2("agent_history"),
                        })
                        continue
                    write_acceptance_record(state_dir, {
                        "host_id": "mbp-cons", "target_type": "repo_agent", "project_id": pid, "source_id": sid,
                        "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                        "verifier_role": "independent", "verified_by": "codex",
                        "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "verified_item_scope_digest": base_snap["project_sources"][pid][sid]["item_scope_digest"],
                        "sample_summary": "ok", "report_path": "private/r.md",
                        **_seed_v2("agent_history"),
                    })
            for cid in ("project_files_read", "candidate_markdown"):
                write_acceptance_record(state_dir, {
                    "host_id": "mbp-cons", "target_type": "capability", "capability_id": cid,
                    "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "verified_item_scope_digest": base_snap["capabilities"][cid]["capability_scope_digest"],
                    "tested_projects": ["proj-a"],
                    "sample_summary": "ok", "report_path": "private/r.md",
                    **_seed_v2(cid),
                })
            for chk in ("unauthorized_project_isolation", "private_exclude_isolation", "revocation_and_denied_threads", "non_public_content_redaction"):
                write_acceptance_record(state_dir, {
                    "host_id": "mbp-cons", "target_type": "negative_security", "check_id": chk,
                    "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "sample_summary": "ok", "report_path": "private/r.md",
                    **_seed_v2(chk),
                })

            def _releases_with(ver: str, m: dict, *, status: str = "approved_production") -> dict:
                rel = json.loads(json.dumps(self.releases_doc))
                rel["current_stable"] = ver
                rel["releases"][ver] = {
                    "version": ver, "status": status, "tag": f"v{ver}", "git_main_commit": None,
                    "version_dir": "versions/0.6.5", "snapshot_id": f"syn-{ver}",
                    "source_content_fingerprint": sha256_canonical(f"src-{ver}"),
                    "candidate_fingerprint": m["content_fingerprint"],
                    "rollback_fingerprint": sha256_canonical(f"rb-{ver}"),
                    "payload_file_count": 66,
                    **{k: m[k] for k in ("manifest_schema_version", "code_fingerprint", "requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest", "unmapped_entrypoints_digest", "unmapped_other_code_digest", "tool_schema_digests", "domain_code_digests")},
                }
                rel["releases"]["0.6.5-prev"] = {
                    "version": "0.6.5-prev", "status": "frozen_rollback_supported", "tag": "v0.6.5-prev",
                    "git_main_commit": None, "version_dir": "versions/0.6.5", "snapshot_id": "syn-prev",
                    "source_content_fingerprint": sha256_canonical("src-prev"),
                    "candidate_fingerprint": m_prev["content_fingerprint"],
                    "rollback_fingerprint": sha256_canonical("rb-prev"),
                    "payload_file_count": 66,
                    **{k: m_prev[k] for k in ("manifest_schema_version", "code_fingerprint", "requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest", "unmapped_entrypoints_digest", "unmapped_other_code_digest", "tool_schema_digests", "domain_code_digests")},
                }
                return rel

            def _publish_consumer_snap(m: dict, seq: int, *, role: str | None = "consumer", att_tier: str | None = "tier0_patch", att_overrides: dict | None = None) -> dict:
                s = json.loads(json.dumps(base_snap))
                s["snapshot_seq"] = seq
                if role is None:
                    s.pop("host_role", None)
                else:
                    s["host_role"] = role
                s["runtime"].update({
                    "content_fingerprint": m["content_fingerprint"],
                    "manifest_schema_version": 2,
                    "code_fingerprint": m["code_fingerprint"],
                    "requirements_sha256": m["requirements_sha256"],
                    "server_wiring_digest": m["server_wiring_digest"],
                    "history_core_digest": m["history_core_digest"],
                    "export_protocol_digest": m["export_protocol_digest"],
                    "unmapped_entrypoints_digest": m["unmapped_entrypoints_digest"],
                    "unmapped_other_code_digest": m["unmapped_other_code_digest"],
                    "tool_schema_digests": m["tool_schema_digests"],
                    "active_tool_tier": "14",
                    "active_tool_schema_digest": m["tool_schema_digests"]["14"],
                    "domain_code_digests": m["domain_code_digests"],
                })
                if att_tier is not None:
                    att = self._make_signed_probe_attestation(s, upgrade_tier=att_tier, **(att_overrides or {}))
                    s["host_probe_attestation"] = {k: v for k, v in att.items() if k != "self_sha256"}
                else:
                    s.pop("host_probe_attestation", None)
                signed = with_self_sha256(s)
                atomic_write_json(state_dir / "hosts" / "mbp-cons" / "snapshot.json", signed, mode=0o600)
                return signed

            rel_t0 = _releases_with("0.6.7", m_t0)

            # 1) Omitted host_role fails closed to producer -> NO consumer_verified!
            _publish_consumer_snap(m_t0, 2, role=None, att_tier="tier0_patch")
            m_no_role = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel_t0, now_utc=now)
            self.assertEqual(m_no_role["hosts"][0]["host_role"], "producer")
            self.assertEqual(m_no_role["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "stale")

            # 2) Consumer host on Tier 0 patch with valid Layer B -> untouched stay passed_real,
            #    changed redaction/history cells become consumer_verified (NOT passed_real!),
            #    while dev-self-check-only cell stays unverified!
            _publish_consumer_snap(m_t0, 3, role="consumer", att_tier="tier0_patch")
            m_c0 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel_t0, now_utc=now)
            hc0 = m_c0["hosts"][0]
            self.assertEqual(hc0["matrix"]["proj-a"]["codex"]["status"], "consumer_verified")
            self.assertEqual(hc0["matrix"]["proj-b"]["deepseek"]["status"], "unverified")  # dev self-check excluded!
            self.assertEqual(hc0["capabilities"]["project_files_read"]["acceptance_status"], "passed_real")
            sec_c0 = {x["check_id"]: x["status"] for x in hc0["negative_security"]}
            self.assertEqual(sec_c0["unauthorized_project_isolation"], "passed_real")
            self.assertEqual(sec_c0["non_public_content_redaction"], "consumer_verified")
            # Only the 1 unverified dev-self-check cell remains pending!
            self.assertEqual(m_c0["summary"]["pending_target_count"], 1)
            self.assertEqual(m_c0["acceptance_targets"][0]["project_id"], "proj-b")
            self.assertEqual(m_c0["acceptance_targets"][0]["source_id"], "deepseek")

            # 3) Non-approved_production release NEVER grants consumer_verified!
            rel_unapproved = _releases_with("0.6.7", m_t0, status="frozen_rollback_supported")
            m_unap = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel_unapproved, now_utc=now)
            self.assertEqual(m_unap["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "stale")

            # 4) Tier 1 upgrade BEFORE canary sign-off: even if attestation spoofs tier0_patch,
            #    classifier conservatively enforces tier1_core and collapses all affected cells into ONE release_canary target!
            rel_t1 = _releases_with("0.6.8", m_t1)
            _publish_consumer_snap(m_t1, 4, role="consumer", att_tier="tier0_patch")  # attempted spoof!
            m_c1 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel_t1, now_utc=now)
            canary_targets = [t for t in m_c1["acceptance_targets"] if t["target_type"] == "release_canary"]
            self.assertEqual(len(canary_targets), 1)
            self.assertEqual(canary_targets[0]["canary_tier"], "tier1_core")
            self.assertEqual(canary_targets[0]["covered_target_count"], 7)  # 5 repo_agent + 1 capability + 1 neg_redaction
            # Plus only the 1 unverified cell (NOT 7 duplicated cells!)
            self.assertEqual(m_c1["summary"]["pending_target_count"], 2)

            # 5) Sign ONE independent release_canary -> ALL 7 covered cells immediately turn consumer_verified!
            write_acceptance_record(state_dir, {
                "host_id": "mbp-cons", "target_type": "release_canary",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "owner",
                "verified_at_utc": (now + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_t1["content_fingerprint"],
                "verified_policy_digest": sec_fp,
                "canary_tier": "tier1_core",
                "canary_domains": ["agent_history", "project_files_read"],
                "tested_projects": ["proj-a"],
                "sample_summary": "1 representative Tier 1 canary verified against remote-audit.jsonl",
                "report_path": "private/canary-t1.md",
            })
            m_c1_done = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel_t1, now_utc=now + timedelta(seconds=2))
            hc1 = m_c1_done["hosts"][0]
            self.assertEqual(hc1["matrix"]["proj-a"]["codex"]["status"], "consumer_verified")
            self.assertEqual(hc1["capabilities"]["project_files_read"]["acceptance_status"], "consumer_verified")
            self.assertEqual(hc1["release_canary"]["status"], "passed")
            self.assertEqual(m_c1_done["summary"]["pending_target_count"], 1)  # only the never-verified proj-b x deepseek!

            # 6) Failed release_canary overrides & blocks ALL consumer_verified!
            write_acceptance_record(state_dir, {
                "host_id": "mbp-cons", "target_type": "release_canary",
                "verdict": "failed", "failure_reason": "capability_failure",
                "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "owner",
                "verified_at_utc": (now + timedelta(seconds=3)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_t1["content_fingerprint"],
                "verified_policy_digest": sec_fp,
                "sample_summary": "canary failed", "report_path": "private/canary-fail.md",
            })
            m_c1_fail = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel_t1, now_utc=now + timedelta(seconds=4))
            self.assertEqual(m_c1_fail["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "stale")
            self.assertEqual(m_c1_fail["hosts"][0]["release_canary"]["status"], "failed")
            self.assertEqual(m_c1_fail["acceptance_targets"][0]["target_type"], "release_canary")
            self.assertEqual(m_c1_fail["acceptance_targets"][0]["current_status"], "failed")

    def test_32_b3_telemetry_freshness_25h_decoupling_and_dashboard_rendering(self) -> None:
        """Gate B3: 25h snapshot warns telemetry_freshness without flipping cells stale; dashboard renders consumer_verified."""
        with tempfile.TemporaryDirectory(prefix="ops-b3-ttl-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            rt, _, argv = self._build_v2_fixture(root / "h1")
            prof = {
                "host_id": "ttl-host", "display_name": "TTL Consumer", "host_role": "consumer",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            now = datetime.now(timezone.utc)
            write_acceptance_record(state_dir, {
                "host_id": "ttl-host", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business", "verifier_role": "independent",
                "verified_by": "codex", "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": snap["runtime"]["content_fingerprint"],
                "verified_policy_digest": snap["policy"]["host_security_boundary_digest"],
                "verified_item_scope_digest": snap["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                "sample_summary": "ok", "report_path": "private/r.md",
            })
            # 25h later: telemetry_freshness.stale == True, cell STAYS passed_real!
            model_25h = compute_dashboard_model(
                load_state_bundle(state_dir, materialize_icloud=False),
                self.releases_doc,
                now_utc=now + timedelta(hours=25),
                snapshot_stale_hours=24.0,
            )
            h = model_25h["hosts"][0]
            self.assertTrue(h["telemetry_freshness"]["stale"])
            self.assertAlmostEqual(h["telemetry_freshness"]["age_hours"], 25.0, delta=0.2)
            self.assertEqual(h["matrix"]["proj-a"]["codex"]["status"], "passed_real")
            outputs = write_dashboard_outputs(model_25h, out_dir)
            html = Path(outputs["dashboard_html"]).read_text(encoding="utf-8")
            self.assertIn("consumer_verified", html)
            self.assertIn("消费端已自动核验", html)
            self.assertIn("遥测时效提醒", html)
            targets_json = json.loads(Path(outputs["acceptance_targets_json"]).read_text(encoding="utf-8"))
            self.assertEqual(targets_json["hosts"][0]["host_role"], "consumer")
            self.assertTrue(targets_json["hosts"][0]["telemetry_freshness"]["stale"])

    def test_33_b3_record_batch_atomicity_and_single_boundary_check(self) -> None:
        """Gate B3: record-batch runs ONE boundary check + ONE render, and rejects bad batches atomically (0 files written)."""
        with tempfile.TemporaryDirectory(prefix="ops-b3-batch-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            rt, _, argv = self._build_v2_fixture(root / "h1")
            prof_path = _write_json(root / "prof.json", {
                "host_id": "batch-host", "display_name": "Batch Host",
                "runtime_dir": str(rt), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            })
            prof = json.loads(prof_path.read_text(encoding="utf-8"))
            snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            model0 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            write_dashboard_outputs(model0, out_dir)
            frozen_targets = root / "frozen-targets-run1.json"
            shutil.copy2(out_dir / "acceptance-targets.json", frozen_targets)
            ts = (parse_utc_str := snap["captured_at_utc"])
            _ = parse_utc_str

            # 1) Atomic failure test: 3rd record has forbidden evidence_tier -> ZERO files written!
            bad_batch = _write_json(root / "bad-batch.json", {
                "defaults": {
                    "host_id": "batch-host",
                    "target_file": str(frozen_targets),
                    "verifier_role": "independent",
                    "verified_by": "codex",
                    "verified_at": ts,
                    "sample_summary": "batch ok",
                    "report_path": "private/batch.md",
                },
                "records": [
                    {"target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex", "verdict": "passed_real", "evidence_tier": "real_chatgpt_business"},
                    {"target_type": "repo_agent", "project_id": "proj-a", "source_id": "antigravity", "verdict": "passed_real", "evidence_tier": "real_chatgpt_business"},
                    {"target_type": "repo_agent", "project_id": "proj-b", "source_id": "codex", "verdict": "passed_real", "evidence_tier": "host_automated_contract_probe"},
                ],
            })
            rc_bad = ops_cli_main(["record-batch", "--profile", str(prof_path), "--input", str(bad_batch)])
            self.assertEqual(rc_bad, 1)
            self.assertFalse((state_dir / "acceptance" / "batch-host").exists())

            # 2) Valid batch of 10 records -> ONE boundary check + ONE render!
            all_targets = json.loads(frozen_targets.read_text(encoding="utf-8"))["acceptance_targets"]
            valid_recs = []
            for t in all_targets:
                rec = {
                    "target_type": t["target_type"],
                    "verdict": "passed_real",
                    "evidence_tier": "real_chatgpt_business",
                }
                if t["target_type"] == "repo_agent":
                    rec["project_id"] = t["project_id"]
                    rec["source_id"] = t["source_id"]
                elif t["target_type"] == "capability":
                    rec["capability_id"] = t["capability_id"]
                    rec["tested_projects"] = ["proj-a"]
                else:
                    rec["check_id"] = t["check_id"]
                valid_recs.append(rec)
            self.assertGreaterEqual(len(valid_recs), 10)
            good_batch = _write_json(root / "good-batch.json", {
                "defaults": {
                    "host_id": "batch-host",
                    "target_file": str(frozen_targets),
                    "verifier_role": "independent",
                    "verified_by": "codex",
                    "verified_at": ts,
                    "sample_summary": "batch verified",
                    "report_path": "private/batch.md",
                },
                "records": valid_recs,
            })
            with mock.patch("ops.mcp_ops.verify_profile_write_boundaries", wraps=__import__("ops.inspect_host", fromlist=["verify_profile_write_boundaries"]).verify_profile_write_boundaries) as m_bound, \
                 mock.patch("ops.mcp_ops.write_dashboard_outputs", wraps=write_dashboard_outputs) as m_ren:
                rc_ok = ops_cli_main(["record-batch", "--profile", str(prof_path), "--input", str(good_batch), "--render"])
            self.assertEqual(rc_ok, 0)
            self.assertEqual(m_bound.call_count, 1)
            self.assertEqual(m_ren.call_count, 1)
            written_files = list((state_dir / "acceptance" / "batch-host").glob("*.json"))
            self.assertEqual(len(written_files), len(valid_recs))
            final_targets = json.loads((out_dir / "acceptance-targets.json").read_text(encoding="utf-8"))
            self.assertEqual(final_targets["summary"]["pending_target_count"], 0)

    def test_34_b3_symlink_init_profile_stale_pid_cwd_and_inprocess_refresh_host_ops(self) -> None:
        """Gate B3: init-profile preserves runtime/current symlink; stale PID live_cwd caught; refresh_host_ops avoids redundant inspect."""
        with tempfile.TemporaryDirectory(prefix="ops-b3-sym-") as td:
            root = Path(td).resolve()
            state_dir = root / "state"
            out_dir = root / "out"
            base = root / "host"
            rt_a, desc_path, argv_raw = self._build_v2_fixture(base)
            # Move runtime into immutable releases/0.6.5-a & create runtime/current symlink!
            releases_dir = base / "releases"
            releases_dir.mkdir(parents=True, exist_ok=True)
            rel_a = releases_dir / "0.6.5-a"
            rel_b = releases_dir / "0.6.5-b"
            shutil.move(str(rt_a), str(rel_a))
            shutil.copytree(rel_a, rel_b)
            rt_parent = base / "runtime"
            rt_parent.mkdir(parents=True, exist_ok=True)
            current_link = rt_parent / "current"
            os.symlink(str(rel_a), str(current_link))

            # Rewrite argv to invoke via runtime/current/run_release.py
            argv = [str(current_link / "run_release.py") if tok.endswith("run_release.py") else tok for tok in argv_raw]
            plist_path = base / "com.syn.origin.plist"
            plist_path.write_bytes(plistlib.dumps({
                "Label": "com.syn.origin",
                "ProgramArguments": argv,
                "WorkingDirectory": str(current_link),
                "ProcessType": "Background",
            }))

            # 1) init-profile MUST preserve runtime/current symlink path and optional host_role!
            prof_path = base / "host-profile.local.json"
            rc = ops_cli_main([
                "init-profile",
                "--output", str(prof_path),
                "--host-id", "sym-mbp",
                "--display-name", "Symlink MBP",
                "--host-role", "consumer",
                "--repo-dir", str(REPO_ROOT),
                "--runtime-dir", str(current_link),
                "--python-bin", sys.executable,
                "--origin-plist", str(plist_path),
                "--origin-label", "com.syn.origin",
                "--state-dir", str(state_dir),
                "--output-dir", str(out_dir),
                "--skip-live-check",
                "--allow-unverified-offline-bootstrap",
            ])
            self.assertEqual(rc, 0)
            prof = json.loads(prof_path.read_text(encoding="utf-8"))
            self.assertEqual(prof["runtime_dir"], str(current_link))  # symlink preserved!
            self.assertEqual(prof["host_role"], "consumer")

            args_str = " ".join(argv).strip()
            started_iso = (datetime.now(timezone.utc) + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

            # 2) Live inspect with PID bound to rel_a -> verified, AND signed .local-host-probe.json embedded!
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(started_iso, args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rel_a), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                res1 = inspect_host(prof, write_snapshot=True, return_worktree_scopes=True)
            snap1 = res1["snapshot"]
            scopes1 = res1["worktree_scopes"]
            self.assertTrue(snap1["runtime"]["runtime_binding_verified"])
            self.assertTrue(snap1["runtime"]["runtime_dir_is_symlink"])
            self.assertTrue(snap1["runtime"]["live_cwd_matches_runtime_dir"])

            # Write valid signed .local-host-probe.json matching PID=4242 -> inspect_host embeds it!
            att = self._make_signed_probe_attestation(snap1, upgrade_tier="tier0_patch")
            atomic_write_json(out_dir / ".local-host-probe.json", att, mode=0o600)
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(started_iso, args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rel_a), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                snap_with_att = inspect_host(prof, write_snapshot=False)
            self.assertIsNotNone(snap_with_att.get("host_probe_attestation"))
            self.assertTrue(snap_with_att["host_probe_attestation"]["all_passed"])

            # Wrong PID -> fail-closed ignores stale attestation!
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=9999), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(started_iso, args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rel_a), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                snap_wrong_pid = inspect_host(prof, write_snapshot=False)
            self.assertIsNone(snap_wrong_pid.get("host_probe_attestation"))

            # 3) Swap runtime/current -> rel_b WITHOUT restarting PID (live_cwd still rel_a!) -> IMMEDIATELY caught!
            tmp_link = rt_parent / ".current-new"
            os.symlink(str(rel_b), str(tmp_link))
            os.replace(str(tmp_link), str(current_link))
            with mock.patch("ops.inspect_host._launchctl_pid", return_value=4242), \
                 mock.patch("ops.inspect_host._ps_process_info", return_value=(started_iso, args_str)), \
                 mock.patch("ops.inspect_host._live_process_cwd", return_value=rel_a), \
                 mock.patch("ops.inspect_host._http_probe", return_value=401):
                snap_stale_pid = inspect_host(prof, write_snapshot=False)
            self.assertFalse(snap_stale_pid["runtime"]["live_cwd_matches_runtime_dir"])
            self.assertFalse(snap_stale_pid["runtime"]["runtime_binding_verified"])
            self.assertIn("live_cwd_runtime_mismatch", snap_stale_pid["health"]["issues"])

            # 4) In-process refresh_host_ops(profile, snapshot=snap1, worktree_scopes=scopes1) avoids redundant inspect_host!
            with mock.patch("ops.mcp_ops.inspect_host") as m_insp:
                ref_out = refresh_host_ops(
                    prof,
                    snapshot=snap1,
                    worktree_scopes=scopes1,
                    no_materialize=True,
                    write_sync_probe=True,
                )
            m_insp.assert_not_called()
            self.assertTrue(ref_out["ok"])
            self.assertTrue(Path(ref_out["outputs"]["dashboard_html"]).is_file())
            self.assertTrue((state_dir / "sync-probes" / "sym-mbp.json").is_file())

    def test_35_single_pr_optional_git_main_commit_and_parallel_unittest_runner(self) -> None:
        """Verify optional git_main_commit in RELEASES.json and stdlib ops/parallel_unittest.py runner."""
        with tempfile.TemporaryDirectory(prefix="ops-b3-rel-") as td:
            root = Path(td).resolve()
            m_v2 = self._make_v2_manifest_dict("v066")
            rel_path = _write_json(root / "RELEASES.json", {
                "schema_version": 1,
                "acceptance_contract_version": "v2",
                "current_stable": "0.6.6",
                "releases": {
                    "0.6.6": {
                        "version": "0.6.6",
                        "status": "approved_production",
                        "tag": "v0.6.6",
                        "git_main_commit": None,
                        "version_dir": "versions/0.6.6",
                        "snapshot_id": "syn-0.6.6",
                        "source_content_fingerprint": "1" * 64,
                        "candidate_fingerprint": m_v2["content_fingerprint"],
                        "rollback_fingerprint": "2" * 64,
                        "payload_file_count": 70,
                        **{k: m_v2[k] for k in ("manifest_schema_version", "code_fingerprint", "requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest", "tool_schema_digests", "domain_code_digests")},
                    }
                },
            })
            loaded = load_releases(rel_path)
            self.assertEqual(loaded["current_stable"], "0.6.6")
            self.assertIsNone(loaded["releases"]["0.6.6"]["git_main_commit"])

            # Invalid git_main_commit string still rejected fail-closed!
            bad_rel = _write_json(root / "BAD_RELEASES.json", {
                **loaded,
                "releases": {
                    "0.6.6": {**loaded["releases"]["0.6.6"], "git_main_commit": "not-a-sha"},
                },
            })
            with self.assertRaises(ValueError):
                load_releases(bad_rel)

            # Verify ops/parallel_unittest.py runs passing and failing targets cleanly with zero external deps
            tdir = root / "tmod"
            tdir.mkdir()
            (tdir / "test_pass_a.py").write_text(
                "import unittest\nclass A(unittest.TestCase):\n    def test_ok(self): self.assertEqual(1+1, 2)\n",
                encoding="utf-8",
            )
            (tdir / "test_pass_b.py").write_text(
                "import unittest\nclass B(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n",
                encoding="utf-8",
            )
            p_ok = subprocess.run(
                [
                    sys.executable, "-B", str(REPO_ROOT / "ops" / "parallel_unittest.py"),
                    "--cwd", str(tdir), "--discover", ".", "--workers", "2", "--json",
                ],
                capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            j_ok = json.loads(p_ok.stdout)
            self.assertTrue(j_ok["ok"])
            self.assertEqual(j_ok["target_count"], 2)

            (tdir / "test_fail_c.py").write_text(
                "import unittest\nclass C(unittest.TestCase):\n    def test_bad(self): self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )
            p_fail = subprocess.run(
                [
                    sys.executable, "-B", str(REPO_ROOT / "ops" / "parallel_unittest.py"),
                    "--cwd", str(tdir), "--discover", ".", "--workers", "2", "--json",
                ],
                capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            self.assertEqual(p_fail.returncode, 1)
            j_fail = json.loads(p_fail.stdout)
            self.assertFalse(j_fail["ok"])
            self.assertEqual(j_fail["failed_count"], 1)

    def test_36_real_v066_manifest_v2_inspect_and_record_auto_binding(self) -> None:
        """End-to-end integration: inspect_host on real versions/0.6.6 manifest v2 collects all v2 digests and record auto-binds them."""
        v066_src = REPO_ROOT / "versions" / "0.6.6"
        if not (v066_src / "BUILD_SPEC.json").is_file():
            self.skipTest("versions/0.6.6 not present")
        with tempfile.TemporaryDirectory(prefix="ops-b3-v066-") as td:
            root = Path(td).resolve()
            spec = json.loads((v066_src / "BUILD_SPEC.json").read_text(encoding="utf-8"))
            built_out = root / "built-066"
            cmd = [
                sys.executable, "-B", str(v066_src / "tools" / "build_file_release.py"),
                "--source", str(v066_src), "--output", str(built_out),
                "--snapshot-id", spec["snapshot_id"],
            ]
            for item in spec["include"]:
                cmd.extend(["--include", item])
            subprocess.run(cmd, check=True, capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})

            base = root / "h066"
            rt_old, _, argv_old = self._build_v2_fixture(base)
            # Replace runtime dir with real v0.6.6 candidate bundle!
            shutil.rmtree(rt_old)
            shutil.copytree(built_out / "candidate", rt_old)
            state_dir = root / "state"
            out_dir = root / "out"
            prof_path = _write_json(root / "prof.json", {
                "host_id": "real-066", "display_name": "Real 0.6.6 Host", "host_role": "consumer",
                "runtime_dir": str(rt_old), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            })
            prof = json.loads(prof_path.read_text(encoding="utf-8"))
            snap = inspect_host(prof, direct_argv=argv_old, skip_live_service_checks=True)
            rt_sec = snap["runtime"]
            self.assertEqual(rt_sec["manifest_schema_version"], 2)
            self.assertEqual(rt_sec["release_version"], "0.6.6")
            self.assertEqual(rt_sec["content_fingerprint"], spec["candidate_fingerprint"])
            self.assertEqual(rt_sec["requirements_sha256"], spec["requirements_sha256"])
            self.assertEqual(rt_sec["server_wiring_digest"], spec["server_wiring_digest"])
            self.assertEqual(rt_sec["history_core_digest"], spec["history_core_digest"])
            if "export_protocol_digest" in spec:
                self.assertEqual(rt_sec["export_protocol_digest"], spec["export_protocol_digest"])
            self.assertEqual(rt_sec["tool_schema_digests"], spec["tool_schema_digests"])
            self.assertEqual(rt_sec["domain_code_digests"], spec["domain_code_digests"])
            self.assertEqual(rt_sec["active_tool_tier"], "14")
            self.assertEqual(rt_sec["active_tool_schema_digest"], spec["tool_schema_digests"]["14"])

            # Render acceptance-targets and record via --target-file -> v2 digests auto-bound!
            model = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), self.releases_doc)
            write_dashboard_outputs(model, out_dir)
            frozen_t = root / "targets-066-frozen.json"
            shutil.copy2(out_dir / "acceptance-targets.json", frozen_t)
            rc = ops_cli_main([
                "record", "--profile", str(prof_path), "--host-id", "real-066",
                "--target-file", str(frozen_t),
                "--target-type", "capability", "--capability-id", "project_files_read",
                "--tested-project", "proj-a",
                "--verified-at", snap["captured_at_utc"],
                "--verdict", "passed_real", "--evidence-tier", "real_chatgpt_business",
                "--verifier-role", "independent", "--verified-by", "codex",
                "--sample-summary", "v066 files ok", "--report-path", "private/v066.md",
            ])
            self.assertEqual(rc, 0)
            rec_files = list((state_dir / "acceptance" / "real-066").glob("*.json"))
            self.assertEqual(len(rec_files), 1)
            rec_doc = json.loads(rec_files[0].read_text(encoding="utf-8"))
            self.assertEqual(rec_doc["verified_domain_code_digest"], spec["domain_code_digests"]["project_files_read"])
            self.assertEqual(rec_doc["verified_requirements_sha256"], spec["requirements_sha256"])
            self.assertEqual(rec_doc["verified_tool_schema_digest"], spec["tool_schema_digests"]["14"])
            self.assertEqual(rec_doc["verified_server_wiring_digest"], spec["server_wiring_digest"])
            self.assertEqual(rec_doc["verified_core_auth_digest"], spec["domain_code_digests"]["core_auth"])

    def _extract_workflow_python_block(self, workflow_rel: str, step_name_substring: str) -> str:
        """Extract the exact verbatim Python heredoc from a GitHub Actions workflow step."""
        import textwrap

        lines = (REPO_ROOT / workflow_rel).read_text(encoding="utf-8").splitlines()
        step_idx = None
        for idx, line in enumerate(lines):
            if f"- name:" in line and step_name_substring in line:
                step_idx = idx
                break
        self.assertIsNotNone(step_idx, f"Step {step_name_substring!r} not found in {workflow_rel}")
        assert step_idx is not None
        start = None
        for idx in range(step_idx, len(lines)):
            if "<<'PY'" in lines[idx]:
                start = idx + 1
                break
        self.assertIsNotNone(start, f"Python heredoc not found in step {step_name_substring!r}")
        assert start is not None
        end = None
        for idx in range(start, len(lines)):
            if lines[idx].strip() == "PY":
                end = idx
                break
        self.assertIsNotNone(end, f"Heredoc terminator PY not found in step {step_name_substring!r}")
        assert end is not None
        return textwrap.dedent("\n".join(lines[start:end])) + "\n"

    def test_37_r2_p1_01_fail_closed_v2_manifest_authenticity_and_partial_digest_rejection(self) -> None:
        """R2 P1-01: forged v2 manifest metadata, partial digests, and missing live_core_auth fail closed."""
        v066_src = REPO_ROOT / "versions" / "0.6.6"
        if not (v066_src / "BUILD_SPEC.json").is_file():
            self.skipTest("versions/0.6.6 not present")
        with tempfile.TemporaryDirectory(prefix="ops-r2-p101-") as td:
            root = Path(td).resolve()
            spec = json.loads((v066_src / "BUILD_SPEC.json").read_text(encoding="utf-8"))
            built_out = root / "built-066"
            cmd = [
                sys.executable, "-B", str(v066_src / "tools" / "build_file_release.py"),
                "--source", str(v066_src), "--output", str(built_out),
                "--snapshot-id", spec["snapshot_id"],
            ]
            for item in spec["include"]:
                cmd.extend(["--include", item])
            subprocess.run(cmd, check=True, capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})

            cand_orig = built_out / "candidate"
            rb_manifest = json.loads((built_out / "rollback" / "manifest.json").read_text(encoding="utf-8"))
            cand_manifest = json.loads((cand_orig / "manifest.json").read_text(encoding="utf-8"))
            # Positive control: authentic candidate passes verify_runtime_payload
            self.assertEqual(verify_runtime_payload(cand_orig)["content_fingerprint"], spec["candidate_fingerprint"])

            # Attack 1: Forged domain_code_digests["native_file_save"] (rollback digest on unchanged candidate bytes)
            forged_dom = root / "forged-domain"
            shutil.copytree(cand_orig, forged_dom)
            m1 = json.loads(json.dumps(cand_manifest))
            m1["domain_code_digests"]["native_file_save"] = rb_manifest["domain_code_digests"]["native_file_save"]
            (forged_dom / "manifest.json").write_text(json.dumps(m1, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                verify_runtime_payload(forged_dom)

            # inspect_host also rejects forged domain digest -> verified_clean=False, runtime_binding_verified=False
            base = root / "host-forged"
            rt_dir, _, argv = self._build_v2_fixture(base)
            shutil.rmtree(rt_dir)
            shutil.copytree(forged_dom, rt_dir)
            prof = {
                "host_id": "forged-h", "display_name": "Forged Host", "host_role": "consumer",
                "repo_dir": str(REPO_ROOT),
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(root / "state"), "output_dir": str(root / "out"),
            }
            snap_forged = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True, write_snapshot=False)
            self.assertFalse(snap_forged["runtime"]["verified_clean"])
            self.assertFalse(snap_forged["runtime"]["runtime_binding_verified"])
            self.assertFalse(snap_forged["health"]["ok"])

            # Attack 2: Truncated domain_code_modules["native_file_save"] with matching recomputed digest -> rejected!
            forged_mod = root / "forged-modules"
            shutil.copytree(cand_orig, forged_mod)
            m2 = json.loads(json.dumps(cand_manifest))
            row_by_path = {r["path"]: r for r in m2["files"]}
            m2["domain_code_modules"]["native_file_save"] = ["peters_mcp/file_config.py"]
            raw_dom = (json.dumps([row_by_path["peters_mcp/file_config.py"]], ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
            import hashlib
            m2["domain_code_digests"]["native_file_save"] = hashlib.sha256(raw_dom).hexdigest()
            (forged_mod / "manifest.json").write_text(json.dumps(m2, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                verify_runtime_payload(forged_mod)

            # Attack 3: Strip manifest_schema_version (v2 -> v1 downgrade on bundle containing _version.py) -> rejected!
            forged_strip = root / "forged-strip"
            shutil.copytree(cand_orig, forged_strip)
            m3 = json.loads(json.dumps(cand_manifest))
            m3.pop("manifest_schema_version", None)
            (forged_strip / "manifest.json").write_text(json.dumps(m3, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                verify_runtime_payload(forged_strip)

            # Attack 4: Forged tool_schema_digests["27"] on matching content_fingerprint -> rejected by repo cross-check!
            forged_schema = root / "forged-schema"
            shutil.copytree(cand_orig, forged_schema)
            m4 = json.loads(json.dumps(cand_manifest))
            m4["tool_schema_digests"]["27"] = sha256_canonical("forged-tier-27")
            (forged_schema / "manifest.json").write_text(json.dumps(m4, indent=2) + "\n", encoding="utf-8")
            shutil.rmtree(rt_dir)
            shutil.copytree(forged_schema, rt_dir)
            snap_schema = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True, write_snapshot=False)
            self.assertFalse(snap_schema["runtime"]["verified_clean"])
            self.assertIn("runtime_manifest_metadata_mismatch", snap_schema["health"]["issues"])

            # Attack 5: Incomplete v2 metadata (missing export_protocol_digest OR 1-entry tool_schema_digests)
            m_no_exp = self._make_v2_manifest_dict("no-exp")
            m_no_exp.pop("export_protocol_digest")
            self.assertFalse(has_complete_v2_digests(m_no_exp))
            self.assertEqual(classify_upgrade_tier(self._make_v2_manifest_dict("base"), m_no_exp)["tier"], "tier2_major")

            m_one_tier = self._make_v2_manifest_dict("one-tier")
            m_one_tier["tool_schema_digests"] = {"14": m_one_tier["tool_schema_digests"]["14"]}
            self.assertFalse(has_complete_v2_digests(m_one_tier))
            self.assertEqual(classify_upgrade_tier(self._make_v2_manifest_dict("base"), m_one_tier)["tier"], "tier2_major")

            # validate_host_probe_attestation rejects partial 1-entry live_tool_schema_digests (never skips schema check!)
            base_rt_dir, _, base_argv = self._build_v2_fixture(root / "att-h2")
            att_prof = {
                "host_id": "att-h", "display_name": "Att Host", "host_role": "consumer",
                "runtime_dir": str(base_rt_dir), "python_bin": sys.executable,
                "state_dir": str(root / "att-state"), "output_dir": str(root / "att-out"),
            }
            live_s = inspect_host(att_prof, direct_argv=base_argv, skip_live_service_checks=True)
            m_full = self._make_v2_manifest_dict("full")
            live_s["runtime"].update({
                "content_fingerprint": m_full["content_fingerprint"],
                "manifest_schema_version": 2,
                "tool_schema_digests": m_full["tool_schema_digests"],
                "active_tool_tier": "27",
                "active_tool_schema_digest": m_full["tool_schema_digests"]["27"],
            })
            good_att = self._make_signed_probe_attestation(live_s, upgrade_tier="tier0_patch")
            self.assertIsNotNone(validate_host_probe_attestation(
                good_att,
                host_id="att-h",
                live_rt_fp=m_full["content_fingerprint"],
                live_pid=live_s["runtime"]["pid"],
                live_security_fp=live_s["policy"]["host_security_boundary_digest"],
                live_tool_schema_digests=m_full["tool_schema_digests"],
                live_active_tool_tier="27",
                require_self_sha256=False,
            ))
            # Partial tool_schema_digests missing active tier "27" MUST fail closed -> None!
            self.assertIsNone(validate_host_probe_attestation(
                good_att,
                host_id="att-h",
                live_rt_fp=m_full["content_fingerprint"],
                live_pid=live_s["runtime"]["pid"],
                live_security_fp=live_s["policy"]["host_security_boundary_digest"],
                live_tool_schema_digests={"14": m_full["tool_schema_digests"]["14"]},
                live_active_tool_tier="27",
                require_self_sha256=False,
            ))

            # Attack 6: Missing live core_auth digest MUST invalidate cross-version passed_real (never stay green!)
            now = datetime.now(timezone.utc)
            st_dir = root / "st-core"
            m_a = self._make_v2_manifest_dict("v-a")
            m_b = self._make_v2_manifest_dict("v-b")
            m_b["domain_code_digests"]["project_files_read"] = m_a["domain_code_digests"]["project_files_read"]
            m_b["requirements_sha256"] = m_a["requirements_sha256"]
            m_b["tool_schema_digests"] = dict(m_a["tool_schema_digests"])
            m_b["server_wiring_digest"] = m_a["server_wiring_digest"]
            m_b["domain_code_digests"].pop("core_auth")  # missing core_auth!
            snap_no_auth = json.loads(json.dumps(live_s))
            snap_no_auth["host_id"] = "no-auth"
            snap_no_auth["snapshot_seq"] = 1
            snap_no_auth["captured_at_utc"] = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            snap_no_auth["runtime"].update({
                "content_fingerprint": m_b["content_fingerprint"],
                "manifest_schema_version": 2,
                "code_fingerprint": m_b["code_fingerprint"],
                "requirements_sha256": m_b["requirements_sha256"],
                "server_wiring_digest": m_b["server_wiring_digest"],
                "history_core_digest": m_b["history_core_digest"],
                "export_protocol_digest": m_b["export_protocol_digest"],
                "tool_schema_digests": m_b["tool_schema_digests"],
                "active_tool_tier": "14",
                "active_tool_schema_digest": m_b["tool_schema_digests"]["14"],
                "domain_code_digests": m_b["domain_code_digests"],
            })
            atomic_write_json(st_dir / "hosts" / "no-auth" / "snapshot.json", with_self_sha256(snap_no_auth), mode=0o600)
            write_acceptance_record(st_dir, {
                "host_id": "no-auth", "target_type": "capability", "capability_id": "project_files_read",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_a["content_fingerprint"],
                "verified_policy_digest": snap_no_auth["policy"]["host_security_boundary_digest"],
                "verified_item_scope_digest": snap_no_auth["capabilities"]["project_files_read"]["capability_scope_digest"],
                "verified_domain_code_digest": m_a["domain_code_digests"]["project_files_read"],
                "verified_requirements_sha256": m_a["requirements_sha256"],
                "verified_tool_schema_digest": m_a["tool_schema_digests"]["14"],
                "verified_server_wiring_digest": m_a["server_wiring_digest"],
                "verified_core_auth_digest": m_a["domain_code_digests"]["core_auth"],
                "tested_projects": ["proj-a"], "sample_summary": "ok", "report_path": "private/r.md",
            })
            mod_no_auth = compute_dashboard_model(load_state_bundle(st_dir, materialize_icloud=False), self.releases_doc, now_utc=now)
            cap_ev = mod_no_auth["hosts"][0]["capabilities"]["project_files_read"]
            self.assertEqual(cap_ev["acceptance_status"], "stale")
            self.assertTrue(any(r.startswith("runtime_version_changed:") for r in cap_ev["stale_reasons"]))

            # Attack 7: Forged synced snapshot whose v2 domain_code_digests contradicts RELEASES.json -> rejected!
            m_reg = self._make_v2_manifest_dict("reg-066")
            rel_with_v2 = json.loads(json.dumps(self.releases_doc))
            rel_with_v2["current_stable"] = "0.6.6"
            rel_with_v2["releases"]["0.6.6"] = {
                "version": "0.6.6", "status": "approved_production", "tag": "v0.6.6", "git_main_commit": None,
                "version_dir": "versions/0.6.5", "snapshot_id": "syn-066",
                "source_content_fingerprint": sha256_canonical("src-066"),
                "candidate_fingerprint": m_reg["content_fingerprint"],
                "rollback_fingerprint": sha256_canonical("rb-066"),
                "payload_file_count": 70,
                **{k: m_reg[k] for k in ("manifest_schema_version", "code_fingerprint", "requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest", "tool_schema_digests", "domain_code_digests")},
            }
            snap_bad_reg = json.loads(json.dumps(live_s))
            snap_bad_reg["host_id"] = "bad-reg"
            snap_bad_reg["snapshot_seq"] = 1
            snap_bad_reg["captured_at_utc"] = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            tampered_doms = dict(m_reg["domain_code_digests"])
            tampered_doms["native_file_save"] = sha256_canonical("forged-domain")
            snap_bad_reg["runtime"].update({
                "content_fingerprint": m_reg["content_fingerprint"],
                "manifest_schema_version": 2,
                "code_fingerprint": m_reg["code_fingerprint"],
                "requirements_sha256": m_reg["requirements_sha256"],
                "server_wiring_digest": m_reg["server_wiring_digest"],
                "history_core_digest": m_reg["history_core_digest"],
                "export_protocol_digest": m_reg["export_protocol_digest"],
                "tool_schema_digests": m_reg["tool_schema_digests"],
                "active_tool_tier": "14",
                "active_tool_schema_digest": m_reg["tool_schema_digests"]["14"],
                "domain_code_digests": tampered_doms,
            })
            signed_bad_reg = with_self_sha256(snap_bad_reg)
            st_bad_reg = root / "st-bad-reg"
            atomic_write_json(st_bad_reg / "hosts" / "bad-reg" / "snapshot.json", signed_bad_reg, mode=0o600)
            mod_bad_reg = compute_dashboard_model(load_state_bundle(st_bad_reg, materialize_icloud=False), rel_with_v2, now_utc=now)
            self.assertTrue(any(w["code"] == "runtime_v2_metadata_mismatch" for w in mod_bad_reg["hosts"][0]["sync_warnings"]))
            rc_bad = check_host_release(rel_with_v2, signed_bad_reg, now_utc=now)
            self.assertFalse(rc_bad["up_to_date"])
            self.assertEqual(rc_bad["action_required"], "investigate_runtime_binding")

    def test_38_r2_p1_03_multihop_consumer_tier_carryover_and_canary_discharge(self) -> None:
        """R2 P1-03: v0.6.5(v1) -> v0.6.6(Tier 2, no canary) -> v0.6.7(Tier 0) keeps pending=1 until canary discharged."""
        with tempfile.TemporaryDirectory(prefix="ops-r2-p103-") as td:
            root = Path(td).resolve()
            rt_dir, _, argv = self._build_v2_fixture(root / "h-mh")
            state_dir = root / "state"
            out_dir = root / "out"
            prof = {
                "host_id": "mbp-mh", "display_name": "MBP MultiHop", "host_role": "consumer",
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            base_snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
            pol_fp = base_snap["policy"]["host_security_boundary_digest"]

            # Releases:
            # - 0.6.5: legacy v1 (NO v2 digests!)
            # - 0.6.6: v2 baseline
            # - 0.6.7: Tier 0 patch vs 0.6.6 (only non_public_content_redaction + agent_history redaction changed)
            # - 0.6.8: Tier 1 core vs 0.6.7 (project_files_read changed)
            # - 0.6.9: Tier 0 patch vs 0.6.8 (comment/redaction tweak only, still carries 0.6.8's Tier 1 change!)
            fp_065 = self.releases_doc["releases"]["0.6.5"]["candidate_fingerprint"]
            m_066 = self._make_v2_manifest_dict("mh-066")
            m_067 = json.loads(json.dumps(m_066))
            m_067["content_fingerprint"] = sha256_canonical("mh-067:fp")
            m_067["code_fingerprint"] = sha256_canonical("mh-067:code")
            m_067["domain_code_digests"]["non_public_content_redaction"] = sha256_canonical("mh-067:red")
            m_067["domain_code_digests"]["agent_history"] = sha256_canonical("mh-067:ah")

            m_068 = json.loads(json.dumps(m_067))
            m_068["content_fingerprint"] = sha256_canonical("mh-068:fp")
            m_068["code_fingerprint"] = sha256_canonical("mh-068:code")
            m_068["domain_code_digests"]["project_files_read"] = sha256_canonical("mh-068:pfr")

            m_069 = json.loads(json.dumps(m_068))
            m_069["content_fingerprint"] = sha256_canonical("mh-069:fp")
            m_069["code_fingerprint"] = sha256_canonical("mh-069:code")
            m_069["domain_code_digests"]["non_public_content_redaction"] = sha256_canonical("mh-069:red")

            rel = json.loads(json.dumps(self.releases_doc))
            for ver, m in (("0.6.6", m_066), ("0.6.7", m_067), ("0.6.8", m_068), ("0.6.9", m_069)):
                rel["releases"][ver] = {
                    "version": ver, "status": "approved_production", "tag": f"v{ver}", "git_main_commit": None,
                    "version_dir": "versions/0.6.5", "snapshot_id": f"syn-{ver}",
                    "source_content_fingerprint": sha256_canonical(f"src-{ver}"),
                    "candidate_fingerprint": m["content_fingerprint"],
                    "rollback_fingerprint": sha256_canonical(f"rb-{ver}"),
                    "payload_file_count": 70,
                    **{k: m[k] for k in ("manifest_schema_version", "code_fingerprint", "requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest", "unmapped_entrypoints_digest", "unmapped_other_code_digest", "tool_schema_digests", "domain_code_digests")},
                }

            # Seed v1 0.6.5 independent passed_real records on ALL authorized cells (NO v2 sub-digests!)
            for pid, src_map in base_snap["project_sources"].items():
                for sid, cell in src_map.items():
                    if cell.get("authorized"):
                        write_acceptance_record(state_dir, {
                            "host_id": "mbp-mh", "target_type": "repo_agent", "project_id": pid, "source_id": sid,
                            "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                            "verifier_role": "independent", "verified_by": "codex",
                            "verified_at_utc": t0.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                            "verified_runtime_fingerprint": fp_065,
                            "verified_policy_digest": pol_fp,
                            "verified_item_scope_digest": cell["item_scope_digest"],
                            "sample_summary": "v065 ok", "report_path": "private/r.md",
                        })
            for cid, cap in base_snap["capabilities"].items():
                if cid != "agent_history" and cap.get("enabled"):
                    write_acceptance_record(state_dir, {
                        "host_id": "mbp-mh", "target_type": "capability", "capability_id": cid,
                        "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                        "verifier_role": "independent", "verified_by": "codex",
                        "verified_at_utc": t0.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "verified_runtime_fingerprint": fp_065,
                        "verified_policy_digest": pol_fp,
                        "verified_item_scope_digest": cap["capability_scope_digest"],
                        "tested_projects": list(cap.get("authorized_project_ids") or ["proj-a"]),
                        "sample_summary": "v065 ok", "report_path": "private/r.md",
                    })
            for chk in ("unauthorized_project_isolation", "private_exclude_isolation", "revocation_and_denied_threads", "non_public_content_redaction"):
                write_acceptance_record(state_dir, {
                    "host_id": "mbp-mh", "target_type": "negative_security", "check_id": chk,
                    "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                    "verifier_role": "independent", "verified_by": "codex",
                    "verified_at_utc": t0.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                    "verified_runtime_fingerprint": fp_065,
                    "verified_policy_digest": pol_fp,
                    "verified_item_scope_digest": pol_fp,
                    "sample_summary": "v065 ok", "report_path": "private/r.md",
                })

            def _publish_hop(ver: str, m: dict, seq: int, att_tier: str, ts: datetime) -> None:
                rel["current_stable"] = ver
                s = json.loads(json.dumps(base_snap))
                s["snapshot_seq"] = seq
                s["captured_at_utc"] = ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                s["runtime"].update({
                    "content_fingerprint": m["content_fingerprint"],
                    "manifest_schema_version": 2,
                    "code_fingerprint": m["code_fingerprint"],
                    "requirements_sha256": m["requirements_sha256"],
                    "server_wiring_digest": m["server_wiring_digest"],
                    "history_core_digest": m["history_core_digest"],
                    "export_protocol_digest": m["export_protocol_digest"],
                    "unmapped_entrypoints_digest": m["unmapped_entrypoints_digest"],
                    "unmapped_other_code_digest": m["unmapped_other_code_digest"],
                    "tool_schema_digests": m["tool_schema_digests"],
                    "active_tool_tier": "14",
                    "active_tool_schema_digest": m["tool_schema_digests"]["14"],
                    "domain_code_digests": m["domain_code_digests"],
                })
                att = self._make_signed_probe_attestation(s, upgrade_tier=att_tier)
                s["host_probe_attestation"] = {k: v for k, v in att.items() if k != "self_sha256"}
                atomic_write_json(state_dir / "hosts" / "mbp-mh" / "snapshot.json", with_self_sha256(s), mode=0o600)

            # Hop 1: 0.6.5 -> 0.6.6 (Tier 2, NO canary) => pending=1 release_canary(tier2_major)
            t1 = t0 + timedelta(minutes=1)
            _publish_hop("0.6.6", m_066, 2, "tier2_major", t1)
            mod_1 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=t1)
            self.assertEqual(mod_1["summary"]["pending_target_count"], 1)
            self.assertEqual(mod_1["acceptance_targets"][0]["target_type"], "release_canary")
            self.assertEqual(mod_1["acceptance_targets"][0]["canary_tier"], "tier2_major")

            # Hop 2: 0.6.6 -> 0.6.7 (Tier 0 vs 0.6.6, STILL NO canary on 0.6.6!) => MUST stay pending=1 tier2_major!
            t2 = t0 + timedelta(minutes=2)
            _publish_hop("0.6.7", m_067, 3, "tier0_patch", t2)
            mod_2 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=t2)
            self.assertEqual(mod_2["summary"]["pending_target_count"], 1)
            self.assertEqual(mod_2["acceptance_targets"][0]["target_type"], "release_canary")
            self.assertEqual(mod_2["acceptance_targets"][0]["canary_tier"], "tier2_major")
            self.assertEqual(mod_2["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "stale")

            # Negative control: failed canary after passed canary on 0.6.6 does NOT discharge 0.6.6!
            write_acceptance_record(state_dir, {
                "host_id": "mbp-mh", "target_type": "release_canary",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "owner",
                "verified_at_utc": (t1 + timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_066["content_fingerprint"],
                "verified_policy_digest": pol_fp, "verified_item_scope_digest": pol_fp,
                "canary_tier": "tier2_major", "sample_summary": "pass1", "report_path": "private/c1.md",
            })
            write_acceptance_record(state_dir, {
                "host_id": "mbp-mh", "target_type": "release_canary",
                "verdict": "failed", "failure_reason": "capability_failure",
                "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "owner",
                "verified_at_utc": (t1 + timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_066["content_fingerprint"],
                "verified_policy_digest": pol_fp, "verified_item_scope_digest": pol_fp,
                "canary_tier": "tier2_major", "sample_summary": "fail", "report_path": "private/c2.md",
            })
            mod_2_fail = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=t2)
            self.assertEqual(mod_2_fail["summary"]["pending_target_count"], 1)
            self.assertEqual(mod_2_fail["acceptance_targets"][0]["canary_tier"], "tier2_major")

            # Now genuinely discharge 0.6.6 with a newer passed_real canary -> 0.6.7 (Tier 0 vs 0.6.6) clears to pending=0!
            write_acceptance_record(state_dir, {
                "host_id": "mbp-mh", "target_type": "release_canary",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "owner",
                "verified_at_utc": (t1 + timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_066["content_fingerprint"],
                "verified_policy_digest": pol_fp, "verified_item_scope_digest": pol_fp,
                "canary_tier": "tier2_major", "sample_summary": "discharged", "report_path": "private/c3.md",
            })
            mod_2_ok = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=t2)
            self.assertEqual(mod_2_ok["summary"]["pending_target_count"], 0)
            self.assertEqual(mod_2_ok["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "consumer_verified")

            # Hop 3: 0.6.7 -> 0.6.8 (Tier 1, NO canary) -> 0.6.9 (Tier 0 vs 0.6.8) => MUST require tier1_core canary!
            t3 = t0 + timedelta(minutes=3)
            _publish_hop("0.6.9", m_069, 4, "tier0_patch", t3)
            mod_3 = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=t3)
            self.assertEqual(mod_3["summary"]["pending_target_count"], 1)
            self.assertEqual(mod_3["acceptance_targets"][0]["target_type"], "release_canary")
            self.assertEqual(mod_3["acceptance_targets"][0]["canary_tier"], "tier1_core")

    def test_39_r2_p1_08_cached_refresh_host_ops_enforces_actual_destination_boundary(self) -> None:
        """R2 P1-08: cached refresh_host_ops validates actual output_dir_override before any write; rejects tampered scopes."""
        with tempfile.TemporaryDirectory(prefix="ops-r2-p108-") as td:
            root = Path(td).resolve()
            rt_dir, _, argv = self._build_v2_fixture(root / "h-p108")
            state_dir = root / "state"
            out_dir = root / "out-default"
            safe_alt = root / "out-alt-safe"
            exposed_alt = root / "h-p108" / "workspaces" / "proj-a" / "exposed-dashboard"
            prof = {
                "host_id": "p108-h", "display_name": "P108 Host", "host_role": "consumer",
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            insp = inspect_host(
                prof, direct_argv=argv, skip_live_service_checks=True,
                write_snapshot=True, return_worktree_scopes=True,
            )
            snap = insp["snapshot"]
            scopes = insp["worktree_scopes"]

            # 1) Exposed alternate output_dir WITHOUT worktree_scopes: boundary check MUST block BEFORE writer runs!
            rel_path = REPO_ROOT / "RELEASES.json"
            with mock.patch("ops.mcp_ops.write_dashboard_outputs") as writer_spy:
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof,
                        releases_path=rel_path,
                        snapshot=snap,
                        output_dir_override=exposed_alt,
                        direct_argv=argv,
                        skip_live_service_checks=True,
                    )
                self.assertEqual(writer_spy.call_count, 0)
            self.assertFalse(exposed_alt.exists())

            # 2) Safe alternate output_dir WITHOUT worktree_scopes: MUST invoke verify_profile_write_boundaries on safe_alt!
            real_verify = verify_profile_write_boundaries
            seen_outputs: list[Path | None] = []

            def _spy_verify(*args, **kwargs):
                seen_outputs.append(kwargs.get("output_dir_override"))
                return real_verify(*args, **kwargs)

            with mock.patch("ops.mcp_ops.verify_profile_write_boundaries", side_effect=_spy_verify):
                res_alt = refresh_host_ops(
                    prof,
                    releases_path=rel_path,
                    snapshot=snap,
                    output_dir_override=safe_alt,
                    direct_argv=argv,
                    skip_live_service_checks=True,
                )
            self.assertEqual(len(seen_outputs), 1)
            self.assertEqual(seen_outputs[0], safe_alt)
            self.assertTrue(Path(res_alt["outputs"]["dashboard_html"]).is_file())

            # 3) Exact cryptographically bound default output_dir WITHOUT worktree_scopes: skips redundant inspect!
            with mock.patch("ops.mcp_ops.inspect_host", side_effect=AssertionError("redundant inspect_host")):
                res_same = refresh_host_ops(
                    prof,
                    releases_path=rel_path,
                    snapshot=snap,
                    direct_argv=argv,
                    skip_live_service_checks=True,
                )
            self.assertTrue(Path(res_same["outputs"]["dashboard_html"]).is_file())

            # 4) Truncated/tampered worktree_scopes=[] MUST fail closed on refresh_host_ops & render_host_ops!
            with mock.patch("ops.mcp_ops.write_dashboard_outputs") as writer_spy2:
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof,
                        releases_path=rel_path,
                        snapshot=snap,
                        worktree_scopes=[],
                        output_dir_override=exposed_alt,
                    )
                with self.assertRaises(RuntimeError):
                    render_host_ops(
                        profile=prof,
                        output_dir=exposed_alt,
                        releases_path=rel_path,
                        verified_snapshot=snap,
                        verified_worktree_scopes=[],
                    )
                self.assertEqual(writer_spy2.call_count, 0)
            # Authentic worktree_scopes catches exposed_alt too without spawning inspect_host!
            with mock.patch("ops.inspect_host.inspect_host", side_effect=AssertionError("should not inspect")):
                with self.assertRaises(RuntimeError):
                    verify_profile_write_boundaries(
                        prof,
                        output_dir_override=exposed_alt,
                        direct_argv=argv,
                        verified_snapshot=snap,
                        verified_worktree_scopes=scopes,
                    )

    def test_40_r2_p1_09_release_asset_workflow_tag_binding_and_no_overwrite(self) -> None:
        """R2 P1-09: release-asset.yml binds exact existing tag, refuses absent/mismatched tags and differing overwrites."""
        wf_text = (REPO_ROOT / ".github" / "workflows" / "release-asset.yml").read_text(encoding="utf-8")
        self.assertIn("fetch-depth: 0", wf_text)
        self.assertNotIn("--clobber", wf_text)
        self.assertIn("--verify-tag", wf_text)

        resolve_code = self._extract_workflow_python_block(
            ".github/workflows/release-asset.yml", "Resolve exact existing release tag"
        )
        publish_code = self._extract_workflow_python_block(
            ".github/workflows/release-asset.yml", "Attach verified assets to GitHub Release"
        )

        with tempfile.TemporaryDirectory(prefix="ops-r2-p109-") as td:
            root = Path(td).resolve()
            bare = root / "origin.git"
            bare.mkdir()
            _git(bare, "init", "--bare")

            repo = root / "repo"
            _init_git_repo(repo)
            _git(repo, "remote", "add", "origin", str(bare))

            # Commit 1: registered v0.6.5 (tagged!)
            spec_065 = {
                "snapshot_id": "syn-065",
                "include": ["a.py"],
                "source_content_fingerprint": sha256_canonical("s065"),
                "candidate_fingerprint": sha256_canonical("c065"),
                "rollback_fingerprint": sha256_canonical("r065"),
            }
            _write_json(repo / "versions" / "0.6.5" / "BUILD_SPEC.json", spec_065)
            rel_c1 = {
                "schema_version": 1,
                "current_stable": "0.6.5",
                "releases": {
                    "0.6.5": {
                        "version": "0.6.5", "tag": "v0.6.5", "git_main_commit": None,
                        "version_dir": "versions/0.6.5", "payload_file_count": 3,
                        **{k: spec_065[k] for k in ("snapshot_id", "source_content_fingerprint", "candidate_fingerprint", "rollback_fingerprint")},
                    },
                },
            }
            _write_json(repo / "RELEASES.json", rel_c1)
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "release 0.6.5")
            c1 = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            _git(repo, "tag", "-a", "v0.6.5", "-m", "v0.6.5")
            _git(repo, "push", "origin", "main", "--tags")

            # Commit 2 on main: adds 0.6.6 to RELEASES.json WITHOUT creating git tag v0.6.6!
            spec_066 = {
                "snapshot_id": "syn-066",
                "include": ["a.py"],
                "source_content_fingerprint": sha256_canonical("s066"),
                "candidate_fingerprint": sha256_canonical("c066"),
                "rollback_fingerprint": sha256_canonical("r066"),
            }
            _write_json(repo / "versions" / "0.6.6" / "BUILD_SPEC.json", spec_066)
            rel_c2 = json.loads(json.dumps(rel_c1))
            rel_c2["current_stable"] = "0.6.6"
            rel_c2["releases"]["0.6.6"] = {
                "version": "0.6.6", "tag": "v0.6.6", "git_main_commit": None,
                "version_dir": "versions/0.6.6", "payload_file_count": 3,
                **{k: spec_066[k] for k in ("snapshot_id", "source_content_fingerprint", "candidate_fingerprint", "rollback_fingerprint")},
            }
            _write_json(repo / "RELEASES.json", rel_c2)
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "untagged 0.6.6 on main")

            def _run_py(code: str, env_extra: dict[str, str]) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-B", "-c", code],
                    cwd=str(repo),
                    capture_output=True,
                    text=True,
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **env_extra},
                )

            # 1) Absent tag v0.6.6 on workflow_dispatch MUST fail!
            gh_out = root / "gh_out.txt"
            p_absent = _run_py(resolve_code, {
                "EVENT_NAME": "workflow_dispatch", "INPUT_TAG": "v0.6.6",
                "REF_NAME": "main", "GITHUB_REF": "refs/heads/main", "GITHUB_OUTPUT": str(gh_out),
            })
            self.assertNotEqual(p_absent.returncode, 0)

            # 2) Push event where HEAD (Commit 2) != refs/tags/v0.6.5 (Commit 1) MUST fail!
            p_mismatch = _run_py(resolve_code, {
                "EVENT_NAME": "push", "INPUT_TAG": "",
                "REF_NAME": "v0.6.5", "GITHUB_REF": "refs/tags/v0.6.5", "GITHUB_OUTPUT": str(gh_out),
            })
            self.assertNotEqual(p_mismatch.returncode, 0)

            # 3) workflow_dispatch for existing tag v0.6.5 while on Commit 2 MUST detach to Commit 1!
            gh_out.write_text("", encoding="utf-8")
            p_ok = _run_py(resolve_code, {
                "EVENT_NAME": "workflow_dispatch", "INPUT_TAG": "v0.6.5",
                "REF_NAME": "main", "GITHUB_REF": "refs/heads/main", "GITHUB_OUTPUT": str(gh_out),
            })
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            head_now = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            self.assertEqual(head_now, c1)
            self.assertFalse((repo / "versions" / "0.6.6").exists())
            out_kv = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines() if "=" in line)
            self.assertEqual(out_kv["tag_commit"], c1)

            # Prepare verified local dist-release assets & fake `gh` CLI to test publish idempotency & no-overwrite!
            dist_dir = repo / "dist-release"
            dist_dir.mkdir()
            (dist_dir / "peters-mcp-v0.6.5-candidate.tar.gz").write_bytes(b"tar-bytes-v065")
            (dist_dir / "peters-mcp-v0.6.5-manifest.json").write_bytes(b'{"v":"0.6.5"}\n')
            (dist_dir / "SHA256SUMS").write_bytes(b"sums-v065\n")

            fake_bin = root / "fake-bin"
            fake_bin.mkdir()
            gh_state = root / "gh-state"
            gh_state.mkdir()
            gh_log = root / "gh-calls.log"
            fake_gh_py = fake_bin / "fake_gh.py"
            fake_gh_py.write_text(
                "import json, os, shutil, sys\n"
                "from pathlib import Path\n"
                "state = Path(os.environ['FAKE_GH_STATE'])\n"
                "with open(os.environ['FAKE_GH_LOG'], 'a', encoding='utf-8') as lf:\n"
                "    lf.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "args = sys.argv[1:]\n"
                "if args[:2] == ['release', 'view']:\n"
                "    tag = args[2]\n"
                "    rdir = state / tag\n"
                "    if not rdir.is_dir():\n"
                "        sys.exit(1)\n"
                "    assets = [{'name': p.name} for p in sorted(rdir.iterdir()) if p.is_file()]\n"
                "    print(json.dumps({'tagName': tag, 'targetCommitish': 'main', 'assets': assets}))\n"
                "    sys.exit(0)\n"
                "if args[:2] == ['release', 'create']:\n"
                "    assert '--verify-tag' in args, args\n"
                "    assert '--clobber' not in args, args\n"
                "    tag = args[2]\n"
                "    rdir = state / tag\n"
                "    rdir.mkdir(parents=True, exist_ok=True)\n"
                "    for a in args[3:]:\n"
                "        if a.startswith('--'): break\n"
                "        shutil.copy2(a, rdir / Path(a).name)\n"
                "    sys.exit(0)\n"
                "if args[:2] == ['release', 'download']:\n"
                "    tag = args[2]\n"
                "    pat = args[args.index('--pattern') + 1]\n"
                "    ddir = Path(args[args.index('--dir') + 1])\n"
                "    shutil.copy2(state / tag / pat, ddir / pat)\n"
                "    sys.exit(0)\n"
                "if args[:2] == ['release', 'upload']:\n"
                "    assert '--clobber' not in args, args\n"
                "    tag = args[2]\n"
                "    for a in args[3:]:\n"
                "        dst = state / tag / Path(a).name\n"
                "        assert not dst.exists(), f'refusing overwrite {dst}'\n"
                "        shutil.copy2(a, dst)\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            fake_gh = fake_bin / "gh"
            fake_gh.write_text(
                f'#!/bin/sh\nexec "{sys.executable}" -B "{fake_gh_py}" "$@"\n',
                encoding="utf-8",
            )
            os.chmod(fake_gh, 0o755)
            pub_env = {
                "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
                "FAKE_GH_STATE": str(gh_state),
                "FAKE_GH_LOG": str(gh_log),
                "RELEASE_TAG": "v0.6.5",
                "TAG_COMMIT": c1,
                "RELEASE_VERSION": "0.6.5",
            }

            # 4a) First publish creates release with --verify-tag
            p_pub1 = _run_py(publish_code, pub_env)
            self.assertEqual(p_pub1.returncode, 0, p_pub1.stderr)
            self.assertIn("CREATED_VERIFIED_RELEASE", p_pub1.stdout)

            # 4b) Identical rerun is idempotent (verifies SHA-256 match, does NOT upload/clobber!)
            gh_log.write_text("", encoding="utf-8")
            p_pub2 = _run_py(publish_code, pub_env)
            self.assertEqual(p_pub2.returncode, 0, p_pub2.stderr)
            self.assertIn("RELEASE_ALREADY_COMPLETE_AND_IDENTICAL", p_pub2.stdout)
            calls_2 = [json.loads(line) for line in gh_log.read_text(encoding="utf-8").splitlines()]
            self.assertFalse(any(c[:2] == ["release", "upload"] for c in calls_2))

            # 4c) Differing remote asset MUST fail closed without overwriting!
            (gh_state / "v0.6.5" / "peters-mcp-v0.6.5-candidate.tar.gz").write_bytes(b"DIFFERENT-REMOTE-BYTES")
            gh_log.write_text("", encoding="utf-8")
            p_pub3 = _run_py(publish_code, pub_env)
            self.assertNotEqual(p_pub3.returncode, 0)
            self.assertIn("Refusing to overwrite differing existing release asset", p_pub3.stderr)
            calls_3 = [json.loads(line) for line in gh_log.read_text(encoding="utf-8").splitlines()]
            self.assertFalse(any(c[:2] == ["release", "upload"] for c in calls_3))
            self.assertEqual((gh_state / "v0.6.5" / "peters-mcp-v0.6.5-candidate.tar.gz").read_bytes(), b"DIFFERENT-REMOTE-BYTES")

            # 4d) Missing remote tag on origin MUST fail closed BEFORE calling gh!
            _git(repo, "push", "origin", ":refs/tags/v0.6.5")
            gh_log.write_text("", encoding="utf-8")
            p_no_remote_tag = _run_py(publish_code, pub_env)
            self.assertNotEqual(p_no_remote_tag.returncode, 0)
            self.assertIn("remote origin tag", p_no_remote_tag.stderr)
            self.assertEqual(gh_log.read_text(encoding="utf-8").strip(), "")

    def test_41_r2_p2_06_ci_freeze_guard_catches_legacy_deletion_rename_and_unreadable_base(self) -> None:
        """R2 P2-06: CI freeze guard catches deletion/rename of pre-registry versions/0.4* and unreadable base refs."""
        guard_code = self._extract_workflow_python_block(
            ".github/workflows/ci.yml", "Resolve active version & frozen-dir immutability guard"
        )
        with tempfile.TemporaryDirectory(prefix="ops-r2-p206-") as td:
            root = Path(td).resolve()
            bare = root / "origin.git"
            bare.mkdir()
            _git(bare, "init", "--bare")

            repo = root / "repo"
            _init_git_repo(repo)
            _git(repo, "remote", "add", "origin", str(bare))

            # Base main has unregistered pre-registry versions/0.4.2-files.1 AND registered versions/0.6.5
            (repo / "versions" / "0.4.2-files.1").mkdir(parents=True)
            (repo / "versions" / "0.4.2-files.1" / "legacy.py").write_text("X = 1\n", encoding="utf-8")
            _write_json(repo / "versions" / "0.6.5" / "BUILD_SPEC.json", {"snapshot_id": "s065", "include": []})
            _write_json(repo / "RELEASES.json", {
                "schema_version": 1, "current_stable": "0.6.5",
                "releases": {"0.6.5": {"version": "0.6.5", "version_dir": "versions/0.6.5"}},
            })
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base main")
            _git(repo, "push", "-u", "origin", "main")

            def _run_guard(env_extra: dict[str, str]) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-B", "-c", guard_code],
                    cwd=str(repo),
                    capture_output=True,
                    text=True,
                    env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **env_extra},
                )

            pr_env = {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": "main"}

            # 1) Adding new active versions/0.6.6 passes!
            _git(repo, "checkout", "-b", "pr-add-066")
            _write_json(repo / "versions" / "0.6.6" / "BUILD_SPEC.json", {"snapshot_id": "s066", "include": []})
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add 0.6.6")
            p_add = _run_guard(pr_env)
            self.assertEqual(p_add.returncode, 0, p_add.stdout + p_add.stderr)
            self.assertIn("FROZEN_DIR_DIFF_GUARD: OK", p_add.stdout)

            # 2) Modifying registered versions/0.6.5 fails!
            _git(repo, "checkout", "-b", "pr-mod-065", "main")
            _write_json(repo / "versions" / "0.6.5" / "BUILD_SPEC.json", {"snapshot_id": "tampered", "include": []})
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "mod 0.6.5")
            p_mod = _run_guard(pr_env)
            self.assertNotEqual(p_mod.returncode, 0)
            self.assertIn("FROZEN_VERSION_IMMUTABILITY_VIOLATION", p_mod.stdout)

            # 3) Deleting ENTIRE pre-registry unregistered versions/0.4.2-files.1 MUST FAIL!
            _git(repo, "checkout", "-b", "pr-del-legacy", "main")
            shutil.rmtree(repo / "versions" / "0.4.2-files.1")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "delete pre-registry 0.4.2")
            p_del = _run_guard(pr_env)
            self.assertNotEqual(p_del.returncode, 0)
            self.assertIn("FROZEN_VERSION_IMMUTABILITY_VIOLATION", p_del.stdout)
            self.assertIn("versions/0.4.2-files.1/legacy.py", p_del.stdout)

            # 4) Renaming pre-registry versions/0.4.2-files.1 -> versions/0.4.2-moved MUST FAIL!
            _git(repo, "checkout", "-b", "pr-rename-legacy", "main")
            _git(repo, "mv", "versions/0.4.2-files.1", "versions/0.4.2-moved")
            _git(repo, "commit", "-m", "rename pre-registry 0.4.2")
            p_ren = _run_guard(pr_env)
            self.assertNotEqual(p_ren.returncode, 0)
            self.assertIn("FROZEN_VERSION_IMMUTABILITY_VIOLATION", p_ren.stdout)
            self.assertIn("versions/0.4.2-files.1/legacy.py", p_ren.stdout)

            # 5) Unreadable base ref MUST fail explicitly (never silently pass)!
            _git(repo, "checkout", "pr-add-066")
            p_bad_base = _run_guard({"GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": "no-such-base-branch"})
            self.assertNotEqual(p_bad_base.returncode, 0)
            self.assertIn("FROZEN_DIR_DIFF_GUARD_ERROR", p_bad_base.stderr)
            p_missing_base = _run_guard({"GITHUB_EVENT_NAME": "pull_request", "GITHUB_BASE_REF": ""})
            self.assertNotEqual(p_missing_base.returncode, 0)
            self.assertIn("FROZEN_DIR_DIFF_GUARD_ERROR", p_missing_base.stderr)

    def test_42_r2_p1_01_p1_08_verifier_preaudit_bypasses(self) -> None:
        """R2 #46 pre-audit closures: exact BFS domain closure, _version/live schema probe, rollback flip, unbound cached refresh."""
        v066_src = REPO_ROOT / "versions" / "0.6.6"
        if not (v066_src / "BUILD_SPEC.json").is_file():
            self.skipTest("versions/0.6.6 not present")
        import hashlib

        with tempfile.TemporaryDirectory(prefix="ops-r2-preaudit-") as td:
            root = Path(td).resolve()
            spec = json.loads((v066_src / "BUILD_SPEC.json").read_text(encoding="utf-8"))
            built_out = root / "built-066"
            cmd = [
                sys.executable, "-B", str(v066_src / "tools" / "build_file_release.py"),
                "--source", str(v066_src), "--output", str(built_out),
                "--snapshot-id", spec["snapshot_id"],
            ]
            for item in spec["include"]:
                cmd.extend(["--include", item])
            subprocess.run(cmd, check=True, capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})

            cand_orig = built_out / "candidate"
            rb_orig = built_out / "rollback"
            cand_manifest = json.loads((cand_orig / "manifest.json").read_text(encoding="utf-8"))
            rb_manifest = json.loads((rb_orig / "manifest.json").read_text(encoding="utf-8"))
            row_by_path = {r["path"]: r for r in cand_manifest["files"]}

            # 1) Bypass 1: Inflating core_auth with project_files_read's 9 modules + recomputed digest MUST fail!
            inflated = root / "inflated-core-auth"
            shutil.copytree(cand_orig, inflated)
            m_inf = json.loads(json.dumps(cand_manifest))
            extra_mods = sorted(set(m_inf["domain_code_modules"]["core_auth"]) | set(m_inf["domain_code_modules"]["project_files_read"]))
            m_inf["domain_code_modules"]["core_auth"] = extra_mods
            raw_inf = (json.dumps([row_by_path[p] for p in extra_mods], ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
            m_inf["domain_code_digests"]["core_auth"] = hashlib.sha256(raw_inf).hexdigest()
            (inflated / "manifest.json").write_text(json.dumps(m_inf, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                verify_runtime_payload(inflated)

            # 2a) Bypass 2a: Forged release_version="9.9.9" + forged tool_schema_digests on real v0.6.6 MUST fail!
            forged_ver = root / "forged-ver"
            shutil.copytree(cand_orig, forged_ver)
            m_ver = json.loads(json.dumps(cand_manifest))
            m_ver["release_version"] = "9.9.9"
            m_ver["tool_schema_digests"] = {"14": "0" * 64, "18": "0" * 64, "27": "0" * 64}
            (forged_ver / "manifest.json").write_text(json.dumps(m_ver, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                verify_runtime_payload(forged_ver)

            # 2b) Bypass 2b: Unregistered synthetic v2 bundle with forged tool_schema_digests MUST fail inside inspect_host!
            syn_src = root / "syn-v2-src"
            shutil.copytree(v066_src, syn_src)
            (syn_src / "peters_mcp" / "_version.py").write_text('"""Synthetic version."""\n\nVERSION = "9.9.9-syn"\n', encoding="utf-8")
            syn_built = root / "syn-v2-built"
            syn_cmd = [
                sys.executable, "-B", str(syn_src / "tools" / "build_file_release.py"),
                "--source", str(syn_src), "--output", str(syn_built),
                "--snapshot-id", "syn-unreg-999",
            ]
            for item in spec["include"]:
                syn_cmd.extend(["--include", item])
            subprocess.run(syn_cmd, check=True, capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})

            base = root / "host-unreg"
            rt_dir, _, argv = self._build_v2_fixture(base)
            shutil.rmtree(rt_dir)
            shutil.copytree(syn_built / "candidate", rt_dir)
            prof_unreg = {
                "host_id": "unreg-v2", "display_name": "Unreg V2 Host", "host_role": "consumer",
                "repo_dir": str(REPO_ROOT),
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(root / "state-unreg"), "output_dir": str(root / "out-unreg"),
            }
            # Positive control: authentic unregistered synthetic v2 bundle passes inspect_host cleanly!
            snap_ok = inspect_host(prof_unreg, direct_argv=argv, skip_live_service_checks=True, write_snapshot=False)
            self.assertTrue(snap_ok["runtime"]["verified_clean"])
            self.assertTrue(snap_ok["runtime"]["runtime_binding_verified"])
            self.assertEqual(snap_ok["runtime"]["release_version"], "9.9.9-syn")

            # Now forge tool_schema_digests on the unregistered synthetic v2 bundle (0 payload bytes changed!)
            m_unreg = json.loads((rt_dir / "manifest.json").read_text(encoding="utf-8"))
            m_unreg["tool_schema_digests"] = {"14": "0" * 64, "18": "0" * 64, "27": "0" * 64}
            (rt_dir / "manifest.json").write_text(json.dumps(m_unreg, indent=2) + "\n", encoding="utf-8")
            # verify_runtime_payload succeeds locally, THEN inspect_host live schema probe catches forgery fail-closed!
            verify_runtime_payload(rt_dir)
            snap_bad = inspect_host(prof_unreg, direct_argv=argv, skip_live_service_checks=True, write_snapshot=False)
            self.assertFalse(snap_bad["runtime"]["verified_clean"])
            self.assertFalse(snap_bad["runtime"]["runtime_binding_verified"])
            self.assertFalse(snap_bad["health"]["ok"])
            self.assertIn("runtime_manifest_metadata_mismatch", snap_bad["health"]["issues"])
            self.assertNotIn("tool_schema_digests", snap_bad["runtime"])
            self.assertNotIn("domain_code_digests", snap_bad["runtime"])
            self.assertNotIn("manifest_schema_version", snap_bad["runtime"])
            self.assertFalse(snap_bad["boundary_check"]["scope_verified"])

            # 3) Bypass 3: Flipping bundle_mode rollback -> candidate on rollback bundle MUST fail!
            flipped_rb = root / "flipped-rollback"
            shutil.copytree(rb_orig, flipped_rb)
            m_flip = json.loads(json.dumps(rb_manifest))
            m_flip["bundle_mode"] = "candidate"
            m_flip["rollback_mode"] = None
            m_flip["background_writer_enabled"] = "operator-configured"
            (flipped_rb / "manifest.json").write_text(json.dumps(m_flip, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                verify_runtime_payload(flipped_rb)

            # Tampering source_content_fingerprint on candidate MUST also fail!
            bad_src_fp = root / "bad-src-fp"
            shutil.copytree(cand_orig, bad_src_fp)
            m_sfp = json.loads(json.dumps(cand_manifest))
            m_sfp["source_content_fingerprint"] = "f" * 64
            (bad_src_fp / "manifest.json").write_text(json.dumps(m_sfp, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                verify_runtime_payload(bad_src_fp)

            # 4) P1-08 Defense-in-Depth: cached snapshot with runtime_binding_verified=False MUST NOT skip boundary check!
            b_rt, _, b_argv = self._build_v2_fixture(root / "host-p108-ub")
            ub_prof = {
                "host_id": "ub-h", "display_name": "Unbound Host", "host_role": "consumer",
                "runtime_dir": str(b_rt), "python_bin": sys.executable,
                "state_dir": str(root / "st-ub"), "output_dir": str(root / "out-ub"),
            }
            good_snap = inspect_host(ub_prof, direct_argv=b_argv, skip_live_service_checks=True, write_snapshot=True)
            ub_snap_body = {k: v for k, v in good_snap.items() if k != "self_sha256"}
            ub_snap_body["runtime"] = {**ub_snap_body["runtime"], "runtime_binding_verified": False}
            ub_snap = with_self_sha256(ub_snap_body)
            with mock.patch("ops.mcp_ops.verify_profile_write_boundaries", side_effect=RuntimeError("boundary_rechecked")) as v_spy:
                with self.assertRaisesRegex(RuntimeError, "boundary_rechecked"):
                    refresh_host_ops(
                        ub_prof,
                        releases_path=REPO_ROOT / "RELEASES.json",
                        snapshot=ub_snap,
                        direct_argv=b_argv,
                        skip_live_service_checks=True,
                    )
                self.assertEqual(v_spy.call_count, 1)

    def test_43_r2_p1_04_p2_04_attestation_sample_states_and_oauth_passthrough(self) -> None:
        """R2 #53 P1-04 + P2-04: validate_host_probe_attestation preserves sample states/bodies/MCP-401/OAuth and fails closed."""
        with tempfile.TemporaryDirectory(prefix="ops-r2-att-") as td:
            root = Path(td).resolve()
            rt_dir, _, argv = self._build_v2_fixture(root / "h-att")
            state_dir = root / "state"
            out_dir = root / "out"
            out_dir.mkdir(parents=True)
            prof = {
                "host_id": "att-p104", "display_name": "Att P104 Host", "host_role": "consumer",
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            base_snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True, write_snapshot=False)
            live_rt_fp = base_snap["runtime"]["content_fingerprint"]
            live_pid = base_snap["runtime"]["pid"]
            live_sec_fp = base_snap["policy"]["host_security_boundary_digest"]

            def _val(att_doc: dict) -> dict | None:
                return validate_host_probe_attestation(
                    att_doc,
                    host_id="att-p104",
                    live_rt_fp=live_rt_fp,
                    live_pid=live_pid,
                    live_security_fp=live_sec_fp,
                    require_self_sha256=True,
                )

            # 1) Valid attestation with all 4 distinct sample states + bodies + independent MCP 401 & OAuth discovery:
            #    preserved end-to-end for display, and R2-P1-4 forces all_passed=False whenever unavailable/timed_out present!
            states_all4 = {
                "codex": "inspected",
                "antigravity": "absent",
                "codeg": "unavailable",
                "deepseek": "timed_out",
            }
            good_att = self._make_signed_probe_attestation(
                base_snap,
                upgrade_tier="tier0_patch",
                source_sample_states=states_all4,
                scanned_message_bodies=3,
                external_mcp_401_ok=True,
                external_oauth_discovery_ok=True,
            )
            parsed = _val(good_att)
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertFalse(parsed["all_passed"])
            self.assertEqual(parsed["source_sample_states"], states_all4)
            self.assertEqual(parsed["scanned_message_bodies"], 3)
            self.assertIs(parsed["external_mcp_401_ok"], True)
            self.assertIs(parsed["external_oauth_discovery_ok"], True)

            # Clean sample states (inspected / absent for every checked source) with affirmative MCP 401 + OAuth -> all_passed=True!
            clean_att = self._make_signed_probe_attestation(
                base_snap,
                upgrade_tier="tier0_patch",
                source_sample_states={"codex": "inspected", "antigravity": "absent", "deepseek": "absent"},
                scanned_message_bodies=3,
                external_mcp_401_ok=True,
                external_oauth_discovery_ok=True,
            )
            p_clean = _val(clean_att)
            self.assertIsNotNone(p_clean)
            assert p_clean is not None
            self.assertTrue(p_clean["all_passed"])

            # End-to-end passthrough from .local-host-probe.json -> inspect_host -> snapshot -> compute_dashboard_model
            atomic_write_json(out_dir / ".local-host-probe.json", good_att, mode=0o600)
            snap_with_att = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True, write_snapshot=True)
            snap_att = snap_with_att.get("host_probe_attestation")
            self.assertIsNotNone(snap_att)
            self.assertEqual(snap_att["source_sample_states"], states_all4)
            self.assertEqual(snap_att["scanned_message_bodies"], 3)
            self.assertIs(snap_att["external_mcp_401_ok"], True)
            self.assertIs(snap_att["external_oauth_discovery_ok"], True)
            # Re-validate via validate_host_probe_attestation(require_self_sha256=False) as compute_dashboard_model does
            re_parsed = validate_host_probe_attestation(
                snap_att,
                host_id="att-p104",
                live_rt_fp=live_rt_fp,
                live_pid=live_pid,
                live_security_fp=live_sec_fp,
                require_self_sha256=False,
            )
            self.assertIsNotNone(re_parsed)
            self.assertEqual(re_parsed["source_sample_states"], states_all4)
            self.assertEqual(re_parsed["scanned_message_bodies"], 3)
            self.assertIs(re_parsed["external_oauth_discovery_ok"], True)

            # 2) Independent MCP 401 vs OAuth discovery: OAuth failure forces all_passed=False even if external_https_401_ok=True!
            oauth_fail_att = self._make_signed_probe_attestation(
                base_snap,
                upgrade_tier="tier0_patch",
                external_https_401_ok=True,
                external_mcp_401_ok=True,
                external_oauth_discovery_ok=False,
                all_passed=True,
            )
            p_oauth_fail = _val(oauth_fail_att)
            self.assertIsNotNone(p_oauth_fail)
            assert p_oauth_fail is not None
            self.assertFalse(p_oauth_fail["all_passed"])
            self.assertIs(p_oauth_fail["external_mcp_401_ok"], True)
            self.assertIs(p_oauth_fail["external_oauth_discovery_ok"], False)

            mcp_fail_att = self._make_signed_probe_attestation(
                base_snap,
                upgrade_tier="tier0_patch",
                external_https_401_ok=True,
                external_mcp_401_ok=False,
                external_oauth_discovery_ok=True,
                all_passed=True,
            )
            p_mcp_fail = _val(mcp_fail_att)
            self.assertIsNotNone(p_mcp_fail)
            assert p_mcp_fail is not None
            self.assertFalse(p_mcp_fail["all_passed"])

            # 3) None values (skipped external HTTPS) and legacy omitted fields remain accepted cleanly
            skipped_att = self._make_signed_probe_attestation(
                base_snap,
                upgrade_tier="tier0_patch",
                source_sample_states={"codex": "absent", "antigravity": "absent"},
                scanned_message_bodies=0,
                external_https_401_ok=False,
                external_mcp_401_ok=None,
                external_oauth_discovery_ok=None,
                all_passed=False,
            )
            p_skip = _val(skipped_att)
            self.assertIsNotNone(p_skip)
            assert p_skip is not None
            self.assertIsNone(p_skip["external_mcp_401_ok"])
            self.assertIsNone(p_skip["external_oauth_discovery_ok"])
            self.assertEqual(p_skip["scanned_message_bodies"], 0)
            self.assertFalse(p_skip["all_passed"])

            # Older receipt omitting split MCP 401 / OAuth fields stays readable for display,
            # but R2-P1-4 requires affirmative True on both split fields for all_passed=True!
            legacy_body = {
                k: v for k, v in self._make_signed_probe_attestation(base_snap, upgrade_tier="tier0_patch").items()
                if k not in ("self_sha256", "external_mcp_401_ok", "external_oauth_discovery_ok", "source_sample_states", "scanned_message_bodies")
            }
            legacy_att = with_self_sha256(legacy_body)
            p_leg = _val(legacy_att)
            self.assertIsNotNone(p_leg)
            assert p_leg is not None
            self.assertFalse(p_leg["all_passed"])
            self.assertNotIn("source_sample_states", p_leg)
            self.assertNotIn("external_oauth_discovery_ok", p_leg)

            # 4) Malformed fields fail closed -> None!
            bad_cases = [
                {"source_sample_states": {"unknown_agent": "inspected"}},
                {"source_sample_states": {"codex": "passed"}},
                {"source_sample_states": ["inspected"]},
                {"scanned_message_bodies": True},
                {"scanned_message_bodies": -1},
                {"scanned_message_bodies": "3"},
                {"source_sample_states": {"codex": "inspected"}, "scanned_message_bodies": 0},
                {"external_mcp_401_ok": "true"},
                {"external_oauth_discovery_ok": 1},
            ]
            for extra in bad_cases:
                bad_att = self._make_signed_probe_attestation(base_snap, upgrade_tier="tier0_patch", **extra)
                self.assertIsNone(_val(bad_att), f"Expected fail-closed None for {extra!r}")

    def test_44_r3_p1_1_summary_unmapped_entrypoint_multihop_and_export_only_14tool_canary(self) -> None:
        """R3 R2-P1-1: summary unmapped-entrypoint multi-hop retains Tier 2 canary, and export-only Tier 2 on 14-tool host emits canary."""
        v066_src = REPO_ROOT / "versions" / "0.6.6"
        if not (v066_src / "BUILD_SPEC.json").is_file():
            self.skipTest("versions/0.6.6 not present")
        with tempfile.TemporaryDirectory(prefix="ops-r3-p1-1-") as td:
            root = Path(td).resolve()
            # 1) Verify real v0.6.6 inspect_host emits unmapped_entrypoints_digest & unmapped_other_code_digest
            spec = json.loads((v066_src / "BUILD_SPEC.json").read_text(encoding="utf-8"))
            built_out = root / "built-066"
            cmd = [
                sys.executable, "-B", str(v066_src / "tools" / "build_file_release.py"),
                "--source", str(v066_src), "--output", str(built_out),
                "--snapshot-id", spec["snapshot_id"],
            ]
            for item in spec["include"]:
                cmd.extend(["--include", item])
            subprocess.run(cmd, check=True, capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
            cand_manifest = json.loads((built_out / "candidate" / "manifest.json").read_text(encoding="utf-8"))
            exp_ep, exp_other = compute_unmapped_code_digests(cand_manifest)
            self.assertIsNotNone(exp_ep)
            self.assertIsNotNone(exp_other)

            rt_dir, _, argv = self._build_v2_fixture(root / "h-r3")
            shutil.rmtree(rt_dir)
            shutil.copytree(built_out / "candidate", rt_dir)
            state_dir = root / "state"
            out_dir = root / "out"
            prof = {
                "host_id": "mbp-r3", "display_name": "MBP R3", "host_role": "consumer",
                "repo_dir": str(REPO_ROOT),
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            base_snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            self.assertEqual(base_snap["runtime"].get("unmapped_entrypoints_digest"), exp_ep)
            self.assertEqual(base_snap["runtime"].get("unmapped_other_code_digest"), exp_other)

            # 2) Unit assertions on classify_upgrade_tier() summary path (with and without unmapped digests)
            m_base = self._make_v2_manifest_dict("r3-base")
            m_cf_changed = self._make_v2_manifest_dict(
                "r3-base",
                content_fingerprint=sha256_canonical("r3-cf:fp"),
                code_fingerprint=sha256_canonical("r3-cf:code"),
                unmapped_entrypoints_digest=sha256_canonical("r3-cf:cloudflare-changed"),
                domain_code_digests={
                    "agent_history": sha256_canonical("r3-cf:ah"),
                    "non_public_content_redaction": sha256_canonical("r3-cf:red"),
                },
            )
            c_ep = classify_upgrade_tier(m_base, m_cf_changed)
            self.assertEqual(c_ep["tier"], "tier2_major")
            self.assertIn("unmapped_entrypoint_digest_changed", c_ep["reasons"])

            m_other_changed = self._make_v2_manifest_dict(
                "r3-base",
                content_fingerprint=sha256_canonical("r3-oth:fp"),
                code_fingerprint=sha256_canonical("r3-oth:code"),
                unmapped_other_code_digest=sha256_canonical("r3-oth:other-changed"),
            )
            c_oth = classify_upgrade_tier(m_base, m_other_changed)
            self.assertEqual(c_oth["tier"], "tier1_core")
            self.assertIn("unmapped_other_code_digest_changed", c_oth["reasons"])

            # Summary lacking unmapped_*_digest with differing code_fingerprint MUST fail closed to tier2_major!
            m_base_noum = {k: v for k, v in m_base.items() if not k.startswith("unmapped_")}
            m_red_noum = {
                k: v for k, v in self._make_v2_manifest_dict(
                    "r3-base",
                    content_fingerprint=sha256_canonical("r3-red:fp"),
                    code_fingerprint=sha256_canonical("r3-red:code"),
                    domain_code_digests={"non_public_content_redaction": sha256_canonical("r3-red:red")},
                ).items()
                if not k.startswith("unmapped_")
            }
            c_noum = classify_upgrade_tier(m_base_noum, m_red_noum)
            self.assertEqual(c_noum["tier"], "tier2_major")
            self.assertIn("unmapped_entrypoints_unverifiable_from_summary", c_noum["reasons"])

            # Docs-only change (identical code_fingerprint) without unmapped_*_digest still classifies tier0_patch!
            m_docs_noum = {**m_base_noum, "content_fingerprint": sha256_canonical("r3-docs:fp")}
            self.assertEqual(classify_upgrade_tier(m_base_noum, m_docs_noum)["tier"], "tier0_patch")

            # 3) Full multi-hop scenario: baseline (passed_real) -> v+1 (cloudflare.py + history) -> v+2 (patch, att=tier0_patch)
            #    MUST keep pending=1 release_canary(tier2_major) BOTH with and without unmapped_*_digest in RELEASES.json!
            t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
            pol_fp = base_snap["policy"]["host_security_boundary_digest"]
            m_v2_patch = json.loads(json.dumps(m_cf_changed))
            m_v2_patch["content_fingerprint"] = sha256_canonical("r3-v2:fp")
            m_v2_patch["code_fingerprint"] = sha256_canonical("r3-v2:code")
            m_v2_patch["domain_code_digests"]["non_public_content_redaction"] = sha256_canonical("r3-v2:red")

            def _seed_all_passed_real(st_dir: Path, m_seed: dict) -> None:
                def _v2_fields(dom_key: str) -> dict:
                    return {
                        "verified_runtime_fingerprint": m_seed["content_fingerprint"],
                        "verified_policy_digest": pol_fp,
                        "verified_domain_code_digest": m_seed["domain_code_digests"][dom_key],
                        "verified_requirements_sha256": m_seed["requirements_sha256"],
                        "verified_tool_schema_digest": m_seed["tool_schema_digests"]["14"],
                        "verified_server_wiring_digest": m_seed["server_wiring_digest"],
                        "verified_core_auth_digest": m_seed["domain_code_digests"]["core_auth"],
                        "verified_export_protocol_digest": m_seed["export_protocol_digest"],
                    }
                for pid, src_map in base_snap["project_sources"].items():
                    for sid, cell in src_map.items():
                        if cell.get("authorized"):
                            write_acceptance_record(st_dir, {
                                "host_id": "mbp-r3", "target_type": "repo_agent", "project_id": pid, "source_id": sid,
                                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                                "verifier_role": "independent", "verified_by": "codex",
                                "verified_at_utc": t0.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                                "verified_item_scope_digest": cell["item_scope_digest"],
                                "sample_summary": "ok", "report_path": "private/r.md",
                                **_v2_fields("agent_history"),
                            })
                for cid, cap in base_snap["capabilities"].items():
                    if cid != "agent_history" and cap.get("enabled"):
                        write_acceptance_record(st_dir, {
                            "host_id": "mbp-r3", "target_type": "capability", "capability_id": cid,
                            "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                            "verifier_role": "independent", "verified_by": "codex",
                            "verified_at_utc": t0.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                            "verified_item_scope_digest": cap["capability_scope_digest"],
                            "tested_projects": list(cap.get("authorized_project_ids") or ["proj-a"]),
                            "sample_summary": "ok", "report_path": "private/r.md",
                            **_v2_fields(cid),
                        })
                for chk in ("unauthorized_project_isolation", "private_exclude_isolation", "revocation_and_denied_threads", "non_public_content_redaction"):
                    write_acceptance_record(st_dir, {
                        "host_id": "mbp-r3", "target_type": "negative_security", "check_id": chk,
                        "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                        "verifier_role": "independent", "verified_by": "codex",
                        "verified_at_utc": t0.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                        "verified_item_scope_digest": pol_fp,
                        "sample_summary": "ok", "report_path": "private/r.md",
                        **_v2_fields(chk),
                    })

            def _make_rel_doc(entries: list[tuple[str, dict]], *, include_unmapped: bool) -> dict:
                rel_doc = json.loads(json.dumps(self.releases_doc))
                keys = [
                    "manifest_schema_version", "code_fingerprint", "requirements_sha256",
                    "server_wiring_digest", "history_core_digest", "export_protocol_digest",
                    "tool_schema_digests", "domain_code_digests",
                ]
                if include_unmapped:
                    keys.extend(["unmapped_entrypoints_digest", "unmapped_other_code_digest"])
                for ver, m in entries:
                    rel_doc["current_stable"] = ver
                    rel_doc["releases"][ver] = {
                        "version": ver, "status": "approved_production", "tag": f"v{ver}", "git_main_commit": None,
                        "version_dir": "versions/0.6.5", "snapshot_id": f"syn-{ver}",
                        "source_content_fingerprint": sha256_canonical(f"src-{ver}"),
                        "candidate_fingerprint": m["content_fingerprint"],
                        "rollback_fingerprint": sha256_canonical(f"rb-{ver}"),
                        "payload_file_count": 70,
                        **{k: m[k] for k in keys},
                    }
                return rel_doc

            def _write_snap(st_dir: Path, m: dict, seq: int, att_tier: str, ts: datetime, *, include_unmapped: bool) -> None:
                s = json.loads(json.dumps(base_snap))
                s["snapshot_seq"] = seq
                s["captured_at_utc"] = ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                s["runtime"].update({
                    "content_fingerprint": m["content_fingerprint"],
                    "manifest_schema_version": 2,
                    "code_fingerprint": m["code_fingerprint"],
                    "requirements_sha256": m["requirements_sha256"],
                    "server_wiring_digest": m["server_wiring_digest"],
                    "history_core_digest": m["history_core_digest"],
                    "export_protocol_digest": m["export_protocol_digest"],
                    "tool_schema_digests": m["tool_schema_digests"],
                    "active_tool_tier": "14",
                    "active_tool_schema_digest": m["tool_schema_digests"]["14"],
                    "domain_code_digests": m["domain_code_digests"],
                })
                if include_unmapped:
                    s["runtime"]["unmapped_entrypoints_digest"] = m["unmapped_entrypoints_digest"]
                    s["runtime"]["unmapped_other_code_digest"] = m["unmapped_other_code_digest"]
                else:
                    s["runtime"].pop("unmapped_entrypoints_digest", None)
                    s["runtime"].pop("unmapped_other_code_digest", None)
                att = self._make_signed_probe_attestation(s, upgrade_tier=att_tier)
                s["host_probe_attestation"] = {k: v for k, v in att.items() if k != "self_sha256"}
                atomic_write_json(st_dir / "hosts" / "mbp-r3" / "snapshot.json", with_self_sha256(s), mode=0o600)

            for include_unmapped in (True, False):
                st_mh = root / f"st-mh-{include_unmapped}"
                _seed_all_passed_real(st_mh, m_base)
                rel_mh = _make_rel_doc(
                    [("0.6.6", m_base), ("0.6.7", m_cf_changed), ("0.6.8", m_v2_patch)],
                    include_unmapped=include_unmapped,
                )
                # Land directly on v+2 (patch after undischarged cloudflare.py + history) with att=tier0_patch
                t2 = t0 + timedelta(minutes=2)
                _write_snap(st_mh, m_v2_patch, 3, "tier0_patch", t2, include_unmapped=include_unmapped)
                mod_mh = compute_dashboard_model(load_state_bundle(st_mh, materialize_icloud=False), rel_mh, now_utc=t2)
                self.assertEqual(mod_mh["summary"]["pending_target_count"], 1, f"include_unmapped={include_unmapped}")
                self.assertEqual(mod_mh["acceptance_targets"][0]["target_type"], "release_canary")
                self.assertEqual(mod_mh["acceptance_targets"][0]["canary_tier"], "tier2_major")
                self.assertEqual(mod_mh["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "stale")

            # 4) Export-only Tier 2 major change on a 14-tool consumer host (0 stale enabled cells!)
            #    MUST preserve unaffected passed_real cells AND still emit 1 pending host release_canary(tier2_major)!
            st_exp = root / "st-exp-14"
            _seed_all_passed_real(st_exp, m_base)
            m_exp_only = self._make_v2_manifest_dict(
                "r3-base",
                content_fingerprint=sha256_canonical("r3-exp-only:fp"),
                code_fingerprint=sha256_canonical("r3-exp-only:code"),
                export_protocol_digest=sha256_canonical("r3-exp-only:proto-v2"),
                domain_code_digests={
                    "original_file_export": sha256_canonical("r3-exp-only:orig"),
                    "chunked_file_export": sha256_canonical("r3-exp-only:chunk"),
                },
            )
            rel_exp = _make_rel_doc([("0.6.6", m_base), ("0.6.7", m_exp_only)], include_unmapped=True)
            t_exp = t0 + timedelta(minutes=3)
            _write_snap(st_exp, m_exp_only, 2, "tier2_major", t_exp, include_unmapped=True)
            mod_exp = compute_dashboard_model(load_state_bundle(st_exp, materialize_icloud=False), rel_exp, now_utc=t_exp)
            h_exp = mod_exp["hosts"][0]
            # Unaffected 14-tool history/file cells remain passed_real!
            self.assertEqual(h_exp["matrix"]["proj-a"]["codex"]["status"], "passed_real")
            self.assertEqual(h_exp["capabilities"]["project_files_read"]["acceptance_status"], "passed_real")
            # Yet host-level Tier 2 canary obligation IS emitted (NOT not_required)!
            self.assertTrue(h_exp["release_canary"]["required"])
            self.assertEqual(h_exp["release_canary"]["status"], "pending")
            self.assertEqual(h_exp["release_canary"]["tier"], "tier2_major")
            self.assertEqual(h_exp["release_canary"]["covered_target_count"], 0)
            self.assertEqual(mod_exp["summary"]["pending_target_count"], 1)
            self.assertEqual(mod_exp["acceptance_targets"][0]["target_type"], "release_canary")
            self.assertEqual(mod_exp["acceptance_targets"][0]["canary_tier"], "tier2_major")

            # Sign ONE independent release_canary on 0.6.7 -> clears cleanly to pending=0, status="passed"!
            write_acceptance_record(st_exp, {
                "host_id": "mbp-r3", "target_type": "release_canary",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "owner",
                "verified_at_utc": (t_exp + timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_exp_only["content_fingerprint"],
                "verified_policy_digest": pol_fp, "verified_item_scope_digest": pol_fp,
                "canary_tier": "tier2_major", "sample_summary": "14-tool export-only canary ok", "report_path": "private/c.md",
            })
            mod_exp_done = compute_dashboard_model(load_state_bundle(st_exp, materialize_icloud=False), rel_exp, now_utc=t_exp + timedelta(seconds=15))
            self.assertEqual(mod_exp_done["summary"]["pending_target_count"], 0)
            self.assertEqual(mod_exp_done["hosts"][0]["release_canary"]["status"], "passed")

    def test_45_r3_p1_3_cached_private_output_rejects_after_exclusion_removal(self) -> None:
        """R3 R2-P1-3: removing a project exclude rule on disk invalidates cached refresh_host_ops & verify_profile_write_boundaries."""
        with tempfile.TemporaryDirectory(prefix="ops-r3-p1-3-") as td:
            root = Path(td).resolve()
            # --- Case A: v1 projects.json exclusion removal ---
            base_v1 = root / "host-v1"
            rt_v1 = self._copy_runtime(base_v1 / "runtime")
            proj_v1 = base_v1 / "workspaces" / "proj-a"
            _init_git_repo(proj_v1)
            priv_out_v1 = proj_v1 / "private" / "ops-out"
            priv_out_v1.mkdir(parents=True, mode=0o700)
            cfg_v1 = _write_json(base_v1 / "projects.json", {
                "projects": [{"id": "proj-a", "name": "Proj A", "root": str(proj_v1), "exclude": ["private"]}],
            })
            argv_v1 = [sys.executable, "-B", str(rt_v1 / "run_release.py"), "--config", str(cfg_v1)]
            plist_v1 = base_v1 / "origin.plist"
            plist_v1.write_bytes(plistlib.dumps({
                "Label": "com.syn.v1", "ProgramArguments": argv_v1,
                "WorkingDirectory": str(rt_v1), "ProcessType": "Background",
            }))
            prof_v1 = {
                "host_id": "v1-excl", "display_name": "V1 Excl Host", "host_role": "consumer",
                "runtime_dir": str(rt_v1), "python_bin": sys.executable,
                "origin_plist": str(plist_v1), "origin_label": "com.syn.v1",
                "state_dir": str(root / "st-v1"), "output_dir": str(priv_out_v1),
            }
            insp_v1 = inspect_host(
                prof_v1, direct_argv=argv_v1, skip_live_service_checks=True,
                write_snapshot=True, return_worktree_scopes=True,
            )
            snap_v1 = insp_v1["snapshot"]
            scopes_v1 = insp_v1["worktree_scopes"]
            self.assertTrue(snap_v1["boundary_check"]["output_dir_protected_from_mcp"])
            self.assertIsNotNone(snap_v1["boundary_check"]["policy_inputs_sha256"])

            # Positive control: while exclusion is intact, cached refresh succeeds with 0 extra inspect_host calls!
            with mock.patch("ops.inspect_host.inspect_host", side_effect=AssertionError("unexpected live inspect")):
                res_ok = refresh_host_ops(
                    prof_v1, releases_path=REPO_ROOT / "RELEASES.json",
                    snapshot=snap_v1, direct_argv=argv_v1, skip_live_service_checks=True,
                )
            self.assertTrue(Path(res_ok["outputs"]["dashboard_html"]).is_file())

            # Now REMOVE "private" from projects.json on disk (exact same output_dir pathname!)
            _write_json(cfg_v1, {
                "projects": [{"id": "proj-a", "name": "Proj A", "root": str(proj_v1), "exclude": []}],
            })
            # Both cached paths (with and without stale worktree_scopes) MUST reject BEFORE any write!
            with mock.patch("ops.mcp_ops.write_dashboard_outputs") as w_spy:
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof_v1, releases_path=REPO_ROOT / "RELEASES.json",
                        snapshot=snap_v1, direct_argv=argv_v1, skip_live_service_checks=True,
                    )
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof_v1, releases_path=REPO_ROOT / "RELEASES.json",
                        snapshot=snap_v1, worktree_scopes=scopes_v1,
                        direct_argv=argv_v1, skip_live_service_checks=True,
                    )
                with self.assertRaises(RuntimeError):
                    verify_profile_write_boundaries(
                        prof_v1,
                        direct_argv=argv_v1,
                        skip_live_service_checks=True,
                        verified_snapshot=snap_v1,
                        verified_worktree_scopes=scopes_v1,
                    )
                self.assertEqual(w_spy.call_count, 0)

            # --- Case B: v2 generation activation removing exclusion ---
            base_v2 = root / "host-v2"
            rt_v2, desc_v2, argv_v2 = self._build_v2_fixture(base_v2)
            priv_out_v2 = base_v2 / "workspaces" / "proj-a" / "private" / "ops-out-v2"
            priv_out_v2.mkdir(parents=True, mode=0o700)
            prof_v2 = {
                "host_id": "v2-excl", "display_name": "V2 Excl Host", "host_role": "consumer",
                "runtime_dir": str(rt_v2), "python_bin": sys.executable,
                "state_dir": str(root / "st-v2"), "output_dir": str(priv_out_v2),
            }
            insp_v2 = inspect_host(
                prof_v2, direct_argv=argv_v2, skip_live_service_checks=True,
                write_snapshot=True, return_worktree_scopes=True,
            )
            snap_v2 = insp_v2["snapshot"]
            scopes_v2 = insp_v2["worktree_scopes"]
            self.assertTrue(snap_v2["boundary_check"]["output_dir_protected_from_mcp"])

            # Activate new v2 generation removing "private" from proj-a.exclude via official agent_history_admin CLI!
            cand_v2 = json.loads((base_v2 / "v2-candidate.json").read_text(encoding="utf-8"))
            for p in cand_v2["projects"]:
                if p["id"] == "proj-a":
                    p["exclude"] = []
            cand_v2_new = _write_json(base_v2 / "v2-candidate-no-excl.json", cand_v2)
            v2_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(rt_v2)}
            prev_out = subprocess.check_output(
                [
                    sys.executable, "-B", "-m", "peters_mcp.agent_history_admin",
                    "preview", "--descriptor", str(desc_v2), "--document", str(cand_v2_new),
                ],
                cwd=str(rt_v2), env=v2_env, text=True,
            )
            prev_doc = json.loads(prev_out)
            prev_new_path = _write_json(base_v2 / "v2-preview-no-excl.json", prev_doc)
            subprocess.run(
                [
                    sys.executable, "-B", "-m", "peters_mcp.agent_history_admin",
                    "activate", "--descriptor", str(desc_v2),
                    "--preview", str(prev_new_path), "--preview-sha256", prev_doc["sha256"],
                ],
                cwd=str(rt_v2), env=v2_env, check=True, capture_output=True, text=True,
            )
            with mock.patch("ops.mcp_ops.write_dashboard_outputs") as w_spy2:
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof_v2, releases_path=REPO_ROOT / "RELEASES.json",
                        snapshot=snap_v2, direct_argv=argv_v2, skip_live_service_checks=True,
                    )
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof_v2, releases_path=REPO_ROOT / "RELEASES.json",
                        snapshot=snap_v2, worktree_scopes=scopes_v2,
                        direct_argv=argv_v2, skip_live_service_checks=True,
                    )
                self.assertEqual(w_spy2.call_count, 0)

    def test_46_r3_p1_4_unknown_oauth_two_neg_checks_and_unavailable_samples_block_consumer_verified(self) -> None:
        """R3 R2-P1-4: unknown OAuth discovery, <3 negative checks, or unavailable/timed_out samples never grant consumer_verified."""
        with tempfile.TemporaryDirectory(prefix="ops-r3-p1-4-") as td:
            root = Path(td).resolve()
            rt_dir, _, argv = self._build_v2_fixture(root / "h-p14")
            state_dir = root / "state"
            out_dir = root / "out"
            prof = {
                "host_id": "mbp-p14", "display_name": "MBP P14", "host_role": "consumer",
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            base_snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            now = datetime(2026, 6, 2, 12, 0, 0, tzinfo=timezone.utc)
            pol_fp = base_snap["policy"]["host_security_boundary_digest"]

            m_066 = self._make_v2_manifest_dict("p14-066")
            m_067 = self._make_v2_manifest_dict(
                "p14-066",
                content_fingerprint=sha256_canonical("p14-067:fp"),
                code_fingerprint=sha256_canonical("p14-067:code"),
                domain_code_digests={
                    "non_public_content_redaction": sha256_canonical("p14-067:red"),
                    "agent_history": sha256_canonical("p14-067:ah"),
                },
            )
            rel = json.loads(json.dumps(self.releases_doc))
            for ver, m in (("0.6.6", m_066), ("0.6.7", m_067)):
                rel["current_stable"] = ver
                rel["releases"][ver] = {
                    "version": ver, "status": "approved_production", "tag": f"v{ver}", "git_main_commit": None,
                    "version_dir": "versions/0.6.5", "snapshot_id": f"syn-{ver}",
                    "source_content_fingerprint": sha256_canonical(f"src-{ver}"),
                    "candidate_fingerprint": m["content_fingerprint"],
                    "rollback_fingerprint": sha256_canonical(f"rb-{ver}"),
                    "payload_file_count": 70,
                    **{k: m[k] for k in ("manifest_schema_version", "code_fingerprint", "requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest", "unmapped_entrypoints_digest", "unmapped_other_code_digest", "tool_schema_digests", "domain_code_digests")},
                }

            # Seed independent passed_real on 0.6.6 for proj-a x codex
            write_acceptance_record(state_dir, {
                "host_id": "mbp-p14", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_066["content_fingerprint"],
                "verified_policy_digest": pol_fp,
                "verified_item_scope_digest": base_snap["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                "verified_domain_code_digest": m_066["domain_code_digests"]["agent_history"],
                "verified_requirements_sha256": m_066["requirements_sha256"],
                "verified_tool_schema_digest": m_066["tool_schema_digests"]["14"],
                "verified_server_wiring_digest": m_066["server_wiring_digest"],
                "verified_core_auth_digest": m_066["domain_code_digests"]["core_auth"],
                "verified_export_protocol_digest": m_066["export_protocol_digest"],
                "sample_summary": "ok", "report_path": "private/r.md",
            })

            seq = 1

            def _eval_with_att(att_overrides: dict, *, drop_keys: tuple[str, ...] = ()) -> tuple[dict | None, str]:
                nonlocal seq
                seq += 1
                s = json.loads(json.dumps(base_snap))
                s["snapshot_seq"] = seq
                s["captured_at_utc"] = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                s["runtime"].update({
                    "content_fingerprint": m_067["content_fingerprint"],
                    "manifest_schema_version": 2,
                    "code_fingerprint": m_067["code_fingerprint"],
                    "requirements_sha256": m_067["requirements_sha256"],
                    "server_wiring_digest": m_067["server_wiring_digest"],
                    "history_core_digest": m_067["history_core_digest"],
                    "export_protocol_digest": m_067["export_protocol_digest"],
                    "unmapped_entrypoints_digest": m_067["unmapped_entrypoints_digest"],
                    "unmapped_other_code_digest": m_067["unmapped_other_code_digest"],
                    "tool_schema_digests": m_067["tool_schema_digests"],
                    "active_tool_tier": "14",
                    "active_tool_schema_digest": m_067["tool_schema_digests"]["14"],
                    "domain_code_digests": m_067["domain_code_digests"],
                })
                att = self._make_signed_probe_attestation(s, upgrade_tier="tier0_patch", **att_overrides)
                att_body = {k: v for k, v in att.items() if k != "self_sha256" and k not in drop_keys}
                s["host_probe_attestation"] = att_body
                atomic_write_json(state_dir / "hosts" / "mbp-p14" / "snapshot.json", with_self_sha256(s), mode=0o600)
                model = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=now)
                h = model["hosts"][0]
                return h["host_probe_attestation"], h["matrix"]["proj-a"]["codex"]["status"]

            # Negative cases: ALL stay readable for display, ALL force all_passed=False, NONE grant consumer_verified!
            neg_cases = [
                ("both_split_null", {"external_https_401_ok": True, "external_mcp_401_ok": None, "external_oauth_discovery_ok": None, "all_passed": True}, ()),
                ("oauth_null", {"external_https_401_ok": True, "external_mcp_401_ok": True, "external_oauth_discovery_ok": None, "all_passed": True}, ()),
                ("mcp_null", {"external_https_401_ok": True, "external_mcp_401_ok": None, "external_oauth_discovery_ok": True, "all_passed": True}, ()),
                ("legacy_omitted_split", {"external_https_401_ok": True, "all_passed": True}, ("external_mcp_401_ok", "external_oauth_discovery_ok")),
                ("only_two_neg_checks", {"negative_checks_passed": ["unauthorized_project_isolation", "private_exclude_isolation"], "all_passed": True}, ()),
                ("source_unavailable", {"source_sample_states": {"codex": "unavailable", "antigravity": "absent"}, "scanned_message_bodies": 0, "all_passed": True}, ()),
                ("source_timed_out", {"source_sample_states": {"codex": "inspected", "deepseek": "timed_out"}, "scanned_message_bodies": 2, "all_passed": True}, ()),
            ]
            for label, ov, drops in neg_cases:
                att_out, cell_st = _eval_with_att(ov, drop_keys=drops)
                self.assertIsNotNone(att_out, f"{label}: receipt should remain readable for display")
                assert att_out is not None
                self.assertFalse(att_out["all_passed"], f"{label}: all_passed must be False")
                self.assertEqual(cell_st, "stale", f"{label}: changed cell must NOT become consumer_verified")

            # Positive control: affirmative MCP 401 + OAuth + all 3 neg checks + inspected/absent for every checked source -> consumer_verified!
            att_pos, cell_pos = _eval_with_att({
                "external_mcp_401_ok": True,
                "external_oauth_discovery_ok": True,
                "source_sample_states": {"codex": "inspected", "antigravity": "absent", "deepseek": "absent"},
                "scanned_message_bodies": 2,
                "all_passed": True,
            })
            self.assertIsNotNone(att_pos)
            assert att_pos is not None
            self.assertTrue(att_pos["all_passed"])
            self.assertEqual(cell_pos, "consumer_verified")

    def test_47_r4_p1_1_host_only_canary_baseline_persists_across_major_to_patch(self) -> None:
        """R4 R3-P1-1: host-only independent canary baseline (0 positive cells) persists across major -> patch until discharged."""
        with tempfile.TemporaryDirectory(prefix="ops-r4-p1-1-") as td:
            root = Path(td).resolve()
            rt_dir, _, argv = self._build_v2_fixture(root / "h-host-only")
            state_dir = root / "state"
            out_dir = root / "out"
            prof = {
                "host_id": "mbp-honly", "display_name": "MBP HostOnly", "host_role": "consumer",
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            base_snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            t0 = datetime(2026, 6, 3, 12, 0, 0, tzinfo=timezone.utc)
            pol_fp = base_snap["policy"]["host_security_boundary_digest"]

            # v0 (0.6.6 baseline), v1 (0.6.7 cloudflare.py + history Tier 2 major), v2 (0.6.8 Tier 0 patch vs v1),
            # and v0_patch (pure Tier 0 patch vs v0)
            m_v0 = self._make_v2_manifest_dict("ho-v0")
            m_v1 = self._make_v2_manifest_dict(
                "ho-v0",
                content_fingerprint=sha256_canonical("ho-v1:fp"),
                code_fingerprint=sha256_canonical("ho-v1:code"),
                unmapped_entrypoints_digest=sha256_canonical("ho-v1:cf-changed"),
                domain_code_digests={
                    "agent_history": sha256_canonical("ho-v1:ah"),
                    "non_public_content_redaction": sha256_canonical("ho-v1:red"),
                },
            )
            m_v2 = json.loads(json.dumps(m_v1))
            m_v2["content_fingerprint"] = sha256_canonical("ho-v2:fp")
            m_v2["code_fingerprint"] = sha256_canonical("ho-v2:code")
            m_v2["domain_code_digests"]["non_public_content_redaction"] = sha256_canonical("ho-v2:red")

            m_v0_patch = self._make_v2_manifest_dict(
                "ho-v0",
                content_fingerprint=sha256_canonical("ho-v0p:fp"),
                code_fingerprint=sha256_canonical("ho-v0p:code"),
                domain_code_digests={"non_public_content_redaction": sha256_canonical("ho-v0p:red")},
            )

            rel = json.loads(json.dumps(self.releases_doc))
            for ver, m in (("0.6.6", m_v0), ("0.6.7", m_v1), ("0.6.8", m_v2), ("0.6.9", m_v0_patch)):
                rel["releases"][ver] = {
                    "version": ver, "status": "approved_production", "tag": f"v{ver}", "git_main_commit": None,
                    "version_dir": "versions/0.6.5", "snapshot_id": f"syn-{ver}",
                    "source_content_fingerprint": sha256_canonical(f"src-{ver}"),
                    "candidate_fingerprint": m["content_fingerprint"],
                    "rollback_fingerprint": sha256_canonical(f"rb-{ver}"),
                    "payload_file_count": 70,
                    **{k: m[k] for k in ("manifest_schema_version", "code_fingerprint", "requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest", "unmapped_entrypoints_digest", "unmapped_other_code_digest", "tool_schema_digests", "domain_code_digests")},
                }

            def _pub(ver: str, m: dict, seq: int, att_tier: str, ts: datetime) -> dict:
                rel["current_stable"] = ver
                s = json.loads(json.dumps(base_snap))
                s["snapshot_seq"] = seq
                s["captured_at_utc"] = ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                s["runtime"].update({
                    "content_fingerprint": m["content_fingerprint"],
                    "manifest_schema_version": 2,
                    "code_fingerprint": m["code_fingerprint"],
                    "requirements_sha256": m["requirements_sha256"],
                    "server_wiring_digest": m["server_wiring_digest"],
                    "history_core_digest": m["history_core_digest"],
                    "export_protocol_digest": m["export_protocol_digest"],
                    "unmapped_entrypoints_digest": m["unmapped_entrypoints_digest"],
                    "unmapped_other_code_digest": m["unmapped_other_code_digest"],
                    "tool_schema_digests": m["tool_schema_digests"],
                    "active_tool_tier": "14",
                    "active_tool_schema_digest": m["tool_schema_digests"]["14"],
                    "domain_code_digests": m["domain_code_digests"],
                })
                att = self._make_signed_probe_attestation(s, upgrade_tier=att_tier)
                s["host_probe_attestation"] = {k: v for k, v in att.items() if k != "self_sha256"}
                atomic_write_json(state_dir / "hosts" / "mbp-honly" / "snapshot.json", with_self_sha256(s), mode=0o600)
                return compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=ts)

            # Seed EXACTLY ONE ledger event: an accepted independent host release_canary on v0 (0 positive per-cell records!)
            write_acceptance_record(state_dir, {
                "host_id": "mbp-honly", "target_type": "release_canary",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "owner",
                "verified_at_utc": t0.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_v0["content_fingerprint"],
                "verified_policy_digest": pol_fp, "verified_item_scope_digest": pol_fp,
                "canary_tier": "tier2_major", "sample_summary": "v0 host canary ok", "report_path": "private/c0.md",
            })

            # Baseline on v0: canary passed; record exact count of unverified cells (2 projects x 3 sources + 2 caps + 4 neg = 12)
            mod_v0 = _pub("0.6.6", m_v0, 2, "tier0_patch", t0 + timedelta(seconds=10))
            base_unverified = mod_v0["summary"]["pending_target_count"]
            self.assertEqual(base_unverified, 12)
            self.assertEqual(mod_v0["hosts"][0]["release_canary"]["status"], "passed")

            # Positive control: pure Tier 0 patch v0 -> v0_patch does NOT emit spurious canary!
            mod_v0p = _pub("0.6.9", m_v0_patch, 3, "tier0_patch", t0 + timedelta(seconds=20))
            self.assertEqual(mod_v0p["summary"]["pending_target_count"], base_unverified)
            self.assertEqual(mod_v0p["hosts"][0]["release_canary"]["status"], "not_required")

            # Hop 1: v0 -> v1 (Tier 2 major: cloudflare.py + history) with IDENTICAL 1-event ledger -> 12 + 1 = 13!
            t1 = t0 + timedelta(minutes=1)
            mod_v1 = _pub("0.6.7", m_v1, 4, "tier2_major", t1)
            self.assertEqual(mod_v1["summary"]["pending_target_count"], base_unverified + 1)
            self.assertTrue(mod_v1["hosts"][0]["release_canary"]["required"])
            self.assertEqual(mod_v1["hosts"][0]["release_canary"]["status"], "pending")
            self.assertEqual(mod_v1["hosts"][0]["release_canary"]["tier"], "tier2_major")

            # Hop 2: v1 -> v2 (Tier 0 patch vs v1, att="tier0_patch") with IDENTICAL 1-event ledger -> MUST STAY 13!
            t2 = t0 + timedelta(minutes=2)
            mod_v2 = _pub("0.6.8", m_v2, 5, "tier0_patch", t2)
            self.assertEqual(mod_v2["summary"]["pending_target_count"], base_unverified + 1)
            self.assertTrue(mod_v2["hosts"][0]["release_canary"]["required"])
            self.assertEqual(mod_v2["hosts"][0]["release_canary"]["status"], "pending")
            self.assertEqual(mod_v2["hosts"][0]["release_canary"]["tier"], "tier2_major")
            self.assertEqual(mod_v2["hosts"][0]["matrix"]["proj-a"]["codex"]["status"], "unverified")
            canary_t = [t for t in mod_v2["acceptance_targets"] if t["target_type"] == "release_canary"]
            self.assertEqual(len(canary_t), 1)
            self.assertEqual(canary_t[0]["canary_tier"], "tier2_major")

            # Hop 2b (#79 tightening): verifying 1 unrelated cell on v1 (without discharging the v1 host canary)
            # and then patching v1 -> v2 MUST STILL retain the undischarged host canary (v0 -> v2 = tier2_major)!
            write_acceptance_record(state_dir, {
                "host_id": "mbp-honly", "target_type": "capability", "capability_id": "project_files_read",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": (t1 + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_v1["content_fingerprint"],
                "verified_policy_digest": pol_fp,
                "verified_item_scope_digest": base_snap["capabilities"]["project_files_read"]["capability_scope_digest"],
                "verified_domain_code_digest": m_v1["domain_code_digests"]["project_files_read"],
                "verified_requirements_sha256": m_v1["requirements_sha256"],
                "verified_tool_schema_digest": m_v1["tool_schema_digests"]["14"],
                "verified_server_wiring_digest": m_v1["server_wiring_digest"],
                "verified_core_auth_digest": m_v1["domain_code_digests"]["core_auth"],
                "verified_export_protocol_digest": m_v1["export_protocol_digest"],
                "tested_projects": ["proj-a"], "sample_summary": "v1 files ok", "report_path": "private/v1f.md",
            })
            mod_v2_one_cell = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=t2 + timedelta(seconds=2))
            self.assertEqual(mod_v2_one_cell["hosts"][0]["capabilities"]["project_files_read"]["acceptance_status"], "passed_real")
            self.assertTrue(mod_v2_one_cell["hosts"][0]["release_canary"]["required"])
            self.assertEqual(mod_v2_one_cell["hosts"][0]["release_canary"]["status"], "pending")
            self.assertEqual(mod_v2_one_cell["hosts"][0]["release_canary"]["tier"], "tier2_major")
            self.assertEqual(mod_v2_one_cell["summary"]["pending_target_count"], base_unverified)  # 11 unverified + 1 canary

            # Differently bound canary (wrong policy_digest) MUST NOT discharge v2!
            write_acceptance_record(state_dir, {
                "host_id": "mbp-honly", "target_type": "release_canary",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "owner",
                "verified_at_utc": (t2 + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_v2["content_fingerprint"],
                "verified_policy_digest": sha256_canonical("wrong-policy"),
                "verified_item_scope_digest": sha256_canonical("wrong-policy"),
                "canary_tier": "tier2_major", "sample_summary": "wrong pol", "report_path": "private/cbad.md",
            })
            mod_v2_wrong = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=t2 + timedelta(seconds=6))
            self.assertEqual(mod_v2_wrong["summary"]["pending_target_count"], base_unverified)  # 11 unverified + 1 canary
            self.assertEqual(mod_v2_wrong["hosts"][0]["release_canary"]["status"], "pending")

            # Valid independent release_canary bound to (v2, pol_fp) discharges host canary -> drops cleanly to 11!
            write_acceptance_record(state_dir, {
                "host_id": "mbp-honly", "target_type": "release_canary",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "owner",
                "verified_at_utc": (t2 + timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_v2["content_fingerprint"],
                "verified_policy_digest": pol_fp, "verified_item_scope_digest": pol_fp,
                "canary_tier": "tier2_major", "sample_summary": "v2 discharged", "report_path": "private/c2.md",
            })
            mod_v2_done = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=t2 + timedelta(seconds=12))
            self.assertEqual(mod_v2_done["summary"]["pending_target_count"], base_unverified - 1)
            self.assertEqual(mod_v2_done["hosts"][0]["release_canary"]["status"], "passed")

    def test_48_r4_p1_2_cached_ops_rejects_git_worktree_move_and_nested_repo_worktree(self) -> None:
        """R4 R3-P1-2: cached ops validation catches `git worktree move` and nested-repo linked worktree in directory project."""
        from ops.inspect_host import discover_live_effective_worktree_topology

        with tempfile.TemporaryDirectory(prefix="ops-r4-p1-2-") as td:
            root = Path(td).resolve()

            # --- Case A: Repository project + `git worktree move` onto output_dir ---
            base_a = root / "case-a"
            rt_a = self._copy_runtime(base_a / "runtime")
            proj_repo = base_a / "workspaces" / "proj-repo"
            _init_git_repo(proj_repo)
            wt_old = base_a / "wt-old"
            wt_moved = base_a / "wt-moved"
            _git(proj_repo, "worktree", "add", str(wt_old), "-b", "wt-a")

            out_a = wt_moved / "ops-out"
            cfg_a = _write_json(base_a / "projects.json", {
                "projects": [{"id": "proj-repo", "name": "Repo Proj", "root": str(proj_repo), "exclude": []}],
            })
            argv_a = [sys.executable, "-B", str(rt_a / "run_release.py"), "--config", str(cfg_a)]
            prof_a = {
                "host_id": "wt-move-h", "display_name": "WT Move Host", "host_role": "consumer",
                "runtime_dir": str(rt_a), "python_bin": sys.executable,
                "state_dir": str(base_a / "state"), "output_dir": str(out_a),
            }
            insp_a = inspect_host(
                prof_a, direct_argv=argv_a, skip_live_service_checks=True,
                write_snapshot=True, return_worktree_scopes=True,
            )
            snap_a = insp_a["snapshot"]
            scopes_a = insp_a["worktree_scopes"]
            self.assertTrue(snap_a["boundary_check"]["output_dir_protected_from_mcp"])

            # Positive control: before move, cached verify & refresh succeed without spawning live inspect_host!
            with mock.patch("ops.inspect_host.inspect_host", side_effect=AssertionError("unexpected inspect_host")):
                verify_profile_write_boundaries(
                    prof_a, direct_argv=argv_a, skip_live_service_checks=True,
                    verified_snapshot=snap_a, verified_worktree_scopes=scopes_a,
                )
            with mock.patch("ops.mcp_ops.inspect_host", side_effect=AssertionError("unexpected inspect_host")):
                res_before = refresh_host_ops(
                    prof_a, releases_path=REPO_ROOT / "RELEASES.json",
                    snapshot=snap_a, direct_argv=argv_a, skip_live_service_checks=True,
                )
            self.assertTrue(Path(res_before["outputs"]["dashboard_html"]).is_file())
            shutil.rmtree(wt_moved)

            # Now move the linked worktree onto wt_moved (covering out_a = wt_moved/ops-out!)
            _git(proj_repo, "worktree", "move", str(wt_old), str(wt_moved))
            self.assertTrue(wt_moved.is_dir())
            self.assertFalse(out_a.exists())

            with mock.patch("ops.mcp_ops.write_dashboard_outputs") as w_spy_a:
                # Cached verify_profile_write_boundaries WITH stale scopes MUST fail closed!
                with self.assertRaises(RuntimeError):
                    verify_profile_write_boundaries(
                        prof_a, direct_argv=argv_a, skip_live_service_checks=True,
                        verified_snapshot=snap_a, verified_worktree_scopes=scopes_a,
                    )
                # Cached refresh_host_ops WITHOUT scopes MUST fail closed BEFORE writing!
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof_a, releases_path=REPO_ROOT / "RELEASES.json",
                        snapshot=snap_a, direct_argv=argv_a, skip_live_service_checks=True,
                    )
                # Cached refresh_host_ops WITH stale scopes MUST also fail closed BEFORE writing!
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof_a, releases_path=REPO_ROOT / "RELEASES.json",
                        snapshot=snap_a, worktree_scopes=scopes_a,
                        direct_argv=argv_a, skip_live_service_checks=True,
                    )
                self.assertEqual(w_spy_a.call_count, 0)
            self.assertFalse(out_a.exists())

            # --- Case B: Authorized DIRECTORY project whose nested repo gains a linked worktree over output_dir ---
            base_b = root / "case-b"
            rt_b = self._copy_runtime(base_b / "runtime")
            dir_proj = base_b / "workspaces" / "dir-proj"
            nested_repo = dir_proj / "sub" / "nested-repo"
            _init_git_repo(nested_repo)
            nested_wt = base_b / "nested-wt"
            out_b = nested_wt / "ops-out"
            cfg_b = _write_json(base_b / "projects.json", {
                "projects": [{"id": "dir-proj", "name": "Dir Proj", "root": str(dir_proj), "exclude": []}],
            })
            argv_b = [sys.executable, "-B", str(rt_b / "run_release.py"), "--config", str(cfg_b)]
            prof_b = {
                "host_id": "nested-wt-h", "display_name": "Nested WT Host", "host_role": "consumer",
                "runtime_dir": str(rt_b), "python_bin": sys.executable,
                "state_dir": str(base_b / "state"), "output_dir": str(out_b),
            }
            insp_b = inspect_host(
                prof_b, direct_argv=argv_b, skip_live_service_checks=True,
                write_snapshot=True, return_worktree_scopes=True,
            )
            snap_b = insp_b["snapshot"]
            scopes_b = insp_b["worktree_scopes"]
            self.assertTrue(snap_b["boundary_check"]["output_dir_protected_from_mcp"])

            # Add linked worktree on the nested repository inside dir-proj covering out_b!
            if nested_wt.exists():
                shutil.rmtree(nested_wt)
            _git(nested_repo, "worktree", "add", str(nested_wt), "-b", "nested-wt-br")
            self.assertTrue(nested_wt.is_dir())
            self.assertFalse(out_b.exists())

            with mock.patch("ops.mcp_ops.write_dashboard_outputs") as w_spy_b:
                with self.assertRaises(RuntimeError):
                    verify_profile_write_boundaries(
                        prof_b, direct_argv=argv_b, skip_live_service_checks=True,
                        verified_snapshot=snap_b, verified_worktree_scopes=scopes_b,
                    )
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof_b, releases_path=REPO_ROOT / "RELEASES.json",
                        snapshot=snap_b, direct_argv=argv_b, skip_live_service_checks=True,
                    )
                with self.assertRaises(RuntimeError):
                    refresh_host_ops(
                        prof_b, releases_path=REPO_ROOT / "RELEASES.json",
                        snapshot=snap_b, worktree_scopes=scopes_b,
                        direct_argv=argv_b, skip_live_service_checks=True,
                    )
                self.assertEqual(w_spy_b.call_count, 0)
            self.assertFalse(out_b.exists())

            # --- Case C: Git worktree enumeration timeout fails closed (refuses cached shortcut) ---
            with mock.patch("ops.inspect_host._git_worktree_roots_strict", return_value=None):
                top_sha, top_scopes = discover_live_effective_worktree_topology(prof_b, direct_argv=argv_b)
                self.assertIsNone(top_sha)
                self.assertIsNone(top_scopes)

    def test_49_r4_reader_hardening_missing_checked_source_in_sample_states(self) -> None:
        """R4 reader hardening: checked source missing from source_sample_states stays readable but never yields all_passed/consumer_verified."""
        with tempfile.TemporaryDirectory(prefix="ops-r4-rdr-") as td:
            root = Path(td).resolve()
            rt_dir, _, argv = self._build_v2_fixture(root / "h-rdr")
            state_dir = root / "state"
            out_dir = root / "out"
            prof = {
                "host_id": "mbp-rdr", "display_name": "MBP Reader", "host_role": "consumer",
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            base_snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
            now = datetime(2026, 6, 4, 12, 0, 0, tzinfo=timezone.utc)
            pol_fp = base_snap["policy"]["host_security_boundary_digest"]

            m_066 = self._make_v2_manifest_dict("rdr-066")
            m_067 = self._make_v2_manifest_dict(
                "rdr-066",
                content_fingerprint=sha256_canonical("rdr-067:fp"),
                code_fingerprint=sha256_canonical("rdr-067:code"),
                domain_code_digests={
                    "non_public_content_redaction": sha256_canonical("rdr-067:red"),
                    "agent_history": sha256_canonical("rdr-067:ah"),
                },
            )
            rel = json.loads(json.dumps(self.releases_doc))
            for ver, m in (("0.6.6", m_066), ("0.6.7", m_067)):
                rel["current_stable"] = ver
                rel["releases"][ver] = {
                    "version": ver, "status": "approved_production", "tag": f"v{ver}", "git_main_commit": None,
                    "version_dir": "versions/0.6.5", "snapshot_id": f"syn-{ver}",
                    "source_content_fingerprint": sha256_canonical(f"src-{ver}"),
                    "candidate_fingerprint": m["content_fingerprint"],
                    "rollback_fingerprint": sha256_canonical(f"rb-{ver}"),
                    "payload_file_count": 70,
                    **{k: m[k] for k in ("manifest_schema_version", "code_fingerprint", "requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest", "unmapped_entrypoints_digest", "unmapped_other_code_digest", "tool_schema_digests", "domain_code_digests")},
                }

            write_acceptance_record(state_dir, {
                "host_id": "mbp-rdr", "target_type": "repo_agent", "project_id": "proj-a", "source_id": "codex",
                "verdict": "passed_real", "evidence_tier": "real_chatgpt_business",
                "verifier_role": "independent", "verified_by": "codex",
                "verified_at_utc": now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "verified_runtime_fingerprint": m_066["content_fingerprint"],
                "verified_policy_digest": pol_fp,
                "verified_item_scope_digest": base_snap["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
                "verified_domain_code_digest": m_066["domain_code_digests"]["agent_history"],
                "verified_requirements_sha256": m_066["requirements_sha256"],
                "verified_tool_schema_digest": m_066["tool_schema_digests"]["14"],
                "verified_server_wiring_digest": m_066["server_wiring_digest"],
                "verified_core_auth_digest": m_066["domain_code_digests"]["core_auth"],
                "verified_export_protocol_digest": m_066["export_protocol_digest"],
                "sample_summary": "ok", "report_path": "private/r.md",
            })

            def _eval_samples(checked: list[str], states: dict[str, str] | None, seq: int) -> tuple[dict | None, str]:
                s = json.loads(json.dumps(base_snap))
                s["snapshot_seq"] = seq
                s["captured_at_utc"] = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                s["runtime"].update({
                    "content_fingerprint": m_067["content_fingerprint"],
                    "manifest_schema_version": 2,
                    "code_fingerprint": m_067["code_fingerprint"],
                    "requirements_sha256": m_067["requirements_sha256"],
                    "server_wiring_digest": m_067["server_wiring_digest"],
                    "history_core_digest": m_067["history_core_digest"],
                    "export_protocol_digest": m_067["export_protocol_digest"],
                    "unmapped_entrypoints_digest": m_067["unmapped_entrypoints_digest"],
                    "unmapped_other_code_digest": m_067["unmapped_other_code_digest"],
                    "tool_schema_digests": m_067["tool_schema_digests"],
                    "active_tool_tier": "14",
                    "active_tool_schema_digest": m_067["tool_schema_digests"]["14"],
                    "domain_code_digests": m_067["domain_code_digests"],
                })
                att = self._make_signed_probe_attestation(
                    s,
                    upgrade_tier="tier0_patch",
                    sources_checked=checked,
                    source_sample_states=states,
                    scanned_message_bodies=2 if (states and "inspected" in states.values()) else 0,
                    all_passed=True,
                )
                att_body = {k: v for k, v in att.items() if k != "self_sha256"}
                if states is None:
                    att_body.pop("source_sample_states", None)
                s["host_probe_attestation"] = att_body
                atomic_write_json(state_dir / "hosts" / "mbp-rdr" / "snapshot.json", with_self_sha256(s), mode=0o600)
                mod = compute_dashboard_model(load_state_bundle(state_dir, materialize_icloud=False), rel, now_utc=now)
                h = mod["hosts"][0]
                return h["host_probe_attestation"], h["matrix"]["proj-a"]["codex"]["status"]

            # 1) Missing antigravity in source_sample_states -> readable, all_passed=False, cell stays stale!
            att_miss, st_miss = _eval_samples(["codex", "antigravity"], {"codex": "inspected"}, 2)
            self.assertIsNotNone(att_miss)
            assert att_miss is not None
            self.assertFalse(att_miss["all_passed"])
            self.assertEqual(st_miss, "stale")

            # 2) Omitted source_sample_states (None) when sources_checked=["codex"] -> readable, all_passed=False, cell stays stale!
            att_none, st_none = _eval_samples(["codex"], None, 3)
            self.assertIsNotNone(att_none)
            assert att_none is not None
            self.assertFalse(att_none["all_passed"])
            self.assertEqual(st_none, "stale")

            # 3) Empty sources_checked=[] with source_sample_states=None -> still passes cleanly!
            att_empty, st_empty = _eval_samples([], None, 4)
            self.assertIsNotNone(att_empty)
            assert att_empty is not None
            self.assertTrue(att_empty["all_passed"])
            self.assertEqual(st_empty, "consumer_verified")

            # 4) Complete source_sample_states for every checked source -> all_passed=True, cell becomes consumer_verified!
            att_ok, st_ok = _eval_samples(["codex", "antigravity"], {"codex": "inspected", "antigravity": "absent"}, 5)
            self.assertIsNotNone(att_ok)
            assert att_ok is not None
            self.assertTrue(att_ok["all_passed"])
            self.assertEqual(st_ok, "consumer_verified")

    def test_50_v070_semantic_tool_tiers_inspect_and_attestation_compat(self) -> None:
        """v0.7.0 semantic tool tiers ({core, save, full}) inspect cleanly and validate attestations fail-closed."""
        v070_dir = REPO_ROOT / "versions" / "0.7.0"
        if not (v070_dir / "BUILD_SPEC.json").is_file():
            self.skipTest("versions/0.7.0 not present")
        with tempfile.TemporaryDirectory(prefix="ops-v070-sem-") as td:
            root = Path(td).resolve()
            spec = json.loads((v070_dir / "BUILD_SPEC.json").read_text(encoding="utf-8"))
            out_build = root / "built"
            cmd = [
                sys.executable, "-B", str(v070_dir / "tools" / "build_file_release.py"),
                "--source", str(v070_dir), "--output", str(out_build),
                "--snapshot-id", spec["snapshot_id"],
            ]
            for item in spec["include"]:
                cmd.extend(["--include", item])
            subprocess.check_call(cmd, stdout=subprocess.DEVNULL)
            rt_dir = out_build / "candidate"

            # Reuse a minimal v2 fixture pointed at the real built v0.7.0 bundle.
            old_rt, _, argv = self._build_v2_fixture(root / "h-sem")
            argv = [str(rt_dir / "run_release.py") if a == str(old_rt / "run_release.py") else a for a in argv]
            state_dir = root / "state"
            out_dir = root / "out"
            out_dir.mkdir(parents=True)
            prof = {
                "host_id": "sem-v070", "display_name": "Semantic Tier Host", "host_role": "consumer",
                "runtime_dir": str(rt_dir), "python_bin": sys.executable,
                "state_dir": str(state_dir), "output_dir": str(out_dir),
            }
            snap = inspect_host(prof, direct_argv=argv, skip_live_service_checks=True, write_snapshot=False)
            self.assertTrue(snap["health"]["ok"], snap["health"])
            rt = snap["runtime"]
            self.assertEqual(rt["active_tool_tier"], "core")
            self.assertEqual(set(rt["tool_schema_digests"].keys()), {"core", "save", "full"})
            self.assertEqual(rt["active_tool_schema_digest"], rt["tool_schema_digests"]["core"])

            # Valid semantic core attestation (16 tools) passes!
            att = self._make_signed_probe_attestation(
                snap, upgrade_tier="tier2_major", tool_tier="core", observed_tool_count=16,
                observed_tool_schema_digest=rt["tool_schema_digests"]["core"],
                source_sample_states={"codex": "absent", "antigravity": "absent"},
                sources_checked=["codex", "antigravity"],
                external_mcp_401_ok=True, external_oauth_discovery_ok=True,
            )
            parsed = validate_host_probe_attestation(
                att, host_id="sem-v070", live_rt_fp=rt["content_fingerprint"],
                live_pid=rt["pid"], live_security_fp=snap["policy"]["host_security_boundary_digest"],
                live_tool_schema_digests=rt["tool_schema_digests"], live_active_tool_tier="core",
            )
            self.assertIsNotNone(parsed)
            assert parsed is not None
            self.assertEqual(parsed["tool_tier"], "core")
            self.assertEqual(parsed["observed_tool_count"], 16)

            # Under-counted semantic core attestation (14 tools < 16) MUST fail closed!
            bad_cnt = self._make_signed_probe_attestation(
                snap, upgrade_tier="tier2_major", tool_tier="core", observed_tool_count=14,
                observed_tool_schema_digest=rt["tool_schema_digests"]["core"],
                source_sample_states={"codex": "absent", "antigravity": "absent"},
                sources_checked=["codex", "antigravity"],
            )
            self.assertIsNone(validate_host_probe_attestation(
                bad_cnt, host_id="sem-v070", live_rt_fp=rt["content_fingerprint"],
                live_pid=rt["pid"], live_security_fp=snap["policy"]["host_security_boundary_digest"],
                live_tool_schema_digests=rt["tool_schema_digests"], live_active_tool_tier="core",
            ))

    def test_51_v071_origin_saturation_503_connection_headroom_and_http_contract_attestation(self) -> None:
        """v0.7.1 health checks distinguish process liveness, origin 503 saturation, TCP headroom, and HTTP contract."""
        from unittest.mock import patch
        from ops import inspect_host as ih_mod
        from ops.releases import TIER2_UNMAPPED_ENTRYPOINTS, classify_upgrade_tier

        self.assertIn("peters_mcp/http_transport.py", TIER2_UNMAPPED_ENTRYPOINTS)

        with tempfile.TemporaryDirectory(prefix="ops-v071-avail-") as td:
            root = Path(td).resolve()
            rt_dir, _, argv = self._build_v2_fixture(root / "h-avail")
            state_dir = root / "state"
            out_dir = root / "out"
            out_dir.mkdir(parents=True)
            plist_path = root / "com.peters.test.origin.plist"
            plist_doc = {
                "Label": "com.peters.test.origin",
                "ProgramArguments": argv,
                "WorkingDirectory": str(rt_dir),
                "ProcessType": "Background",
            }
            import plistlib
            plist_path.write_bytes(plistlib.dumps(plist_doc))

            prof = {
                "host_id": "avail-v071",
                "display_name": "Availability Host",
                "host_role": "consumer",
                "runtime_dir": str(rt_dir),
                "python_bin": sys.executable,
                "state_dir": str(state_dir),
                "output_dir": str(out_dir),
                "origin_label": "com.peters.test.origin",
                "origin_plist": str(plist_path),
                "origin_port": 8766,
            }

            # 1) Persistent HTTP 503 saturation ([503, 503, 503], 16 established sockets) ->
            #    MUST fail health.ok with origin_concurrency_saturated while reporting pressure in warnings/availability!
            import time as _time
            started_str = _time.strftime("%a %b %d %H:%M:%S %Y", _time.localtime(_time.time() + 120))
            with (
                patch.object(ih_mod, "_launchctl_pid", return_value=42424),
                patch.object(ih_mod, "_ps_process_info", return_value=(started_str, " ".join(argv))),
                patch.object(ih_mod, "_live_process_cwd", return_value=rt_dir.resolve()),
                patch.object(ih_mod, "_http_probe", return_value=503),
                patch.object(ih_mod, "_count_established_tcp_connections", return_value=16),
            ):
                snap_sat = inspect_host(prof, skip_live_service_checks=False, write_snapshot=False)
            self.assertFalse(snap_sat["health"]["ok"])
            self.assertIn("http_status_unexpected:503", snap_sat["health"]["issues"])
            self.assertIn("origin_concurrency_saturated", snap_sat["health"]["issues"])
            self.assertNotIn("origin_connections_near_limit:16", snap_sat["health"]["issues"])
            self.assertIn("origin_connections_elevated:16", snap_sat["health"]["warnings"])
            live_sat = snap_sat["health"]["availability"]["current_live"]
            self.assertIs(live_sat["process_alive"], True)
            self.assertIs(live_sat["origin_loopback_ready"], False)
            self.assertEqual(live_sat["origin_loopback_state"], "persistent_saturated")
            self.assertIs(live_sat["origin_saturated"], True)
            self.assertIs(live_sat["origin_transient_busy"], False)
            self.assertEqual(live_sat["origin_established_connections"], 16)
            self.assertEqual(live_sat["origin_headroom"], 0)
            self.assertEqual(live_sat["origin_pressure"], "saturated")
            self.assertIs(live_sat["live_business_rpc_checked"], False)
            self.assertEqual(live_sat["live_business_status"], "not_probed_live")
            self.assertEqual(snap_sat["runtime"]["origin_established_connections"], 16)

            # 1b) R1 P1 regression: 12 legitimate active slow requests (HTTP 401, 12/16 sockets) ->
            #     MUST stay health.ok=True (elevated load warning, NOT a hard failure)!
            with (
                patch.object(ih_mod, "_launchctl_pid", return_value=42424),
                patch.object(ih_mod, "_ps_process_info", return_value=(started_str, " ".join(argv))),
                patch.object(ih_mod, "_live_process_cwd", return_value=rt_dir.resolve()),
                patch.object(ih_mod, "_http_probe", return_value=401),
                patch.object(ih_mod, "_count_established_tcp_connections", return_value=12),
            ):
                snap_active12 = inspect_host(prof, skip_live_service_checks=False, write_snapshot=False)
            self.assertTrue(snap_active12["health"]["ok"], snap_active12["health"])
            self.assertEqual(snap_active12["health"]["issues"], [])
            self.assertIn("origin_connections_elevated:12", snap_active12["health"]["warnings"])
            live_12 = snap_active12["health"]["availability"]["current_live"]
            self.assertIs(live_12["origin_loopback_ready"], True)
            self.assertEqual(live_12["origin_loopback_state"], "ready")
            self.assertIs(live_12["origin_saturated"], False)
            self.assertEqual(live_12["origin_established_connections"], 12)
            self.assertEqual(live_12["origin_headroom"], 4)
            self.assertEqual(live_12["origin_pressure"], "elevated")

            # 1c) R1 P1 regression: single transient 503 recovering on recheck ([503, 401]) ->
            #     distinguished from persistent_saturated as non-failing transient_busy!
            with (
                patch.object(ih_mod, "_launchctl_pid", return_value=42424),
                patch.object(ih_mod, "_ps_process_info", return_value=(started_str, " ".join(argv))),
                patch.object(ih_mod, "_live_process_cwd", return_value=rt_dir.resolve()),
                patch.object(ih_mod, "_http_probe", side_effect=[503, 401]),
                patch.object(ih_mod, "_count_established_tcp_connections", return_value=12),
            ):
                snap_trans = inspect_host(prof, skip_live_service_checks=False, write_snapshot=False)
            self.assertTrue(snap_trans["health"]["ok"], snap_trans["health"])
            self.assertEqual(snap_trans["health"]["issues"], [])
            self.assertIn("origin_transient_503_recovered", snap_trans["health"]["warnings"])
            live_tr = snap_trans["health"]["availability"]["current_live"]
            self.assertEqual(live_tr["origin_loopback_state"], "transient_busy")
            self.assertEqual(live_tr["origin_http_probe_statuses"], [503, 401])
            self.assertIs(live_tr["origin_saturated"], False)
            self.assertIs(live_tr["origin_transient_busy"], True)
            self.assertEqual(live_tr["origin_pressure"], "transient_busy")

            # 2) Healthy idle origin (HTTP 401, 1 established socket) -> clean availability layer!
            with (
                patch.object(ih_mod, "_launchctl_pid", return_value=42424),
                patch.object(ih_mod, "_ps_process_info", return_value=(started_str, " ".join(argv))),
                patch.object(ih_mod, "_live_process_cwd", return_value=rt_dir.resolve()),
                patch.object(ih_mod, "_http_probe", return_value=401),
                patch.object(ih_mod, "_count_established_tcp_connections", return_value=1),
            ):
                snap_ok = inspect_host(prof, skip_live_service_checks=False, write_snapshot=False)
            self.assertTrue(snap_ok["health"]["ok"], snap_ok["health"])
            self.assertEqual(snap_ok["health"]["warnings"], [])
            self.assertEqual(snap_ok["health"]["health_scope"], "runtime_binding_and_loopback_liveness_only")
            avail_ok = snap_ok["health"]["availability"]
            self.assertNotIn("edge_reachability_verified", avail_ok)
            self.assertNotIn("http_transport_contract_verified", avail_ok)
            live_ok = avail_ok["current_live"]
            self.assertIs(live_ok["process_alive"], True)
            self.assertIs(live_ok["origin_loopback_ready"], True)
            self.assertIs(live_ok["origin_saturated"], False)
            self.assertEqual(live_ok["origin_established_connections"], 1)
            self.assertEqual(live_ok["origin_headroom"], 15)
            self.assertEqual(live_ok["origin_pressure"], "normal")
            self.assertIs(live_ok["live_external_edge_checked"], False)
            self.assertIs(live_ok["live_business_rpc_checked"], False)
            self.assertEqual(live_ok["live_business_status"], "not_probed_live")
            self.assertIs(avail_ok["last_probe_attestation"]["present"], False)
            self.assertIs(avail_ok["last_probe_attestation"]["represents_current_live_state"], False)

            # 3) R1 P2 regression: aged 2025-01-02 attestation MUST be clearly marked historical/stale
            #    and never masquerade as current live availability, while keeping attestation binding valid!
            rt = snap_ok["runtime"]
            base_att = self._make_signed_probe_attestation(
                snap_ok,
                upgrade_tier="tier2_major",
                tool_tier=rt["active_tool_tier"],
                observed_tool_count=16 if rt["active_tool_tier"] == "core" else 14,
                observed_tool_schema_digest=rt["active_tool_schema_digest"],
                source_sample_states={"codex": "absent", "antigravity": "absent"},
                sources_checked=["codex", "antigravity"],
                external_mcp_401_ok=True,
                external_oauth_discovery_ok=True,
                captured_at_utc="2025-01-02T00:00:00Z",
            )
            att_good_body = {k: v for k, v in base_att.items() if k != "self_sha256"}
            att_good_body["http_transport_contract_ok"] = True
            att_good_body["stateless_get_rejected_405"] = True
            aged_signed_att = with_self_sha256(att_good_body)
            with (
                patch.object(ih_mod, "_launchctl_pid", return_value=42424),
                patch.object(ih_mod, "_ps_process_info", return_value=(started_str, " ".join(argv))),
                patch.object(ih_mod, "_live_process_cwd", return_value=rt_dir.resolve()),
                patch.object(ih_mod, "_http_probe", return_value=401),
                patch.object(ih_mod, "_count_established_tcp_connections", return_value=0),
            ):
                snap_aged = inspect_host(
                    prof,
                    skip_live_service_checks=False,
                    write_snapshot=False,
                    host_probe_attestation=aged_signed_att,
                )
            self.assertTrue(snap_aged["health"]["ok"], snap_aged["health"])
            hist_att = snap_aged["health"]["availability"]["last_probe_attestation"]
            self.assertIs(hist_att["present"], True)
            self.assertEqual(hist_att["captured_at_utc"], "2025-01-02T00:00:00.000000Z")
            self.assertGreater(hist_att["age_hours"], 24.0)
            self.assertIs(hist_att["fresh_within_24h"], False)
            self.assertIs(hist_att["represents_current_live_state"], False)
            self.assertIs(hist_att["edge_reachability_verified_at_probe"], True)
            self.assertIs(hist_att["http_transport_contract_verified_at_probe"], True)
            self.assertIs(hist_att["stateless_get_rejected_405_at_probe"], True)
            self.assertIs(snap_aged["health"]["availability"]["current_live"]["live_external_edge_checked"], False)
            self.assertIs(snap_aged["health"]["availability"]["current_live"]["live_business_rpc_checked"], False)

            # Attestation passthrough & fail-closed validation for http_transport_contract_ok / stateless_get_rejected_405.
            parsed_good = validate_host_probe_attestation(
                aged_signed_att,
                host_id="avail-v071",
                live_rt_fp=rt["content_fingerprint"],
                live_pid=42424,
                live_security_fp=snap_ok["policy"]["host_security_boundary_digest"],
                live_tool_schema_digests=rt["tool_schema_digests"],
                live_active_tool_tier=rt["active_tool_tier"],
            )
            self.assertIsNotNone(parsed_good)
            assert parsed_good is not None
            self.assertTrue(parsed_good["all_passed"])
            self.assertIs(parsed_good["http_transport_contract_ok"], True)
            self.assertIs(parsed_good["stateless_get_rejected_405"], True)

            att_bad_body = {**att_good_body, "stateless_get_rejected_405": False}
            parsed_bad = validate_host_probe_attestation(
                with_self_sha256(att_bad_body),
                host_id="avail-v071",
                live_rt_fp=rt["content_fingerprint"],
                live_pid=42424,
                live_security_fp=snap_ok["policy"]["host_security_boundary_digest"],
                live_tool_schema_digests=rt["tool_schema_digests"],
                live_active_tool_tier=rt["active_tool_tier"],
            )
            self.assertIsNotNone(parsed_bad)
            assert parsed_bad is not None
            self.assertFalse(parsed_bad["all_passed"])

            att_malformed = {**att_good_body, "http_transport_contract_ok": "yes"}
            self.assertIsNone(validate_host_probe_attestation(
                with_self_sha256(att_malformed),
                host_id="avail-v071",
                live_rt_fp=rt["content_fingerprint"],
                live_pid=42424,
                live_security_fp=snap_ok["policy"]["host_security_boundary_digest"],
                live_tool_schema_digests=rt["tool_schema_digests"],
                live_active_tool_tier=rt["active_tool_tier"],
            ))

            # 4) Verify v0.7.0 -> v0.7.1 tier classification marks peters_mcp/http_transport.py as tier2_major.
            v070_dir = REPO_ROOT / "versions" / "0.7.0"
            v071_dir = REPO_ROOT / "versions" / "0.7.1"
            if (v070_dir / "BUILD_SPEC.json").is_file() and (v071_dir / "BUILD_SPEC.json").is_file():
                m070 = json.loads((self._build_version_candidate(v070_dir, root / "b070") / "manifest.json").read_text(encoding="utf-8"))
                m071 = json.loads((self._build_version_candidate(v071_dir, root / "b071") / "manifest.json").read_text(encoding="utf-8"))
                tier_info = classify_upgrade_tier(m070, m071)
                self.assertEqual(tier_info["tier"], "tier2_major", tier_info)
                self.assertIn("unmapped_entrypoint_changed:peters_mcp/http_transport.py", tier_info["reasons"])

    @staticmethod
    def _build_version_candidate(version_dir: Path, out_dir: Path) -> Path:
        spec = json.loads((version_dir / "BUILD_SPEC.json").read_text(encoding="utf-8"))
        cmd = [
            sys.executable, "-B", str(version_dir / "tools" / "build_file_release.py"),
            "--source", str(version_dir), "--output", str(out_dir),
            "--snapshot-id", spec["snapshot_id"],
        ]
        for item in spec["include"]:
            cmd.extend(["--include", item])
        subprocess.check_call(cmd, stdout=subprocess.DEVNULL)
        return out_dir / "candidate"


if __name__ == "__main__":
    unittest.main()
