"""Comprehensive synthetic unit, v1/v2 parity, invalidation, iCloud fault, and security tests for ops/."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ops.acceptance import (
    compute_dashboard_model,
    load_state_bundle,
    validate_acceptance_record,
    write_acceptance_record,
)
from ops.common import atomic_write_json, sha256_canonical, with_self_sha256
from ops.inspect_host import inspect_host
from ops.mcp_ops import main as ops_cli_main
from ops.releases import check_host_release, load_releases, validate_releases_against_repo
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
        src = REPO_ROOT / "versions" / "0.5.8"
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
        cls.releases_doc = load_releases(REPO_ROOT / "RELEASES.json")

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
        self.assertEqual(self.releases_doc["current_stable"], "0.5.8")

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
            # Codex explicit thread ONLY for proj-a
            self.assertTrue(snap1["project_sources"]["proj-a"]["codex"]["authorized"])
            self.assertEqual(snap1["project_sources"]["proj-a"]["codex"]["grant_mode"], "v1_explicit_threads_only")
            self.assertFalse(snap1["project_sources"]["proj-b"]["codex"]["authorized"])
            # Antigravity actor allowlist ONLY for proj-a
            self.assertTrue(snap1["project_sources"]["proj-a"]["antigravity"]["authorized"])
            self.assertFalse(snap1["project_sources"]["proj-b"]["antigravity"]["authorized"])
            # File capabilities enabled on v1 host
            self.assertTrue(snap1["capabilities"]["native_file_save"]["enabled"])
            self.assertTrue(snap1["capabilities"]["original_file_export"]["enabled"])
            self.assertTrue(snap1["capabilities"]["chunked_file_export"]["enabled"])

            # Security guard: refuse if state_dir overlaps an authorized project root!
            bad_prof = dict(prof2, state_dir=str((root / "host-v2" / "workspaces" / "proj-a" / "nested-state").resolve()))
            with self.assertRaises(RuntimeError) as cm:
                inspect_host(bad_prof, direct_argv=argv2, skip_live_service_checks=True, write_snapshot=True)
            self.assertIn("state_dir_overlaps_authorized_project:proj-a", str(cm.exception))

            # Runtime payload drift detection (.DS_Store)
            (rt2 / ".DS_Store").write_bytes(b"junk")
            snap_dirty = inspect_host(prof2, direct_argv=argv2, skip_live_service_checks=True, write_snapshot=False)
            self.assertFalse(snap_dirty["health"]["ok"])
            self.assertIn("runtime_payload_unverified", snap_dirty["health"]["issues"])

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
            pol_fp = snap["policy"]["full_policy_digest"]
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

            # A) Offline / expired snapshot (> 24h) MUST downgrade to stale
            m_old = compute_dashboard_model(
                load_state_bundle(state_dir, materialize_icloud=False),
                self.releases_doc,
                now_utc=now + timedelta(hours=30),
                snapshot_stale_hours=24.0,
            )
            self.assertTrue(m_old["hosts"][0]["snapshot_expired"])
            self.assertEqual(m_old["hosts"][0]["matrix"]["proj-a"]["antigravity"]["status"], "stale")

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
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(ops_cli_main(["probe-sync", "--profile", str(prof_path), "--no-materialize"]), 0)
            prof = json.loads(prof_path.read_text(encoding="utf-8"))
            inspect_host(prof, direct_argv=argv, skip_live_service_checks=True)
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
            pol_fp = snap1["policy"]["full_policy_digest"]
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


if __name__ == "__main__":
    unittest.main()
