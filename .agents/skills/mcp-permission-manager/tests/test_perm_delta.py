"""Synthetic unit & integration tests for `mcp-permission-manager` skill helper.

Uses ONLY synthetic temporary projects, isolated v1/v2 policies, and R6's real
read-only `inspect_host` against the repository's frozen `versions/0.5.8`.
Zero production configs, live services, iCloud state, or private data touched.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[4]
SKILL_DIR = REPO_ROOT / ".agents" / "skills" / "mcp-permission-manager"
PERM_DELTA = SKILL_DIR / "scripts" / "perm_delta.py"
V058_DIR = REPO_ROOT / "versions" / "0.5.8"

sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(SKILL_DIR / "scripts"))

from ops.common import atomic_write_json, with_self_sha256
from ops.inspect_host import inspect_host
import perm_delta


def _write_json(path: Path, data: dict, mode: int = 0o600) -> Path:
    atomic_write_json(path, data, mode=mode)
    return path


def _write_plist(path: Path, argv: list[str], workdir: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as fh:
        plistlib.dump(
            {
                "Label": "com.example.synthetic.origin",
                "ProgramArguments": argv,
                "WorkingDirectory": str(workdir),
            },
            fh,
        )
    return path


def _build_synthetic_runtime(tmp: Path) -> Path:
    spec = json.loads((V058_DIR / "BUILD_SPEC.json").read_text(encoding="utf-8"))
    out = tmp / "built-release"
    cmd = [
        sys.executable, "-B", str(V058_DIR / "tools" / "build_file_release.py"),
        "--source", str(V058_DIR),
        "--output", str(out),
        "--snapshot-id", spec["snapshot_id"],
    ]
    for item in spec["include"]:
        cmd.extend(["--include", item])
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    subprocess.check_call(cmd, env=env, stdout=subprocess.DEVNULL)
    return (out / "candidate").resolve()


class PermDeltaSyntheticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._base_tmp = Path(tempfile.mkdtemp(prefix="perm-skill-test-")).resolve()
        cls.runtime_dir = _build_synthetic_runtime(cls._base_tmp)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls._base_tmp, ignore_errors=True)

    def _make_env(self) -> dict[str, Path]:
        root = Path(tempfile.mkdtemp(dir=self._base_tmp, prefix="case-")).resolve()
        proj_a = root / "proj-a"
        proj_b = root / "proj-b"
        proj_c = root / "proj-c"
        for p in (proj_a, proj_b, proj_c):
            p.mkdir()
            (p / "README.md").write_text(f"# {p.name}\n", encoding="utf-8")
            (p / "docs" / "candidates" / "chatgpt").mkdir(parents=True)
        (proj_a / "private").mkdir()
        (proj_b / "billing").mkdir()
        (proj_b / "restricted" / "allowed").mkdir(parents=True)

        src_codex = root / "src-codex"
        src_ag = root / "src-ag"
        src_codeg = root / "src-codeg"
        src_dsh = root / "src-dsh"
        for s in (src_codex, src_ag, src_codeg, src_dsh):
            s.mkdir()
            os.chmod(s, 0o700)

        priv_dir = root / "priv-ops"
        priv_dir.mkdir()
        os.chmod(priv_dir, 0o700)
        state_dir = root / "shared-state"
        state_dir.mkdir()
        os.chmod(state_dir, 0o700)
        out_dir = priv_dir / "ops-view"
        out_dir.mkdir()
        os.chmod(out_dir, 0o700)
        access_cfg = _write_json(priv_dir / "access.json", {
            "team_domain": "https://synthetic-team.cloudflareaccess.com",
            "audience": "a" * 64,
            "public_hostname": "mcp-synthetic.example.com",
            "allowed_emails": ["tester@example.com"],
        })
        export_spool = priv_dir / "export-spool"
        export_spool.mkdir()
        os.chmod(export_spool, 0o700)
        file_ctrl = priv_dir / "file-control"
        file_ctrl.mkdir()
        os.chmod(file_ctrl, 0o700)
        subprocess.check_call(
            [
                sys.executable, "-B", "-c",
                "import sys; from pathlib import Path; "
                "from peters_mcp.private_roots import PrivateRootRegistry; "
                "PrivateRootRegistry(Path(sys.argv[1]), allowed_roots=[Path(sys.argv[2])]).initialize()",
                str(file_ctrl), str(export_spool),
            ],
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(self.runtime_dir)),
        )
        file_cfg = _write_json(priv_dir / "original-files.json", {
            "version": 1,
            "enabled": False,
            "control_directory": str(file_ctrl),
            "spool_roots": [str(export_spool)],
            "sources": {},
            "special_exceptions": [],
            "min_free_bytes": 0,
            "max_workers": 1,
        })
        export_cfg = _write_json(priv_dir / "file-export.json", {
            "version": 1,
            "enabled": False,
            "profile_id": "chatgpt-web-gpt56sol-high-mcp-resource-20261003-v1",
            "spool_root": str(export_spool),
            "max_file_bytes": 12_659_780,
            "min_free_bytes": 0,
        })
        chunked_cfg = _write_json(priv_dir / "chunked-export.json", {
            "version": 1,
            "enabled": False,
            "protocol_version": "raw-parts-v1",
            "max_file_bytes": 30_000_000,
            "min_free_bytes": 0,
        })

        return {
            "root": root,
            "proj_a": proj_a,
            "proj_b": proj_b,
            "proj_c": proj_c,
            "src_codex": src_codex,
            "src_ag": src_ag,
            "src_codeg": src_codeg,
            "src_dsh": src_dsh,
            "priv_dir": priv_dir,
            "state_dir": state_dir,
            "out_dir": out_dir,
            "access_cfg": access_cfg,
            "file_cfg": file_cfg,
            "export_cfg": export_cfg,
            "chunked_cfg": chunked_cfg,
        }

    def _make_v1_profile_and_snap(
        self,
        env: dict[str, Path],
        *,
        projects: list[dict],
        codex_doc: dict | None,
        agent_doc: dict | None,
        export_enabled: bool = False,
        tag: str = "s1",
        runtime_override: Path | None = None,
        omit_config_flag: bool = False,
    ) -> tuple[Path, Path, Path]:
        rt = runtime_override or self.runtime_dir
        cfg_dir = env["priv_dir"] / f"cfg-{tag}"
        cfg_dir.mkdir(exist_ok=True)
        os.chmod(cfg_dir, 0o700)
        if omit_config_flag:
            projects_p = _write_json(rt / "projects.json", {"projects": projects})
        else:
            projects_p = _write_json(cfg_dir / "projects.json", {"projects": projects})
        hist_p = _write_json(cfg_dir / "history-access.json", codex_doc) if codex_doc is not None else None
        agent_p = _write_json(cfg_dir / "agent-history-access.json", agent_doc) if agent_doc is not None else None

        exp_doc = json.loads(env["export_cfg"].read_text(encoding="utf-8"))
        exp_doc["enabled"] = export_enabled
        exp_p = _write_json(cfg_dir / "file-export.json", exp_doc)

        argv = [
            sys.executable, "-B", str(rt / "run_release.py"),
            "--access-config", str(env["access_cfg"]),
            "--file-config", str(env["file_cfg"]),
            "--file-export-config", str(exp_p),
            "--chunked-export-config", str(env["chunked_cfg"]),
            "--port", "8766",
            "--history-policy-mode", "v1",
        ]
        if not omit_config_flag:
            argv.extend(["--config", str(projects_p)])
        if hist_p:
            argv.extend(["--history-config", str(hist_p)])
        if agent_p:
            argv.extend(["--agent-history-config", str(agent_p)])

        plist_p = _write_plist(cfg_dir / "origin.plist", argv, rt)
        profile = {
            "schema_version": 1,
            "host_id": "syn-host",
            "display_name": "Synthetic Host",
            "chatgpt_plugin_name": "Synthetic MCP Plugin",
            "repo_dir": str(REPO_ROOT),
            "runtime_dir": str(rt),
            "python_bin": sys.executable,
            "origin_plist": str(plist_p),
            "origin_label": "com.example.synthetic.origin",
            "tunnel_label": "com.example.synthetic.tunnel",
            "origin_host": "127.0.0.1",
            "origin_port": 8766,
            "expected_http_status": 401,
            "state_dir": str(env["state_dir"]),
            "output_dir": str(env["out_dir"]),
        }
        profile_p = _write_json(cfg_dir / "host-profile.local.json", profile)
        snap = inspect_host(profile, probe_coverage=False, skip_live_service_checks=True, write_snapshot=False)
        self.assertTrue(snap["health"]["ok"], snap["health"])
        snap_p = _write_json(cfg_dir / "snapshot.json", snap)
        flags = perm_delta.parse_plist_flags(plist_p)["flags"]
        ctx = perm_delta.extract_v1_policy_context(flags, rt, bound_snapshot=snap)
        ctx_p = _write_json(cfg_dir / "v1-ctx.json", ctx)
        return profile_p, snap_p, ctx_p

    def _make_v2_profile_and_snap(
        self,
        env: dict[str, Path],
        *,
        projects: list[dict],
        sources_enabled: dict[str, bool],
        tag: str = "v2",
    ) -> tuple[Path, Path]:
        cfg_dir = env["priv_dir"] / f"v2-{tag}"
        cfg_dir.mkdir(exist_ok=True)
        os.chmod(cfg_dir, 0o700)
        store_dir = cfg_dir / "gen-store"
        desc_path = cfg_dir / "policy.json"
        doc = {
            "version": 2,
            "legacy_history": {"codex_home": str(env["src_codex"]), "state_db": "state_5.sqlite", "tool_evidence": []},
            "projects": projects,
            "sources": {
                "codex": {"adapter": "codex", "root": str(env["src_codex"]), "format": "local", "enabled": sources_enabled.get("codex", True), "instance_id": "codex", "denied_threads": []},
                "antigravity": {"adapter": "antigravity", "root": str(env["src_ag"]), "format": "2.33.0", "enabled": sources_enabled.get("antigravity", True), "instance_id": "antigravity", "denied_threads": []},
                "codeg": {
                    "adapter": "codeg", "root": str(env["src_codeg"]), "format": "0.45.0",
                    "enabled": sources_enabled.get("codeg", True), "instance_id": "codeg",
                    "links": {"codex": "codex"}, "link_instances": {"codex": "codex"},
                },
            },
        }
        doc_p = _write_json(cfg_dir / "doc.json", doc)
        py_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(self.runtime_dir))
        prev_out = subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview",
             "--descriptor", str(desc_path), "--document", str(doc_p), "--initialize", str(store_dir)],
            env=py_env, text=True,
        )
        prev_doc = json.loads(prev_out)
        prev_p = _write_json(cfg_dir / "preview.json", prev_doc)
        subprocess.check_call(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate",
             "--descriptor", str(desc_path), "--preview", str(prev_p),
             "--preview-sha256", prev_doc["sha256"], "--initialize", str(store_dir)],
            env=py_env, stdout=subprocess.DEVNULL,
        )
        argv = [
            sys.executable, "-B", str(self.runtime_dir / "run_release.py"),
            "--access-config", str(env["access_cfg"]),
            "--port", "8766",
            "--history-policy-mode", "v2",
            "--agent-history-config", str(desc_path),
        ]
        plist_p = _write_plist(cfg_dir / "origin.plist", argv, self.runtime_dir)
        profile = {
            "schema_version": 1,
            "host_id": "syn-host",
            "display_name": "Synthetic Host",
            "chatgpt_plugin_name": "Synthetic MCP Plugin",
            "repo_dir": str(REPO_ROOT),
            "runtime_dir": str(self.runtime_dir),
            "python_bin": sys.executable,
            "origin_plist": str(plist_p),
            "origin_label": "com.example.synthetic.origin",
            "tunnel_label": "com.example.synthetic.tunnel",
            "origin_host": "127.0.0.1",
            "origin_port": 8766,
            "expected_http_status": 401,
            "state_dir": str(env["state_dir"]),
            "output_dir": str(env["out_dir"]),
        }
        profile_p = _write_json(cfg_dir / "host-profile.local.json", profile)
        snap = inspect_host(profile, probe_coverage=False, skip_live_service_checks=True, write_snapshot=False)
        self.assertTrue(snap["health"]["ok"], snap["health"])
        snap_p = _write_json(cfg_dir / "snapshot.json", snap)
        return profile_p, snap_p

    def _run_cli(self, args: list[str], *, python_bin: str = sys.executable) -> tuple[int, dict | str]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [python_bin, "-B", str(PERM_DELTA), *args],
            env=env, capture_output=True, text=True,
        )
        try:
            return proc.returncode, json.loads(proc.stdout)
        except Exception:
            return proc.returncode, (proc.stderr or proc.stdout)

    # ------------------------------------------------------------------
    # 0. CLI strictly refuses test-only bypass flags
    # ------------------------------------------------------------------
    def test_cli_does_not_expose_skip_live_service_checks(self) -> None:
        for subcmd in ("status", "capture-baseline", "plan-delta", "v1-prepare-approval", "v1-apply-approval"):
            rc_h, help_out = self._run_cli([subcmd, "--help"])
            self.assertEqual(rc_h, 0)
            self.assertNotIn("--skip-live-service-checks", str(help_out))
            rc, _ = self._run_cli([subcmd, "--skip-live-service-checks"])
            self.assertNotEqual(rc, 0)

    # ------------------------------------------------------------------
    # 1. Core 13 delta scenarios + single-project narrowing + stale context detection
    # ------------------------------------------------------------------
    def test_delta_zero_change_and_v2_add_and_remove_project(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"]), "exclude": ["private"]}
        pb = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}
        pc = {"id": "proj-c", "name": "C", "root": str(env["proj_c"])}

        prof1, s1 = self._make_v2_profile_and_snap(env, projects=[pa, pb], sources_enabled={"codex": True, "antigravity": True, "codeg": True}, tag="ab")
        prof2, s2 = self._make_v2_profile_and_snap(env, projects=[pa, pb, pc], sources_enabled={"codex": True, "antigravity": True, "codeg": True}, tag="abc")

        rc, plan0 = self._run_cli(["plan-delta", "--profile", str(prof1), "--before", str(s1), "--after", str(s1)])
        self.assertEqual(rc, 0)
        self.assertEqual(plan0["required_delta_checks"], [])
        self.assertEqual(plan0["optional_not_expanded"], [])
        self.assertEqual(plan0["chatgpt_web_prompt"], "")

        rc, plan_add = self._run_cli(["plan-delta", "--profile", str(prof2), "--before", str(s1), "--after", str(s2)])
        self.assertEqual(rc, 0)
        pos_cells = {(c["project_id"], c["source_id"]) for c in plan_add["diff"]["positive_repo_agent_cells"]}
        self.assertEqual(pos_cells, {("proj-c", "codex"), ("proj-c", "antigravity"), ("proj-c", "codeg")})
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_add["chatgpt_web_prompt"])
        for chk in plan_add["required_delta_checks"]:
            tpl = chk.get("record_cmd_template") or ""
            self.assertNotIn("--verdict passed_", tpl)
            self.assertNotIn("--verifier-role independent", tpl)
            self.assertNotIn("--verified-by owner", tpl)

        rc, plan_rem = self._run_cli(["plan-delta", "--profile", str(prof1), "--before", str(s2), "--after", str(s1)])
        self.assertEqual(rc, 0)
        self.assertIn("撤权文件隔离核验", plan_rem["chatgpt_web_prompt"])
        self.assertIn("撤权历史隔离核验", plan_rem["chatgpt_web_prompt"])
        self.assertNotIn("文件或历史", plan_rem["chatgpt_web_prompt"])
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_rem["chatgpt_web_prompt"])

    def test_delta_v1_single_project_source_grant_revoke_and_global_toggle(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"]), "exclude": ["private"]}
        pb = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}
        pc = {"id": "proj-c", "name": "C", "root": str(env["proj_c"])}

        codex_off = {"codex_home": str(env["src_codex"]), "inherit_projects": False, "threads": [], "denied_threads": []}
        ag_a_only = {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": True,
                    "actors": {"local": ["proj-a"]}, "threads": {}, "denied_threads": [],
                }
            },
        }
        ag_ab = {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": True,
                    "actors": {"local": ["proj-a", "proj-b"]}, "threads": {}, "denied_threads": [],
                }
            },
        }
        ag_disabled = {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": False, "inherit_projects": True,
                    "actors": {"local": ["proj-a", "proj-b"]}, "threads": {}, "denied_threads": [],
                }
            },
        }

        prof_a, s_a, ctx_a = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=codex_off, agent_doc=ag_a_only, tag="ag-a")
        prof_ab, s_ab, ctx_ab = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=codex_off, agent_doc=ag_ab, tag="ag-ab")
        prof_off, s_off, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=codex_off, agent_doc=ag_disabled, tag="ag-off")
        prof_c, s_c, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb, pc], codex_doc=codex_off, agent_doc=ag_a_only, tag="add-c-no-hist")

        rc, plan_c = self._run_cli(["plan-delta", "--profile", str(prof_c), "--before", str(s_a), "--after", str(s_c)])
        self.assertEqual(rc, 0)
        self.assertEqual(plan_c["diff"]["positive_repo_agent_cells"], [])
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_c["chatgpt_web_prompt"])

        for extra in ([], ["--before-policy-context", str(ctx_a), "--after-policy-context", str(ctx_ab)]):
            rc, plan_grant_b = self._run_cli(["plan-delta", "--profile", str(prof_ab), "--before", str(s_a), "--after", str(s_ab), *extra])
            self.assertEqual(rc, 0)
            pos = [(c["project_id"], c["source_id"]) for c in plan_grant_b["diff"]["positive_repo_agent_cells"]]
            self.assertEqual(pos, [("proj-b", "antigravity")])

        for extra in ([], ["--before-policy-context", str(ctx_ab), "--after-policy-context", str(ctx_a)]):
            rc, plan_rev_b = self._run_cli(["plan-delta", "--profile", str(prof_a), "--before", str(s_ab), "--after", str(s_a), *extra])
            self.assertEqual(rc, 0)
            self.assertEqual(plan_rev_b["diff"]["positive_repo_agent_cells"], [])
            rev = [(c["project_id"], c["source_id"]) for c in plan_rev_b["diff"]["revoked_repo_agent_cells"]]
            self.assertEqual(rev, [("proj-b", "antigravity")])

        rc, plan_dis = self._run_cli(["plan-delta", "--profile", str(prof_off), "--before", str(s_ab), "--after", str(s_off)])
        self.assertEqual(rc, 0)
        rev = {(c["project_id"], c["source_id"]) for c in plan_dis["diff"]["revoked_repo_agent_cells"]}
        self.assertEqual(rev, {("proj-a", "antigravity"), ("proj-b", "antigravity")})

        rc, plan_en = self._run_cli(["plan-delta", "--profile", str(prof_ab), "--before", str(s_off), "--after", str(s_ab)])
        self.assertEqual(rc, 0)
        pos = {(c["project_id"], c["source_id"]) for c in plan_en["diff"]["positive_repo_agent_cells"]}
        self.assertEqual(pos, {("proj-a", "antigravity"), ("proj-b", "antigravity")})

    def test_delta_single_project_narrowing_candidate_and_revoked_allowlist(self) -> None:
        env = self._make_env()
        pa_cand = {"id": "proj-a", "name": "A", "root": str(env["proj_a"]), "candidate_directory": "docs/candidates/chatgpt"}
        pb_cand = {"id": "proj-b", "name": "B", "root": str(env["proj_b"]), "candidate_directory": "docs/candidates/chatgpt"}
        pb_nocand = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}

        prof1, s1, _ = self._make_v1_profile_and_snap(env, projects=[pa_cand, pb_cand], codex_doc=None, agent_doc=None, tag="cand-ab")
        prof2, s2, _ = self._make_v1_profile_and_snap(env, projects=[pa_cand, pb_nocand], codex_doc=None, agent_doc=None, tag="cand-a-only")

        # 1) B removes candidate_directory while A keeps it -> explicit narrowing check on proj-b!
        rc, plan_cand = self._run_cli(["plan-delta", "--profile", str(prof2), "--before", str(s1), "--after", str(s2)])
        self.assertEqual(rc, 0)
        narrow = [c for c in plan_cand["required_delta_checks"] if c.get("check_kind") == "capability_project_narrowed_check"]
        self.assertEqual(len(narrow), 1)
        self.assertEqual(narrow[0]["capability_id"], "candidate_markdown")
        self.assertEqual(narrow[0]["narrowed_project_ids"], ["proj-b"])
        self.assertIn("单项目候选目录收窄核验", plan_cand["chatgpt_web_prompt"])
        self.assertIn("preview_only", plan_cand["chatgpt_web_prompt"])
        self.assertIn("proj-b", plan_cand["chatgpt_web_prompt"])

        # 2) B keeps `restricted` excluded and revokes `!restricted/allowed` -> explicit refusal check on restricted/allowed!
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"]), "exclude": ["private"]}
        pb_ex_allow = {"id": "proj-b", "name": "B", "root": str(env["proj_b"]), "exclude": ["restricted", "!restricted/allowed"]}
        pb_ex_only = {"id": "proj-b", "name": "B", "root": str(env["proj_b"]), "exclude": ["restricted"]}
        _, s_ex1, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb_ex_allow], codex_doc=None, agent_doc=None, tag="ex-allow")
        prof_ex2, s_ex2, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb_ex_only], codex_doc=None, agent_doc=None, tag="ex-only")

        rc, plan_ex = self._run_cli(["plan-delta", "--profile", str(prof_ex2), "--before", str(s_ex1), "--after", str(s_ex2)])
        self.assertEqual(rc, 0)
        rev_ex = [c for c in plan_ex["required_delta_checks"] if c.get("check_kind") == "exclude_exception_revoked_refusal"]
        self.assertEqual(len(rev_ex), 1)
        self.assertEqual(rev_ex[0]["project_id"], "proj-b")
        self.assertEqual(rev_ex[0]["removed_allowlist_rules"], ["!restricted/allowed"])
        self.assertIn("restricted/allowed/__mcp_probe_nonexistent__.txt", plan_ex["chatgpt_web_prompt"])
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_ex["chatgpt_web_prompt"])

    def test_delta_exclude_b_only_export_toggle_and_mismatched_v1_context(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"]), "exclude": ["private"]}
        pb = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}
        pb_bill = {"id": "proj-b", "name": "B", "root": str(env["proj_b"]), "exclude": ["billing"]}
        codex_t1 = {
            "codex_home": str(env["src_codex"]), "inherit_projects": False,
            "threads": [
                {"id": "00000000-0000-4000-8000-000000000001", "project_id": "proj-a"},
                {"id": "00000000-0000-4000-8000-000000000002", "project_id": "proj-b"},
            ],
            "denied_threads": [],
        }
        codex_t2 = {
            "codex_home": str(env["src_codex"]), "inherit_projects": False,
            "threads": [
                {"id": "00000000-0000-4000-8000-000000000099", "project_id": "proj-a"},
                {"id": "00000000-0000-4000-8000-000000000002", "project_id": "proj-b"},
            ],
            "denied_threads": [],
        }

        prof1, s1, ctx1 = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=codex_t1, agent_doc=None, export_enabled=False, tag="t1")
        prof_bill, s_bill, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb_bill], codex_doc=codex_t1, agent_doc=None, export_enabled=False, tag="bill")
        prof_exp_on, s_exp_on, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=codex_t1, agent_doc=None, export_enabled=True, tag="exp-on")
        prof2, s2, ctx2 = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=codex_t2, agent_doc=None, export_enabled=False, tag="t2")

        rc, plan_bill = self._run_cli(["plan-delta", "--profile", str(prof_bill), "--before", str(s1), "--after", str(s_bill)])
        self.assertEqual(rc, 0)
        self.assertIn("billing/__mcp_probe_nonexistent__.txt", plan_bill["chatgpt_web_prompt"])
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_bill["chatgpt_web_prompt"])
        self.assertEqual(plan_bill["diff"]["positive_repo_agent_cells"], [])

        rc, plan_on = self._run_cli(["plan-delta", "--profile", str(prof_exp_on), "--before", str(s1), "--after", str(s_exp_on)])
        self.assertEqual(rc, 0)
        self.assertEqual([c["capability_id"] for c in plan_on["diff"]["changed_capabilities"]], ["original_file_export"])
        self.assertIn("新启用能力只读可见性核验", plan_on["chatgpt_web_prompt"])

        rc, plan_off = self._run_cli(["plan-delta", "--profile", str(prof1), "--before", str(s_exp_on), "--after", str(s1)])
        self.assertEqual(rc, 0)
        self.assertIn("能力关闭拒绝核验", plan_off["chatgpt_web_prompt"])

        # Paired contexts -> exact A old refusal + A new positive, B skipped!
        rc, plan_rep_ctx = self._run_cli([
            "plan-delta", "--profile", str(prof2), "--before", str(s1), "--after", str(s2),
            "--before-policy-context", str(ctx1), "--after-policy-context", str(ctx2),
        ])
        self.assertEqual(rc, 0)
        self.assertTrue(plan_rep_ctx["v1_policy_context_used"])
        self.assertEqual(plan_rep_ctx["policy_context_warnings"], [])
        self.assertEqual([(c["project_id"], c["removed_explicit_threads"]) for c in plan_rep_ctx["diff"]["revoked_repo_agent_cells"]],
                         [("proj-a", ["00000000-0000-4000-8000-000000000001"])])
        self.assertEqual([(c["project_id"], c["added_explicit_threads"]) for c in plan_rep_ctx["diff"]["positive_repo_agent_cells"]],
                         [("proj-a", ["00000000-0000-4000-8000-000000000099"])])

        # Mismatched stale context (passing ctx1 as BOTH before & after!) -> detected & falls back to ambiguous!
        rc, plan_stale_ctx = self._run_cli([
            "plan-delta", "--profile", str(prof2), "--before", str(s1), "--after", str(s2),
            "--before-policy-context", str(ctx1), "--after-policy-context", str(ctx1),
        ])
        self.assertEqual(rc, 0)
        self.assertFalse(plan_stale_ctx["v1_policy_context_used"])
        self.assertTrue(plan_stale_ctx["policy_context_warnings"])
        amb = {(c["project_id"], c["source_id"]) for c in plan_stale_ctx["ambiguous_v1_attribution_requires_resolution"]}
        self.assertEqual(amb, {("proj-a", "codex"), ("proj-b", "codex")})

        # Even legacy context WITHOUT `binding` field -> caught by anti-contradiction invariant!
        legacy_ctx1 = json.loads(ctx1.read_text(encoding="utf-8"))
        legacy_ctx1.pop("binding", None)
        legacy_ctx_p = _write_json(env["priv_dir"] / "legacy-ctx1.json", legacy_ctx1)
        rc, plan_legacy_stale = self._run_cli([
            "plan-delta", "--profile", str(prof2), "--before", str(s1), "--after", str(s2),
            "--before-policy-context", str(legacy_ctx_p), "--after-policy-context", str(legacy_ctx_p),
        ])
        self.assertEqual(rc, 0)
        self.assertFalse(plan_legacy_stale["v1_policy_context_used"])
        self.assertTrue(any("context_contradicts_changed_source_scope_digest:codex" in w for w in plan_legacy_stale["policy_context_warnings"]))
        amb2 = {(c["project_id"], c["source_id"]) for c in plan_legacy_stale["ambiguous_v1_attribution_requires_resolution"]}
        self.assertEqual(amb2, {("proj-a", "codex"), ("proj-b", "codex")})

    # ------------------------------------------------------------------
    # 2. Live baseline, stale/same-count cache drift, and fail-closed status
    # ------------------------------------------------------------------
    def test_status_live_vs_stale_cache_same_count_drift_and_fail_closed(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"]), "exclude": ["private"]}
        pb = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}
        pb_bill = {"id": "proj-b", "name": "B", "root": str(env["proj_b"]), "exclude": ["billing"]}

        _, s_old, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=None, agent_doc=None, tag="st-old")
        prof_new, _, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb_bill], codex_doc=None, agent_doc=None, tag="st-new")

        cache_path = env["state_dir"] / "hosts" / "syn-host" / "snapshot.json"
        atomic_write_json(cache_path, with_self_sha256(json.loads(s_old.read_text(encoding="utf-8"))), mode=0o600)

        # In-process call with internal test hook (CLI never exposes skip_live_service_checks!)
        st, rc = perm_delta.cmd_status(argparse.Namespace(
            profile=str(prof_new), cache_only=False, skip_live_inspect=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc, 0)
        self.assertTrue(st["ok"])
        self.assertEqual(st["baseline_source"], "live_verified_readonly")
        self.assertTrue(st["baseline_usable_for_preview"])
        self.assertFalse(st["cached_snapshot_comparison"]["cache_matches_live"])
        self.assertIn("project_scopes", st["cached_snapshot_comparison"]["drift_fields"])
        live_b = next(p for p in st["projects"] if p["id"] == "proj-b")
        self.assertEqual(live_b["exclude"], ["billing"])

        # CLI --cache-only explicitly NOT usable for preview
        rc_c, st_c = self._run_cli(["status", "--profile", str(prof_new), "--cache-only"])
        self.assertEqual(rc_c, 0)
        self.assertFalse(st_c["baseline_usable_for_preview"])

        # CLI live failure returns ok=False & exit 1 (never stale cache!)
        bad_prof_doc = json.loads(prof_new.read_text(encoding="utf-8"))
        bad_prof_doc["origin_plist"] = str(env["priv_dir"] / "nonexistent.plist")
        bad_prof = _write_json(env["priv_dir"] / "bad-profile.json", bad_prof_doc)
        rc_bad, st_bad = self._run_cli(["status", "--profile", str(bad_prof)])
        self.assertNotEqual(rc_bad, 0)
        self.assertFalse(st_bad["ok"])
        self.assertFalse(st_bad["baseline_usable_for_preview"])
        self.assertNotIn("projects", st_bad)

    # ------------------------------------------------------------------
    # 3. Private write boundary enforcement (BEFORE mkdir or write!)
    # ------------------------------------------------------------------
    def test_private_write_boundary_rejects_exposed_repo_state_and_overwrite(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"]), "exclude": ["private"]}
        prof, s1, _ = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=None, agent_doc=None, tag="bnd")

        def run_plan_out(dest: Path, overwrite: bool = False):
            return perm_delta.cmd_plan_delta(argparse.Namespace(
                profile=str(prof), before=str(s1), after=str(s1), targets=None,
                before_policy_context=None, after_policy_context=None,
                out=str(dest), overwrite=overwrite, _skip_live_service_checks=True,
            ))

        exposed = env["proj_a"] / "new-leak-dir" / "delta.json"
        with self.assertRaises((PermissionError, RuntimeError)):
            run_plan_out(exposed)
        self.assertFalse(exposed.exists())
        self.assertFalse(exposed.parent.exists())

        with self.assertRaises((PermissionError, RuntimeError)):
            run_plan_out(env["state_dir"] / "leak.json")

        with self.assertRaises((PermissionError, RuntimeError)):
            run_plan_out(REPO_ROOT / "should-never-exist.json")

        good = env["priv_dir"] / "perm-run" / "delta.json"
        res, rc = run_plan_out(good)
        self.assertEqual(rc, 0, res)
        self.assertTrue(good.is_file())
        self.assertEqual(stat.S_IMODE(good.stat().st_mode), 0o600)

        with self.assertRaises(FileExistsError):
            run_plan_out(good, overwrite=False)

    # ------------------------------------------------------------------
    # 4. v1 full-baseline approval binding, active-slot guard, default path, drift & partial failure
    # ------------------------------------------------------------------
    def test_v1_approval_full_baseline_active_target_default_path_and_partial_failure(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"])}
        pb = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}
        ag1 = {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": False,
                    "actors": {"local": ["proj-a", "proj-b"]}, "threads": {}, "denied_threads": [],
                }
            },
        }
        # Same valid AG explicit-thread candidate under 1-project vs 2-project catalog MUST yield DIFFERENT approval_sha256!
        ag_inherit_cand = _write_json(env["priv_dir"] / "cand-ag-explicit.json", {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": False,
                    "actors": {"local": ["proj-a", "proj-b"]},
                    "threads": {"01999999-aaaa-7bbb-8ccc-111111111111": "proj-a"},
                    "denied_threads": [],
                }
            },
        })

        prof_1p, _, _ = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=None, agent_doc=ag1, tag="v1-1p")
        prof_2p, _, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=None, agent_doc=ag1, tag="v1-2p")
        flags_1p = perm_delta.parse_plist_flags(Path(json.loads(prof_1p.read_text())["origin_plist"]))["flags"]
        flags_2p = perm_delta.parse_plist_flags(Path(json.loads(prof_2p.read_text())["origin_plist"]))["flags"]
        live_ag_1p = Path(flags_1p["--agent-history-config"])
        live_ag_2p = Path(flags_2p["--agent-history-config"])
        live_proj_2p = Path(flags_2p["--config"])

        with mock.patch.object(perm_delta, "utc_now_iso", return_value="2026-12-01T18:00:00.000000Z"):
            res_1p, rc1 = perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof_1p), file_pair=[f"{live_ag_1p}={ag_inherit_cand}"],
                out=str(env["priv_dir"] / "app-1p.json"), overwrite=False, _skip_live_service_checks=True,
            ))
            res_2p, rc2 = perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof_2p), file_pair=[f"{live_ag_2p}={ag_inherit_cand}"],
                out=str(env["priv_dir"] / "app-2p.json"), overwrite=False, _skip_live_service_checks=True,
            ))
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertNotEqual(res_1p["approval_sha256"], res_2p["approval_sha256"])
        self.assertEqual(res_1p["baseline_project_ids"], ["proj-a"])
        self.assertEqual(res_2p["baseline_project_ids"], ["proj-a", "proj-b"])

        # Reject non-active arbitrary target AND access_config AND duplicate slot!
        unrelated = _write_json(env["priv_dir"] / "unrelated.json", {"x": 1})
        with self.assertRaises(ValueError):
            perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof_2p), file_pair=[f"{unrelated}={ag_inherit_cand}"],
                out=str(env["priv_dir"] / "app-unrel.json"), overwrite=False, _skip_live_service_checks=True,
            ))
        with self.assertRaises(ValueError):
            perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof_2p), file_pair=[f"{env['access_cfg']}={ag_inherit_cand}"],
                out=str(env["priv_dir"] / "app-acc.json"), overwrite=False, _skip_live_service_checks=True,
            ))
        with self.assertRaises(ValueError):
            perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof_2p), file_pair=[f"{live_ag_2p}={ag_inherit_cand}", f"{live_ag_2p}={ag_inherit_cand}"],
                out=str(env["priv_dir"] / "app-dup.json"), overwrite=False, _skip_live_service_checks=True,
            ))

        # Reject nested actor.projects schema via real --check!
        bad_cand = _write_json(env["priv_dir"] / "cand-bad.json", {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": True,
                    "actors": {"local": {"projects": ["proj-a"]}}, "threads": {}, "denied_threads": [],
                }
            },
        })
        with self.assertRaises(RuntimeError):
            perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof_2p), file_pair=[f"{live_ag_2p}={bad_cand}"],
                out=str(env["priv_dir"] / "app-bad.json"), overwrite=False, _skip_live_service_checks=True,
            ))

        # Concurrent drift in UNEDITED projects.json MUST abort AG-only approval BEFORE touching any file!
        orig_proj_bytes = live_proj_2p.read_bytes()
        orig_ag_bytes = live_ag_2p.read_bytes()
        _write_json(live_proj_2p, {"projects": [pa]})
        res_drift, rc_drift = perm_delta.cmd_v1_apply_approval(argparse.Namespace(
            profile=str(prof_2p), approval=str(env["priv_dir"] / "app-2p.json"),
            approval_sha256=res_2p["approval_sha256"],
            backup_dir=str(env["priv_dir"] / "bkp-proj-drift"),
            receipt=str(env["priv_dir"] / "rec-proj-drift.json"),
            overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertNotEqual(rc_drift, 0)
        self.assertEqual(res_drift["status"], "aborted_before_write_due_to_drift")
        self.assertIn("active_config_drifted:projects", res_drift["drift_errors"])
        self.assertEqual(live_ag_2p.read_bytes(), orig_ag_bytes)
        live_proj_2p.write_bytes(orig_proj_bytes)

        # Implicit v0.5.8 default slot resolution (`runtime/projects.json` & `runtime/history-access.json`)
        # when flags are omitted vs absent: resolves exact default path with explicit_in_plist=False so
        # `v1-prepare-approval` explicitly appends `--config` / `--history-config` during `--check`!
        fake_rt = env["root"] / "default-slot-rt"
        fake_rt.mkdir()
        def_proj = _write_json(fake_rt / "projects.json", {"projects": [pa]})
        def_hist = _write_json(fake_rt / "history-access.json", {"codex_home": str(env["src_codex"]), "inherit_projects": True, "threads": [], "denied_threads": []})
        ed_slots, ro_slots = perm_delta._resolve_v1_active_config_slots({"--access-config": str(env["access_cfg"])}, fake_rt)
        self.assertEqual(ed_slots["projects"]["path"], def_proj.resolve())
        self.assertFalse(ed_slots["projects"]["explicit_in_plist"])
        self.assertEqual(ed_slots["projects"]["flag"], "--config")
        self.assertEqual(ed_slots["codex_history"]["path"], def_hist.resolve())
        self.assertFalse(ed_slots["codex_history"]["explicit_in_plist"])
        self.assertEqual(ed_slots["codex_history"]["flag"], "--history-config")
        self.assertEqual(ro_slots["access_config"], env["access_cfg"].resolve())

        # On a clean verified bundle WITHOUT default history-access.json, editing a non-existent default path is REJECTED!
        ed_clean, _ = perm_delta._resolve_v1_active_config_slots(flags_2p, self.runtime_dir)
        self.assertNotIn("codex_history", ed_clean)

        # Partial write failure across 2 active files preserves readable backups AND stage receipt even when 2nd write fails!
        ro_cfg_dir = env["priv_dir"] / "ro-agent-dir"
        ro_cfg_dir.mkdir()
        os.chmod(ro_cfg_dir, 0o700)
        # Build a v1 host with projects.json in writable dir and agent-history-access.json in ro_cfg_dir
        prof_part, _, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=None, agent_doc=ag1, tag="part")
        p_part_doc = json.loads(prof_part.read_text(encoding="utf-8"))
        plist_part_p = Path(p_part_doc["origin_plist"])
        with plist_part_p.open("rb") as fh:
            pl_data = plistlib.load(fh)
        old_ag_p = Path(perm_delta.parse_plist_flags(plist_part_p)["flags"]["--agent-history-config"])
        moved_ag_p = _write_json(ro_cfg_dir / "agent-history-access.json", json.loads(old_ag_p.read_text(encoding="utf-8")))
        pl_data["ProgramArguments"] = [str(moved_ag_p) if str(x) == str(old_ag_p) else x for x in pl_data["ProgramArguments"]]
        with plist_part_p.open("wb") as fh:
            plistlib.dump(pl_data, fh)
        live_proj_part = Path(perm_delta.parse_plist_flags(plist_part_p)["flags"]["--config"])
        cand_proj_part = _write_json(env["priv_dir"] / "cand-proj-part.json", {"projects": [pa, {**pb, "exclude": ["billing"]}]})
        app_part_p = env["priv_dir"] / "app-part.json"
        res_prep_p, rc_prep_p = perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
            profile=str(prof_part),
            file_pair=[f"{live_proj_part}={cand_proj_part}", f"{moved_ag_p}={ag_inherit_cand}"],
            out=str(app_part_p), overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_prep_p, 0, res_prep_p)

        os.chmod(ro_cfg_dir, 0o500)
        rec_part_p = env["priv_dir"] / "rec-part.json"
        try:
            res_part, rc_part = perm_delta.cmd_v1_apply_approval(argparse.Namespace(
                profile=str(prof_part), approval=str(app_part_p),
                approval_sha256=res_prep_p["approval_sha256"],
                backup_dir=str(env["priv_dir"] / "bkp-part"),
                receipt=str(rec_part_p), overwrite=False, _skip_live_service_checks=True,
            ))
            self.assertNotEqual(rc_part, 0)
            self.assertEqual(res_part["status"], "partial_failure_halt_and_reconcile")
            self.assertEqual(len(res_part["applied_files"]), 1)
            self.assertEqual(res_part["failed_entry"]["live_path"], str(moved_ag_p))
            # Receipt and readable backups MUST exist on disk!
            self.assertTrue(rec_part_p.is_file())
            for bkp_path in res_part["backups"].values():
                self.assertTrue(Path(bkp_path).is_file())
        finally:
            os.chmod(ro_cfg_dir, 0o700)

    def test_native_check_marks_non_independent_and_respects_incomplete_coverage(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"])}
        prof, _ = self._make_v2_profile_and_snap(env, projects=[pa], sources_enabled={"codex": True, "antigravity": True, "codeg": False}, tag="nat")
        rc, res = self._run_cli(["native-check", "--profile", str(prof), "--project", "proj-a"])
        self.assertEqual(rc, 0, res)
        self.assertFalse(res["independent_native_proof"])
        self.assertIn("MUST NEVER be used alone", res["warning"])

    # ------------------------------------------------------------------
    # 5. Pre-apply candidate-scope boundary protection (v1 & v2, isolated)
    # ------------------------------------------------------------------
    def test_candidate_scope_boundary_guards_for_v1_and_v2(self) -> None:
        env = self._make_env()
        # Outer workspace containing a `private` subdir holding profile, perm-runs, and ops-view
        outer = env["root"] / "outer-ws"
        outer_priv = outer / "private"
        outer_ops = outer_priv / "ops-view"
        outer_runs = outer_priv / "perm-runs" / "r1"
        for d in (outer, outer_priv, outer_ops, outer_runs):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        (outer / "README.md").write_text("# outer\n", encoding="utf-8")

        pa_safe = {"id": "outer-proj", "name": "Outer", "root": str(outer), "exclude": ["private"]}
        pa_unsafe = {"id": "outer-proj", "name": "Outer", "root": str(outer), "exclude": []}
        pc_add = {"id": "proj-c", "name": "C", "root": str(env["proj_c"])}
        p_state_overlap = {"id": "bad-state", "name": "BadState", "root": str(env["state_dir"])}

        # --- v1 candidate boundary checks ---
        cfg_dir = env["priv_dir"] / "cfg-cand-bnd"
        cfg_dir.mkdir(exist_ok=True)
        os.chmod(cfg_dir, 0o700)
        projects_p = _write_json(cfg_dir / "projects.json", {"projects": [pa_safe]})
        argv = [
            sys.executable, "-B", str(self.runtime_dir / "run_release.py"),
            "--access-config", str(env["access_cfg"]),
            "--config", str(projects_p),
            "--file-config", str(env["file_cfg"]),
            "--file-export-config", str(env["export_cfg"]),
            "--chunked-export-config", str(env["chunked_cfg"]),
            "--port", "8766",
            "--history-policy-mode", "v1",
        ]
        plist_p = _write_plist(cfg_dir / "origin.plist", argv, self.runtime_dir)
        prof_v1 = _write_json(outer_priv / "host-profile.local.json", {
            "schema_version": 1,
            "host_id": "syn-host",
            "display_name": "Synthetic Host",
            "chatgpt_plugin_name": "Synthetic MCP Plugin",
            "repo_dir": str(REPO_ROOT),
            "runtime_dir": str(self.runtime_dir),
            "python_bin": sys.executable,
            "origin_plist": str(plist_p),
            "origin_label": "com.example.synthetic.origin",
            "tunnel_label": "com.example.synthetic.tunnel",
            "origin_host": "127.0.0.1",
            "origin_port": 8766,
            "expected_http_status": 401,
            "state_dir": str(env["state_dir"]),
            "output_dir": str(outer_ops),
        })

        # 5a) v1 candidate removing `exclude: ["private"]` exposes output_dir & perm-runs -> REJECTED at prepare!
        cand_expose_priv = _write_json(outer_runs / "cand-expose-priv.json", {"projects": [pa_unsafe]})
        app_bad_priv = outer_runs / "app-bad-priv.json"
        with self.assertRaises(PermissionError):
            perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof_v1), file_pair=[f"{projects_p}={cand_expose_priv}"],
                out=str(app_bad_priv), overwrite=False, _skip_live_service_checks=True,
            ))
        self.assertFalse(app_bad_priv.exists())

        # 5b) v1 candidate adding state_dir as project -> REJECTED at prepare!
        cand_expose_state = _write_json(outer_runs / "cand-expose-state.json", {"projects": [pa_safe, p_state_overlap]})
        app_bad_state = outer_runs / "app-bad-state.json"
        with self.assertRaises(PermissionError):
            perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof_v1), file_pair=[f"{projects_p}={cand_expose_state}"],
                out=str(app_bad_state), overwrite=False, _skip_live_service_checks=True,
            ))
        self.assertFalse(app_bad_state.exists())

        # 5c) v1 safe candidate passes prepare; if apply tries to put backup_dir inside newly-added proj-c -> ABORTED before write!
        cand_add_c = _write_json(outer_runs / "cand-add-c.json", {"projects": [pa_safe, pc_add]})
        app_add_c = outer_runs / "app-add-c.json"
        res_ok, rc_ok = perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
            profile=str(prof_v1), file_pair=[f"{projects_p}={cand_add_c}"],
            out=str(app_add_c), overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_ok, 0, res_ok)

        orig_proj_bytes = projects_p.read_bytes()
        bad_bkp_in_c = env["proj_c"] / "backup-would-be-exposed"
        res_abort, rc_abort = perm_delta.cmd_v1_apply_approval(argparse.Namespace(
            profile=str(prof_v1), approval=str(app_add_c),
            approval_sha256=res_ok["approval_sha256"],
            backup_dir=str(bad_bkp_in_c),
            receipt=str(outer_runs / "rec-aborted.json"),
            overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertNotEqual(rc_abort, 0)
        self.assertEqual(res_abort["status"], "aborted_before_write_due_to_candidate_boundary")
        self.assertFalse(bad_bkp_in_c.exists())
        self.assertEqual(projects_p.read_bytes(), orig_proj_bytes)

        # --- v2 candidate boundary checks (`v2-check-candidate-boundaries`) ---
        prof_v2_base, _ = self._make_v2_profile_and_snap(
            env, projects=[pa_safe], sources_enabled={"codex": True, "antigravity": True, "codeg": True}, tag="v2-bnd",
        )
        # Point a dedicated v2 profile at outer_priv/ops-view and outer_priv/host-profile.local.json
        prof_v2_doc = json.loads(prof_v2_base.read_text(encoding="utf-8"))
        prof_v2_doc["output_dir"] = str(outer_ops)
        prof_v2 = _write_json(outer_priv / "host-profile.v2.local.json", prof_v2_doc)

        v2_desc = perm_delta.parse_plist_flags(Path(prof_v2_doc["origin_plist"]))["flags"]["--agent-history-config"]
        py_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(self.runtime_dir))
        cur_doc = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", v2_desc],
            env=py_env, text=True,
        ))["document"]

        # 5d) Positive v2 candidate (keeps exclude: ["private"] + adds proj-c) -> PASSES!
        doc_safe = json.loads(json.dumps(cur_doc))
        doc_safe["projects"].append(pc_add)
        doc_safe_p = _write_json(outer_runs / "v2-doc-safe.json", doc_safe)
        prev_safe = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview",
             "--descriptor", v2_desc, "--document", str(doc_safe_p)],
            env=py_env, text=True,
        ))
        prev_safe_p = _write_json(outer_runs / "v2-prev-safe.json", prev_safe)
        rc_s, res_s = self._run_cli([
            "v2-check-candidate-boundaries", "--profile", str(prof_v2),
            "--preview", str(prev_safe_p), "--run-dir", str(outer_runs),
        ])
        self.assertEqual(rc_s, 0, res_s)
        self.assertTrue(res_s["candidate_boundary_verified"])

        # 5e) Negative v2 candidate (drops `private` exclude on outer-proj) -> BLOCKED before activate!
        doc_bad_priv = json.loads(json.dumps(cur_doc))
        doc_bad_priv["projects"][0]["exclude"] = []
        doc_bad_priv_p = _write_json(outer_runs / "v2-doc-bad-priv.json", doc_bad_priv)
        prev_bad_priv = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview",
             "--descriptor", v2_desc, "--document", str(doc_bad_priv_p)],
            env=py_env, text=True,
        ))
        prev_bad_priv_p = _write_json(outer_runs / "v2-prev-bad-priv.json", prev_bad_priv)
        rc_bp, res_bp = self._run_cli([
            "v2-check-candidate-boundaries", "--profile", str(prof_v2),
            "--preview", str(prev_bad_priv_p), "--run-dir", str(outer_runs),
        ])
        self.assertNotEqual(rc_bp, 0)
        self.assertFalse(res_bp["candidate_boundary_verified"])
        self.assertTrue(any("output_dir" in v or "perm_runs_root" in v for v in res_bp["violations"]))

        # 5f) Negative v2 candidate (adds state_dir as project) -> BLOCKED before activate!
        doc_bad_state = json.loads(json.dumps(cur_doc))
        doc_bad_state["projects"].append(p_state_overlap)
        doc_bad_state_p = _write_json(outer_runs / "v2-doc-bad-state.json", doc_bad_state)
        rc_bs, res_bs = self._run_cli([
            "v2-check-candidate-boundaries", "--profile", str(prof_v2),
            "--document", str(doc_bad_state_p), "--run-dir", str(outer_runs),
        ])
        self.assertNotEqual(rc_bs, 0)
        self.assertFalse(res_bs["candidate_boundary_verified"])
        self.assertTrue(any("state_dir" in v for v in res_bs["violations"]))

    def test_whole_subtree_protection_disjoint_sibling_vs_intersecting_allowlists(self) -> None:
        """Verify conservative whole-subtree proof:
        - Disjoint sibling public-repo allowlist (`!private/repo-main`) passes for `private/perm-runs`,
          `private/ops-view`, and `private/host-profile.local.json` (in both unit proof and v1/v2 gates).
        - Any descendant, self, ancestor, or wildcard/unparseable `!` rule intersecting a protected
          directory subtree (including dynamic backup filenames like `!private/perm-runs/r9/00_cfg.bak`)
          is REJECTED in both direct proof and v1/v2 candidate gates.
        """
        env = self._make_env()
        outer = env["root"] / "ws-subtree"
        outer_priv = outer / "private"
        outer_repo = outer_priv / "repo-main"
        outer_ops = outer_priv / "ops-view"
        outer_runs = outer_priv / "perm-runs"
        outer_r1 = outer_runs / "r1"
        for d in (outer, outer_priv, outer_repo, outer_ops, outer_runs, outer_r1):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
        (outer / "README.md").write_text("# ws\n", encoding="utf-8")
        (outer_repo / "README.md").write_text("# public sibling repo\n", encoding="utf-8")

        def _scopes(excludes: list[str]) -> list[dict[str, object]]:
            return [{
                "project_id": "outer-proj",
                "roots": [str(outer), str(outer_repo)],
                "exclude": excludes,
            }]

        # 1) Pure classifier: disjoint sibling `!private/repo-main` PASSES whole-subtree proof!
        sibling_scopes = _scopes(["private", "!private/repo-main"])
        for label, path, is_dir in (
            ("perm_runs", outer_runs, True),
            ("ops_view", outer_ops, True),
            ("host_profile", outer_priv / "host-profile.local.json", False),
        ):
            ok, issues = perm_delta._check_subtree_protected_against_scopes(
                path, sibling_scopes, is_dir=is_dir, allow_excluded_subdir=True, forbid_overlap_with=env["state_dir"],
            )
            self.assertTrue(ok, f"{label} should pass with disjoint sibling allowlist, got: {issues}")

        # 2) Pure classifier: descendant re-allow (dynamic backup name / nested subdir), self, ancestor -> REJECTED!
        for bad_rule in (
            "!private/perm-runs/r9/00_projects.json.bak",
            "!private/perm-runs/sub",
            "!private/perm-runs",
            "!private",
        ):
            ok, issues = perm_delta._check_subtree_protected_against_scopes(
                outer_runs,
                _scopes(["private", "!private/repo-main", bad_rule]),
                is_dir=True,
                allow_excluded_subdir=True,
                forbid_overlap_with=env["state_dir"],
            )
            self.assertFalse(ok, f"Expected rejection for intersecting allowlist {bad_rule}")
            self.assertTrue(
                any("allowlist_intersects_protected_subtree" in i for i in issues),
                f"Expected allowlist_intersects_protected_subtree for {bad_rule}, got {issues}",
            )

        # 3) Pure classifier: wildcard / empty / traversal `!` rule -> fail closed (`unverifiable_allowlist_rule`)!
        for weird_rule in ("!private/*", "!", "!private/../private/perm-runs"):
            ok, issues = perm_delta._check_subtree_protected_against_scopes(
                outer_runs,
                _scopes(["private", weird_rule]),
                is_dir=True,
                allow_excluded_subdir=True,
                forbid_overlap_with=env["state_dir"],
            )
            self.assertFalse(ok, f"Expected fail-closed rejection for {weird_rule}")
            self.assertTrue(
                any("unverifiable_allowlist_rule" in i for i in issues),
                f"Expected unverifiable_allowlist_rule for {weird_rule}, got {issues}",
            )

        # 4) End-to-end v1 + v2 candidate gates share the exact same whole-subtree judgment!
        pa_sibling = {"id": "outer-proj", "name": "Outer", "root": str(outer), "exclude": ["private", "!private/repo-main"]}
        pa_desc_reallow = {
            "id": "outer-proj", "name": "Outer", "root": str(outer),
            "exclude": ["private", "!private/repo-main", "!private/perm-runs/r9/00_projects.json.bak"],
        }

        # 4a) v1 gate: sibling passes prepare; descendant dynamic backup re-allow REJECTED at prepare!
        cfg_dir = env["priv_dir"] / "cfg-subtree-v1"
        cfg_dir.mkdir(exist_ok=True)
        os.chmod(cfg_dir, 0o700)
        projects_p = _write_json(cfg_dir / "projects.json", {"projects": [pa_sibling]})
        plist_p = _write_plist(cfg_dir / "origin.plist", [
            sys.executable, "-B", str(self.runtime_dir / "run_release.py"),
            "--access-config", str(env["access_cfg"]),
            "--config", str(projects_p),
            "--file-config", str(env["file_cfg"]),
            "--file-export-config", str(env["export_cfg"]),
            "--chunked-export-config", str(env["chunked_cfg"]),
            "--port", "8766",
            "--history-policy-mode", "v1",
        ], self.runtime_dir)
        prof_v1 = _write_json(outer_priv / "host-profile.local.json", {
            "schema_version": 1,
            "host_id": "syn-host",
            "display_name": "Synthetic Host",
            "chatgpt_plugin_name": "Synthetic MCP Plugin",
            "repo_dir": str(REPO_ROOT),
            "runtime_dir": str(self.runtime_dir),
            "python_bin": sys.executable,
            "origin_plist": str(plist_p),
            "origin_label": "com.example.synthetic.origin",
            "tunnel_label": "com.example.synthetic.tunnel",
            "origin_host": "127.0.0.1",
            "origin_port": 8766,
            "expected_http_status": 401,
            "state_dir": str(env["state_dir"]),
            "output_dir": str(outer_ops),
        })
        cand_v1_ok = _write_json(outer_r1 / "cand-v1-sibling.json", {"projects": [pa_sibling]})
        res_v1_ok, rc_v1_ok = perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
            profile=str(prof_v1), file_pair=[f"{projects_p}={cand_v1_ok}"],
            out=str(outer_r1 / "app-v1-sibling.json"), overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_v1_ok, 0, res_v1_ok)

        cand_v1_bad = _write_json(outer_r1 / "cand-v1-desc.json", {"projects": [pa_desc_reallow]})
        app_v1_bad = outer_r1 / "app-v1-desc.json"
        with self.assertRaises(PermissionError):
            perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof_v1), file_pair=[f"{projects_p}={cand_v1_bad}"],
                out=str(app_v1_bad), overwrite=False, _skip_live_service_checks=True,
            ))
        self.assertFalse(app_v1_bad.exists())

        # 4b) v2 gate: sibling passes; descendant dynamic backup re-allow BLOCKED before activate!
        prof_v2_base, _ = self._make_v2_profile_and_snap(
            env, projects=[pa_sibling], sources_enabled={"codex": True, "antigravity": True, "codeg": True}, tag="v2-sub",
        )
        prof_v2_doc = json.loads(prof_v2_base.read_text(encoding="utf-8"))
        prof_v2_doc["output_dir"] = str(outer_ops)
        prof_v2 = _write_json(outer_priv / "host-profile.v2.local.json", prof_v2_doc)
        v2_desc = perm_delta.parse_plist_flags(Path(prof_v2_doc["origin_plist"]))["flags"]["--agent-history-config"]
        py_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(self.runtime_dir))
        cur_doc = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", v2_desc],
            env=py_env, text=True,
        ))["document"]

        doc_sib_p = _write_json(outer_r1 / "v2-doc-sibling.json", cur_doc)
        rc_v2_ok, res_v2_ok = self._run_cli([
            "v2-check-candidate-boundaries", "--profile", str(prof_v2),
            "--document", str(doc_sib_p), "--run-dir", str(outer_r1),
        ])
        self.assertEqual(rc_v2_ok, 0, res_v2_ok)
        self.assertTrue(res_v2_ok["candidate_boundary_verified"])

        doc_desc = json.loads(json.dumps(cur_doc))
        doc_desc["projects"][0]["exclude"] = ["private", "!private/repo-main", "!private/perm-runs/r9/00_projects.json.bak"]
        doc_desc_p = _write_json(outer_r1 / "v2-doc-desc.json", doc_desc)
        rc_v2_bad, res_v2_bad = self._run_cli([
            "v2-check-candidate-boundaries", "--profile", str(prof_v2),
            "--document", str(doc_desc_p), "--run-dir", str(outer_r1),
        ])
        self.assertNotEqual(rc_v2_bad, 0)
        self.assertFalse(res_v2_bad["candidate_boundary_verified"])
        self.assertTrue(
            any("allowlist_intersects_protected_subtree" in v for v in res_v2_bad["violations"]),
            res_v2_bad["violations"],
        )

    # ------------------------------------------------------------------
    # 6. MBP v1 field feedback regressions (Items 1 through 7, isolated)
    # ------------------------------------------------------------------
    def test_a1_v1_unsupported_antigravity_inheritance_blocked_vs_pure_revoke_and_supported_adapter(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"])}
        t_ag = "01999999-aaaa-7bbb-8ccc-111111111111"
        t_cx = "01999999-aaaa-7bbb-8ccc-222222222222"

        codex_exp = {
            "version": 2,
            "codex_home": str(env["src_codex"]),
            "state_db": "state_5.sqlite",
            "inherit_projects": False,
            "threads": [{"id": t_cx, "project_id": "proj-a"}],
            "denied_threads": [],
        }
        ag_exp = {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": False,
                    "actors": {"local": ["proj-a"]}, "threads": {t_ag: "proj-a"}, "denied_threads": [],
                }
            },
        }
        prof, _, _ = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=codex_exp, agent_doc=ag_exp, tag="a1")
        flags = perm_delta.parse_plist_flags(Path(json.loads(prof.read_text())["origin_plist"]))["flags"]
        live_ag = Path(flags["--agent-history-config"])
        live_cx = Path(flags["--history-config"])
        live_proj = Path(flags["--config"])
        orig_ag_bytes = live_ag.read_bytes()

        # 1a) Replacing explicit AG UUID with inherit_projects=True + empty threads -> BLOCKED at prepare!
        cand_ag_inh = _write_json(env["priv_dir"] / "cand-a1-ag-inh.json", {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": True,
                    "actors": {"local": ["proj-a"]}, "threads": {}, "denied_threads": [],
                }
            },
        })
        app_blocked = env["priv_dir"] / "app-a1-blocked.json"
        with self.assertRaises(ValueError) as cm:
            perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
                profile=str(prof), file_pair=[f"{live_ag}={cand_ag_inh}"],
                out=str(app_blocked), overwrite=False, _skip_live_service_checks=True,
            ))
        self.assertIn("v1_unsupported_inheritance_transition:antigravity", str(cm.exception))
        self.assertFalse(app_blocked.exists())
        self.assertEqual(live_ag.read_bytes(), orig_ag_bytes)

        # 1a-apply) Even a crafted approval attempting AG inherit_projects=True is ABORTED in v1-apply-approval before backup/write!
        res_ok_base, rc_ok_base = perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
            profile=str(prof), file_pair=[f"{live_ag}={live_ag}"],
            out=str(env["priv_dir"] / "app-a1-base.json"), overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_ok_base, 0, res_ok_base)
        crafted_doc = json.loads((env["priv_dir"] / "app-a1-base.json").read_text(encoding="utf-8"))
        crafted_doc.pop("approval_sha256")
        crafted_doc["files"][0]["candidate_path"] = str(cand_ag_inh)
        crafted_doc["files"][0]["expected_after_sha256"] = perm_delta.sha256_file(cand_ag_inh)
        crafted_sha = perm_delta.sha256_canonical(crafted_doc)
        crafted_p = _write_json(env["priv_dir"] / "app-a1-crafted.json", {**crafted_doc, "approval_sha256": crafted_sha})
        bad_bkp = env["priv_dir"] / "bkp-a1-crafted"
        res_ab, rc_ab = perm_delta.cmd_v1_apply_approval(argparse.Namespace(
            profile=str(prof), approval=str(crafted_p), approval_sha256=crafted_sha,
            backup_dir=str(bad_bkp), receipt=str(env["priv_dir"] / "rec-a1-crafted.json"),
            overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertNotEqual(rc_ab, 0)
        self.assertEqual(res_ab["status"], "aborted_before_write_due_to_unsupported_v1_inheritance")
        self.assertFalse(bad_bkp.exists())
        self.assertEqual(live_ag.read_bytes(), orig_ag_bytes)

        # 1b) Intentional pure revocation on AG (inherit_projects=False, threads={}) -> PASSES prepare!
        cand_ag_pure_revoke = _write_json(env["priv_dir"] / "cand-a1-ag-revoke.json", {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": False,
                    "actors": {"local": ["proj-a"]}, "threads": {}, "denied_threads": [],
                }
            },
        })
        res_rev, rc_rev = perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
            profile=str(prof), file_pair=[f"{live_ag}={cand_ag_pure_revoke}"],
            out=str(env["priv_dir"] / "app-a1-revoke.json"), overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_rev, 0, res_rev)

        # 1c) Supported adapter (Codex) switching explicit -> inherit_projects=True -> PASSES prepare!
        cand_cx_inh = _write_json(env["priv_dir"] / "cand-a1-cx-inh.json", {
            "version": 2,
            "codex_home": str(env["src_codex"]),
            "state_db": "state_5.sqlite",
            "inherit_projects": True,
            "threads": [],
            "denied_threads": [],
        })
        res_cx, rc_cx = perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
            profile=str(prof), file_pair=[f"{live_cx}={cand_cx_inh}"],
            out=str(env["priv_dir"] / "app-a1-cx-inh.json"), overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_cx, 0, res_cx)

        # 1d) Host ALREADY configured with AG inherit_projects=True, threads={}:
        #     `status` surfaces truthful warning (no auto-restore/expand), and unrelated projects.json edit passes with warning!
        ag_already_inh = {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": True,
                    "actors": {"local": ["proj-a"]}, "threads": {}, "denied_threads": [],
                }
            },
        }
        prof_alr, _, _ = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=codex_exp, agent_doc=ag_already_inh, tag="a1-alr")
        st_res, st_rc = perm_delta.cmd_status(argparse.Namespace(
            profile=str(prof_alr), cache_only=False, skip_live_inspect=False,
            refresh_acceptance_view=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(st_rc, 0, st_res)
        self.assertFalse(st_res["v1_adapter_capabilities"]["antigravity"]["supports_v1_inheritance"])
        self.assertTrue(any("v1_unsupported_inheritance_already_active:antigravity" in w for w in st_res["v1_runtime_warnings"]))

        flags_alr = perm_delta.parse_plist_flags(Path(json.loads(prof_alr.read_text())["origin_plist"]))["flags"]
        live_proj_alr = Path(flags_alr["--config"])
        cand_proj_alr = _write_json(env["priv_dir"] / "cand-a1-proj-only.json", {
            "projects": [{**pa, "exclude": ["tmp_secret"]}],
        })
        res_unrel, rc_unrel = perm_delta.cmd_v1_prepare_approval(argparse.Namespace(
            profile=str(prof_alr), file_pair=[f"{live_proj_alr}={cand_proj_alr}"],
            out=str(env["priv_dir"] / "app-a1-unrel.json"), overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_unrel, 0, res_unrel)
        self.assertTrue(any("v1_unsupported_inheritance_already_active:antigravity" in w for w in res_unrel["v1_runtime_warnings"]))

    def test_a2_freeze_published_single_state_anchor_and_a6_acceptance_view_staleness(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"])}
        t1 = "01999999-aaaa-7bbb-8ccc-333333333333"
        codex_doc = {
            "version": 2,
            "codex_home": str(env["src_codex"]), "state_db": "state_5.sqlite", "inherit_projects": False,
            "threads": [{"id": t1, "project_id": "proj-a"}], "denied_threads": [],
        }
        prof, _, _ = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=codex_doc, agent_doc=None, tag="a2a6")
        prof_doc = json.loads(prof.read_text(encoding="utf-8"))
        state_dir = Path(prof_doc["state_dir"])
        output_dir = Path(prof_doc["output_dir"])
        flags = perm_delta.parse_plist_flags(Path(prof_doc["origin_plist"]))["flags"]

        # Capture pre-change baseline
        run_dir = env["priv_dir"] / "run-a2a6"
        run_dir.mkdir(exist_ok=True)
        os.chmod(run_dir, 0o700)
        cap_before, rc_b = perm_delta.cmd_capture_baseline(argparse.Namespace(
            profile=str(prof), out_dir=str(run_dir), prefix="before",
            freeze_published=False, overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_b, 0, cap_before)

        # Publish snapshot #1 + render acceptance-targets.json using real R6 functions (isolated)
        bridge = r"""
import json, sys
from pathlib import Path
from ops.acceptance import compute_dashboard_model, load_state_bundle
from ops.inspect_host import inspect_host
from ops.releases import load_releases
from ops.render_dashboard import write_dashboard_outputs

req = json.loads(sys.stdin.read())
profile = req["profile"]
state_dir = Path(profile["state_dir"])
output_dir = Path(profile["output_dir"])
snap = inspect_host(profile, write_snapshot=True, skip_live_service_checks=True)
releases_doc = load_releases(Path(profile["repo_dir"]) / "RELEASES.json")
bundle = load_state_bundle(
    state_dir,
    materialize_icloud=False,
    watermark_path=output_dir / ".observed-watermarks.json",
    persist_watermarks=True,
    local_status_path=output_dir / ".local-inspect-status.json",
    local_host_id=profile["host_id"],
)
model = compute_dashboard_model(bundle, releases_doc)
write_dashboard_outputs(model, output_dir)
print(json.dumps({"snapshot_seq": snap["snapshot_seq"], "self_sha256": snap["self_sha256"], "rendered_at_utc": model["rendered_at_utc"]}))
"""
        pub_info = perm_delta._run_ops_bridge(prof_doc, bridge, {"profile": prof_doc})
        pub_snap_path = state_dir / "hosts" / prof_doc["host_id"] / "snapshot.json"
        pub_snap_bytes_before = pub_snap_path.read_bytes()

        # A2: capture-baseline --prefix after --freeze-published freezes EXACT published #1 + targets + bound v1 context!
        cap_after, rc_a = perm_delta.cmd_capture_baseline(argparse.Namespace(
            profile=str(prof), out_dir=str(run_dir), prefix="after",
            freeze_published=True, overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_a, 0, cap_after)
        self.assertTrue(cap_after["frozen_from_published"])
        self.assertEqual(cap_after["snapshot_seq"], pub_info["snapshot_seq"])
        self.assertEqual(cap_after["snapshot_self_sha256"], pub_info["self_sha256"])
        self.assertIsNotNone(cap_after["targets_path"])
        self.assertIsNotNone(cap_after["v1_policy_context_path"])

        # plan-delta with frozen published after-snapshot + after-v1-policy-context succeeds with ZERO mismatch warnings!
        plan, rc_p = perm_delta.cmd_plan_delta(argparse.Namespace(
            profile=str(prof),
            before=cap_before["snapshot_path"],
            after=cap_after["snapshot_path"],
            targets=cap_after["targets_path"],
            before_policy_context=cap_before["v1_policy_context_path"],
            after_policy_context=cap_after["v1_policy_context_path"],
            out=None, overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_p, 0, plan)
        self.assertTrue(plan["v1_policy_context_used"])
        self.assertEqual(plan["policy_context_warnings"], [])

        # Mixing snapshot #1 with a separately captured live context #2 STILL triggers after_context_snapshot_sha256_mismatch!
        cap_sep, _ = perm_delta.cmd_capture_baseline(argparse.Namespace(
            profile=str(prof), out_dir=str(run_dir), prefix="separate",
            freeze_published=False, overwrite=False, _skip_live_service_checks=True,
        ))
        plan_mix, _ = perm_delta.cmd_plan_delta(argparse.Namespace(
            profile=str(prof),
            before=cap_before["snapshot_path"],
            after=cap_after["snapshot_path"],
            targets=cap_after["targets_path"],
            before_policy_context=cap_before["v1_policy_context_path"],
            after_policy_context=cap_sep["v1_policy_context_path"],
            out=None, overwrite=False, _skip_live_service_checks=True,
        ))
        self.assertFalse(plan_mix["v1_policy_context_used"])
        self.assertIn("after_context_snapshot_sha256_mismatch", plan_mix["policy_context_warnings"])

        # A6: Append a newer R6 ledger failure event WITHOUT running render -> status marks acceptance_view_source stale!
        rec_bridge = r"""
import json, sys, time
from datetime import datetime, timezone
from pathlib import Path
from ops.acceptance import write_acceptance_record

time.sleep(0.02)
req = json.loads(sys.stdin.read())
profile = req["profile"]
snap = json.loads(Path(req["snapshot_path"]).read_text(encoding="utf-8"))
now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
record = {
    "schema_version": 1,
    "acceptance_contract_version": "v1",
    "host_id": profile["host_id"],
    "target_type": "repo_agent",
    "project_id": "proj-a",
    "source_id": "codex",
    "verdict": "failed",
    "evidence_tier": "l4_isolated",
    "verifier_role": "independent",
    "verified_by": "synthetic-only",
    "verified_at_utc": now_iso,
    "recorded_at_utc": now_iso,
    "verification_started_at_utc": snap["captured_at_utc"],
    "bound_snapshot_seq": snap["snapshot_seq"],
    "bound_snapshot_sha256": snap["self_sha256"],
    "verified_runtime_fingerprint": snap["runtime"]["content_fingerprint"],
    "verified_policy_digest": snap["policy"]["full_policy_digest"],
    "verified_item_scope_digest": snap["project_sources"]["proj-a"]["codex"]["item_scope_digest"],
    "verified_security_boundary_digest": snap["policy"]["host_security_boundary_digest"],
    "failure_reason": "mcp_missing_native_session",
    "sample_summary": "synthetic failure test",
    "report_path": req["snapshot_path"],
}
p, saved = write_acceptance_record(Path(profile["state_dir"]), record)
print(json.dumps({"record_path": str(p), "record_id": saved["record_id"]}))
"""
        perm_delta._run_ops_bridge(prof_doc, rec_bridge, {"profile": prof_doc, "snapshot_path": cap_after["snapshot_path"]})

        st_stale, rc_s1 = perm_delta.cmd_status(argparse.Namespace(
            profile=str(prof), cache_only=False, skip_live_inspect=False,
            refresh_acceptance_view=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_s1, 0, st_stale)
        self.assertEqual(st_stale["acceptance_view_source"]["source"], "local_rendered_cache")
        self.assertTrue(st_stale["acceptance_view_source"]["may_be_stale_vs_ledger"])
        self.assertIn("ledger_has_newer_events_than_local_render", st_stale["acceptance_view_source"]["staleness_reasons"])
        self.assertEqual(st_stale["acceptance_view_source"]["ledger_event_count_for_host"], 1)
        # Before render, cached acceptance_targets still says unverified
        t_before = [t for t in st_stale["pending_targets_for_host"] if t["target_type"] == "repo_agent" and t["project_id"] == "proj-a" and t["source_id"] == "codex"][0]
        self.assertEqual(t_before["current_status"], "unverified")

        # After render (preserving published snapshot bytes!), status reports failed & not stale!
        ren_bridge = r"""
import json, sys
from pathlib import Path
from ops.acceptance import compute_dashboard_model, load_state_bundle
from ops.releases import load_releases
from ops.render_dashboard import write_dashboard_outputs

req = json.loads(sys.stdin.read())
profile = req["profile"]
state_dir = Path(profile["state_dir"])
output_dir = Path(profile["output_dir"])
releases_doc = load_releases(Path(profile["repo_dir"]) / "RELEASES.json")
bundle = load_state_bundle(
    state_dir,
    materialize_icloud=False,
    watermark_path=output_dir / ".observed-watermarks.json",
    persist_watermarks=True,
    local_status_path=output_dir / ".local-inspect-status.json",
    local_host_id=profile["host_id"],
)
model = compute_dashboard_model(bundle, releases_doc)
write_dashboard_outputs(model, output_dir)
print(json.dumps({"ok": True}))
"""
        perm_delta._run_ops_bridge(prof_doc, ren_bridge, {"profile": prof_doc})
        st_fresh, rc_s2 = perm_delta.cmd_status(argparse.Namespace(
            profile=str(prof), cache_only=False, skip_live_inspect=False,
            refresh_acceptance_view=False, _skip_live_service_checks=True,
        ))
        self.assertEqual(rc_s2, 0, st_fresh)
        self.assertFalse(st_fresh["acceptance_view_source"]["may_be_stale_vs_ledger"])
        t_after = [t for t in st_fresh["pending_targets_for_host"] if t["target_type"] == "repo_agent" and t["project_id"] == "proj-a" and t["source_id"] == "codex"][0]
        self.assertEqual(t_after["current_status"], "failed")
        self.assertEqual(pub_snap_path.read_bytes(), pub_snap_bytes_before)

        # Mutating live config after publish causes --freeze-published to FAIL CLOSED!
        live_proj = Path(flags["--config"])
        _write_json(live_proj, {"projects": [{**pa, "exclude": ["drifted"]}]})
        with self.assertRaises(RuntimeError):
            perm_delta.cmd_capture_baseline(argparse.Namespace(
                profile=str(prof), out_dir=str(run_dir), prefix="drifted",
                freeze_published=True, overwrite=False, _skip_live_service_checks=True,
            ))

    def test_a3_supported_grant_mode_transition_and_a4_host_unscoped_revocation(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"])}
        t_proj = "01999999-aaaa-7bbb-8ccc-444444444444"
        t_unscoped = "01999999-aaaa-7bbb-8ccc-555555555555"

        # Baseline: Codex explicit on proj-a + one host-level unscoped thread (project_id=None)
        cx_before = {
            "codex_home": str(env["src_codex"]),
            "inherit_projects": False,
            "threads": [{"id": t_proj, "project_id": "proj-a"}, {"id": t_unscoped}],
            "denied_threads": [],
        }
        # A3a: Supported Codex switches proj-a from explicit -> inherit_projects=True (t_proj NOT denied)
        cx_inherit = {
            "codex_home": str(env["src_codex"]),
            "inherit_projects": True,
            "threads": [{"id": t_unscoped}],
            "denied_threads": [],
        }
        # A3b: Same switch BUT t_proj explicitly added to denied_threads -> MUST be true revocation!
        cx_inherit_denied = {
            "codex_home": str(env["src_codex"]),
            "inherit_projects": True,
            "threads": [{"id": t_unscoped}],
            "denied_threads": [t_proj],
        }
        # A4a: Remove ONLY host-level unscoped thread (inherit_projects=False), keep proj-a untouched!
        cx_rm_unscoped_no_inh = {
            "codex_home": str(env["src_codex"]),
            "inherit_projects": False,
            "threads": [{"id": t_proj, "project_id": "proj-a"}],
            "denied_threads": [],
        }
        # A4b: Remove ONLY host-level unscoped thread while inherit_projects=True!
        cx_rm_unscoped_with_inh_before = {
            "codex_home": str(env["src_codex"]),
            "inherit_projects": True,
            "threads": [{"id": t_unscoped}],
            "denied_threads": [],
        }
        cx_rm_unscoped_with_inh_after = {
            "codex_home": str(env["src_codex"]),
            "inherit_projects": True,
            "threads": [],
            "denied_threads": [],
        }

        prof, s_b, c_b = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=cx_before, agent_doc=None, tag="a34-b")
        _, s_inh, c_inh = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=cx_inherit, agent_doc=None, tag="a3-inh")
        _, s_inh_den, c_inh_den = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=cx_inherit_denied, agent_doc=None, tag="a3-den")
        _, s_rm_u1, c_rm_u1 = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=cx_rm_unscoped_no_inh, agent_doc=None, tag="a4-noinh")
        _, s_u2_b, c_u2_b = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=cx_rm_unscoped_with_inh_before, agent_doc=None, tag="a4-inh-b")
        _, s_u2_a, c_u2_a = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=cx_rm_unscoped_with_inh_after, agent_doc=None, tag="a4-inh-a")

        # Verify A3a: NOT blindly classified as revoked; classified as attribution-dependent transition!
        rc1, p_a3a = self._run_cli([
            "plan-delta", "--profile", str(prof), "--before", str(s_b), "--after", str(s_inh),
            "--before-policy-context", str(c_b), "--after-policy-context", str(c_inh),
        ])
        self.assertEqual(rc1, 0, p_a3a)
        self.assertEqual(p_a3a["diff"]["revoked_repo_agent_cells"], [])
        self.assertEqual(len(p_a3a["diff"]["grant_mode_transition_threads"]), 1)
        tr = p_a3a["diff"]["grant_mode_transition_threads"][0]
        self.assertEqual(tr["project_id"], "proj-a")
        self.assertEqual(tr["source_id"], "codex")
        self.assertEqual(tr["transitioned_explicit_threads"], [t_proj])
        self.assertTrue(tr["may_reuse_as_representative_sample_if_attribution_matches"])
        kinds_a3a = {c["check_kind"] for c in p_a3a["required_delta_checks"]}
        self.assertIn("grant_mode_transition_verification", kinds_a3a)
        self.assertIn("repo_agent_positive_history", kinds_a3a)
        self.assertNotIn("revoked_history_access", kinds_a3a)
        self.assertIn("授权方式切换核验", p_a3a["chatgpt_web_prompt"])

        # Verify A3b: Denied thread during switch IS classified as true revocation!
        rc2, p_a3b = self._run_cli([
            "plan-delta", "--profile", str(prof), "--before", str(s_b), "--after", str(s_inh_den),
            "--before-policy-context", str(c_b), "--after-policy-context", str(c_inh_den),
        ])
        self.assertEqual(rc2, 0, p_a3b)
        self.assertEqual(len(p_a3b["diff"]["revoked_repo_agent_cells"]), 1)
        self.assertEqual(p_a3b["diff"]["revoked_repo_agent_cells"][0]["change_reason"], "explicit_thread_denied")
        self.assertEqual(p_a3b["diff"]["grant_mode_transition_threads"], [])

        # Verify A4a: Host-level unscoped removal (inherit_projects=False) -> targeted host-level check ONLY, NOT project matrix!
        rc3, p_a4a = self._run_cli([
            "plan-delta", "--profile", str(prof), "--before", str(s_b), "--after", str(s_rm_u1),
            "--before-policy-context", str(c_b), "--after-policy-context", str(c_rm_u1),
        ])
        self.assertEqual(rc3, 0, p_a4a)
        self.assertEqual(p_a4a["diff"]["positive_repo_agent_cells"], [])
        self.assertEqual(p_a4a["diff"]["revoked_repo_agent_cells"], [])
        self.assertEqual(len(p_a4a["required_delta_checks"]), 1)
        hc1 = p_a4a["required_delta_checks"][0]
        self.assertEqual(hc1["check_kind"], "host_unscoped_explicit_thread_revoked")
        self.assertEqual(hc1["scope_level"], "host_unscoped")
        self.assertIsNone(hc1["project_id"])
        self.assertEqual(hc1["removed_unscoped_threads"], [t_unscoped])
        self.assertFalse(hc1["may_remain_visible_via_project_inheritance"])
        self.assertIn(t_unscoped, p_a4a["chatgpt_web_prompt"])
        self.assertIn("project_id=null", p_a4a["chatgpt_web_prompt"])

        # Verify A4b: Host-level unscoped removal while inherit_projects=True -> distinguishes explicit entry vs effective visibility!
        rc4, p_a4b = self._run_cli([
            "plan-delta", "--profile", str(prof), "--before", str(s_u2_b), "--after", str(s_u2_a),
            "--before-policy-context", str(c_u2_b), "--after-policy-context", str(c_u2_a),
        ])
        self.assertEqual(rc4, 0, p_a4b)
        self.assertEqual(p_a4b["diff"]["positive_repo_agent_cells"], [])
        self.assertEqual(p_a4b["diff"]["revoked_repo_agent_cells"], [])
        self.assertEqual(len(p_a4b["required_delta_checks"]), 1)
        hc2 = p_a4b["required_delta_checks"][0]
        self.assertEqual(hc2["check_kind"], "host_unscoped_explicit_thread_revoked")
        self.assertIsNone(hc2["project_id"])
        self.assertTrue(hc2["explicit_entry_revoked"])
        self.assertTrue(hc2["codex_project_inheritance_active"])
        self.assertTrue(hc2["may_remain_visible_via_project_inheritance"])
        self.assertIn("最终有效可见性", p_a4b["chatgpt_web_prompt"])

    def test_a5_external_profile_discovery_ambiguity_guard_and_a7_v1_vs_v2_refusal_semantics(self) -> None:
        env = self._make_env()
        # A5: External Application Support discovery + strict ambiguity guard + explicit bindings
        home = env["root"] / "syn-home"
        ws = home / "workspaces" / "visible-project"
        ws.mkdir(parents=True)
        app_prof_1 = home / "Library" / "Application Support" / "Synthetic Peters Ops" / "host-profile.local.json"
        app_prof_1.parent.mkdir(parents=True)
        app_prof_1.write_text("{}", encoding="utf-8")

        old_cwd = Path.cwd()
        try:
            os.chdir(ws)
            with mock.patch.dict(os.environ, {"HOME": str(home)}, clear=False):
                os.environ.pop(perm_delta.PROFILE_ENV_VAR, None)
                # Unique external Application Support profile -> discovered cleanly!
                self.assertEqual(perm_delta.discover_profile(None), app_prof_1.resolve())

                # Second candidate in Application Support -> REFUSES TO GUESS (fails closed)!
                app_prof_2 = home / "Library" / "Application Support" / "Second Peters Ops" / "host-profile.local.json"
                app_prof_2.parent.mkdir(parents=True)
                app_prof_2.write_text("{}", encoding="utf-8")
                with self.assertRaises(RuntimeError) as cm:
                    perm_delta.discover_profile(None)
                self.assertIn("refusing to guess", str(cm.exception))

                # Explicit --profile resolves deterministically despite multiple candidates
                self.assertEqual(perm_delta.discover_profile(str(app_prof_1)), app_prof_1.resolve())

                # Explicit PETERS_MCP_HOST_PROFILE resolves deterministically despite multiple candidates
                with mock.patch.dict(os.environ, {perm_delta.PROFILE_ENV_VAR: str(app_prof_2)}):
                    self.assertEqual(perm_delta.discover_profile(None), app_prof_2.resolve())

                # Explicit workspace binding file .agents/host-profile-path.local.json resolves deterministically
                ptr = ws / ".agents" / "host-profile-path.local.json"
                ptr.parent.mkdir(parents=True, exist_ok=True)
                ptr.write_text(json.dumps({"profile_path": str(app_prof_1)}), encoding="utf-8")
                self.assertEqual(perm_delta.discover_profile(None), app_prof_1.resolve())
        finally:
            os.chdir(old_cwd)

        # A7: Mode-aware file refusal semantics (`v1` -> `unknown_project`, `v2` -> `scope_revoked`, raw code preserved)
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"])}
        pb = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}
        prof_v1, s_v1_ab, c_v1_ab = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=None, agent_doc=None, tag="a7-v1-ab")
        _, s_v1_a, c_v1_a = self._make_v1_profile_and_snap(env, projects=[pa], codex_doc=None, agent_doc=None, tag="a7-v1-a")
        rc_v1, p_v1 = self._run_cli([
            "plan-delta", "--profile", str(prof_v1), "--before", str(s_v1_ab), "--after", str(s_v1_a),
            "--before-policy-context", str(c_v1_ab), "--after-policy-context", str(c_v1_a),
        ])
        self.assertEqual(rc_v1, 0, p_v1)
        rev_chk_v1 = [c for c in p_v1["required_delta_checks"] if c["check_kind"] == "revoked_project_verification"][0]
        self.assertEqual(rev_chk_v1["expected_refusal_semantics"]["policy_mode"], "v1")
        self.assertIn("unknown_project", rev_chk_v1["expected_refusal_semantics"]["file_call_expected_codes"])
        self.assertTrue(rev_chk_v1["expected_refusal_semantics"]["preserve_raw_error_code"])
        self.assertIn("unknown_project", p_v1["chatgpt_web_prompt"])
        self.assertNotIn("确认返回 `scope_revoked`", p_v1["chatgpt_web_prompt"])

        prof_v2, s_v2_ab = self._make_v2_profile_and_snap(env, projects=[pa, pb], sources_enabled={"codex": True}, tag="a7-v2-ab")
        _, s_v2_a = self._make_v2_profile_and_snap(env, projects=[pa], sources_enabled={"codex": True}, tag="a7-v2-a")
        rc_v2, p_v2 = self._run_cli([
            "plan-delta", "--profile", str(prof_v2), "--before", str(s_v2_ab), "--after", str(s_v2_a),
        ])
        self.assertEqual(rc_v2, 0, p_v2)
        rev_chk_v2 = [c for c in p_v2["required_delta_checks"] if c["check_kind"] == "revoked_project_verification"][0]
        self.assertEqual(rev_chk_v2["expected_refusal_semantics"]["policy_mode"], "v2")
        self.assertIn("scope_revoked", rev_chk_v2["expected_refusal_semantics"]["file_call_expected_codes"])
        self.assertIn("scope_revoked", p_v2["chatgpt_web_prompt"])


if __name__ == "__main__":
    unittest.main()
