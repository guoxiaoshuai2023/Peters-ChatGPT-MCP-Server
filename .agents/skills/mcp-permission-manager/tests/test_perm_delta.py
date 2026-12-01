"""Synthetic unit & integration tests for `mcp-permission-manager` skill helper.

Uses ONLY synthetic temporary projects, isolated v1/v2 policies, and R6's real
read-only `inspect_host` against the repository's frozen `versions/0.5.8`.
Zero production configs, live services, iCloud state, or private data touched.
"""

from __future__ import annotations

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
    """Build a verified v0.5.8 candidate bundle inside tmp."""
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
        (proj_a / "private").mkdir()
        (proj_b / "billing").mkdir()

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
        # Initialize v0.5.8 PrivateRootRegistry inside synthetic control dir (just like a real host)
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
    ) -> tuple[Path, Path, Path]:
        cfg_dir = env["priv_dir"] / f"cfg-{tag}"
        cfg_dir.mkdir(exist_ok=True)
        os.chmod(cfg_dir, 0o700)
        projects_p = _write_json(cfg_dir / "projects.json", {"projects": projects})
        hist_p = _write_json(cfg_dir / "history-access.json", codex_doc) if codex_doc is not None else None
        agent_p = _write_json(cfg_dir / "agent-history-access.json", agent_doc) if agent_doc is not None else None

        exp_doc = json.loads(env["export_cfg"].read_text(encoding="utf-8"))
        exp_doc["enabled"] = export_enabled
        exp_p = _write_json(cfg_dir / "file-export.json", exp_doc)

        argv = [
            sys.executable, "-B", str(self.runtime_dir / "run_release.py"),
            "--access-config", str(env["access_cfg"]),
            "--config", str(projects_p),
            "--file-config", str(env["file_cfg"]),
            "--file-export-config", str(exp_p),
            "--chunked-export-config", str(env["chunked_cfg"]),
            "--port", "8766",
            "--history-policy-mode", "v1",
        ]
        if hist_p:
            argv.extend(["--history-config", str(hist_p)])
        if agent_p:
            argv.extend(["--agent-history-config", str(agent_p)])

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
        flags = perm_delta.parse_plist_flags(plist_p)["flags"]
        ctx = perm_delta.extract_v1_policy_context(flags, self.runtime_dir)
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

    def _run_cli(self, args: list[str], *, python_bin: str = sys.executable) -> tuple[int, dict]:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [python_bin, "-B", str(PERM_DELTA), *args],
            env=env, capture_output=True, text=True,
        )
        return proc.returncode, json.loads(proc.stdout)

    # ------------------------------------------------------------------
    # 1. All 13 incremental plan-delta scenarios (Codex matrix)
    # ------------------------------------------------------------------
    def test_delta_zero_change_and_v2_add_and_remove_project(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"]), "exclude": ["private"]}
        pb = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}
        pc = {"id": "proj-c", "name": "C", "root": str(env["proj_c"])}

        prof1, s1 = self._make_v2_profile_and_snap(env, projects=[pa, pb], sources_enabled={"codex": True, "antigravity": True, "codeg": True}, tag="ab")
        prof2, s2 = self._make_v2_profile_and_snap(env, projects=[pa, pb, pc], sources_enabled={"codex": True, "antigravity": True, "codeg": True}, tag="abc")

        # 1a: Zero change -> 0 required, 0 optional, empty prompt
        rc, plan0 = self._run_cli(["plan-delta", "--profile", str(prof1), "--before", str(s1), "--after", str(s1)])
        self.assertEqual(rc, 0)
        self.assertEqual(plan0["required_delta_checks"], [])
        self.assertEqual(plan0["optional_not_expanded"], [])
        self.assertEqual(plan0["chatgpt_web_prompt"], "")

        # 1b: Add C in v2 -> C's 3 history cells + C file read ONLY; NO A/B history, NO A/private exclude!
        rc, plan_add = self._run_cli(["plan-delta", "--profile", str(prof2), "--before", str(s1), "--after", str(s2)])
        self.assertEqual(rc, 0)
        pos_cells = {(c["project_id"], c["source_id"]) for c in plan_add["diff"]["positive_repo_agent_cells"]}
        self.assertEqual(pos_cells, {("proj-c", "codex"), ("proj-c", "antigravity"), ("proj-c", "codeg")})
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_add["chatgpt_web_prompt"])
        # Record templates must NEVER pre-fill passed_real or independent/owner!
        for chk in plan_add["required_delta_checks"]:
            tpl = chk.get("record_cmd_template") or ""
            self.assertNotIn("--verdict passed_", tpl)
            self.assertNotIn("--verifier-role independent", tpl)
            self.assertNotIn("--verified-by owner", tpl)

        # 1c: Remove C in v2 -> separates file refusal AND history refusal; NO pre-filled verdicts!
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
        prof_off, s_off, ctx_off = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=codex_off, agent_doc=ag_disabled, tag="ag-off")
        prof_c, s_c, ctx_c = self._make_v1_profile_and_snap(env, projects=[pa, pb, pc], codex_doc=codex_off, agent_doc=ag_a_only, tag="add-c-no-hist")

        # v1 add C with no history -> C file read ONLY, 0 history, NO A/private!
        rc, plan_c = self._run_cli(["plan-delta", "--profile", str(prof_c), "--before", str(s_a), "--after", str(s_c)])
        self.assertEqual(rc, 0)
        self.assertEqual(plan_c["diff"]["positive_repo_agent_cells"], [])
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_c["chatgpt_web_prompt"])

        # Grant B's AG only (A already authorized): ONLY B tested, A skipped (even snapshot-only!)
        for extra in ([], ["--before-policy-context", str(ctx_a), "--after-policy-context", str(ctx_ab)]):
            rc, plan_grant_b = self._run_cli(["plan-delta", "--profile", str(prof_ab), "--before", str(s_a), "--after", str(s_ab), *extra])
            self.assertEqual(rc, 0)
            pos = [(c["project_id"], c["source_id"]) for c in plan_grant_b["diff"]["positive_repo_agent_cells"]]
            self.assertEqual(pos, [("proj-b", "antigravity")])
            self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_grant_b["chatgpt_web_prompt"])

        # Revoke B's AG only (A retained): ONLY B negative refusal, A NOT tested!
        for extra in ([], ["--before-policy-context", str(ctx_ab), "--after-policy-context", str(ctx_a)]):
            rc, plan_rev_b = self._run_cli(["plan-delta", "--profile", str(prof_a), "--before", str(s_ab), "--after", str(s_a), *extra])
            self.assertEqual(rc, 0)
            self.assertEqual(plan_rev_b["diff"]["positive_repo_agent_cells"], [])
            rev = [(c["project_id"], c["source_id"]) for c in plan_rev_b["diff"]["revoked_repo_agent_cells"]]
            self.assertEqual(rev, [("proj-b", "antigravity")])
            self.assertIn("历史授权撤销/停用拒绝核验", plan_rev_b["chatgpt_web_prompt"])
            self.assertIn("proj-b × antigravity", plan_rev_b["chatgpt_web_prompt"])
            self.assertNotIn("proj-a × antigravity", plan_rev_b["chatgpt_web_prompt"])

        # Global disable AG -> negative refusal for A and B!
        rc, plan_dis = self._run_cli(["plan-delta", "--profile", str(prof_off), "--before", str(s_ab), "--after", str(s_off)])
        self.assertEqual(rc, 0)
        rev = {(c["project_id"], c["source_id"]) for c in plan_dis["diff"]["revoked_repo_agent_cells"]}
        self.assertEqual(rev, {("proj-a", "antigravity"), ("proj-b", "antigravity")})
        self.assertIn("历史授权撤销/停用拒绝核验", plan_dis["chatgpt_web_prompt"])

        # Global enable AG -> positive for A and B, NO A/private exclude!
        rc, plan_en = self._run_cli(["plan-delta", "--profile", str(prof_ab), "--before", str(s_off), "--after", str(s_ab)])
        self.assertEqual(rc, 0)
        pos = {(c["project_id"], c["source_id"]) for c in plan_en["diff"]["positive_repo_agent_cells"]}
        self.assertEqual(pos, {("proj-a", "antigravity"), ("proj-b", "antigravity")})
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_en["chatgpt_web_prompt"])

    def test_delta_exclude_b_only_and_export_toggle_and_same_count_thread_replace(self) -> None:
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

        # 1) B adds `billing` exclude -> probes B/billing (NOT A/private!), B readable file, ZERO unnecessary history checks!
        rc, plan_bill = self._run_cli(["plan-delta", "--profile", str(prof_bill), "--before", str(s1), "--after", str(s_bill)])
        self.assertEqual(rc, 0)
        self.assertIn("billing/__mcp_probe_nonexistent__.txt", plan_bill["chatgpt_web_prompt"])
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_bill["chatgpt_web_prompt"])
        self.assertEqual(plan_bill["diff"]["positive_repo_agent_cells"], [])

        # 2) Enable original_file_export -> read-only visibility check & NO false chunked_file_export enable!
        rc, plan_on = self._run_cli(["plan-delta", "--profile", str(prof_exp_on), "--before", str(s1), "--after", str(s_exp_on)])
        self.assertEqual(rc, 0)
        self.assertEqual([c["capability_id"] for c in plan_on["diff"]["changed_capabilities"]], ["original_file_export"])
        self.assertIn("新启用能力只读可见性核验", plan_on["chatgpt_web_prompt"])
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_on["chatgpt_web_prompt"])

        # 3) Disable original_file_export -> explicit capability_disabled_refusal!
        rc, plan_off = self._run_cli(["plan-delta", "--profile", str(prof1), "--before", str(s_exp_on), "--after", str(s1)])
        self.assertEqual(rc, 0)
        self.assertIn("能力关闭拒绝核验", plan_off["chatgpt_web_prompt"])
        self.assertIn("original_file_export", plan_off["chatgpt_web_prompt"])
        self.assertNotIn("private/__mcp_probe_nonexistent__.txt", plan_off["chatgpt_web_prompt"])

        # 4a) Same-count explicit thread replacement WITH v1 context -> ONLY A revoked old + added new, B skipped!
        rc, plan_rep_ctx = self._run_cli([
            "plan-delta", "--profile", str(prof2), "--before", str(s1), "--after", str(s2),
            "--before-policy-context", str(ctx1), "--after-policy-context", str(ctx2),
        ])
        self.assertEqual(rc, 0)
        self.assertEqual([(c["project_id"], c["removed_explicit_threads"]) for c in plan_rep_ctx["diff"]["revoked_repo_agent_cells"]],
                         [("proj-a", ["00000000-0000-4000-8000-000000000001"])])
        self.assertEqual([(c["project_id"], c["added_explicit_threads"]) for c in plan_rep_ctx["diff"]["positive_repo_agent_cells"]],
                         [("proj-a", ["00000000-0000-4000-8000-000000000099"])])
        self.assertEqual(plan_rep_ctx["ambiguous_v1_attribution_requires_resolution"], [])

        # 4b) Same-count explicit thread replacement WITHOUT v1 context -> flags ambiguous (NEVER claims unchanged!)
        rc, plan_rep_noc = self._run_cli(["plan-delta", "--profile", str(prof2), "--before", str(s1), "--after", str(s2)])
        self.assertEqual(rc, 0)
        amb = {(c["project_id"], c["source_id"]) for c in plan_rep_noc["ambiguous_v1_attribution_requires_resolution"]}
        self.assertEqual(amb, {("proj-a", "codex"), ("proj-b", "codex")})

    # ------------------------------------------------------------------
    # 2. Live baseline, stale/same-count cache drift, and fail-closed status
    # ------------------------------------------------------------------
    def test_status_live_vs_stale_cache_same_count_drift_and_fail_closed(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"]), "exclude": ["private"]}
        pb = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}
        pb_bill = {"id": "proj-b", "name": "B", "root": str(env["proj_b"]), "exclude": ["billing"]}

        prof_old, s_old, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=None, agent_doc=None, tag="st-old")
        prof_new, _, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb_bill], codex_doc=None, agent_doc=None, tag="st-new")

        # Put stale 2-project cache (different exclude!) in shared state_dir
        cache_path = env["state_dir"] / "hosts" / "syn-host" / "snapshot.json"
        atomic_write_json(cache_path, with_self_sha256(json.loads(s_old.read_text(encoding="utf-8"))), mode=0o600)

        # Live status returns NEW live projects (with billing exclude!) & detects same-count drift!
        rc, st = self._run_cli(["status", "--profile", str(prof_new), "--skip-live-service-checks"])
        self.assertEqual(rc, 0)
        self.assertTrue(st["ok"])
        self.assertEqual(st["baseline_source"], "live_verified_readonly")
        self.assertTrue(st["baseline_usable_for_preview"])
        self.assertFalse(st["cached_snapshot_comparison"]["cache_matches_live"])
        self.assertIn("project_scopes", st["cached_snapshot_comparison"]["drift_fields"])
        live_b = next(p for p in st["projects"] if p["id"] == "proj-b")
        self.assertEqual(live_b["exclude"], ["billing"])

        # Cache-only mode is explicitly NOT usable for preview
        rc_c, st_c = self._run_cli(["status", "--profile", str(prof_new), "--cache-only"])
        self.assertEqual(rc_c, 0)
        self.assertFalse(st_c["baseline_usable_for_preview"])

        # Live failure (broken plist -> live inspect fails) MUST return ok=False & exit 1 (NEVER stale cache!)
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

        # 3a: Unexcluded authorized project directory -> REJECTED without creating dir or file!
        exposed = env["proj_a"] / "new-leak-dir" / "delta.json"
        rc, res = self._run_cli(["plan-delta", "--profile", str(prof), "--before", str(s1), "--after", str(s1), "--out", str(exposed), "--skip-live-service-checks"])
        self.assertNotEqual(rc, 0)
        self.assertFalse(res["ok"])
        self.assertFalse(exposed.exists())
        self.assertFalse(exposed.parent.exists())

        # 3b: Shared state_dir -> REJECTED!
        in_state = env["state_dir"] / "leak.json"
        rc, _ = self._run_cli(["plan-delta", "--profile", str(prof), "--before", str(s1), "--after", str(s1), "--out", str(in_state), "--skip-live-service-checks"])
        self.assertNotEqual(rc, 0)
        self.assertFalse(in_state.exists())

        # 3c: Public repo_dir -> REJECTED!
        in_repo = REPO_ROOT / "should-never-exist.json"
        rc, _ = self._run_cli(["plan-delta", "--profile", str(prof), "--before", str(s1), "--after", str(s1), "--out", str(in_repo), "--skip-live-service-checks"])
        self.assertNotEqual(rc, 0)
        self.assertFalse(in_repo.exists())

        # 3d: Valid private dir succeeds (0600) & refuses overwrite without --overwrite!
        good = env["priv_dir"] / "perm-run" / "delta.json"
        rc, res = self._run_cli(["plan-delta", "--profile", str(prof), "--before", str(s1), "--after", str(s1), "--out", str(good), "--skip-live-service-checks"])
        self.assertEqual(rc, 0, res)
        self.assertTrue(good.is_file())
        self.assertEqual(stat.S_IMODE(good.stat().st_mode), 0o600)

        rc_dup, _ = self._run_cli(["plan-delta", "--profile", str(prof), "--before", str(s1), "--after", str(s1), "--out", str(good), "--skip-live-service-checks"])
        self.assertNotEqual(rc_dup, 0)

    # ------------------------------------------------------------------
    # 4. v1 Approval binding, actor array schema, restart_required & drift/partial failure
    # ------------------------------------------------------------------
    def test_v1_approval_schema_restart_drift_and_apply(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"])}
        pb = {"id": "proj-b", "name": "B", "root": str(env["proj_b"])}
        ag1 = {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": False,
                    "actors": {"local": ["proj-a"]}, "threads": {}, "denied_threads": [],
                }
            },
        }
        prof, _, _ = self._make_v1_profile_and_snap(env, projects=[pa, pb], codex_doc=None, agent_doc=ag1, tag="v1app")
        flags = perm_delta.parse_plist_flags(Path(json.loads(prof.read_text())["origin_plist"]))["flags"]
        live_agent = Path(flags["--agent-history-config"])

        # 4a: Nested actor.projects object MUST fail `--check`!
        bad_cand = _write_json(env["priv_dir"] / "cand-bad.json", {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": True,
                    "actors": {"local": {"projects": ["proj-a"]}}, "threads": {}, "denied_threads": [],
                }
            },
        })
        rc_bad, _ = self._run_cli([
            "v1-prepare-approval", "--profile", str(prof),
            "--file-pair", f"{live_agent}={bad_cand}",
            "--out", str(env["priv_dir"] / "app-bad.json"),
            "--skip-live-service-checks",
        ])
        self.assertNotEqual(rc_bad, 0)

        # 4b: Valid array schema on existing registered source -> hot reload (restart_required=False)
        hot_cand = _write_json(env["priv_dir"] / "cand-hot.json", {
            "version": 1,
            "sources": {
                "antigravity": {
                    "adapter": "antigravity", "root": str(env["src_ag"]), "enabled": True, "inherit_projects": True,
                    "actors": {"local": ["proj-a", "proj-b"]}, "threads": {}, "denied_threads": [],
                }
            },
        })
        app_hot = env["priv_dir"] / "app-hot.json"
        rc_h, res_h = self._run_cli([
            "v1-prepare-approval", "--profile", str(prof),
            "--file-pair", f"{live_agent}={hot_cand}",
            "--out", str(app_hot),
            "--skip-live-service-checks",
        ])
        self.assertEqual(rc_h, 0, res_h)
        self.assertFalse(res_h["restart_required"])

        # 4c: Adding a newly registered source (`codeg`) -> restart_required=True!
        reg_cand = _write_json(env["priv_dir"] / "cand-reg.json", {
            "version": 1,
            "sources": {
                "antigravity": ag1["sources"]["antigravity"],
                "codeg": {
                    "adapter": "codeg", "root": str(env["src_codeg"]), "format": "0.45.0", "enabled": True,
                    "inherit_projects": True, "actors": {"local": ["proj-a"]}, "threads": {}, "denied_threads": [],
                },
            },
        })
        app_reg = env["priv_dir"] / "app-reg.json"
        rc_r, res_r = self._run_cli([
            "v1-prepare-approval", "--profile", str(prof),
            "--file-pair", f"{live_agent}={reg_cand}",
            "--out", str(app_reg),
            "--skip-live-service-checks",
        ])
        self.assertEqual(rc_r, 0, res_r)
        self.assertTrue(res_r["restart_required"])
        self.assertIn("v1_registered_source_set_changed_restart_required", res_r["restart_reasons"])

        # 4d: Concurrent drift before apply -> aborts BEFORE modifying live file!
        orig_bytes = live_agent.read_bytes()
        drifted_doc = json.loads(orig_bytes.decode("utf-8"))
        drifted_doc["sources"]["antigravity"]["denied_threads"] = ["00000000-0000-4000-8000-000000000777"]
        _write_json(live_agent, drifted_doc)
        drifted_bytes = live_agent.read_bytes()

        rc_d, res_d = self._run_cli([
            "v1-apply-approval", "--profile", str(prof),
            "--approval", str(app_hot),
            "--approval-sha256", res_h["approval_sha256"],
            "--backup-dir", str(env["priv_dir"] / "bkp-drift"),
            "--receipt", str(env["priv_dir"] / "rec-drift.json"),
            "--skip-live-service-checks",
        ])
        self.assertNotEqual(rc_d, 0)
        self.assertEqual(res_d["status"], "aborted_before_write_due_to_drift")
        self.assertEqual(live_agent.read_bytes(), drifted_bytes)

        # 4e: Restore original bytes -> clean apply succeeds with backup & receipt!
        live_agent.write_bytes(orig_bytes)
        rc_ok, res_ok = self._run_cli([
            "v1-apply-approval", "--profile", str(prof),
            "--approval", str(app_hot),
            "--approval-sha256", res_h["approval_sha256"],
            "--backup-dir", str(env["priv_dir"] / "bkp-ok"),
            "--receipt", str(env["priv_dir"] / "rec-ok.json"),
            "--skip-live-service-checks",
        ])
        self.assertEqual(rc_ok, 0, res_ok)
        self.assertEqual(res_ok["status"], "applied_all")
        self.assertEqual(json.loads(live_agent.read_text())["sources"]["antigravity"]["actors"]["local"], ["proj-a", "proj-b"])

        # 4f: Partial write failure halts cleanly and journals applied + failed entries
        ro_dir = env["priv_dir"] / "ro-sub"
        ro_dir.mkdir()
        os.chmod(ro_dir, 0o700)
        live_proj = Path(flags["--config"])
        live_second = ro_dir / "second.json"
        _write_json(live_second, {"marker": 1})
        cand_proj = _write_json(env["priv_dir"] / "cand-proj-partial.json", {"projects": [pa, pb]})
        cand_second = _write_json(env["priv_dir"] / "cand-second-partial.json", {"marker": 2})
        app_part_body = {
            "schema_version": 1,
            "kind": "v1_permission_approval",
            "created_at_utc": perm_delta.utc_now_iso(),
            "host_id": "syn-host",
            "origin_plist": json.loads(prof.read_text())["origin_plist"],
            "origin_plist_sha256": perm_delta.sha256_file(Path(json.loads(prof.read_text())["origin_plist"])),
            "runtime_check_passed": True,
            "restart_required": False,
            "restart_reasons": [],
            "files": [
                {
                    "live_path": str(live_proj),
                    "candidate_path": str(cand_proj),
                    "live_existed": True,
                    "expected_before_sha256": perm_delta.sha256_file(live_proj),
                    "expected_after_sha256": perm_delta.sha256_file(cand_proj),
                },
                {
                    "live_path": str(live_second),
                    "candidate_path": str(cand_second),
                    "live_existed": True,
                    "expected_before_sha256": perm_delta.sha256_file(live_second),
                    "expected_after_sha256": perm_delta.sha256_file(cand_second),
                },
            ],
        }
        part_sha = perm_delta.sha256_canonical(app_part_body)
        app_part_p = _write_json(env["priv_dir"] / "app-part.json", {**app_part_body, "approval_sha256": part_sha})
        os.chmod(ro_dir, 0o500)
        try:
            rc_p, res_p = self._run_cli([
                "v1-apply-approval", "--profile", str(prof),
                "--approval", str(app_part_p),
                "--approval-sha256", part_sha,
                "--backup-dir", str(env["priv_dir"] / "bkp-part"),
                "--receipt", str(env["priv_dir"] / "rec-part.json"),
                "--skip-live-service-checks",
            ])
            self.assertNotEqual(rc_p, 0)
            self.assertEqual(res_p["status"], "partial_failure_halt_and_reconcile")
            self.assertEqual(len(res_p["applied_files"]), 1)
            self.assertEqual(res_p["failed_entry"]["live_path"], str(live_second))
        finally:
            os.chmod(ro_dir, 0o700)

    def test_native_check_marks_non_independent_and_respects_incomplete_coverage(self) -> None:
        env = self._make_env()
        pa = {"id": "proj-a", "name": "A", "root": str(env["proj_a"])}
        prof, _ = self._make_v2_profile_and_snap(env, projects=[pa], sources_enabled={"codex": True, "antigravity": True, "codeg": False}, tag="nat")
        rc, res = self._run_cli(["native-check", "--profile", str(prof), "--project", "proj-a"])
        self.assertEqual(rc, 0, res)
        self.assertFalse(res["independent_native_proof"])
        self.assertIn("MUST NEVER be used alone", res["warning"])
        for sid, cell in res["projects"]["proj-a"].items():
            self.assertIn(cell["hint_status"], (
                "coverage_unconfirmed_do_not_sign_no_sample",
                "zero_mcp_hits_requires_independent_native_store_audit",
                "has_candidate_threads_pick_one_representative",
            ))


if __name__ == "__main__":
    unittest.main()
