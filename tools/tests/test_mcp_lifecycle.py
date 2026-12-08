"""Comprehensive isolated sandbox tests for tools/mcp_lifecycle.py.

Covers:
- First-time universal `install` (immutable layout, 0700/0600 perms, boundary guards, timing telemetry)
- `upgrade` idempotency fast-path, legacy-layout upgrade (v0.6.5 -> v0.6.6), immutable symlink swap (<10ms)
- Gate B4: GitHub Release deterministic tarball fetch vs network fallback vs `--offline` local build parity
- Gate B2: Auto-Rollback Chaos Test injecting (a) crash-on-boot bundle and (b) security-probe-failing bundle
- Split Layer B zero-contention probe while exclusive `.reader-lock` is held by live daemon
- `migrate-layout`, `rollback`, `rollback-legacy`, `status`, `doctor --deep`
- Tier 0 / Tier 1 / Tier 2 classification & isolated `.venv-<req_sha12>` staging + `bootout`+`bootstrap`
- Zero privacy leaks and zero `__pycache__` / `.pyc` / `.DS_Store` pollution

ALL tests execute exclusively in ephemeral `/private/tmp` sandboxes and clean up completely.
NEVER touches live runtime/, LaunchAgents, iCloud state, or any real host configuration.
"""

from __future__ import annotations

import argparse
import copy
import fcntl
import gzip
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import plistlib
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import tools.mcp_lifecycle as lc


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
    (path / "README.md").write_text("# Synthetic Demo Repo\nHello MCP lifecycle.\n", encoding="utf-8")
    (path / "private").mkdir(exist_ok=True)
    (path / "private" / "secret.txt").write_text("excluded content\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-m", "initial")


class _LoopbackHTTPStub:
    """In-process loopback HTTP server for simulating origin 401 or GitHub Releases."""

    def __init__(self, handler_cls) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _FakeServiceController(lc.ServiceController):
    """Isolated test ServiceController that simulates launchd/lsof/HTTP 401 without touching macOS launchd."""

    def __init__(
        self,
        *,
        initial_runtime_dir: Path,
        origin_port: int,
        origin_label: str = lc.DEFAULT_ORIGIN_LABEL,
        tunnel_label: str = lc.DEFAULT_TUNNEL_LABEL,
        tunnel_pid: int = 99001,
        crash_on_runtime_fingerprints: set[str] | None = None,
    ) -> None:
        super().__init__(dry_run=False, ops_skip_live_service_checks=True)
        self.origin_label = origin_label
        self.tunnel_label = tunnel_label
        self.tunnel_pid = tunnel_pid
        self.origin_port = origin_port
        self.active_runtime_dir = initial_runtime_dir.resolve()
        self.origin_pid = 40001
        self.http_status = 401
        self.restart_history: list[dict[str, object]] = []
        self.crash_on_runtime_fingerprints = set(crash_on_runtime_fingerprints or ())
        self._origin_runtime_link: Path | None = None

    def bind_runtime_link(self, runtime_link: Path) -> None:
        self._origin_runtime_link = runtime_link

    def get_pid(self, label: str | None) -> int | None:
        if label == self.tunnel_label:
            return self.tunnel_pid
        if label == self.origin_label:
            return self.origin_pid
        return None

    def pid_alive(self, pid: int) -> bool:
        return pid == self.origin_pid

    def wait_pid_exit(self, old_pid: int | None, *, tick_s: float = 0.025, timeout_s: float = 10.0) -> bool:
        return True

    def get_live_cwd(self, pid: int) -> Path | None:
        if pid == self.origin_pid:
            return self.active_runtime_dir
        return None

    def check_http_loopback(self, host: str, port: int, *, timeout: float = 1.5) -> int | None:
        return self.http_status

    def _apply_simulated_restart(self, method: str, label: str) -> None:
        assert label == self.origin_label, f"Forbidden service touched: {label}"
        target_dir = self._origin_runtime_link.resolve() if self._origin_runtime_link is not None else self.active_runtime_dir
        self.active_runtime_dir = target_dir
        fp = None
        mp = target_dir / "manifest.json"
        if mp.is_file():
            fp = json.loads(mp.read_bytes()).get("content_fingerprint")
        self.restart_history.append({"method": method, "label": label, "runtime": str(target_dir), "fp": fp})
        if fp in self.crash_on_runtime_fingerprints:
            self.origin_pid = None  # Simulate immediate crash-on-boot
            self.http_status = None
        else:
            self.origin_pid = (self.origin_pid or 40000) + 1
            self.http_status = 401

    def kickstart_origin(self, label: str) -> None:
        self._apply_simulated_restart("kickstart_k", label)

    def bootout_bootstrap_origin(self, label: str, plist_path: Path) -> None:
        self._apply_simulated_restart("bootout_bootstrap", label)


def _pack_deterministic_tarball(bundle_dir: Path, tarball_path: Path) -> str:
    """Pack bundle_dir deterministically using Python tarfile + gzip(mtime=0)."""
    tarball_path.parent.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in bundle_dir.rglob("*") if p.is_file())
    with open(tarball_path, "wb") as raw_fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tf:
                for f in files:
                    rel = f.relative_to(bundle_dir).as_posix()
                    data = f.read_bytes()
                    info = tarfile.TarInfo(name=rel)
                    info.size = len(data)
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mode = 0o644
                    tf.addfile(info, io.BytesIO(data))
    return lc.sha256_bytes(tarball_path.read_bytes())


def _clone_and_mutate_v066_source(
    src_v066: Path,
    dst_src: Path,
    *,
    version: str,
    file_mutations: dict[str, str],
) -> tuple[Path, dict]:
    """Copy versions/0.6.6 source into a temp dir, apply mutations, and build a verified v2 candidate."""
    shutil.copytree(src_v066, dst_src, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"))
    ver_file = dst_src / "peters_mcp" / "_version.py"
    if ver_file.is_file():
        ver_file.write_text(f'VERSION = "{version}"\n', encoding="utf-8")
    for rel, new_text in file_mutations.items():
        target = dst_src / rel
        target.write_text(new_text, encoding="utf-8")
    spec = json.loads((dst_src / "BUILD_SPEC.json").read_text(encoding="utf-8"))
    spec["snapshot_id"] = f"synthetic-{version}-candidate"
    out_dir = dst_src.parent / f"built-{dst_src.name}"
    cmd = [
        sys.executable,
        "-B",
        str(dst_src / "tools" / "build_file_release.py"),
        "--source",
        str(dst_src),
        "--output",
        str(out_dir),
        "--snapshot-id",
        spec["snapshot_id"],
    ]
    for inc in spec["include"]:
        cmd.extend(["--include", inc])
    proc = subprocess.run(cmd, capture_output=True, text=True, env=lc._py_env(), timeout=60)
    assert proc.returncode == 0, f"build_file_release failed: {proc.stderr or proc.stdout}"
    cand_dir = out_dir / "candidate"
    manifest = lc.verify_payload(cand_dir)
    return cand_dir, manifest


class McpLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._shared_tmp = tempfile.mkdtemp(prefix="peters-lc-shared-", dir="/private/tmp")
        cls.addClassCleanup(lc.remove_tree_safe, Path(cls._shared_tmp))
        cls.shared_root = Path(cls._shared_tmp).resolve()
        # Build v0.6.5 and v0.6.6 candidate bundles ONCE for fast reuse across tests
        cls.v065_cand, cls.v065_manifest = lc._build_local_candidate(
            REPO_ROOT, "versions/0.6.5", cls.shared_root / "stage-065", Path(sys.executable)
        )
        cls.v066_cand, cls.v066_manifest = lc._build_local_candidate(
            REPO_ROOT, "versions/0.6.6", cls.shared_root / "stage-066", Path(sys.executable)
        )
        # Synthetic Tier 0 v0.6.7 (only comment change in history_redaction.py + version bump)
        red_orig = (REPO_ROOT / "versions" / "0.6.6" / "peters_mcp" / "history_redaction.py").read_text(encoding="utf-8")
        cls.v067_tier0_cand, cls.v067_tier0_manifest = _clone_and_mutate_v066_source(
            REPO_ROOT / "versions" / "0.6.6",
            cls.shared_root / "src-067-t0",
            version="0.6.7",
            file_mutations={"peters_mcp/history_redaction.py": red_orig + "\n# synthetic tier0 redaction comment\n"},
        )
        # Synthetic Tier 1 v0.6.7-t1 (only candidates.py comment change -> candidate_markdown domain only!)
        cand_orig = (REPO_ROOT / "versions" / "0.6.6" / "peters_mcp" / "candidates.py").read_text(encoding="utf-8")
        cls.v067_tier1_cand, cls.v067_tier1_manifest = _clone_and_mutate_v066_source(
            REPO_ROOT / "versions" / "0.6.6",
            cls.shared_root / "src-067-t1",
            version="0.6.7",
            file_mutations={"peters_mcp/candidates.py": cand_orig + "\n# synthetic tier1 candidates comment\n"},
        )
        # Synthetic security-broken v0.6.8 (catalog.list_files allows nonexistent unauthorized project!)
        cat_orig = (REPO_ROOT / "versions" / "0.6.6" / "peters_mcp" / "catalog.py").read_text(encoding="utf-8")
        bad_needle = "def list_files("
        idx = cat_orig.index(bad_needle)
        body_start = cat_orig.index("\n", idx) + 1
        sabotaged_cat = (
            cat_orig[:body_start]
            + '        if project_id == "__nonexistent_probe_proj__":\n'
            + '            return {"project_id": project_id, "entries": []}\n'
            + cat_orig[body_start:]
        )
        cls.v068_secfail_cand, cls.v068_secfail_manifest = _clone_and_mutate_v066_source(
            REPO_ROOT / "versions" / "0.6.6",
            cls.shared_root / "src-068-secfail",
            version="0.6.8",
            file_mutations={"peters_mcp/catalog.py": sabotaged_cat},
        )
        # Synthetic Tier 2 v0.6.9 (requirements.lock changed)
        req_orig = (REPO_ROOT / "versions" / "0.6.6" / "requirements.lock").read_text(encoding="utf-8")
        cls.v069_tier2_cand, cls.v069_tier2_manifest = _clone_and_mutate_v066_source(
            REPO_ROOT / "versions" / "0.6.6",
            cls.shared_root / "src-069-t2",
            version="0.6.9",
            file_mutations={"requirements.lock": req_orig + "\n# synthetic tier2 dep bump\n"},
        )

    @classmethod
    def tearDownClass(cls) -> None:
        pass

    def setUp(self) -> None:
        self._tmp = tempfile.mkdtemp(prefix="peters-lc-test-", dir="/private/tmp")
        self.root = Path(self._tmp).resolve()

    def tearDown(self) -> None:
        lc.remove_tree_safe(Path(self._tmp))

    def _write_test_releases_json(self, current_stable: str, extra_entries: dict[str, dict] | None = None) -> Path:
        base_doc = json.loads((REPO_ROOT / "RELEASES.json").read_text(encoding="utf-8"))
        base_doc["releases"]["0.6.6"] = {
            "version": "0.6.6",
            "status": "approved_production",
            "tag": "v0.6.6",
            "git_main_commit": None,
            "version_dir": "versions/0.6.6",
            "snapshot_id": self.v066_manifest["snapshot_id"],
            "source_content_fingerprint": self.v066_manifest["source_content_fingerprint"],
            "candidate_fingerprint": self.v066_manifest["content_fingerprint"],
            "rollback_fingerprint": self.v065_manifest["content_fingerprint"],
            "payload_file_count": len(self.v066_manifest["files"]),
            "recommended_rollback_version": "0.6.5",
            "summary": "Synthetic v0.6.6 test entry",
        }
        for ver, ent in (extra_entries or {}).items():
            base_doc["releases"][ver] = ent
        base_doc["current_stable"] = current_stable
        p = self.root / "RELEASES.test.json"
        lc.atomic_write_json(p, base_doc, mode=0o600)
        return p

    def _make_release_entry(self, version: str, manifest: dict, *, version_dir: str = "versions/0.6.6") -> dict:
        return {
            "version": version,
            "status": "approved_production",
            "tag": f"v{version}",
            "git_main_commit": None,
            "version_dir": version_dir,
            "snapshot_id": manifest["snapshot_id"],
            "source_content_fingerprint": manifest["source_content_fingerprint"],
            "candidate_fingerprint": manifest["content_fingerprint"],
            "rollback_fingerprint": self.v066_manifest["content_fingerprint"],
            "payload_file_count": len(manifest["files"]),
            "recommended_rollback_version": "0.6.6",
            "summary": f"Synthetic {version}",
        }

    def _assert_valid_timing_schema(self, timing: dict, *, expected_op: str) -> None:
        self.assertEqual(timing["operation"], expected_op)
        self.assertIn(timing["scenario"], ("first_install", "routine_tier0", "routine_tier1", "major_tier2", "noop"))
        self.assertIn(timing["qos"], ("normal", "background"))
        self.assertGreaterEqual(timing["total_wall_ms"], 0.0)
        self.assertGreaterEqual(timing["mechanical_local_ms"], 0.0)
        ext = timing["external_wait_ms"]
        self.assertEqual(set(ext), {"total", "github_download", "pip_install", "public_https_probe", "human_confirm"})
        self.assertAlmostEqual(
            ext["total"],
            ext["github_download"] + ext["pip_install"] + ext["public_https_probe"] + ext["human_confirm"],
            places=1,
        )
        phases = timing["phases_ms"]
        self.assertEqual(set(phases), set(lc.TIMING_PHASE_KEYS))

    # ------------------------------------------------------------------
    # 1. Unit tests: Timing, QoS, Tier classification, Tarball safety, HTTPS retry
    # ------------------------------------------------------------------

    def test_timing_tracker_separates_mechanical_vs_external_waits(self) -> None:
        tracker = lc.TimingTracker("upgrade", scenario="routine_tier0")
        with tracker.phase("preflight"):
            time.sleep(0.01)
        with tracker.external_wait("github_download"):
            time.sleep(0.02)
        with tracker.external_wait("public_https_probe"):
            time.sleep(0.01)
        doc = tracker.to_dict()
        self._assert_valid_timing_schema(doc, expected_op="upgrade")
        self.assertGreater(doc["external_wait_ms"]["github_download"], 10.0)
        self.assertGreater(doc["external_wait_ms"]["public_https_probe"], 5.0)
        self.assertLess(doc["mechanical_local_ms"], doc["total_wall_ms"])

    def test_detect_qos_normal_and_taskpolicy_background(self) -> None:
        self.assertEqual(lc.detect_qos(), "normal")
        if sys.platform == "darwin" and Path("/usr/sbin/taskpolicy").is_file():
            proc = subprocess.run(
                [
                    "/usr/sbin/taskpolicy",
                    "-b",
                    sys.executable,
                    "-B",
                    "-c",
                    f"import sys; sys.path.insert(0, {str(REPO_ROOT)!r}); import tools.mcp_lifecycle as lc; print(lc.detect_qos())",
                ],
                capture_output=True,
                text=True,
                env=lc._py_env(),
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip(), "background")

    def test_tier_classification_tier0_tier1_tier2(self) -> None:
        # Tier 0: only history_redaction.py changed (non_public_content_redaction + agent_history, history_core unchanged!)
        t0 = lc.classify_tier(self.v066_manifest, self.v067_tier0_manifest, plist_changed=False)
        self.assertEqual(t0["tier"], "tier0_patch", t0)

        # Tier 1: candidates.py changed (candidate_markdown domain changed; reqs/schemas/auth/export unchanged)
        t1 = lc.classify_tier(self.v066_manifest, self.v067_tier1_manifest, plist_changed=False)
        self.assertEqual(t1["tier"], "tier1_core", t1)
        self.assertEqual(t1["changed_domains"], ["candidate_markdown"])

        # Core catalog.py change invalidates project_files_read; under P0-CORE-1 + P0-OPS-1
        # catalog.py stays tier1_core once core_auth/export_protocol_digest are decoupled (fail-closed tier2 before).
        t_cat = lc.classify_tier(self.v066_manifest, self.v068_secfail_manifest, plist_changed=False)
        self.assertIn(t_cat["tier"], ("tier1_core", "tier2_major"), t_cat)
        self.assertIn("project_files_read", t_cat["changed_domains"])
        if "export_protocol_digest" in self.v066_manifest:
            self.assertEqual(t_cat["tier"], "tier1_core", t_cat)

        # Tier 2: requirements.lock changed
        t2 = lc.classify_tier(self.v066_manifest, self.v069_tier2_manifest, plist_changed=False)
        self.assertEqual(t2["tier"], "tier2_major", t2)
        self.assertIn("requirements_sha256_changed", t2["reasons"])

        # Tier 2 fail-closed: legacy v0.6.5 manifest missing v2 domain_code_digests
        t2_legacy = lc.classify_tier(self.v065_manifest, self.v066_manifest, plist_changed=False)
        self.assertEqual(t2_legacy["tier"], "tier2_major", t2_legacy)

        # Tier 2: plist changed forces tier2 even for identical manifests
        t2_plist = lc.classify_tier(self.v066_manifest, self.v066_manifest, plist_changed=True)
        self.assertEqual(t2_plist["tier"], "tier2_major")

    def test_tarball_extraction_rejects_traversal_and_symlinks(self) -> None:
        bad_trav = self.root / "bad-trav.tar.gz"
        with tarfile.open(bad_trav, "w:gz") as tf:
            info = tarfile.TarInfo(name="../escape.txt")
            info.size = 3
            tf.addfile(info, io.BytesIO(b"bad"))
        with self.assertRaises(RuntimeError):
            lc.extract_release_tarball(bad_trav, self.root / "out1")

        bad_sym = self.root / "bad-sym.tar.gz"
        with tarfile.open(bad_sym, "w:gz") as tf:
            info = tarfile.TarInfo(name="link.txt")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tf.addfile(info)
        with self.assertRaises(RuntimeError):
            lc.extract_release_tarball(bad_sym, self.root / "out2")

    def test_external_https_probe_retries_transient_blip_and_verifies_401(self) -> None:
        calls = {"n": 0}

        class _FakeResp:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self._body = body

            def read(self) -> bytes:
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_opener(req, timeout=8.0):
            url = req.full_url
            if url.endswith("/mcp"):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise urllib.error.URLError("transient proxy blip")
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, io.BytesIO(b"{}"))
            return _FakeResp(200, json.dumps({"authorization_servers": ["https://team.cloudflareaccess.com"]}).encode())

        timing = lc.TimingTracker("upgrade", "routine_tier0")
        res = lc.probe_external_https("mcp-demo.example.com", timing=timing, attempts=3, opener=fake_opener)
        self.assertTrue(res["ok"])
        self.assertEqual(res["unauthenticated_status"], 401)
        self.assertTrue(res["oauth_metadata_ok"])
        self.assertEqual(res["attempts"], 2)
        self.assertGreater(timing.external_wait_ms["public_https_probe"], 0.0)

        # HTTP 200 (unauthenticated open endpoint!) MUST fail closed
        def open_opener(req, timeout=8.0):
            return _FakeResp(200, b"{}")

        with self.assertRaises(RuntimeError):
            lc.probe_external_https("mcp-open.example.com", timing=timing, attempts=1, opener=open_opener)

    # ------------------------------------------------------------------
    # 2. First-Time Universal Install (Immutable v0.6.6 Layout + Boundary Guard)
    # ------------------------------------------------------------------

    def test_fresh_install_end_to_end_v066_immutable_layout_and_boundary_guard(self) -> None:
        proj_dir = self.root / "projects" / "demo-app"
        _init_git_repo(proj_dir)
        base_dir = self.root / "install-base"
        launch_dir = self.root / "LaunchAgents"
        releases_path = self._write_test_releases_json("0.6.6")

        # Boundary guard: refuse install when state_dir overlaps project root!
        bad_args = lc.build_parser().parse_args([
            "install",
            "--base-dir", str(base_dir),
            "--repo-dir", str(REPO_ROOT),
            "--releases", str(releases_path),
            "--version", "0.6.6",
            "--python", sys.executable,
            "--project", f"demo={proj_dir}",
            "--state-dir", str(proj_dir / "bad-state"),
            "--hostname", "mcp-fresh.example.com",
            "--team-domain", "https://demo-team.cloudflareaccess.com",
            "--aud", "a" * 64,
            "--allowed-email", "owner@example.com",
            "--yes", "--no-launchd", "--skip-venv", "--offline", "--dry-run", "--json",
        ])
        with self.assertRaises(RuntimeError):
            lc.cmd_install(bad_args)

        # Full clean first-time install
        args = lc.build_parser().parse_args([
            "install",
            "--base-dir", str(base_dir),
            "--repo-dir", str(REPO_ROOT),
            "--releases", str(releases_path),
            "--version", "0.6.6",
            "--python", sys.executable,
            "--host-id", "fresh-consumer-mac",
            "--display-name", "Fresh Consumer Mac",
            "--server-name", "Peters MCP Fresh",
            "--host-role", "consumer",
            "--project", f"demo={proj_dir}",
            "--hostname", "mcp-fresh.example.com",
            "--team-domain", "https://demo-team.cloudflareaccess.com",
            "--aud", "b" * 64,
            "--allowed-email", "owner@example.com",
            "--launch-agents-dir", str(launch_dir),
            "--candidate-dir", str(self.v066_cand),
            "--yes", "--no-launchd", "--skip-venv", "--skip-external-https", "--json",
        ])
        res = lc.cmd_install(args)
        self.assertTrue(res["ok"])
        self.assertEqual(res["layout"], "immutable_symlink")
        self.assertEqual(res["candidate_fingerprint"], self.v066_manifest["content_fingerprint"])
        self._assert_valid_timing_schema(res["timing"], expected_op="install")
        self.assertEqual(res["timing"]["scenario"], "first_install")

        # Verify immutable layout, 0500/0400 perms, symlink preservation, PETERS_MCP_WORK_DIR, 0600 secrets
        runtime_current = base_dir / "runtime" / "current"
        self.assertTrue(os.path.islink(runtime_current))
        rel_dir = runtime_current.resolve()
        self.assertEqual(stat.S_IMODE(rel_dir.stat().st_mode), 0o500)
        self.assertFalse((rel_dir / "work").exists())
        self.assertTrue((base_dir / "runtime" / "work").is_dir())
        self.assertEqual(stat.S_IMODE((base_dir / "runtime" / "work").stat().st_mode), 0o700)

        profile_path = Path(res["profile_path"])
        self.assertEqual(stat.S_IMODE(profile_path.stat().st_mode), 0o600)
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        self.assertEqual(profile["runtime_dir"], str(runtime_current))
        self.assertEqual(profile["host_role"], "consumer")

        plist_path = Path(res["origin_plist"])
        self.assertEqual(stat.S_IMODE(plist_path.stat().st_mode), 0o600)
        plist_doc = plistlib.loads(plist_path.read_bytes())
        self.assertIn("-B", plist_doc["ProgramArguments"])
        self.assertEqual(plist_doc["ProcessType"], "Background")
        self.assertEqual(plist_doc["EnvironmentVariables"]["PETERS_MCP_WORK_DIR"], str((base_dir / "runtime" / "work").resolve()))
        self.assertEqual(plist_doc["EnvironmentVariables"]["PETERS_MCP_SERVER_NAME"], "Peters MCP Fresh")

        # Verify Split Layer B results & dashboard generation
        self.assertTrue(res["layer_b"]["probe_b1"]["ok"])
        self.assertEqual(res["layer_b"]["probe_b1"]["redaction_leaks_found"], 0)
        self.assertTrue(res["layer_b"]["probe_b2"]["ok"])
        self.assertEqual(res["layer_b"]["probe_b2"]["tool_count"], 14)
        self.assertEqual(res["layer_b"]["probe_b2"]["server_name"], "Peters MCP Fresh")
        self.assertEqual(
            res["layer_b"]["probe_b2"]["observed_tool_schema_digest"],
            self.v066_manifest["tool_schema_digests"]["14"],
        )
        self.assertTrue(Path(res["dashboard_html"]).is_file())
        self.assertTrue((Path(profile["output_dir"]) / "acceptance-targets.json").is_file())

    # ------------------------------------------------------------------
    # Helper to create a complete legacy v0.6.5 sandbox host
    # ------------------------------------------------------------------

    def _build_legacy_v065_host(self) -> tuple[Path, Path, _FakeServiceController, Path]:
        proj_dir = self.root / "workspaces" / "demo-proj"
        _init_git_repo(proj_dir)
        base_dir = self.root / "legacy-host"
        launch_dir = self.root / "LaunchAgents"
        releases_path = self._write_test_releases_json("0.6.5")

        args = lc.build_parser().parse_args([
            "install",
            "--base-dir", str(base_dir),
            "--repo-dir", str(REPO_ROOT),
            "--releases", str(releases_path),
            "--version", "0.6.5",
            "--python", sys.executable,
            "--host-id", "legacy-consumer",
            "--display-name", "Legacy Consumer",
            "--host-role", "consumer",
            "--project", f"demo-proj={proj_dir}",
            "--hostname", "mcp-legacy.example.com",
            "--team-domain", "https://demo-team.cloudflareaccess.com",
            "--aud", "c" * 64,
            "--allowed-email", "owner@example.com",
            "--launch-agents-dir", str(launch_dir),
            "--candidate-dir", str(self.v065_cand),
            "--yes", "--no-launchd", "--skip-venv", "--skip-external-https", "--json",
        ])
        inst = lc.cmd_install(args)
        self.assertEqual(inst["layout"], "legacy_inplace")
        runtime_dir = base_dir / "runtime"
        # Add persistent audit log marker in runtime/work/ and Finder .DS_Store in runtime/
        audit_log = runtime_dir / "work" / "remote-audit.jsonl"
        audit_log.write_text('{"event":"pre_upgrade_marker"}\n', encoding="utf-8")
        (runtime_dir / ".DS_Store").write_bytes(b"finder-junk")

        svc = _FakeServiceController(
            initial_runtime_dir=runtime_dir,
            origin_port=8766,
            origin_label=lc.DEFAULT_ORIGIN_LABEL,
            tunnel_label=lc.DEFAULT_TUNNEL_LABEL,
            tunnel_pid=77701,
        )
        svc.bind_runtime_link(runtime_dir)
        return Path(inst["profile_path"]), base_dir, svc, audit_log

    # ------------------------------------------------------------------
    # 3. Legacy v0.6.5 -> v0.6.6 upgrade, idempotency, migrate-layout,
    #    immutable symlink swap (Tier 0), rollback, & rollback-legacy
    # ------------------------------------------------------------------

    def test_legacy_upgrade_idempotency_migrate_layout_symlink_swap_and_rollback_legacy(self) -> None:
        profile_path, base_dir, svc, audit_log = self._build_legacy_v065_host()
        releases_path = self._write_test_releases_json(
            "0.6.6",
            extra_entries={"0.6.7": self._make_release_entry("0.6.7", self.v067_tier0_manifest)},
        )
        policy_desc = base_dir / "private" / "serving-v2" / "policy.json"
        pre_policy_bytes = policy_desc.read_bytes()

        # Step A: Upgrade v0.6.5 -> v0.6.6 in legacy writable layout with real external HTTPS 401 probe
        class _FakeHttpsResp:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self._body = body

            def read(self) -> bytes:
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def https_401_opener(req, timeout=8.0):
            url = req.full_url
            if url.endswith("/mcp"):
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, io.BytesIO(b"{}"))
            return _FakeHttpsResp(200, json.dumps({"authorization_servers": ["https://demo-team.cloudflareaccess.com"]}).encode())

        up1_args = lc.build_parser().parse_args([
            "upgrade",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--version", "0.6.6",
            "--candidate-dir", str(self.v066_cand),
            "--skip-git-sync", "--yes", "--json",
        ])
        up1 = lc.cmd_upgrade(up1_args, service=svc, opener=https_401_opener)
        self.assertTrue(up1["ok"], up1)
        self.assertEqual(up1["layout"], "legacy_inplace")
        self.assertEqual(up1["active_fingerprint"], self.v066_manifest["content_fingerprint"])
        self.assertFalse((base_dir / "runtime" / ".DS_Store").exists())
        self.assertEqual(audit_log.read_text(encoding="utf-8"), '{"event":"pre_upgrade_marker"}\n')
        self.assertEqual(policy_desc.read_bytes(), pre_policy_bytes)
        self.assertEqual(svc.tunnel_pid, 77701)
        self._assert_valid_timing_schema(up1["timing"], expected_op="upgrade")
        self.assertGreater(up1["timing"]["external_wait_ms"]["public_https_probe"], 0.0)

        # Verify rollback_dir auto-updated in profile to verified v0.6.5 copy
        prof_doc = json.loads(profile_path.read_text(encoding="utf-8"))
        self.assertTrue(prof_doc["rollback_dir"])
        self.assertEqual(lc.verify_payload(Path(prof_doc["rollback_dir"]))["content_fingerprint"], self.v065_manifest["content_fingerprint"])

        # Verify signed Layer B attestation (.local-host-probe.json, 0600) AND ops/inspect_host embedding into snapshot.json!
        att_path = Path(up1["attestation_path"])
        self.assertEqual(stat.S_IMODE(att_path.stat().st_mode), 0o600)
        att_doc = json.loads(att_path.read_text(encoding="utf-8"))
        self.assertTrue(lc.verify_self_sha256(att_doc))
        self.assertTrue(att_doc["all_passed"])
        self.assertTrue(att_doc["external_https_401_ok"])
        self.assertEqual(att_doc["runtime_fingerprint"], self.v066_manifest["content_fingerprint"])
        snap_path = Path(prof_doc["state_dir"]) / "hosts" / prof_doc["host_id"] / "snapshot.json"
        snap_doc = json.loads(snap_path.read_text(encoding="utf-8"))
        self.assertIsNotNone(snap_doc.get("host_probe_attestation"))
        self.assertTrue(snap_doc["host_probe_attestation"]["all_passed"])
        self.assertEqual(
            snap_doc["host_probe_attestation"]["runtime_fingerprint"],
            self.v066_manifest["content_fingerprint"],
        )

        # Step A2: Idempotency fast-path (same target -> zero restart!)
        restarts_before = len(svc.restart_history)
        up_noop = lc.cmd_upgrade(up1_args, service=svc)
        self.assertTrue(up_noop["ok"])
        self.assertTrue(up_noop["idempotent_noop"])
        self.assertEqual(up_noop["timing"]["scenario"], "noop")
        self.assertEqual(len(svc.restart_history), restarts_before)

        # Step B: One-time migrate-layout (v0.6.6 legacy -> immutable releases/ + runtime/current symlink)
        runtime_current = base_dir / "runtime" / "current"
        svc.bind_runtime_link(runtime_current)
        mig_args = lc.build_parser().parse_args([
            "migrate-layout",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--json",
        ])
        mig = lc.cmd_migrate_layout(mig_args, service=svc)
        self.assertTrue(mig["ok"], mig)
        self.assertEqual(mig["layout"], "immutable_symlink")
        self.assertTrue(os.path.islink(runtime_current))
        self.assertTrue(os.path.islink(base_dir / "runtime" / "previous"))
        self.assertEqual(audit_log.read_text(encoding="utf-8"), '{"event":"pre_upgrade_marker"}\n')
        prof_after_mig = json.loads(profile_path.read_text(encoding="utf-8"))
        self.assertEqual(prof_after_mig["runtime_dir"], str(runtime_current))
        # Idempotent second migrate-layout call
        mig2 = lc.cmd_migrate_layout(mig_args, service=svc)
        self.assertTrue(mig2["idempotent_noop"])

        # Step C: Immutable symlink Tier 0 upgrade (v0.6.6 -> v0.6.7)
        up_t0_args = lc.build_parser().parse_args([
            "upgrade",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--version", "0.6.7",
            "--candidate-dir", str(self.v067_tier0_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        up_t0 = lc.cmd_upgrade(up_t0_args, service=svc)
        self.assertTrue(up_t0["ok"], up_t0)
        self.assertEqual(up_t0["layout"], "immutable_symlink")
        self.assertEqual(up_t0["tier"]["tier"], "tier0_patch")
        self.assertEqual(up_t0["timing"]["scenario"], "routine_tier0")
        self.assertLess(up_t0["timing"]["phases_ms"]["cutover_swap"], 50.0)
        self.assertEqual(
            lc.verify_payload(runtime_current.resolve())["content_fingerprint"],
            self.v067_tier0_manifest["content_fingerprint"],
        )
        self.assertEqual(
            lc.verify_payload((base_dir / "runtime" / "previous").resolve())["content_fingerprint"],
            self.v066_manifest["content_fingerprint"],
        )

        # Step D: Atomic rollback back to v0.6.6
        rb_args = lc.build_parser().parse_args([
            "rollback",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--yes", "--json",
        ])
        rb = lc.cmd_rollback(rb_args, service=svc)
        self.assertTrue(rb["ok"], rb)
        self.assertEqual(rb["active_fingerprint"], self.v066_manifest["content_fingerprint"])
        self.assertEqual(
            lc.verify_payload(runtime_current.resolve())["content_fingerprint"],
            self.v066_manifest["content_fingerprint"],
        )

        # Step E: Emergency rollback-legacy back to frozen v0.6.5 writable layout
        svc.bind_runtime_link(base_dir / "runtime")
        rbl_args = lc.build_parser().parse_args([
            "rollback-legacy",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--rollback-dir", str(self.v065_cand),
            "--json",
        ])
        rbl = lc.cmd_rollback_legacy(rbl_args, service=svc)
        self.assertTrue(rbl["ok"], rbl)
        self.assertEqual(rbl["layout"], "legacy_inplace")
        self.assertEqual(rbl["active_fingerprint"], self.v065_manifest["content_fingerprint"])
        self.assertFalse(os.path.lexists(runtime_current))
        self.assertEqual(audit_log.read_text(encoding="utf-8"), '{"event":"pre_upgrade_marker"}\n')
        self.assertEqual(policy_desc.read_bytes(), pre_policy_bytes)

    # ------------------------------------------------------------------
    # 4. Gate B4: GitHub Release Tarball Fetch vs Network Fallback vs --offline Parity
    # ------------------------------------------------------------------

    def test_gate_b4_github_tarball_vs_offline_fallback_parity(self) -> None:
        tar_path = self.root / "dist" / "peters-mcp-v0.6.6-candidate.tar.gz"
        tar_sha = _pack_deterministic_tarball(self.v066_cand, tar_path)
        sums_bytes = f"{tar_sha}  peters-mcp-v0.6.6-candidate.tar.gz\n".encode("utf-8")
        tar_bytes = tar_path.read_bytes()

        state = {"fail_network": False}

        class _ReleaseHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if state["fail_network"]:
                    self.send_response(503)
                    self.end_headers()
                    return
                if self.path.endswith("/peters-mcp-v0.6.6-candidate.tar.gz"):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(tar_bytes)
                elif self.path.endswith("/SHA256SUMS"):
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(sums_bytes)
                else:
                    self.send_response(404)
                    self.end_headers()

        srv = _LoopbackHTTPStub(_ReleaseHandler)
        self.addCleanup(srv.close)
        base_url = f"http://127.0.0.1:{srv.port}/releases/download"
        release_entry = self._make_release_entry("0.6.6", self.v066_manifest)

        # (a) Online GitHub Release tarball download
        t_online = lc.TimingTracker("upgrade", "routine_tier0")
        res_online = lc.stage_release_bundle(
            repo_dir=REPO_ROOT,
            release_entry=release_entry,
            staging_root=self.root / "s-online",
            python_bin=Path(sys.executable),
            timing=t_online,
            offline=False,
            release_base_url=base_url,
        )
        self.assertEqual(res_online["source"], "github_release_tarball")
        self.assertIsNone(res_online["fallback_reason"])
        self.assertGreater(t_online.external_wait_ms["github_download"], 0.0)

        # (b) Network outage -> automatic clean fallback to local git build
        state["fail_network"] = True
        t_fb = lc.TimingTracker("upgrade", "routine_tier0")
        res_fb = lc.stage_release_bundle(
            repo_dir=REPO_ROOT,
            release_entry=release_entry,
            staging_root=self.root / "s-fallback",
            python_bin=Path(sys.executable),
            timing=t_fb,
            offline=False,
            release_base_url=base_url,
        )
        self.assertEqual(res_fb["source"], "local_git_build")
        self.assertIsNotNone(res_fb["fallback_reason"])

        # (c) Explicit --offline flag -> zero network calls, byte-identical fingerprint!
        t_off = lc.TimingTracker("upgrade", "routine_tier0")
        res_off = lc.stage_release_bundle(
            repo_dir=REPO_ROOT,
            release_entry=release_entry,
            staging_root=self.root / "s-offline",
            python_bin=Path(sys.executable),
            timing=t_off,
            offline=True,
            release_base_url=base_url,
        )
        self.assertEqual(res_off["source"], "offline_local_build")
        self.assertEqual(t_off.external_wait_ms["github_download"], 0.0)
        self.assertEqual(
            res_online["manifest"]["content_fingerprint"],
            res_fb["manifest"]["content_fingerprint"],
        )
        self.assertEqual(
            res_online["manifest"]["content_fingerprint"],
            res_off["manifest"]["content_fingerprint"],
        )
        self.assertEqual(
            res_off["manifest"]["content_fingerprint"],
            self.v066_manifest["content_fingerprint"],
        )

    # ------------------------------------------------------------------
    # 5. Gate B2: Auto-Rollback Chaos Tests (Crash-on-Boot + Security-Probe Failure)
    # ------------------------------------------------------------------

    def _setup_immutable_v066_sandbox(self) -> tuple[Path, Path, Path]:
        proj_dir = self.root / "chaos-workspaces" / "alpha"
        _init_git_repo(proj_dir)
        base_dir = self.root / "chaos-base"
        launch_dir = self.root / "LaunchAgents"
        releases_path = self._write_test_releases_json(
            "0.6.6",
            extra_entries={
                "0.6.7": self._make_release_entry("0.6.7", self.v067_tier0_manifest),
                "0.6.8": self._make_release_entry("0.6.8", self.v068_secfail_manifest),
                "0.6.9": self._make_release_entry("0.6.9", self.v069_tier2_manifest),
            },
        )
        args = lc.build_parser().parse_args([
            "install",
            "--base-dir", str(base_dir),
            "--repo-dir", str(REPO_ROOT),
            "--releases", str(releases_path),
            "--version", "0.6.6",
            "--python", sys.executable,
            "--host-id", "chaos-host",
            "--display-name", "Chaos Host",
            "--host-role", "consumer",
            "--project", f"alpha={proj_dir}",
            "--hostname", "mcp-chaos.example.com",
            "--team-domain", "https://demo-team.cloudflareaccess.com",
            "--aud", "d" * 64,
            "--allowed-email", "owner@example.com",
            "--launch-agents-dir", str(launch_dir),
            "--candidate-dir", str(self.v066_cand),
            "--yes", "--no-launchd", "--skip-venv", "--skip-external-https", "--json",
        ])
        res = lc.cmd_install(args)
        self.assertTrue(res["ok"])
        return Path(res["profile_path"]), base_dir, releases_path

    def test_gate_b2_auto_rollback_on_crash_on_boot(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        policy_desc = base_dir / "private" / "serving-v2" / "policy.json"
        pre_policy_hash = lc.sha256_bytes(policy_desc.read_bytes())

        svc = _FakeServiceController(
            initial_runtime_dir=runtime_current.resolve(),
            origin_port=8766,
            tunnel_pid=88801,
            crash_on_runtime_fingerprints={self.v067_tier0_manifest["content_fingerprint"]},
        )
        svc.bind_runtime_link(runtime_current)

        # Reduce restart timeout slightly for fast chaos test while keeping real bootout+bootstrap path
        orig_restart = svc.restart_origin_and_verify

        def fast_restart(*args, **kwargs):
            kwargs["timeout_s"] = 0.2
            return orig_restart(*args, **kwargs)

        svc.restart_origin_and_verify = fast_restart  # type: ignore[method-assign]

        up_args = lc.build_parser().parse_args([
            "upgrade",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--version", "0.6.7",
            "--candidate-dir", str(self.v067_tier0_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        res = lc.cmd_upgrade(up_args, service=svc)
        self.assertFalse(res["ok"])
        self.assertTrue(res["auto_rolled_back"])
        # Verify restored to v0.6.6, HTTP 401 healthy, bootout_bootstrap used, MTTR < 3s, serving-v2 & tunnel untouched!
        self.assertEqual(
            lc.verify_payload(runtime_current.resolve())["content_fingerprint"],
            self.v066_manifest["content_fingerprint"],
        )
        self.assertEqual(svc.http_status, 401)
        self.assertEqual(svc.tunnel_pid, 88801)
        self.assertEqual(svc.restart_history[-1]["method"], "bootout_bootstrap")
        self.assertLess(res["rollback"]["rollback_elapsed_ms"], 3000.0)
        self.assertEqual(lc.sha256_bytes(policy_desc.read_bytes()), pre_policy_hash)
        rb_receipt = Path(res["rollback_receipt_path"])
        self.assertTrue(rb_receipt.is_file())
        self.assertEqual(stat.S_IMODE(rb_receipt.stat().st_mode), 0o600)
        self.assertFalse((base_dir / "private" / "ops-view" / ".local-host-probe.json").exists())

    def test_gate_b2_auto_rollback_on_security_probe_failure(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        policy_desc = base_dir / "private" / "serving-v2" / "policy.json"
        pre_policy_hash = lc.sha256_bytes(policy_desc.read_bytes())

        svc = _FakeServiceController(
            initial_runtime_dir=runtime_current.resolve(),
            origin_port=8766,
            tunnel_pid=88802,
        )
        svc.bind_runtime_link(runtime_current)

        up_args = lc.build_parser().parse_args([
            "upgrade",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--version", "0.6.8",
            "--candidate-dir", str(self.v068_secfail_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        res = lc.cmd_upgrade(up_args, service=svc)
        self.assertFalse(res["ok"])
        self.assertTrue(res["auto_rolled_back"])
        self.assertIn("unauthorized_project_isolation", res["error"])
        # Verify rolled back to v0.6.6, HTTP 401 healthy, bootout_bootstrap used (bypassing ThrottleInterval!), policy & tunnel untouched
        self.assertEqual(
            lc.verify_payload(runtime_current.resolve())["content_fingerprint"],
            self.v066_manifest["content_fingerprint"],
        )
        self.assertEqual(svc.http_status, 401)
        self.assertEqual(svc.tunnel_pid, 88802)
        self.assertEqual(svc.restart_history[-1]["method"], "bootout_bootstrap")
        self.assertLess(res["rollback"]["rollback_elapsed_ms"], 3000.0)
        self.assertEqual(lc.sha256_bytes(policy_desc.read_bytes()), pre_policy_hash)
        self.assertFalse((base_dir / "private" / "ops-view" / ".local-host-probe.json").exists())

    # ------------------------------------------------------------------
    # 6. Split Layer B Zero-Contention Lock Test (P0-3)
    # ------------------------------------------------------------------

    def test_probe_b1_zero_contention_while_live_reader_lock_held(self) -> None:
        profile_path, base_dir, _releases_path = self._setup_immutable_v066_sandbox()
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_doc = plistlib.loads(Path(profile["origin_plist"]).read_bytes())

        # Hold exclusive LOCK_EX | LOCK_NB on live serving-v2/agent-history-work/.reader-lock!
        work_lock_dir = base_dir / "private" / "serving-v2" / "agent-history-work"
        work_lock_dir.mkdir(mode=0o700, exist_ok=True)
        os.chmod(work_lock_dir, 0o700)
        lock_file = work_lock_dir / ".reader-lock"
        fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Probe B1 MUST succeed with zero contention because it overrides policy.scratch to /private/tmp!
            res = lc.run_probe_b1(
                runtime_dir=Path(profile["runtime_dir"]).resolve(),
                server_argv=plist_doc["ProgramArguments"],
                python_bin=Path(profile["python_bin"]),
                env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["redaction_leaks_found"], 0)
            self.assertGreaterEqual(res["projects_checked"], 1)
            self.assertTrue(all(c["sha256_ok"] for c in res["sha_checks"]))
            self.assertEqual(
                set(res["negative_checks_passed"]),
                {"unauthorized_project_isolation", "private_exclude_isolation", "revocation_and_denied_threads"},
            )
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    # ------------------------------------------------------------------
    # 7. Tier 2 Isolated Venv Staging + Status/Doctor + Human Report + Privacy/Bytecode Hygiene
    # ------------------------------------------------------------------

    def test_tier2_requirements_change_stages_isolated_venv_and_bootout_bootstrap(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        svc = _FakeServiceController(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        svc.bind_runtime_link(runtime_current)

        staged_venv_calls: list[Path] = []

        def fake_stage_venv(venv_dir: Path, base_python: Path, req_lock: Path, *, timing, wheel_dir=None) -> Path:
            staged_venv_calls.append(venv_dir)
            timing.add_external_wait("pip_install", 12.5)
            # Lightweight executable wrapper preserving site-packages without PyPI network call
            bin_dir = venv_dir / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            py_wrapper = bin_dir / "python"
            py_wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
            os.chmod(py_wrapper, 0o755)
            return py_wrapper

        up_args = lc.build_parser().parse_args([
            "upgrade",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--version", "0.6.9",
            "--candidate-dir", str(self.v069_tier2_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        with patch.object(lc, "stage_venv", side_effect=fake_stage_venv):
            res = lc.cmd_upgrade(up_args, service=svc)

        self.assertTrue(res["ok"], res)
        self.assertTrue(res["deps_changed"])
        self.assertEqual(res["tier"]["tier"], "tier2_major")
        self.assertEqual(res["timing"]["scenario"], "major_tier2")
        self.assertEqual(res["timing"]["external_wait_ms"]["pip_install"], 12.5)
        self.assertEqual(len(staged_venv_calls), 1)
        expected_req_sha12 = self.v069_tier2_manifest["requirements_sha256"][:12]
        self.assertEqual(staged_venv_calls[0].name, f".venv-{expected_req_sha12}")
        self.assertEqual(svc.restart_history[-1]["method"], "bootout_bootstrap")
        updated_prof = json.loads(profile_path.read_text(encoding="utf-8"))
        self.assertIn(f".venv-{expected_req_sha12}", updated_prof["python_bin"])

    def test_status_doctor_deep_and_human_table_formatting(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        svc = _FakeServiceController(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        svc.bind_runtime_link(runtime_current)

        st_args = lc.build_parser().parse_args([
            "status", "--profile", str(profile_path), "--releases", str(releases_path), "--json",
        ])
        st = lc.cmd_status(st_args, service=svc)
        self.assertTrue(st["ok"])
        self.assertTrue(st["up_to_date"])
        self.assertEqual(st["layout"], "immutable_symlink")
        self._assert_valid_timing_schema(st["timing"], expected_op="status")

        doc_args = lc.build_parser().parse_args([
            "doctor", "--profile", str(profile_path), "--releases", str(releases_path),
            "--deep", "--skip-external-https", "--json",
        ])
        doc = lc.cmd_doctor(doc_args, service=svc)
        self.assertTrue(doc["ok"], doc)
        self.assertEqual(doc["failed_count"], 0)
        self._assert_valid_timing_schema(doc["timing"], expected_op="doctor")

        human = lc.format_human_report(doc)
        self.assertIn("Mechanical Local Time", human)
        self.assertIn("External Wait Total", human)
        self.assertIn("[PASS]", human)

    def test_skip_external_https_never_forges_all_passed_attestation(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        svc = _FakeServiceController(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        svc.bind_runtime_link(runtime_current)

        up_args = lc.build_parser().parse_args([
            "upgrade",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--version", "0.6.7",
            "--candidate-dir", str(self.v067_tier0_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        res = lc.cmd_upgrade(up_args, service=svc)
        self.assertTrue(res["ok"], res)
        att_doc = json.loads(Path(res["attestation_path"]).read_text(encoding="utf-8"))
        self.assertFalse(att_doc["external_https_401_ok"])
        self.assertFalse(att_doc["all_passed"])

    def test_cli_subprocess_json_dry_run_and_tier2_auto_rollback_restores_plist(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_path = Path(profile["origin_plist"])
        orig_plist_bytes = plist_path.read_bytes()
        orig_python = profile["python_bin"]

        # Subprocess CLI status --json + upgrade --dry-run --json
        proc_st = subprocess.run(
            [
                sys.executable, "-B", str(REPO_ROOT / "tools" / "mcp_lifecycle.py"),
                "status", "--profile", str(profile_path), "--releases", str(releases_path),
                "--skip-launchd", "--json",
            ],
            capture_output=True, text=True, env=lc._py_env(), timeout=20,
        )
        self.assertEqual(proc_st.returncode, 0, proc_st.stderr)
        st_json = json.loads(proc_st.stdout)
        self.assertTrue(st_json["ok"])
        self._assert_valid_timing_schema(st_json["timing"], expected_op="status")

        proc_dry = subprocess.run(
            [
                sys.executable, "-B", str(REPO_ROOT / "tools" / "mcp_lifecycle.py"),
                "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
                "--version", "0.6.7", "--candidate-dir", str(self.v067_tier0_cand),
                "--skip-git-sync", "--skip-launchd", "--dry-run", "--json",
            ],
            capture_output=True, text=True, env=lc._py_env(), timeout=20,
        )
        self.assertEqual(proc_dry.returncode, 0, proc_dry.stderr)
        dry_json = json.loads(proc_dry.stdout)
        self.assertTrue(dry_json["dry_run"])
        self.assertEqual(dry_json["tier"]["tier"], "tier0_patch")

        # Tier 2 crash-on-boot auto-rollback MUST restore plist bytes AND profile python_bin!
        svc = _FakeServiceController(
            initial_runtime_dir=runtime_current.resolve(),
            origin_port=8766,
            crash_on_runtime_fingerprints={self.v069_tier2_manifest["content_fingerprint"]},
        )
        svc.bind_runtime_link(runtime_current)
        orig_restart = svc.restart_origin_and_verify
        svc.restart_origin_and_verify = lambda *a, **kw: orig_restart(*a, **{**kw, "timeout_s": 0.2})  # type: ignore[method-assign]

        def fake_stage_venv(venv_dir: Path, base_python: Path, req_lock: Path, *, timing, wheel_dir=None) -> Path:
            bin_dir = venv_dir / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            py_wrapper = bin_dir / "python"
            py_wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
            os.chmod(py_wrapper, 0o755)
            return py_wrapper

        up_t2_args = lc.build_parser().parse_args([
            "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
            "--version", "0.6.9", "--candidate-dir", str(self.v069_tier2_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        with patch.object(lc, "stage_venv", side_effect=fake_stage_venv):
            res = lc.cmd_upgrade(up_t2_args, service=svc)

        self.assertFalse(res["ok"])
        self.assertTrue(res["auto_rolled_back"])
        self.assertEqual(plist_path.read_bytes(), orig_plist_bytes)
        self.assertEqual(json.loads(profile_path.read_text(encoding="utf-8"))["python_bin"], orig_python)
        self.assertEqual(
            lc.verify_payload(runtime_current.resolve())["content_fingerprint"],
            self.v066_manifest["content_fingerprint"],
        )

    # ------------------------------------------------------------------
    # 8. Verifier Wave 2 Audit Regressions (P0-CLI-1, P0-CLI-2, P0-CLI-3, P1-CLI-4)
    # ------------------------------------------------------------------

    def test_p0_cli1_probe_b1_allows_normal_uuid_and_catches_local_path_leak(self) -> None:
        # 1) Directly verify Probe B1's runtime prose leak scanner allows ordinary UUIDs
        #    while catching real local paths and unstripped internal prompt blocks.
        ns: dict[str, object] = {}
        exec(compile(lc._PROBE_B1_SCRIPT, "<probe_b1>", "exec"), ns)
        scan_fn = ns["_scan_text_leaks"]
        synth_uuid = "-".join(("ab123456", "1234", "4234", "8234", "123456789abc"))
        self.assertEqual(scan_fn(f"Discussing Codex session {synth_uuid} in public prose."), [])
        self.assertIn("personal_home", scan_fn("Leaked path " + "/Users" + "/alice/secret/file.py"))
        self.assertIn("internal_prompt_block", scan_fn("<system-reminder>hidden prompt</system-reminder>"))

        # 2) End-to-end Probe B1 against a real enabled Codex store containing a thread with a UUID in prose!
        profile_path, base_dir, _releases_path = self._setup_immutable_v066_sandbox()
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_doc = plistlib.loads(Path(profile["origin_plist"]).read_bytes())
        runtime_dir = Path(profile["runtime_dir"]).resolve()
        codex_dir = base_dir / "private" / "history-sources" / "codex"
        proj_dir = self.root / "chaos-workspaces" / "alpha"
        (codex_dir / "sessions").mkdir(parents=True, exist_ok=True)
        rollout = codex_dir / "sessions" / f"rollout-synth-{synth_uuid}.jsonl"
        ts = "2026-12-08T10:00:00+00:00"
        rollout_lines = [
            json.dumps({"timestamp": ts, "type": "session_meta", "payload": {"id": synth_uuid, "cwd": str(proj_dir.resolve()), "timestamp": ts}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": f"Check session {synth_uuid}"}]}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "assistant", "phase": "final", "content": [{"type": "output_text", "text": f"Verified fixture {synth_uuid} cleanly."}]}}),
        ]
        rollout.write_text("\n".join(rollout_lines) + "\n", encoding="utf-8")
        with sqlite3.connect(codex_dir / "state_5.sqlite") as db:
            db.execute(
                "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, "
                "title TEXT, updated_at INTEGER, archived INTEGER)"
            )
            db.execute(
                "INSERT INTO threads VALUES (?,?,?,?,?,?)",
                (synth_uuid, str(rollout), str(proj_dir.resolve()), f"Thread {synth_uuid}", 100, 0),
            )
            db.commit()

        # Enable codex in the sandbox v2 policy via agent_history_admin
        desc_path = base_dir / "private" / "serving-v2" / "policy.json"
        env = lc._py_env({"PYTHONPATH": str(runtime_dir)})
        show_doc = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
            cwd=str(runtime_dir), env=env, text=True,
        ))["document"]
        show_doc["sources"]["codex"]["enabled"] = True
        mod_doc = self.root / "enable-codex.json"
        lc.atomic_write_json(mod_doc, show_doc, mode=0o600)
        prev = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview", "--descriptor", str(desc_path), "--document", str(mod_doc)],
            cwd=str(runtime_dir), env=env, text=True,
        ))
        prev_file = self.root / "enable-codex-prev.json"
        lc.atomic_write_json(prev_file, prev, mode=0o600)
        subprocess.run(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate", "--descriptor", str(desc_path), "--preview", str(prev_file), "--preview-sha256", prev["sha256"]],
            cwd=str(runtime_dir), env=env, check=True, capture_output=True, text=True,
        )

        b1 = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=Path(profile["python_bin"]),
            env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
        )
        self.assertTrue(b1["ok"], b1)
        self.assertEqual(b1["redaction_leaks_found"], 0)
        self.assertIn("codex", b1["sources_checked"])
        self.assertTrue(b1["history_notes"]["codex"]["sampled_thread"])

    def test_p0_cli2_upgrade_git_sync_fast_forwards_main_and_rejects_dirty_or_non_main(self) -> None:
        bare_remote = self.root / "remote.git"
        work_a = self.root / "work-a"
        work_b = self.root / "work-b"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(bare_remote)], check=True, capture_output=True)
        _init_git_repo(work_a)
        (work_a / "RELEASES.json").write_text('{"current_stable":"0.6.6"}\n', encoding="utf-8")
        _git(work_a, "add", "RELEASES.json")
        _git(work_a, "commit", "-m", "v0.6.6")
        _git(work_a, "remote", "add", "origin", str(bare_remote))
        _git(work_a, "push", "-u", "origin", "main")

        subprocess.run(["git", "clone", "-b", "main", str(bare_remote), str(work_b)], check=True, capture_output=True)
        # Advance origin/main to v0.6.7
        (work_a / "RELEASES.json").write_text('{"current_stable":"0.6.7"}\n', encoding="utf-8")
        _git(work_a, "add", "RELEASES.json")
        _git(work_a, "commit", "-m", "v0.6.7")
        _git(work_a, "push", "origin", "main")

        # Clean main clone MUST fast-forward RELEASES.json to 0.6.7 and record external_wait_ms.github_download
        timing = lc.TimingTracker("upgrade", "routine_tier0")
        sync_res = lc._sync_git_main(work_b, timing)
        self.assertTrue(sync_res["synced"])
        self.assertGreater(timing.external_wait_ms["github_download"], 0.0)
        self.assertEqual(json.loads((work_b / "RELEASES.json").read_text())["current_stable"], "0.6.7")

        # Dirty working tree MUST fail closed with actionable --skip-git-sync hint
        (work_b / "README.md").write_text("dirty edit\n", encoding="utf-8")
        with self.assertRaises(RuntimeError) as caught_dirty:
            lc._sync_git_main(work_b, timing)
        self.assertIn("--skip-git-sync", str(caught_dirty.exception))
        _git(work_b, "checkout", "--", "README.md")

        # Non-main branch MUST fail closed with actionable hint
        _git(work_b, "checkout", "-b", "feat/local-test")
        with self.assertRaises(RuntimeError) as caught_branch:
            lc._sync_git_main(work_b, timing)
        self.assertIn("not 'main'", str(caught_branch.exception))

    def test_p0_cli3_migrate_layout_fixes_0755_work_dir_before_check_and_rolls_back_on_failure(self) -> None:
        # Part A: legacy host with 0755 runtime/work/ (default umask) MUST chmod 0700 BEFORE --check & succeed!
        profile_path, base_dir, svc, audit_log = self._build_legacy_v065_host()
        releases_path = self._write_test_releases_json("0.6.6")
        up_args = lc.build_parser().parse_args([
            "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
            "--version", "0.6.6", "--candidate-dir", str(self.v066_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        self.assertTrue(lc.cmd_upgrade(up_args, service=svc)["ok"])

        work_dir = base_dir / "runtime" / "work"
        os.chmod(work_dir, 0o755)
        self.assertEqual(stat.S_IMODE(work_dir.stat().st_mode), 0o755)

        # Part B: Simulate post-migration restart failure -> MUST auto-rollback to legacy runtime/ + plist + profile!
        orig_plist_path = Path(json.loads(profile_path.read_text())["origin_plist"])
        orig_plist_bytes = orig_plist_path.read_bytes()
        orig_profile_bytes = profile_path.read_bytes()

        # Configure svc to fail ONLY on the first bootout_bootstrap (the migrated symlink target), succeeding on rollback!
        mig_fail_calls = {"n": 0}
        orig_restart = svc.restart_origin_and_verify

        def fail_first_migration_restart(*args, **kwargs):
            mig_fail_calls["n"] += 1
            if mig_fail_calls["n"] == 1:
                raise RuntimeError("simulated post-migration launchd bootstrap crash")
            svc.bind_runtime_link(base_dir / "runtime")
            return orig_restart(*args, **kwargs)

        svc.restart_origin_and_verify = fail_first_migration_restart  # type: ignore[method-assign]
        mig_args = lc.build_parser().parse_args([
            "migrate-layout", "--profile", str(profile_path), "--releases", str(releases_path), "--json",
        ])
        failed_mig = lc.cmd_migrate_layout(mig_args, service=svc)
        self.assertFalse(failed_mig["ok"])
        self.assertTrue(failed_mig["auto_rolled_back"])
        # Verify 0700 work_dir was fixed before --check, audit log preserved, legacy files + plist + profile restored!
        self.assertEqual(stat.S_IMODE(work_dir.stat().st_mode), 0o700)
        self.assertEqual(audit_log.read_text(encoding="utf-8"), '{"event":"pre_upgrade_marker"}\n')
        self.assertFalse(os.path.lexists(base_dir / "runtime" / "current"))
        self.assertTrue((base_dir / "runtime" / "manifest.json").is_file())
        self.assertEqual(orig_plist_path.read_bytes(), orig_plist_bytes)
        self.assertEqual(profile_path.read_bytes(), orig_profile_bytes)

        # Now restore normal restart and verify migrate-layout succeeds cleanly even starting from 0755 work_dir!
        os.chmod(work_dir, 0o755)
        svc.restart_origin_and_verify = orig_restart  # type: ignore[method-assign]
        svc.bind_runtime_link(base_dir / "runtime" / "current")
        ok_mig = lc.cmd_migrate_layout(mig_args, service=svc)
        self.assertTrue(ok_mig["ok"], ok_mig)
        self.assertEqual(stat.S_IMODE(work_dir.stat().st_mode), 0o700)

    def test_p1_cli4_tarball_size_cap_fail_closed_server_name_lint_and_rollback_legacy_unlink(self) -> None:
        # 1) extract_release_tarball enforces MAX_TARBALL_EXTRACT_BYTES
        big_tar = self.root / "oversize.tar.gz"
        with tarfile.open(big_tar, "w:gz") as tf:
            payload = b"A" * 2048
            info = tarfile.TarInfo(name="payload.txt")
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        with patch.object(lc, "MAX_TARBALL_EXTRACT_BYTES", 1024):
            with self.assertRaises(RuntimeError) as caught_sz:
                lc.extract_release_tarball(big_tar, self.root / "out-sz")
        self.assertIn("extracted size limit", str(caught_sz.exception))

        # 2) run_probe_b2 fails closed if server_name is empty/None when expected_server_name is set
        fake_proc = subprocess.CompletedProcess(
            ["python"],
            0,
            stdout=json.dumps({
                "ok": True,
                "tier": "14",
                "server_name": "",
                "tool_names": sorted(lc.CORE_14_TOOLS),
                "tool_count": 14,
                "observed_tool_schema_digest": "0" * 64,
                "private_root_overlap_rejected": True,
            }),
            stderr="",
        )
        with patch.object(lc.subprocess, "run", return_value=fake_proc):
            with self.assertRaises(RuntimeError) as caught_sn:
                lc.run_probe_b2(
                    runtime_dir=self.v066_cand,
                    server_argv=["py", "-B", "run_release.py", "--file-config", "/tmp/x", "--file-inspection-only"],
                    python_bin=Path(sys.executable),
                    reference_dir=self.root,
                    env_overrides={"PETERS_MCP_SERVER_NAME": "Expected Host Name"},
                )
        self.assertIn("serverInfo.name mismatch", str(caught_sn.exception))

        # 3) check_policy_decode does NOT swallow runtime linter exceptions (only ImportError)
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        broken_lint_bundle = self.root / "broken-lint-bundle"
        shutil.copytree(self.v066_cand, broken_lint_bundle)
        (broken_lint_bundle / "peters_mcp" / "agent_history_admin.py").write_text(
            "def lint_policy(doc):\n    raise RuntimeError('boom_linter_failure')\n",
            encoding="utf-8",
        )
        with self.assertRaises(RuntimeError) as caught_lint:
            lc.check_policy_decode(
                broken_lint_bundle,
                base_dir / "private" / "serving-v2" / "policy.json",
                Path(sys.executable),
            )
        self.assertIn("boom_linter_failure", str(caught_lint.exception))

        # 4) cmd_rollback_legacy unlinks stale .local-host-probe.json
        leg_profile_path, leg_base, leg_svc, _ = self._build_legacy_v065_host()
        leg_rel = self._write_test_releases_json("0.6.6")
        up_args = lc.build_parser().parse_args([
            "upgrade", "--profile", str(leg_profile_path), "--releases", str(leg_rel),
            "--version", "0.6.6", "--candidate-dir", str(self.v066_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        self.assertTrue(lc.cmd_upgrade(up_args, service=leg_svc)["ok"])
        leg_svc.bind_runtime_link(leg_base / "runtime" / "current")
        self.assertTrue(lc.cmd_migrate_layout(
            lc.build_parser().parse_args(["migrate-layout", "--profile", str(leg_profile_path), "--releases", str(leg_rel), "--json"]),
            service=leg_svc,
        )["ok"])
        stale_att = leg_base / "private" / "ops-view" / ".local-host-probe.json"
        lc.atomic_write_json(stale_att, {"stale": True}, mode=0o600)
        self.assertTrue(stale_att.is_file())
        leg_svc.bind_runtime_link(leg_base / "runtime")
        rbl_res = lc.cmd_rollback_legacy(
            lc.build_parser().parse_args([
                "rollback-legacy", "--profile", str(leg_profile_path), "--releases", str(leg_rel),
                "--rollback-dir", str(self.v065_cand), "--json",
            ]),
            service=leg_svc,
        )
        self.assertTrue(rbl_res["ok"], rbl_res)
        self.assertFalse(stale_att.exists())

    def test_privacy_hygiene_and_zero_bytecode_in_owned_files(self) -> None:
        owned_files = [
            REPO_ROOT / "tools" / "mcp_lifecycle.py",
            REPO_ROOT / "tools" / "tests" / "test_mcp_lifecycle.py",
            REPO_ROOT / "tools" / "tests" / "__init__.py",
        ]
        for path in owned_files:
            text = path.read_text(encoding="utf-8")
            for label, pat in lc.SCAN_RULES:
                match = pat.search(text)
                self.assertIsNone(match, f"Privacy scan ({label}) matched in {path.name}: {match.group(0) if match else ''}")
        for entry in (REPO_ROOT / "tools").rglob("*"):
            self.assertNotIn("__pycache__", entry.parts, f"Bytecode dir found: {entry}")
            self.assertNotEqual(entry.suffix, ".pyc", f"Bytecode file found: {entry}")
            self.assertNotEqual(entry.name, ".DS_Store", f".DS_Store found: {entry}")


if __name__ == "__main__":
    unittest.main()
