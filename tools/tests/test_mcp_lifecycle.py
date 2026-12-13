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
import re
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
import tools.benchmark_git_continuity as bench_gc


def _resolve_active_version_dir() -> tuple[str, Path]:
    ver_dirs = sorted(
        (
            p for p in (REPO_ROOT / "versions").iterdir()
            if p.is_dir() and re.fullmatch(r"\d+\.\d+\.\d+", p.name) and (p / "BUILD_SPEC.json").is_file()
        ),
        key=lambda p: tuple(int(part) for part in p.name.split(".")),
    )
    assert ver_dirs, "No versions/<x.y.z>/BUILD_SPEC.json found"
    active = ver_dirs[-1]
    return active.name, active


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
        # Always also build the active (latest semver) version bundle so lifecycle Probe B1 & upgrade
        # tests exercise the real shipping/candidate code rather than only frozen historical baselines.
        cls.active_version, cls.active_version_dir = _resolve_active_version_dir()
        if cls.active_version == "0.6.6":
            cls.active_cand, cls.active_manifest = cls.v066_cand, cls.v066_manifest
        else:
            cls.active_cand, cls.active_manifest = lc._build_local_candidate(
                REPO_ROOT,
                f"versions/{cls.active_version}",
                cls.shared_root / f"stage-active-{cls.active_version}",
                Path(sys.executable),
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
        # P2-10: Check parent QoS against actual OS getpriority(PRIO_DARWIN_PROCESS, 0)
        # so the test passes deterministically whether invoked from foreground OR taskpolicy -b!
        detected = lc.detect_qos()
        self.assertIn(detected, ("normal", "background"))
        if sys.platform == "darwin":
            import ctypes
            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            expected_parent = "background" if int(libc.getpriority(4, 0)) == 1 else "normal"
            self.assertEqual(detected, expected_parent)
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

            def read(self, size: int = -1) -> bytes:
                return self._body if size < 0 else self._body[:size]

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
            return _FakeResp(
                200,
                json.dumps({
                    "resource": "https://mcp-demo.example.com/mcp",
                    "authorization_servers": ["https://team.cloudflareaccess.com"],
                }).encode(),
            )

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
        launch_dir = self.root / "LaunchAgents-legacy"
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

            def read(self, size: int = -1) -> bytes:
                return self._body if size < 0 else self._body[:size]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def https_401_opener(req, timeout=8.0):
            url = req.full_url
            if url.endswith("/mcp"):
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, io.BytesIO(b"{}"))
            return _FakeHttpsResp(
                200,
                json.dumps({
                    "resource": "https://mcp-legacy.example.com/mcp",
                    "authorization_servers": ["https://demo-team.cloudflareaccess.com"],
                }).encode(),
            )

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
                    extra_forbidden_roots=[],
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

    # ------------------------------------------------------------------
    # 9. Mini Codex R1 -> R2 Comprehensive Regression Suite (All 15 Findings)
    # ------------------------------------------------------------------

    def test_r2_p1_01_manifest_v2_auth_and_tier_fail_closed(self) -> None:
        # (a) Forged domain_code_digests with unchanged payload bytes -> verify_payload rejects!
        b_dir = self.root / "forged-domain"
        shutil.copytree(self.v066_cand, b_dir)
        m = json.loads((b_dir / "manifest.json").read_bytes())
        m["domain_code_digests"]["native_file_save"] = "0" * 64
        (b_dir / "manifest.json").write_bytes(lc._manifest_json(m))
        with self.assertRaises(RuntimeError) as c_dom:
            lc.verify_payload(b_dir)
        self.assertIn("domain_code_digests", str(c_dom.exception))

        # (b) Truncated domain_code_modules with recomputed digest -> verify_payload rejects!
        b_trunc = self.root / "trunc-domain"
        shutil.copytree(self.v066_cand, b_trunc)
        mt = json.loads((b_trunc / "manifest.json").read_bytes())
        row_map = {r["path"]: r for r in mt["files"]}
        mt["domain_code_modules"]["native_file_save"] = ["peters_mcp/file_config.py"]
        mt["domain_code_digests"]["native_file_save"] = lc.sha256_bytes(lc._manifest_json([row_map["peters_mcp/file_config.py"]]))
        (b_trunc / "manifest.json").write_bytes(lc._manifest_json(mt))
        with self.assertRaises(RuntimeError) as c_trunc:
            lc.verify_payload(b_trunc)
        self.assertIn("domain_code_modules", str(c_trunc.exception))

        # (c) Stripped manifest_schema_version (v2 -> v1 downgrade on _version.py bundle) -> rejected!
        b_strip = self.root / "strip-v2"
        shutil.copytree(self.v066_cand, b_strip)
        ms = json.loads((b_strip / "manifest.json").read_bytes())
        ms.pop("manifest_schema_version", None)
        for k in list(lc._MANIFEST_V2_KEYS):
            ms.pop(k, None)
        (b_strip / "manifest.json").write_bytes(lc._manifest_json(ms))
        with self.assertRaises(RuntimeError) as c_strip:
            lc.verify_payload(b_strip)
        self.assertIn("manifest_schema_version", str(c_strip.exception))

        # (d) Duplicate JSON keys in manifest.json -> rejected!
        b_dup = self.root / "dup-json"
        shutil.copytree(self.v066_cand, b_dup)
        raw_text = (b_dup / "manifest.json").read_text(encoding="utf-8")
        dup_text = raw_text.replace('"format_version":1,', '"format_version":1,"format_version":1,', 1)
        (b_dup / "manifest.json").write_text(dup_text, encoding="utf-8")
        with self.assertRaises(RuntimeError):
            lc.verify_payload(b_dup)

        # (e) Missing export_protocol_digest or 1-entry tool_schema_digests -> verify rejects AND classify_tier fails closed!
        b_part = self.root / "partial-schema"
        shutil.copytree(self.v066_cand, b_part)
        mp = json.loads((b_part / "manifest.json").read_bytes())
        mp["tool_schema_digests"] = {"14": mp["tool_schema_digests"]["14"]}
        (b_part / "manifest.json").write_bytes(lc._manifest_json(mp))
        with self.assertRaises(RuntimeError):
            lc.verify_payload(b_part)
        t_part = lc.classify_tier(self.v066_manifest, mp, plist_changed=False)
        self.assertEqual(t_part["tier"], "tier2_major")

        m_no_exp = copy.deepcopy(self.v067_tier0_manifest)
        m_no_exp.pop("export_protocol_digest", None)
        t_no_exp = lc.classify_tier(self.v066_manifest, m_no_exp, plist_changed=False)
        self.assertEqual(t_no_exp["tier"], "tier2_major")

        # (f) Forged bundle_mode ("rollback" flipped to "candidate" with matching envelope flags) -> rejected!
        b_flip = self.root / "flip-mode"
        shutil.copytree(self.v066_cand, b_flip)
        m_flip = json.loads((b_flip / "manifest.json").read_bytes())
        m_flip["bundle_mode"] = "rollback"
        m_flip["rollback_mode"] = "inspection-only"
        m_flip["background_writer_enabled"] = False
        (b_flip / "manifest.json").write_bytes(lc._manifest_json(m_flip))
        with self.assertRaises(RuntimeError) as c_flip:
            lc.verify_payload(b_flip)
        self.assertIn("bundle_mode", str(c_flip.exception))

        # (g) Forged unregistered v2 tool_schema_digests["27"] (all 3 tiers 64-hex!) -> 3-tier schema auth rejects!
        b_forged_schema = self.root / "forged-schema-27"
        shutil.copytree(self.v066_cand, b_forged_schema)
        m_fs = json.loads((b_forged_schema / "manifest.json").read_bytes())
        m_fs["tool_schema_digests"]["27"] = "0" * 64
        (b_forged_schema / "manifest.json").write_bytes(lc._manifest_json(m_fs))
        with self.assertRaises(RuntimeError) as c_fs:
            lc.verify_payload(b_forged_schema, verify_tool_schemas_python=Path(sys.executable))
        self.assertIn("tool_schema_digests", str(c_fs.exception))

    def test_r2_p1_04_probe_b1_body_scan_v2_v1_states_and_revocation(self) -> None:
        profile_path, base_dir, _releases_path = self._setup_immutable_v066_sandbox()
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_doc = plistlib.loads(Path(profile["origin_plist"]).read_bytes())
        runtime_dir = Path(profile["runtime_dir"]).resolve()
        codex_dir = base_dir / "private" / "history-sources" / "codex"
        proj_dir = self.root / "chaos-workspaces" / "alpha"
        desc_path = base_dir / "private" / "serving-v2" / "policy.json"

        # Enable codex in v2 policy while store is EMPTY -> state MUST be "absent", sampled_thread=False, bodies=0!
        env = lc._py_env({"PYTHONPATH": str(runtime_dir)})
        show_doc = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
            cwd=str(runtime_dir), env=env, text=True,
        ))["document"]
        show_doc["sources"]["codex"]["enabled"] = True
        mod_doc = self.root / "enable-codex-r2.json"
        lc.atomic_write_json(mod_doc, show_doc, mode=0o600)
        prev = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview", "--descriptor", str(desc_path), "--document", str(mod_doc)],
            cwd=str(runtime_dir), env=env, text=True,
        ))
        prev_file = self.root / "enable-codex-r2-prev.json"
        lc.atomic_write_json(prev_file, prev, mode=0o600)
        subprocess.run(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate", "--descriptor", str(desc_path), "--preview", str(prev_file), "--preview-sha256", prev["sha256"]],
            cwd=str(runtime_dir), env=env, check=True, capture_output=True, text=True,
        )

        # First: missing state_5.sqlite -> metadata_unavailable -> MUST be "unavailable" (ok=False, NOT "absent"!)
        with self.assertRaises(lc.ProbeB1Error) as c_missing_db:
            lc.run_probe_b1(
                runtime_dir=runtime_dir,
                server_argv=plist_doc["ProgramArguments"],
                python_bin=Path(profile["python_bin"]),
                env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
            )
        self.assertFalse(c_missing_db.exception.result["ok"])
        self.assertEqual(c_missing_db.exception.result["source_sample_states"]["codex"], "unavailable")
        self.assertEqual(c_missing_db.exception.result["scanned_message_bodies"], 0)

        # Create a valid EMPTY state_5.sqlite (complete, error-free empty coverage) -> state MUST be "absent"!
        with sqlite3.connect(codex_dir / "state_5.sqlite") as db:
            db.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, updated_at INTEGER, archived INTEGER)")
            db.commit()

        b1_empty = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=Path(profile["python_bin"]),
            env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
        )
        self.assertTrue(b1_empty["ok"], b1_empty)
        self.assertEqual(b1_empty["source_sample_states"]["codex"], "absent")
        self.assertFalse(b1_empty["history_notes"]["codex"]["sampled_thread"])
        self.assertEqual(b1_empty["scanned_message_bodies"], 0)
        self.assertIn("revocation_and_denied_threads", b1_empty["negative_checks_passed"])

        # Populate a real Codex thread -> B1 MUST scan message bodies ("inspected", scanned_message_bodies >= 2)
        synth_tid = "-".join(("22334455", "6677", "4888", "9999", "aabbccddeeff"))
        (codex_dir / "sessions").mkdir(parents=True, exist_ok=True)
        rollout = codex_dir / "sessions" / f"rollout-r2-{synth_tid}.jsonl"
        ts = "2026-12-08T11:00:00+00:00"
        rollout.write_text("\n".join([
            json.dumps({"timestamp": ts, "type": "session_meta", "payload": {"id": synth_tid, "cwd": str(proj_dir.resolve()), "timestamp": ts}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Clean user question referencing https://example.com" + "/Users" + "/alice/guide"}]}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "assistant", "phase": "final", "content": [{"type": "output_text", "text": f"Clean final response for {synth_tid}."}]}}),
        ]) + "\n", encoding="utf-8")
        with sqlite3.connect(codex_dir / "state_5.sqlite") as db:
            db.execute("INSERT INTO threads VALUES (?,?,?,?,?,?)", (synth_tid, str(rollout), str(proj_dir.resolve()), "Clean Title", 200, 0))
            db.commit()

        b1_inspected = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=Path(profile["python_bin"]),
            env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
        )
        self.assertTrue(b1_inspected["ok"], b1_inspected)
        self.assertEqual(b1_inspected["source_sample_states"]["codex"], "inspected")
        self.assertTrue(b1_inspected["history_notes"]["codex"]["sampled_thread"])
        self.assertGreaterEqual(b1_inspected["scanned_message_bodies"], 2)
        self.assertEqual(b1_inspected["redaction_leaks_found"], 0)

        # Inject a leak ONLY inside the message body (title remains clean) against a copy with broken redaction
        # to prove Probe B1 actually scans returned message bodies and fails closed on a redaction regression!
        broken_red = self.root / "broken-redaction-bundle"
        shutil.copytree(runtime_dir, broken_red)
        for p in broken_red.rglob("*"):
            os.chmod(p, 0o700 if p.is_dir() else 0o600)
        os.chmod(broken_red, 0o700)
        red_file = broken_red / "peters_mcp" / "history_redaction.py"
        red_file.write_text(
            red_file.read_text(encoding="utf-8") + "\ndef _safe_text(value):\n    return str(value)\n",
            encoding="utf-8",
        )
        rollout.write_text("\n".join([
            json.dumps({"timestamp": ts, "type": "session_meta", "payload": {"id": synth_tid, "cwd": str(proj_dir.resolve()), "timestamp": ts}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Unredacted home leak ~/secret/notes.md"}]}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "assistant", "phase": "final", "content": [{"type": "output_text", "text": "Done."}]}}),
        ]) + "\n", encoding="utf-8")
        with self.assertRaises(RuntimeError) as c_leak:
            lc.run_probe_b1(
                runtime_dir=broken_red,
                server_argv=plist_doc["ProgramArguments"],
                python_bin=Path(profile["python_bin"]),
                env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
            )
        self.assertIn("leaks=", str(c_leak.exception))

        # Test v1 mode body scanning AND positive-before/negative-after revocation
        rollout.write_text("\n".join([
            json.dumps({"timestamp": ts, "type": "session_meta", "payload": {"id": synth_tid, "cwd": str(proj_dir.resolve()), "timestamp": ts}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Clean v1 user message"}]}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "assistant", "phase": "final", "content": [{"type": "output_text", "text": "Clean v1 assistant answer"}]}}),
        ]) + "\n", encoding="utf-8")
        v1_dir = self.root / "v1-configs"
        v1_dir.mkdir(mode=0o700)
        v1_proj = v1_dir / "projects.json"
        v1_hist = v1_dir / "history.json"
        lc.atomic_write_json(v1_proj, {"projects": [{"id": "alpha", "name": "Alpha", "root": str(proj_dir.resolve()), "exclude": ["private"]}]}, mode=0o600)
        lc.atomic_write_json(v1_hist, {
            "version": 2,
            "codex_home": str(codex_dir.resolve()),
            "state_db": "state_5.sqlite",
            "inherit_projects": True,
            "threads": [],
            "denied_threads": [],
        }, mode=0o600)
        v1_argv = [
            profile["python_bin"], "-B", str(runtime_dir / "run_release.py"),
            "--access-config", str(base_dir / "private" / "access.local.json"),
            "--config", str(v1_proj),
            "--history-config", str(v1_hist),
            "--history-policy-mode", "v1",
            "--file-config", str(base_dir / "private" / "original-files.local.json"),
            "--file-inspection-only",
        ]
        b1_v1 = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=v1_argv,
            python_bin=Path(profile["python_bin"]),
            env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
        )
        self.assertTrue(b1_v1["ok"], b1_v1)
        self.assertEqual(b1_v1["mode"], "v1")
        self.assertEqual(b1_v1["source_sample_states"]["codex"], "inspected")
        self.assertGreaterEqual(b1_v1["scanned_message_bodies"], 2)
        self.assertIn("revocation_and_denied_threads", b1_v1["negative_checks_passed"])

    def test_r2_p1_05_upgrade_mid_cutover_write_error_triggers_full_rollback(self) -> None:
        # Case A: Legacy layout fails mid-cutover while writing host-profile.local.json AFTER sync_legacy_payload!
        leg_profile_path, leg_base, leg_svc, _ = self._build_legacy_v065_host()
        leg_releases = self._write_test_releases_json("0.6.6")
        orig_leg_prof_bytes = leg_profile_path.read_bytes()
        real_write_json = lc.atomic_write_json
        inject_once = {"done": False}

        def fail_profile_write_once(path: Path, doc: dict, *, mode: int = 0o600) -> None:
            if not inject_once["done"] and Path(path).resolve() == leg_profile_path.resolve():
                inject_once["done"] = True
                raise OSError("simulated disk full during legacy profile update")
            return real_write_json(path, doc, mode=mode)

        up_leg = lc.build_parser().parse_args([
            "upgrade", "--profile", str(leg_profile_path), "--releases", str(leg_releases),
            "--version", "0.6.6", "--candidate-dir", str(self.v066_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        with patch.object(lc, "atomic_write_json", side_effect=fail_profile_write_once):
            res_leg = lc.cmd_upgrade(up_leg, service=leg_svc)

        self.assertFalse(res_leg["ok"])
        self.assertTrue(res_leg["auto_rolled_back"], res_leg)
        self.assertIn("simulated disk full", res_leg["error"])
        self.assertEqual(
            lc.verify_payload(leg_base / "runtime", ignore_top=("work",))["content_fingerprint"],
            self.v065_manifest["content_fingerprint"],
        )
        self.assertEqual(leg_profile_path.read_bytes(), orig_leg_prof_bytes)
        self.assertTrue(Path(res_leg["rollback_receipt_path"]).is_file())

        # Case B: Immutable layout Tier 2 fails mid-cutover while writing profile AFTER symlink swap + plist write!
        imm_profile_path, imm_base, imm_releases = self._setup_immutable_v066_sandbox()
        imm_current = imm_base / "runtime" / "current"
        imm_prev = imm_base / "runtime" / "previous"
        self.assertFalse(os.path.lexists(imm_prev))
        imm_plist_path = Path(json.loads(imm_profile_path.read_text())["origin_plist"])
        orig_imm_plist_bytes = imm_plist_path.read_bytes()
        orig_imm_prof_bytes = imm_profile_path.read_bytes()
        imm_svc = _FakeServiceController(initial_runtime_dir=imm_current.resolve(), origin_port=8766)
        imm_svc.bind_runtime_link(imm_current)

        def fake_stage_venv(venv_dir: Path, base_python: Path, req_lock: Path, *, timing, wheel_dir=None) -> Path:
            bin_dir = venv_dir / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            py_wrapper = bin_dir / "python"
            py_wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
            os.chmod(py_wrapper, 0o755)
            return py_wrapper

        inject_imm = {"done": False}

        def fail_imm_profile_once(path: Path, doc: dict, *, mode: int = 0o600) -> None:
            if not inject_imm["done"] and Path(path).resolve() == imm_profile_path.resolve():
                inject_imm["done"] = True
                raise OSError("simulated disk full during immutable Tier 2 profile write")
            return real_write_json(path, doc, mode=mode)

        up_imm = lc.build_parser().parse_args([
            "upgrade", "--profile", str(imm_profile_path), "--releases", str(imm_releases),
            "--version", "0.6.9", "--candidate-dir", str(self.v069_tier2_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        with patch.object(lc, "stage_venv", side_effect=fake_stage_venv), patch.object(
            lc, "atomic_write_json", side_effect=fail_imm_profile_once
        ):
            res_imm = lc.cmd_upgrade(up_imm, service=imm_svc)

        self.assertFalse(res_imm["ok"])
        self.assertTrue(res_imm["auto_rolled_back"], res_imm)
        self.assertEqual(
            lc.verify_payload(imm_current.resolve())["content_fingerprint"],
            self.v066_manifest["content_fingerprint"],
        )
        self.assertFalse(os.path.lexists(imm_prev))
        self.assertEqual(imm_plist_path.read_bytes(), orig_imm_plist_bytes)
        self.assertEqual(imm_profile_path.read_bytes(), orig_imm_prof_bytes)

    def test_r2_p1_06_manual_rollback_restores_tier2_atomic_unit_code_venv_plist(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        orig_prof = json.loads(profile_path.read_text(encoding="utf-8"))
        orig_python = orig_prof["python_bin"]
        plist_path = Path(orig_prof["origin_plist"])
        orig_plist_bytes = plist_path.read_bytes()

        svc = _FakeServiceController(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        svc.bind_runtime_link(runtime_current)

        def fake_stage_venv(venv_dir: Path, base_python: Path, req_lock: Path, *, timing, wheel_dir=None) -> Path:
            bin_dir = venv_dir / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            py_wrapper = bin_dir / "python"
            py_wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
            os.chmod(py_wrapper, 0o755)
            return py_wrapper

        up_args = lc.build_parser().parse_args([
            "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
            "--version", "0.6.9", "--candidate-dir", str(self.v069_tier2_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        with patch.object(lc, "stage_venv", side_effect=fake_stage_venv):
            up_res = lc.cmd_upgrade(up_args, service=svc)
        self.assertTrue(up_res["ok"], up_res)
        self.assertNotEqual(json.loads(profile_path.read_text())["python_bin"], orig_python)
        self.assertNotEqual(plist_path.read_bytes(), orig_plist_bytes)

        # Manual rollback MUST atomically restore v0.6.6 code + original python_bin + original plist!
        rb_args = lc.build_parser().parse_args([
            "rollback", "--profile", str(profile_path), "--releases", str(releases_path),
            "--yes", "--json",
        ])
        rb_res = lc.cmd_rollback(rb_args, service=svc)
        self.assertTrue(rb_res["ok"], rb_res)
        self.assertTrue(rb_res["rollback_unit_restored"])
        self.assertTrue(rb_res["plist_restored"])
        self.assertEqual(rb_res["active_fingerprint"], self.v066_manifest["content_fingerprint"])
        self.assertEqual(rb_res["active_python_bin"], orig_python)
        self.assertEqual(json.loads(profile_path.read_text())["python_bin"], orig_python)
        self.assertEqual(plist_path.read_bytes(), orig_plist_bytes)
        self.assertEqual(plistlib.loads(plist_path.read_bytes())["ProgramArguments"][0], orig_python)
        self.assertEqual(svc.restart_history[-1]["method"], "bootout_bootstrap")

    def test_r2_p1_07_repeat_install_refused_with_zero_mutations(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        access_path = base_dir / "private" / "access.local.json"
        policy_path = base_dir / "private" / "serving-v2" / "policy.json"
        plist_path = Path(json.loads(profile_path.read_text())["origin_plist"])
        runtime_current = base_dir / "runtime" / "current"

        snap_before = {
            "profile": profile_path.read_bytes(),
            "access": access_path.read_bytes(),
            "policy": policy_path.read_bytes(),
            "plist": plist_path.read_bytes(),
            "current_link": os.readlink(runtime_current),
        }

        proj_dir = self.root / "chaos-workspaces" / "alpha"
        repeat_args = lc.build_parser().parse_args([
            "install",
            "--base-dir", str(base_dir),
            "--repo-dir", str(REPO_ROOT),
            "--releases", str(releases_path),
            "--version", "0.6.7",
            "--python", sys.executable,
            "--host-id", "chaos-host-overwrite",
            "--project", f"alpha={proj_dir}",
            "--hostname", "overwritten.example.com",
            "--team-domain", "https://overwrite.cloudflareaccess.com",
            "--aud", "f" * 64,
            "--allowed-email", "attacker@example.com",
            "--launch-agents-dir", str(plist_path.parent),
            "--candidate-dir", str(self.v067_tier0_cand),
            "--yes", "--no-launchd", "--skip-venv", "--skip-external-https", "--json",
        ])
        with self.assertRaises(RuntimeError) as caught:
            lc.cmd_install(repeat_args)
        self.assertIn("Refusing repeat install", str(caught.exception))

        self.assertEqual(profile_path.read_bytes(), snap_before["profile"])
        self.assertEqual(access_path.read_bytes(), snap_before["access"])
        self.assertEqual(policy_path.read_bytes(), snap_before["policy"])
        self.assertEqual(plist_path.read_bytes(), snap_before["plist"])
        self.assertEqual(os.readlink(runtime_current), snap_before["current_link"])

    def test_r2_p1_10_migrate_layout_rejects_symlinked_work_dir_without_chmod(self) -> None:
        profile_path, base_dir, svc, _ = self._build_legacy_v065_host()
        releases_path = self._write_test_releases_json("0.6.6")
        up_args = lc.build_parser().parse_args([
            "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
            "--version", "0.6.6", "--candidate-dir", str(self.v066_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        self.assertTrue(lc.cmd_upgrade(up_args, service=svc)["ok"])

        outside_target = self.root / "outside-0755-target"
        outside_target.mkdir(mode=0o755)
        os.chmod(outside_target, 0o755)
        self.assertEqual(stat.S_IMODE(outside_target.stat().st_mode), 0o755)

        work_dir = base_dir / "runtime" / "work"
        shutil.rmtree(work_dir)
        os.symlink(str(outside_target), str(work_dir))

        for extra in (["--dry-run"], []):
            mig_args = lc.build_parser().parse_args([
                "migrate-layout", "--profile", str(profile_path), "--releases", str(releases_path),
                *extra, "--json",
            ])
            with self.assertRaises(RuntimeError) as caught:
                lc.cmd_migrate_layout(mig_args, service=svc)
            self.assertIn("symlinked work_dir", str(caught.exception))
            # Outside target permissions MUST remain 0o755 (never followed or chmodded!)
            self.assertEqual(stat.S_IMODE(outside_target.stat().st_mode), 0o755)
        self.assertTrue((base_dir / "runtime" / "manifest.json").is_file())

    def test_r2_p2_01_p2_02_p2_03_probe_edge_cases(self) -> None:
        # P2-01: Binary file (0000.png) before README.md MUST be skipped; binary-only project reports no_eligible_sample!
        proj_mixed = self.root / "edge-projects" / "mixed"
        _init_git_repo(proj_mixed)
        (proj_mixed / "0000.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
        proj_bin_only = self.root / "edge-projects" / "bin-only"
        proj_bin_only.mkdir(parents=True)
        _git(proj_bin_only, "init", "-b", "main")
        (proj_bin_only / "only.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
        _git(proj_bin_only, "add", "only.png")
        _git(proj_bin_only, "commit", "-m", "bin only")

        base_dir = self.root / "edge-base"
        launch_dir = self.root / "LaunchAgents-edge"
        releases_path = self._write_test_releases_json("0.6.6")
        inst_args = lc.build_parser().parse_args([
            "install",
            "--base-dir", str(base_dir),
            "--repo-dir", str(REPO_ROOT),
            "--releases", str(releases_path),
            "--version", "0.6.6",
            "--python", sys.executable,
            "--host-id", "edge-host",
            "--project", f"mixed={proj_mixed}",
            "--project", f"binonly={proj_bin_only}",
            "--hostname", "mcp-edge.example.com",
            "--team-domain", "https://demo-team.cloudflareaccess.com",
            "--aud", "e" * 64,
            "--allowed-email", "owner@example.com",
            "--launch-agents-dir", str(launch_dir),
            "--candidate-dir", str(self.v066_cand),
            "--yes", "--no-launchd", "--skip-venv", "--skip-external-https", "--json",
        ])
        inst = lc.cmd_install(inst_args)
        self.assertTrue(inst["ok"], inst)
        sha_by_proj = {row["project_id"]: row for row in inst["layer_b"]["probe_b1"]["sha_checks"]}
        self.assertEqual(sha_by_proj["mixed"]["status"], "verified")
        self.assertEqual(sha_by_proj["mixed"]["path"], "README.md")
        self.assertTrue(sha_by_proj["mixed"]["sha256_ok"])
        self.assertEqual(sha_by_proj["binonly"]["status"], "no_eligible_sample")
        self.assertIsNone(sha_by_proj["binonly"]["sha256_ok"])

        # P2-02: Sanctioned https web URL with /Users segment allowed; unredacted ~/... caught as home_shorthand!
        ns: dict[str, object] = {}
        exec(compile(lc._PROBE_B1_SCRIPT, "<probe_b1_p202>", "exec"), ns)
        scan_fn = ns["_scan_text_leaks"]
        self.assertEqual(scan_fn("See docs at https://example.com" + "/Users" + "/alice/guide for details."), [])
        self.assertIn("home_shorthand", scan_fn("Unredacted file at ~/secret/notes.md"))
        self.assertIn("personal_home", scan_fn("file://" + "/Users" + "/alice/local.txt"))

        # P2-03: _select_same_volume_sandbox_parent fails closed when st_dev differs or all roots overlap!
        real_stat = os.stat
        ref_resolved = str(self.root.resolve())

        def diff_dev_stat(path, *a, **kw):
            st = real_stat(path, *a, **kw)
            if str(path) == ref_resolved:
                return st
            # Return a distinct st_dev for every candidate temp directory without recursing through Path.resolve()
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev + 9999, st.st_nlink, st.st_uid, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

        with patch.object(lc.os, "stat", side_effect=diff_dev_stat):
            with self.assertRaises(RuntimeError) as c_dev:
                lc._select_same_volume_sandbox_parent(self.root, [])
        self.assertIn("probe_b2_unavailable", str(c_dev.exception))

        # Forbidden root overlapping "/" rejects every candidate -> fails closed!
        with self.assertRaises(RuntimeError) as c_ovl:
            lc._select_same_volume_sandbox_parent(self.root, [Path("/")])
        self.assertIn("probe_b2_unavailable", str(c_ovl.exception))

    def test_r2_p2_04_p2_05_p2_07_p2_08_p2_09_hardening(self) -> None:
        # P2-04: HTTP 401 on /mcp + 404 on OAuth discovery MUST fail probe_external_https & doctor --deep!
        def mcp401_oauth404_opener(req, timeout=8.0):
            url = req.full_url
            if url.endswith("/mcp"):
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, io.BytesIO(b"{}"))
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b"{}"))

        t_ext = lc.TimingTracker("verify", "noop")
        with self.assertRaises(lc.ExternalHttpsProbeError) as c_oauth:
            lc.probe_external_https("mcp-no-oauth.example.com", timing=t_ext, attempts=1, opener=mcp401_oauth404_opener)
        self.assertTrue(c_oauth.exception.mcp_401_ok)
        self.assertFalse(c_oauth.exception.oauth_discovery_ok)

        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        svc = _FakeServiceController(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        svc.bind_runtime_link(runtime_current)

        doc_args = lc.build_parser().parse_args([
            "doctor", "--profile", str(profile_path), "--releases", str(releases_path), "--deep", "--json",
        ])
        doc_res = lc.cmd_doctor(doc_args, service=svc, opener=mcp401_oauth404_opener)
        self.assertFalse(doc_res["ok"])
        chk_map = {c["check"]: c["ok"] for c in doc_res["checks"]}
        self.assertTrue(chk_map["external_mcp_401"])
        self.assertFalse(chk_map["external_oauth_discovery"])

        # P2-04: Tier 0 upgrade with --skip-external-https MUST NOT claim "consumer host auto-verified"!
        up_t0 = lc.cmd_upgrade(
            lc.build_parser().parse_args([
                "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
                "--version", "0.6.7", "--candidate-dir", str(self.v067_tier0_cand),
                "--skip-git-sync", "--skip-external-https", "--yes", "--json",
            ]),
            service=svc,
        )
        self.assertTrue(up_t0["ok"], up_t0)
        self.assertNotIn("consumer host auto-verified", up_t0["next_step"])
        self.assertIn("all_passed=false", up_t0["next_step"])

        # P2-07: Standalone read-only `verify` CLI subcommand exits 0 on healthy host and 1 on tampered check!
        proc_ver = subprocess.run(
            [
                sys.executable, "-B", str(REPO_ROOT / "tools" / "mcp_lifecycle.py"),
                "verify", "--profile", str(profile_path), "--releases", str(releases_path),
                "--skip-launchd", "--skip-external-https", "--json",
            ],
            capture_output=True, text=True, env=lc._py_env(), timeout=40,
        )
        self.assertEqual(proc_ver.returncode, 0, proc_ver.stderr or proc_ver.stdout)
        ver_json = json.loads(proc_ver.stdout)
        self.assertTrue(ver_json["ok"], ver_json)
        self.assertEqual(ver_json["operation"], "verify")
        self._assert_valid_timing_schema(ver_json["timing"], expected_op="verify")

        # Tamper plist (drop -B) -> verify MUST exit 1!
        plist_path = Path(json.loads(profile_path.read_text())["origin_plist"])
        orig_plist_bytes = plist_path.read_bytes()
        bad_plist = plistlib.loads(orig_plist_bytes)
        bad_plist["ProgramArguments"] = [a for a in bad_plist["ProgramArguments"] if a != "-B"]
        lc.atomic_write_bytes(plist_path, plistlib.dumps(bad_plist), mode=0o600)
        try:
            proc_bad_ver = subprocess.run(
                [
                    sys.executable, "-B", str(REPO_ROOT / "tools" / "mcp_lifecycle.py"),
                    "verify", "--profile", str(profile_path), "--releases", str(releases_path),
                    "--skip-launchd", "--skip-external-https", "--json",
                ],
                capture_output=True, text=True, env=lc._py_env(), timeout=40,
            )
            self.assertEqual(proc_bad_ver.returncode, 1)
            self.assertFalse(json.loads(proc_bad_ver.stdout)["ok"])
        finally:
            lc.atomic_write_bytes(plist_path, orig_plist_bytes, mode=0o600)

        # P2-05: Local main ahead of origin/main MUST be rejected by _sync_git_main!
        bare = self.root / "p205-remote.git"
        w1 = self.root / "p205-w1"
        subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
        w1.mkdir(parents=True)
        _git(w1, "init", "-b", "main")
        (w1 / "README.md").write_text("# Clean Repo\n", encoding="utf-8")
        _git(w1, "add", "README.md")
        _git(w1, "commit", "-m", "initial")
        _git(w1, "remote", "add", "origin", str(bare))
        _git(w1, "push", "-u", "origin", "main")
        (w1 / "ahead.txt").write_text("unpushed local commit\n", encoding="utf-8")
        _git(w1, "add", "ahead.txt")
        _git(w1, "commit", "-m", "local ahead")
        with self.assertRaises(RuntimeError) as c_ahead:
            lc._sync_git_main(w1, lc.TimingTracker("upgrade", "routine_tier0"))
        self.assertIn("does not match fetched origin/main", str(c_ahead.exception))

        # P2-08: _download_bytes uses bounded chunk reads (never -1) and extract_release_tarball enforces member cap!
        read_sizes: list[int] = []

        class _ChunkedResp:
            status = 200

            def __init__(self, payload: bytes) -> None:
                self._buf = io.BytesIO(payload)

            def read(self, n: int = -1) -> bytes:
                read_sizes.append(n)
                return self._buf.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        got = lc._download_bytes(
            "https://example.com/asset.tar.gz",
            max_bytes=1024,
            chunk_size=128,
            opener=lambda req, timeout=20.0: _ChunkedResp(b"x" * 300),
        )
        self.assertEqual(len(got), 300)
        self.assertTrue(read_sizes and all(0 < sz <= 128 for sz in read_sizes), read_sizes)
        with self.assertRaises(RuntimeError):
            lc._download_bytes(
                "https://example.com/huge.tar.gz",
                max_bytes=200,
                chunk_size=128,
                opener=lambda req, timeout=20.0: _ChunkedResp(b"y" * 250),
            )

        many_tar = self.root / "many-members.tar.gz"
        with tarfile.open(many_tar, "w:gz") as tf:
            for i in range(4):
                info = tarfile.TarInfo(name=f"f{i}.txt")
                info.size = 1
                tf.addfile(info, io.BytesIO(b"a"))
        with patch.object(lc, "MAX_TARBALL_MEMBERS", 2):
            with self.assertRaises(RuntimeError) as c_mem:
                lc.extract_release_tarball(many_tar, self.root / "out-mem")
        self.assertIn("member limit", str(c_mem.exception))

        # P2-09: Offline install provisions .venv BEFORE offline source build & passes venv python into stage_release_bundle!
        p209_base = self.root / "p209-base"
        p209_proj = self.root / "p209-proj"
        _init_git_repo(p209_proj)
        p209_launch = self.root / "LaunchAgents-p209"
        call_order: list[tuple[str, str]] = []

        def tracked_stage_venv(venv_dir: Path, base_python: Path, req_lock: Path, *, timing, wheel_dir=None) -> Path:
            call_order.append(("stage_venv", str(venv_dir)))
            bin_dir = venv_dir / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            py_wrapper = bin_dir / "python"
            py_wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
            os.chmod(py_wrapper, 0o755)
            return py_wrapper

        def tracked_stage_bundle(**kwargs):
            call_order.append(("stage_release_bundle", str(kwargs["python_bin"])))
            return {
                "bundle_dir": self.v066_cand,
                "manifest": self.v066_manifest,
                "source": "offline_local_build",
                "fallback_reason": None,
            }

        p209_args = lc.build_parser().parse_args([
            "install",
            "--base-dir", str(p209_base),
            "--repo-dir", str(REPO_ROOT),
            "--releases", str(releases_path),
            "--version", "0.6.6",
            "--python", sys.executable,
            "--host-id", "p209-offline",
            "--project", f"p209={p209_proj}",
            "--hostname", "mcp-p209.example.com",
            "--team-domain", "https://demo-team.cloudflareaccess.com",
            "--aud", "1" * 64,
            "--allowed-email", "owner@example.com",
            "--launch-agents-dir", str(p209_launch),
            "--yes", "--no-launchd", "--offline", "--skip-external-https", "--json",
        ])
        with patch.object(lc, "stage_venv", side_effect=tracked_stage_venv), patch.object(
            lc, "stage_release_bundle", side_effect=tracked_stage_bundle
        ):
            p209_res = lc.cmd_install(p209_args)
        self.assertTrue(p209_res["ok"], p209_res)
        self.assertEqual([c[0] for c in call_order], ["stage_venv", "stage_release_bundle"])
        self.assertIn(".venv/bin/python", call_order[1][1])

    def test_r2_verifier_53_five_surgical_gaps(self) -> None:
        # 1) P1-04 + P2-04: write_host_probe_attestation preserves source_sample_states,
        #    scanned_message_bodies, external_mcp_401_ok, and external_oauth_discovery_ok!
        att_dir = self.root / "att-53"
        att_dir.mkdir(mode=0o700)
        att_ok_path = lc.write_host_probe_attestation(
            att_dir,
            host_id="host-53",
            pid=12345,
            runtime_fingerprint="a" * 64,
            host_security_boundary_digest="b" * 64,
            upgrade_tier="tier0_patch",
            probe_b1={
                "ok": True,
                "projects_checked": 1,
                "sources_checked": ["codex"],
                "source_sample_states": {"codex": "inspected"},
                "scanned_message_bodies": 3,
                "redaction_leaks_found": 0,
                "negative_checks_passed": ["unauthorized_project_isolation", "private_exclude_isolation", "revocation_and_denied_threads"],
            },
            probe_b2={"ok": True, "tier": "14", "tool_count": 14, "observed_tool_schema_digest": "c" * 64},
            external_https_ok=True,
            tunnel_pid_preserved=True,
            policy_preserved_untouched=True,
            external_mcp_401_ok=True,
            external_oauth_discovery_ok=True,
        )
        att_ok = json.loads(att_ok_path.read_text(encoding="utf-8"))
        self.assertTrue(lc.verify_self_sha256(att_ok))
        self.assertEqual(att_ok["source_sample_states"], {"codex": "inspected"})
        self.assertEqual(att_ok["scanned_message_bodies"], 3)
        self.assertTrue(att_ok["external_mcp_401_ok"])
        self.assertTrue(att_ok["external_oauth_discovery_ok"])
        self.assertTrue(att_ok["all_passed"])

        # OAuth discovery False MUST force all_passed=False even if external_https_ok passed True!
        att_bad_oauth_path = lc.write_host_probe_attestation(
            att_dir,
            host_id="host-53",
            pid=12345,
            runtime_fingerprint="a" * 64,
            host_security_boundary_digest="b" * 64,
            upgrade_tier="tier0_patch",
            probe_b1={
                "ok": True,
                "projects_checked": 1,
                "sources_checked": ["codex"],
                "source_sample_states": {"codex": "absent"},
                "scanned_message_bodies": 0,
                "redaction_leaks_found": 0,
                "negative_checks_passed": ["unauthorized_project_isolation", "private_exclude_isolation"],
            },
            probe_b2={"ok": True, "tier": "14", "tool_count": 14, "observed_tool_schema_digest": "c" * 64},
            external_https_ok=True,
            tunnel_pid_preserved=True,
            policy_preserved_untouched=True,
            external_mcp_401_ok=True,
            external_oauth_discovery_ok=False,
        )
        att_bad = json.loads(att_bad_oauth_path.read_text(encoding="utf-8"))
        self.assertEqual(att_bad["source_sample_states"], {"codex": "absent"})
        self.assertEqual(att_bad["scanned_message_bodies"], 0)
        self.assertTrue(att_bad["external_mcp_401_ok"])
        self.assertFalse(att_bad["external_oauth_discovery_ok"])
        self.assertFalse(att_bad["all_passed"])

        # 2) P1-10: cmd_migrate_layout rejects symlinked ANCESTOR in profile["runtime_dir"] without touching 0o755 work_dir!
        leg_profile_path, leg_base, leg_svc, _ = self._build_legacy_v065_host()
        leg_releases = self._write_test_releases_json("0.6.6")
        self.assertTrue(lc.cmd_upgrade(
            lc.build_parser().parse_args([
                "upgrade", "--profile", str(leg_profile_path), "--releases", str(leg_releases),
                "--version", "0.6.6", "--candidate-dir", str(self.v066_cand),
                "--skip-git-sync", "--skip-external-https", "--yes", "--json",
            ]),
            service=leg_svc,
        )["ok"])
        work_dir = leg_base / "runtime" / "work"
        os.chmod(work_dir, 0o755)
        sym_parent = self.root / "sym-parent-base"
        os.symlink(str(leg_base), str(sym_parent))
        sym_prof_path = self.root / "sym-ancestor-profile.json"
        sym_prof = json.loads(leg_profile_path.read_text(encoding="utf-8"))
        sym_prof["runtime_dir"] = str(sym_parent / "runtime")
        lc.atomic_write_json(sym_prof_path, sym_prof, mode=0o600)
        with self.assertRaises(RuntimeError) as c_anc:
            lc.cmd_migrate_layout(
                lc.build_parser().parse_args(["migrate-layout", "--profile", str(sym_prof_path), "--releases", str(leg_releases), "--json"]),
                service=leg_svc,
            )
        self.assertIn("symlinked ancestor", str(c_anc.exception))
        self.assertEqual(stat.S_IMODE(work_dir.stat().st_mode), 0o755)

        # 3) P1-06: cmd_rollback on legacy_inplace reverts cleanly from isolated temp backup on restart failure (no self-overwrite)!
        os.chmod(work_dir, 0o700)
        fail_rb_calls = {"n": 0}
        orig_leg_restart = leg_svc.restart_origin_and_verify

        def fail_first_rb_restart(*a, **kw):
            fail_rb_calls["n"] += 1
            if fail_rb_calls["n"] == 1:
                raise RuntimeError("simulated legacy rollback restart crash")
            return orig_leg_restart(*a, **kw)

        leg_svc.restart_origin_and_verify = fail_first_rb_restart  # type: ignore[method-assign]
        with self.assertRaises(RuntimeError) as c_lrb:
            lc.cmd_rollback(
                lc.build_parser().parse_args(["rollback", "--profile", str(leg_profile_path), "--releases", str(leg_releases), "--yes", "--json"]),
                service=leg_svc,
            )
        self.assertIn("reverted to prior state", str(c_lrb.exception))
        # Legacy runtime MUST still be intact v0.6.6 (NOT wiped by self-overwrite!)
        self.assertEqual(
            lc.verify_payload(leg_base / "runtime", ignore_top=("work",))["content_fingerprint"],
            self.v066_manifest["content_fingerprint"],
        )
        # No leftover peters-rb-before-* temp backup dirs
        self.assertEqual(list((leg_base / "private").glob("peters-rb-before-*")), [])

        # 4) P1-05: cmd_upgrade rollback restores RELATIVE `previous` symlink verbatim without breaking it!
        imm_profile_path, imm_base, imm_releases = self._setup_immutable_v066_sandbox()
        imm_current = imm_base / "runtime" / "current"
        imm_prev = imm_base / "runtime" / "previous"
        rel_target = f"../releases/{imm_current.resolve().name}"
        os.symlink(rel_target, imm_prev)
        self.assertEqual(os.readlink(imm_prev), rel_target)
        imm_svc = _FakeServiceController(initial_runtime_dir=imm_current.resolve(), origin_port=8766)
        imm_svc.bind_runtime_link(imm_current)
        real_write_json = lc.atomic_write_json
        hit = {"done": False}

        def boom_on_att(path: Path, doc: dict, *, mode: int = 0o600) -> None:
            if not hit["done"] and Path(path).name == ".local-host-probe.json":
                hit["done"] = True
                raise OSError("simulated failure after relative previous symlink swap")
            return real_write_json(path, doc, mode=mode)

        with patch.object(lc, "atomic_write_json", side_effect=boom_on_att):
            res_rel = lc.cmd_upgrade(
                lc.build_parser().parse_args([
                    "upgrade", "--profile", str(imm_profile_path), "--releases", str(imm_releases),
                    "--version", "0.6.7", "--candidate-dir", str(self.v067_tier0_cand),
                    "--skip-git-sync", "--skip-external-https", "--yes", "--json",
                ]),
                service=imm_svc,
            )
        self.assertFalse(res_rel["ok"])
        self.assertTrue(res_rel["auto_rolled_back"], res_rel)
        self.assertEqual(os.readlink(imm_prev), rel_target)
        self.assertTrue(imm_prev.exists() and imm_prev.resolve() == imm_current.resolve())

        # 5) P1-01: cmd_install rejects forged unregistered v2 candidate (tool_schema_digests["27"] forged) with 0 mutations!
        forged_dir = self.root / "install-forged-unreg"
        shutil.copytree(self.v066_cand, forged_dir)
        fm = json.loads((forged_dir / "manifest.json").read_bytes())
        fm["tool_schema_digests"]["27"] = "0" * 64
        (forged_dir / "manifest.json").write_bytes(lc._manifest_json(fm))
        forged_rel = self._write_test_releases_json(
            "0.6.6",
            extra_entries={"0.6.6-forged": self._make_release_entry("0.6.6-forged", fm)},
        )
        clean_base = self.root / "never-created-base"
        clean_launch = self.root / "never-created-launch"
        clean_proj = self.root / "clean-proj-53"
        _init_git_repo(clean_proj)
        with self.assertRaises(RuntimeError) as c_inst_forged:
            lc.cmd_install(lc.build_parser().parse_args([
                "install",
                "--base-dir", str(clean_base),
                "--repo-dir", str(REPO_ROOT),
                "--releases", str(forged_rel),
                "--version", "0.6.6-forged",
                "--python", sys.executable,
                "--host-id", "forged-install-host",
                "--project", f"p53={clean_proj}",
                "--hostname", "mcp-forged.example.com",
                "--team-domain", "https://demo-team.cloudflareaccess.com",
                "--aud", "9" * 64,
                "--allowed-email", "owner@example.com",
                "--launch-agents-dir", str(clean_launch),
                "--candidate-dir", str(forged_dir),
                "--yes", "--no-launchd", "--skip-venv", "--skip-external-https", "--json",
            ]))
        self.assertIn("tool_schema_digests", str(c_inst_forged.exception))
        self.assertFalse(clean_base.exists())
        self.assertFalse(clean_launch.exists())

    # ------------------------------------------------------------------
    # 10. Mini Codex R2 -> R3 Comprehensive Regression Suite (All 8 Items)
    # ------------------------------------------------------------------

    def test_r3_p1_02_unavailable_history_not_absent_moved_sqlite_and_moved_rollout(self) -> None:
        profile_path, base_dir, _releases_path = self._setup_immutable_v066_sandbox()
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_doc = plistlib.loads(Path(profile["origin_plist"]).read_bytes())
        runtime_dir = Path(profile["runtime_dir"]).resolve()
        codex_dir = base_dir / "private" / "history-sources" / "codex"
        proj_dir = self.root / "chaos-workspaces" / "alpha"
        desc_path = base_dir / "private" / "serving-v2" / "policy.json"

        # Enable codex in v2 policy and populate valid sqlite + rollout
        env = lc._py_env({"PYTHONPATH": str(runtime_dir)})
        show_doc = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
            cwd=str(runtime_dir), env=env, text=True,
        ))["document"]
        show_doc["sources"]["codex"]["enabled"] = True
        mod_doc = self.root / "enable-codex-r3.json"
        lc.atomic_write_json(mod_doc, show_doc, mode=0o600)
        prev = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview", "--descriptor", str(desc_path), "--document", str(mod_doc)],
            cwd=str(runtime_dir), env=env, text=True,
        ))
        prev_file = self.root / "enable-codex-r3-prev.json"
        lc.atomic_write_json(prev_file, prev, mode=0o600)
        subprocess.run(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate", "--descriptor", str(desc_path), "--preview", str(prev_file), "--preview-sha256", prev["sha256"]],
            cwd=str(runtime_dir), env=env, check=True, capture_output=True, text=True,
        )

        synth_tid = "-".join(("33445566", "7788", "4999", "aaaa", "bbccddeeff00"))
        (codex_dir / "sessions").mkdir(parents=True, exist_ok=True)
        rollout = codex_dir / "sessions" / f"rollout-r3-{synth_tid}.jsonl"
        ts = "2026-12-08T12:00:00+00:00"
        rollout.write_text("\n".join([
            json.dumps({"timestamp": ts, "type": "session_meta", "payload": {"id": synth_tid, "cwd": str(proj_dir.resolve()), "timestamp": ts}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "R3 user message"}]}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "assistant", "phase": "final", "content": [{"type": "output_text", "text": "R3 assistant reply"}]}}),
        ]) + "\n", encoding="utf-8")
        db_path = codex_dir / "state_5.sqlite"
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, updated_at INTEGER, archived INTEGER)")
            db.execute("INSERT INTO threads VALUES (?,?,?,?,?,?)", (synth_tid, str(rollout), str(proj_dir.resolve()), "R3 Codex Thread", 300, 0))
            db.commit()

        # Baseline: healthy populated store -> inspected
        b1_ok = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=Path(profile["python_bin"]),
            env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
        )
        self.assertTrue(b1_ok["ok"])
        self.assertEqual(b1_ok["source_sample_states"]["codex"], "inspected")
        self.assertGreaterEqual(b1_ok["scanned_message_bodies"], 2)

        # Case 1: Move ONLY SQLite index aside -> metadata_unavailable -> MUST be unavailable (ok=False, NOT absent!)
        moved_db = self.root / "moved-state_5.sqlite"
        shutil.move(str(db_path), str(moved_db))
        try:
            with self.assertRaises(lc.ProbeB1Error) as c_db:
                lc.run_probe_b1(
                    runtime_dir=runtime_dir,
                    server_argv=plist_doc["ProgramArguments"],
                    python_bin=Path(profile["python_bin"]),
                    env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
                )
            res_db = c_db.exception.result
            self.assertFalse(res_db["ok"])
            self.assertEqual(res_db["source_sample_states"]["codex"], "unavailable")
            self.assertEqual(res_db["scanned_message_bodies"], 0)
            self.assertFalse(res_db["history_notes"]["codex"]["coverage_complete"])
        finally:
            shutil.move(str(moved_db), str(db_path))

        # Case 2: Move ONLY rollout file aside -> source_unavailable + unverified candidate -> MUST be unavailable (ok=False)!
        moved_roll = self.root / "moved-rollout.jsonl"
        shutil.move(str(rollout), str(moved_roll))
        try:
            with self.assertRaises(lc.ProbeB1Error) as c_roll:
                lc.run_probe_b1(
                    runtime_dir=runtime_dir,
                    server_argv=plist_doc["ProgramArguments"],
                    python_bin=Path(profile["python_bin"]),
                    env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
                )
            res_roll = c_roll.exception.result
            self.assertFalse(res_roll["ok"])
            self.assertEqual(res_roll["source_sample_states"]["codex"], "unavailable")
            self.assertEqual(res_roll["scanned_message_bodies"], 0)
            self.assertFalse(res_roll["history_notes"]["codex"]["coverage_complete"])

            # Verify unavailable state propagates through write_host_probe_attestation with all_passed=False
            att_p = lc.write_host_probe_attestation(
                self.root,
                host_id="r3-host",
                pid=1111,
                runtime_fingerprint="a" * 64,
                host_security_boundary_digest="b" * 64,
                upgrade_tier="tier0_patch",
                probe_b1=res_roll,
                probe_b2={"ok": True, "tier": "14", "tool_count": 14, "observed_tool_schema_digest": "c" * 64},
                external_https_ok=True,
                tunnel_pid_preserved=True,
                policy_preserved_untouched=True,
                external_mcp_401_ok=True,
                external_oauth_discovery_ok=True,
            )
            att = json.loads(att_p.read_text(encoding="utf-8"))
            self.assertEqual(att["source_sample_states"]["codex"], "unavailable")
            self.assertFalse(att["all_passed"])

            # Also verify v1 mode moving ONLY rollout file -> coverage_unverified -> unavailable (ok=False)!
            v1_dir = self.root / "v1-unavail"
            v1_dir.mkdir(mode=0o700)
            v1_proj = v1_dir / "projects.json"
            v1_hist = v1_dir / "history.json"
            lc.atomic_write_json(v1_proj, {"projects": [{"id": "alpha", "name": "Alpha", "root": str(proj_dir.resolve()), "exclude": ["private"]}]}, mode=0o600)
            lc.atomic_write_json(v1_hist, {
                "version": 2,
                "codex_home": str(codex_dir.resolve()),
                "state_db": "state_5.sqlite",
                "inherit_projects": True,
                "threads": [],
                "denied_threads": [],
            }, mode=0o600)
            v1_argv = [
                profile["python_bin"], "-B", str(runtime_dir / "run_release.py"),
                "--access-config", str(base_dir / "private" / "access.local.json"),
                "--config", str(v1_proj),
                "--history-config", str(v1_hist),
                "--history-policy-mode", "v1",
                "--file-config", str(base_dir / "private" / "original-files.local.json"),
                "--file-inspection-only",
            ]
            with self.assertRaises(lc.ProbeB1Error) as c_v1_roll:
                lc.run_probe_b1(
                    runtime_dir=runtime_dir,
                    server_argv=v1_argv,
                    python_bin=Path(profile["python_bin"]),
                    env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
                )
            self.assertFalse(c_v1_roll.exception.result["ok"])
            self.assertEqual(c_v1_roll.exception.result["source_sample_states"]["codex"], "unavailable")
        finally:
            shutil.move(str(moved_roll), str(rollout))

    def test_r3_p1_04_oauth_issuer_resource_binding_and_affirmative_attestation(self) -> None:
        class _Resp:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self._body = body

            def read(self, size: int = -1) -> bytes:
                return self._body if size < 0 else self._body[:size]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def _make_opener(meta_doc: dict):
            def _open(req, timeout=8.0):
                if req.full_url.endswith("/mcp"):
                    raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, io.BytesIO(b"{}"))
                return _Resp(200, json.dumps(meta_doc).encode("utf-8"))
            return _open

        timing = lc.TimingTracker("verify", "noop")
        # 1) Empty-host issuer ("https://") MUST be rejected!
        with self.assertRaises(lc.ExternalHttpsProbeError) as c_empty_host:
            lc.probe_external_https(
                "mcp-r3.example.com",
                timing=timing,
                attempts=1,
                opener=_make_opener({"resource": "https://mcp-r3.example.com/mcp", "authorization_servers": ["https://"]}),
            )
        self.assertTrue(c_empty_host.exception.mcp_401_ok)
        self.assertFalse(c_empty_host.exception.oauth_discovery_ok)

        # 2) Mismatched resource host MUST be rejected!
        with self.assertRaises(lc.ExternalHttpsProbeError) as c_bad_res:
            lc.probe_external_https(
                "mcp-r3.example.com",
                timing=timing,
                attempts=1,
                opener=_make_opener({"resource": "https://other-host.example.com/mcp", "authorization_servers": ["https://team.cloudflareaccess.com"]}),
            )
        self.assertFalse(c_bad_res.exception.oauth_discovery_ok)

        # 3) Missing resource MUST be rejected!
        with self.assertRaises(lc.ExternalHttpsProbeError):
            lc.probe_external_https(
                "mcp-r3.example.com",
                timing=timing,
                attempts=1,
                opener=_make_opener({"authorization_servers": ["https://team.cloudflareaccess.com"]}),
            )

        # 4) Valid RFC 9728 issuer + resource binding MUST succeed!
        ok_res = lc.probe_external_https(
            "mcp-r3.example.com",
            timing=timing,
            attempts=1,
            opener=_make_opener({"resource": "https://mcp-r3.example.com/mcp", "authorization_servers": ["https://team.cloudflareaccess.com"]}),
        )
        self.assertTrue(ok_res["ok"] and ok_res["mcp_401_ok"] and ok_res["oauth_discovery_ok"])

        # 5) Attestation writer MUST require affirmative True for BOTH split HTTPS flags AND all 3 negative checks!
        base_b1 = {
            "ok": True,
            "projects_checked": 1,
            "sources_checked": ["codex"],
            "source_sample_states": {"codex": "inspected"},
            "scanned_message_bodies": 2,
            "redaction_leaks_found": 0,
            "negative_checks_passed": ["unauthorized_project_isolation", "private_exclude_isolation", "revocation_and_denied_threads"],
        }
        base_b2 = {"ok": True, "tier": "14", "tool_count": 14, "observed_tool_schema_digest": "c" * 64}
        for label, mcp_flag, oauth_flag, negs, want in (
            ("both_none", None, None, base_b1["negative_checks_passed"], False),
            ("oauth_none", True, None, base_b1["negative_checks_passed"], False),
            ("only_two_negs", True, True, ["unauthorized_project_isolation", "private_exclude_isolation"], False),
            ("all_affirmative", True, True, base_b1["negative_checks_passed"], True),
        ):
            b1_case = {**base_b1, "negative_checks_passed": list(negs)}
            p = lc.write_host_probe_attestation(
                self.root,
                host_id="r3-att",
                pid=999,
                runtime_fingerprint="a" * 64,
                host_security_boundary_digest="b" * 64,
                upgrade_tier="tier0_patch",
                probe_b1=b1_case,
                probe_b2=base_b2,
                external_https_ok=True,
                tunnel_pid_preserved=True,
                policy_preserved_untouched=True,
                external_mcp_401_ok=mcp_flag,
                external_oauth_discovery_ok=oauth_flag,
            )
            doc = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(doc["all_passed"], want, f"case={label}: {doc}")

    def test_r3_p2_01_status_rejects_forged_18_tool_schema_and_fallback_classify_tier(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        forged_rel_dir = self.root / "forged-18-runtime"
        shutil.copytree(runtime_current.resolve(), forged_rel_dir)
        for p in forged_rel_dir.rglob("*"):
            os.chmod(p, 0o700 if p.is_dir() else 0o600)
        os.chmod(forged_rel_dir, 0o700)
        m = json.loads((forged_rel_dir / "manifest.json").read_bytes())
        m["tool_schema_digests"]["18"] = "0" * 64
        (forged_rel_dir / "manifest.json").write_bytes(lc._manifest_json(m))
        lc.atomic_swap_symlink(runtime_current, forged_rel_dir)

        svc = _FakeServiceController(initial_runtime_dir=forged_rel_dir.resolve(), origin_port=8766)
        svc.bind_runtime_link(runtime_current)
        st = lc.cmd_status(
            lc.build_parser().parse_args(["status", "--profile", str(profile_path), "--releases", str(releases_path), "--json"]),
            service=svc,
        )
        self.assertFalse(st["ok"], st)
        self.assertFalse(st["up_to_date"], st)
        self.assertFalse(st["integrity_ok"], st)
        self.assertIn("tool_schema_digests", st.get("error", ""))

        # Subprocess `status` MUST exit 1 on forged 18-tool schema digest
        proc = subprocess.run(
            [
                sys.executable, "-B", str(REPO_ROOT / "tools" / "mcp_lifecycle.py"),
                "status", "--profile", str(profile_path), "--releases", str(releases_path), "--skip-launchd", "--json",
            ],
            capture_output=True, text=True, env=lc._py_env(), timeout=30,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(json.loads(proc.stdout)["up_to_date"])

        # Fallback classify_tier() (without ops.releases) MUST fail closed to tier2_major when summary omits files & unmapped digests
        prev_sum = {k: v for k, v in self.v066_manifest.items() if k != "files"}
        next_sum = {k: v for k, v in self.v067_tier0_manifest.items() if k != "files"}
        with patch.dict(sys.modules, {"ops.releases": None}):
            t_fb = lc.classify_tier(prev_sum, next_sum, plist_changed=False)
        self.assertEqual(t_fb["tier"], "tier2_major", t_fb)
        self.assertIn("unmapped_entrypoints_unverifiable_from_summary", t_fb["reasons"])

    def test_r3_p2_02_b1_real_project_and_worktree_roots_and_b2_refusal(self) -> None:
        profile_path, base_dir, _releases_path = self._setup_immutable_v066_sandbox()
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_doc = plistlib.loads(Path(profile["origin_plist"]).read_bytes())
        runtime_dir = Path(profile["runtime_dir"]).resolve()
        proj_dir = (self.root / "chaos-workspaces" / "alpha").resolve()

        # Add a real linked git worktree to verify B1 yields BOTH main repo AND linked worktree roots!
        wt_dir = (self.root / "chaos-workspaces" / "alpha-wt").resolve()
        _git(proj_dir, "worktree", "add", "-b", "wt-branch", str(wt_dir))
        self.addCleanup(lambda: subprocess.run(["git", "-C", str(proj_dir), "worktree", "remove", "--force", str(wt_dir)], capture_output=True))

        b1 = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=Path(profile["python_bin"]),
            env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
        )
        self.assertTrue(b1["ok"])
        self.assertTrue(b1["project_roots_inventory_verified"])
        self.assertIn(str(proj_dir), b1["project_roots"])
        self.assertIn(str(wt_dir), b1["project_roots"])

        # Direct real v2 descriptor test: _load_trusted_host_project_roots MUST read `generation_directory` + git worktrees!
        loaded_roots = [str(p) for p in lc._load_trusted_host_project_roots(plist_doc["ProgramArguments"])]
        self.assertIn(str(proj_dir), loaded_roots)
        self.assertIn(str(wt_dir), loaded_roots)

        # Selector MUST reject any temp parent inside either the project root OR its linked worktree!
        forbidden_paths = [Path(p) for p in b1["project_roots"]]
        with patch.object(lc.tempfile, "gettempdir", return_value=str(wt_dir / "nested-tmp")), patch.object(
            lc, "paths_overlap", side_effect=lambda a, b: True if Path(a).resolve() == Path("/private/tmp").resolve() else lc.Path(a).resolve().is_relative_to(Path(b).resolve()) or Path(b).resolve().is_relative_to(Path(a).resolve())
        ):
            (wt_dir / "nested-tmp").mkdir(exist_ok=True)
            with self.assertRaises(RuntimeError) as c_b2:
                lc._select_same_volume_sandbox_parent(self.root, forbidden_paths)
        self.assertIn("probe_b2_unavailable", str(c_b2.exception))

        # run_probe_b2 with extra_forbidden_roots=None and unreadable policy argv MUST fail closed!
        with self.assertRaises(RuntimeError) as c_inv:
            lc.run_probe_b2(
                runtime_dir=runtime_dir,
                server_argv=[profile["python_bin"], "-B", "run_release.py", "--history-policy-mode", "v2", "--agent-history-config", str(self.root / "nonexistent-policy.json")],
                python_bin=Path(profile["python_bin"]),
                reference_dir=self.root,
                extra_forbidden_roots=None,
            )
        self.assertIn("probe_b2_unavailable", str(c_inv.exception))

    def test_r3_p2_03_pax_extended_header_and_gzip_bomb_rejected_pre_parser(self) -> None:
        # 1) Synthetic gzipped PAX archive carrying PAX extended headers MUST be rejected pre-parser!
        pax_tar = self.root / "pax-archive.tar.gz"
        with tarfile.open(pax_tar, "w:gz", format=tarfile.PAX_FORMAT) as tf:
            info = tarfile.TarInfo(name="hello.txt")
            info.size = 1
            info.pax_headers = {"comment": "X" * 300}
            tf.addfile(info, io.BytesIO(b"a"))
        with self.assertRaises(RuntimeError) as c_pax:
            lc.extract_release_tarball(pax_tar, self.root / "out-pax")
        self.assertIn("PAX/extended tar header", str(c_pax.exception))

        # 2) Compressed gzip bomb expanding past stream cap MUST be rejected while decompressing!
        bomb_tar = self.root / "gzip-bomb.tar.gz"
        with gzip.GzipFile(filename=str(bomb_tar), mode="wb", mtime=0) as gz:
            gz.write(b"\x00" * (256 * 1024))
        with patch.object(lc, "MAX_TARBALL_EXTRACT_BYTES", 1024), patch.object(lc, "MAX_TARBALL_MEMBERS", 2):
            # Build a non-zero gzip bomb so it doesn't stop at two zero blocks!
            bomb_nz = self.root / "gzip-bomb-nz.tar.gz"
            with tarfile.open(bomb_nz, "w:gz", format=tarfile.GNU_FORMAT) as tf:
                payload = b"Z" * (64 * 1024)
                info = tarfile.TarInfo(name="huge.bin")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            with self.assertRaises(RuntimeError) as c_bomb:
                lc.extract_release_tarball(bomb_nz, self.root / "out-bomb")
            self.assertTrue(
                "decompressed stream limit" in str(c_bomb.exception) or "extracted size limit" in str(c_bomb.exception),
                str(c_bomb.exception),
            )

        # 3) Real build_file_release.py pack_tarball() deterministic archive MUST extract cleanly!
        import importlib.util
        bfr_spec = importlib.util.spec_from_file_location("bfr_r3", REPO_ROOT / "versions" / "0.6.6" / "tools" / "build_file_release.py")
        bfr = importlib.util.module_from_spec(bfr_spec)
        bfr_spec.loader.exec_module(bfr)
        real_tar = self.root / "real-v066.tar.gz"
        bfr.pack_tarball(self.v066_cand, real_tar)
        extracted = lc.extract_release_tarball(real_tar, self.root / "out-real-v066")
        self.assertEqual(lc.verify_payload(extracted)["content_fingerprint"], self.v066_manifest["content_fingerprint"])

    def test_r3_p2_04_upgrade_dry_run_zero_persistent_writes_and_r2_note_degraded_noop(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        releases_dir = base_dir / "releases"
        private_dir = base_dir / "private"
        prof = json.loads(profile_path.read_text(encoding="utf-8"))
        snap_path = Path(prof["state_dir"]) / "hosts" / prof["host_id"] / "snapshot.json"
        seq_before = json.loads(snap_path.read_text(encoding="utf-8"))["snapshot_seq"]
        releases_before = sorted(p.name for p in releases_dir.iterdir())
        private_before = sorted(p.name for p in private_dir.iterdir())

        svc = _FakeServiceController(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        svc.bind_runtime_link(runtime_current)

        # 1) Upgrade --dry-run to v0.6.7 MUST NOT write to persistent releases/, private/, or snapshot!
        dry_up = lc.cmd_upgrade(
            lc.build_parser().parse_args([
                "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
                "--version", "0.6.7", "--candidate-dir", str(self.v067_tier0_cand),
                "--skip-git-sync", "--dry-run", "--json",
            ]),
            service=svc,
        )
        self.assertTrue(dry_up["ok"] and dry_up["dry_run"])
        self.assertEqual(sorted(p.name for p in releases_dir.iterdir()), releases_before)
        self.assertEqual(sorted(p.name for p in private_dir.iterdir()), private_before)
        self.assertEqual(json.loads(snap_path.read_text(encoding="utf-8"))["snapshot_seq"], seq_before)

        # 2) No-op --dry-run on matching v0.6.6 MUST NOT increment snapshot_seq!
        dry_noop = lc.cmd_upgrade(
            lc.build_parser().parse_args([
                "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
                "--version", "0.6.6", "--skip-git-sync", "--dry-run", "--json",
            ]),
            service=svc,
        )
        self.assertTrue(dry_noop["ok"] and dry_noop["dry_run"] and dry_noop["idempotent_noop"])
        self.assertEqual(json.loads(snap_path.read_text(encoding="utf-8"))["snapshot_seq"], seq_before)

        # 3) R2-Note: Degraded no-op upgrade with top-level ops_res["health"] (matching real refresh_host_ops() shape!)
        degraded_ops = {
            "ok": False,
            "snapshot_seq": seq_before + 1,
            "health": {"ok": False, "issues": ["tunnel_service_down"]},
        }
        with patch.object(lc, "call_ops_refresh", return_value=degraded_ops):
            noop_deg = lc.cmd_upgrade(
                lc.build_parser().parse_args([
                    "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
                    "--version", "0.6.6", "--skip-git-sync", "--json",
                ]),
                service=svc,
            )
        self.assertFalse(noop_deg["ok"], noop_deg)
        self.assertTrue(noop_deg["idempotent_noop"])
        self.assertTrue(noop_deg["package_up_to_date"])
        self.assertEqual(noop_deg["restarts_required"], 0)
        self.assertFalse(noop_deg["health_ok"])
        self.assertIn("tunnel_service_down", noop_deg["health_issues"])
        self.assertNotIn("verified", noop_deg["next_step"].lower())

    def test_r3_p2_05_double_failure_and_persistent_storage_fault_recovery_reporting(self) -> None:
        # Case A: Persistent storage fault during auto-rollback leaves candidate on disk!
        # Receipt MUST NOT claim previous fingerprint was restored; must preserve primary + recovery errors & actual observed fp!
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        svc = _FakeServiceController(
            initial_runtime_dir=runtime_current.resolve(),
            origin_port=8766,
            crash_on_runtime_fingerprints={self.v067_tier0_manifest["content_fingerprint"]},
        )
        svc.bind_runtime_link(runtime_current)
        orig_restart = svc.restart_origin_and_verify
        svc.restart_origin_and_verify = lambda *a, **kw: orig_restart(*a, **{**kw, "timeout_s": 0.15})  # type: ignore[method-assign]

        real_swap = lc.atomic_swap_symlink
        swap_count = {"n": 0}

        def fail_on_rollback_swap(link_path: Path, target_dir: Path) -> None:
            swap_count["n"] += 1
            # Swaps 1 & 2 are `previous` + `current` during cutover; swap 3 is rollback attempting to restore `current`
            if swap_count["n"] >= 3:
                raise OSError("persistent storage fault during rollback symlink restore")
            return real_swap(link_path, target_dir)

        with patch.object(lc, "atomic_swap_symlink", side_effect=fail_on_rollback_swap):
            res = lc.cmd_upgrade(
                lc.build_parser().parse_args([
                    "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
                    "--version", "0.6.7", "--candidate-dir", str(self.v067_tier0_cand),
                    "--skip-git-sync", "--skip-external-https", "--yes", "--json",
                ]),
                service=svc,
            )
        self.assertFalse(res["ok"])
        self.assertFalse(res["auto_rolled_back"])
        self.assertTrue(res["primary_error"])
        self.assertIn("persistent storage fault", res["recovery_error"])
        self.assertEqual(len(res["errors"]), 2)
        self.assertEqual(res["intended_target_fingerprint"], self.v066_manifest["content_fingerprint"])
        self.assertEqual(res["observed_on_disk_fingerprint"], self.v067_tier0_manifest["content_fingerprint"])
        self.assertFalse(res["on_disk_restored"])
        self.assertFalse(res["serving_confirmed"])
        receipt = json.loads(Path(res["rollback_receipt_path"]).read_text(encoding="utf-8"))
        self.assertIsNone(receipt["restored_fingerprint"])
        self.assertEqual(receipt["observed_on_disk_fingerprint"], self.v067_tier0_manifest["content_fingerprint"])
        self.assertFalse(receipt["serving_confirmed"])

        # Case B: Manual `rollback` double failure (both rollback restart AND recovery restart fail!)
        # Restore current to v0.6.7 with previous=v0.6.6 cleanly, then fail ALL restarts during `cmd_rollback`!
        svc2 = _FakeServiceController(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        svc2.bind_runtime_link(runtime_current)
        call_n = {"n": 0}

        def fail_both_restarts(*a, **kw):
            call_n["n"] += 1
            if call_n["n"] == 1:
                raise RuntimeError("primary rollback start failed")
            raise RuntimeError("secondary recovery start also failed")

        svc2.restart_origin_and_verify = fail_both_restarts  # type: ignore[method-assign]
        with self.assertRaises(lc.RollbackRecoveryError) as c_dbl:
            lc.cmd_rollback(
                lc.build_parser().parse_args([
                    "rollback", "--profile", str(profile_path), "--releases", str(releases_path), "--yes", "--json",
                ]),
                service=svc2,
            )
        err = c_dbl.exception
        self.assertNotIn("reverted to prior state", str(err))
        self.assertIn("primary rollback start failed", err.details["primary_error"])
        self.assertIn("secondary recovery start also failed", err.details["recovery_error"])
        self.assertEqual(len(err.details["errors"]), 2)
        self.assertTrue(err.details["on_disk_restored"])
        self.assertFalse(err.details["serving_confirmed"])
        self.assertFalse(err.details["reverted_cleanly"])

    def test_r4_p2_01_b2_fallback_directory_project_nested_worktree_and_git_timeout(self) -> None:
        # Authorized directory project (no top-level .git) containing a nested git repo with an external linked worktree!
        dir_proj = (self.root / "dir-workspace").resolve()
        nested_repo = dir_proj / "nested" / "subrepo"
        nested_repo.mkdir(parents=True)
        (nested_repo / "README.md").write_text("# nested repo\n", encoding="utf-8")
        _git(nested_repo, "init", "-b", "main")
        _git(nested_repo, "config", "user.email", "tester@example.com")
        _git(nested_repo, "config", "user.name", "Tester")
        _git(nested_repo, "add", "README.md")
        _git(nested_repo, "commit", "-m", "init nested")

        linked_wt = (self.root / "external-linked-wt").resolve()
        _git(nested_repo, "worktree", "add", "-b", "ext-wt", str(linked_wt))
        self.addCleanup(
            lambda: subprocess.run(
                ["git", "-C", str(nested_repo), "worktree", "remove", "--force", str(linked_wt)],
                capture_output=True,
            )
        )

        # Construct real v2 descriptor + store AND v1 --config pointing to dir_proj
        v2_store = self.root / "dir-proj-v2-store"
        (v2_store / "generations").mkdir(parents=True)
        gen_id = "g" * 64
        (v2_store / "generations" / f"{gen_id}.json").write_text(
            json.dumps({"document": {"version": 2, "projects": [{"id": "dirproj", "root": str(dir_proj)}]}}),
            encoding="utf-8",
        )
        (v2_store / "active.json").write_text(json.dumps({"generation_id": gen_id}), encoding="utf-8")
        v2_desc = self.root / "dir-proj-policy.json"
        v2_desc.write_text(json.dumps({"generation_directory": str(v2_store)}), encoding="utf-8")
        v2_argv = [
            sys.executable, "-B", "run_release.py",
            "--history-policy-mode", "v2", "--agent-history-config", str(v2_desc),
        ]

        v1_cfg = self.root / "dir-proj-v1-config.json"
        v1_cfg.write_text(json.dumps({"projects": [{"id": "dirproj", "root": str(dir_proj)}]}), encoding="utf-8")
        v1_argv = [sys.executable, "-B", "run_release.py", "--config", str(v1_cfg)]

        for label, argv in (("v2", v2_argv), ("v1", v1_argv)):
            loaded = [str(p) for p in lc._load_trusted_host_project_roots(argv)]
            self.assertIn(str(dir_proj), loaded, f"{label}: missing dir_proj in {loaded}")
            self.assertIn(str(nested_repo.resolve()), loaded, f"{label}: missing nested_repo in {loaded}")
            self.assertIn(str(linked_wt), loaded, f"{label}: missing linked_wt in {loaded}")

        # _select_same_volume_sandbox_parent MUST reject a temp parent inside the linked worktree of the nested repo!
        forbidden_paths = lc._load_trusted_host_project_roots(v2_argv)
        nested_tmp = linked_wt / "nested-tmp"
        nested_tmp.mkdir(exist_ok=True)
        with patch.object(lc.tempfile, "gettempdir", return_value=str(nested_tmp)), patch.object(
            lc,
            "paths_overlap",
            side_effect=lambda a, b: True
            if Path(a).resolve() == Path("/private/tmp").resolve()
            else (
                Path(a).resolve().is_relative_to(Path(b).resolve())
                or Path(b).resolve().is_relative_to(Path(a).resolve())
            ),
        ):
            with self.assertRaises(RuntimeError) as c_sel:
                lc._select_same_volume_sandbox_parent(self.root, forbidden_paths)
        self.assertIn("probe_b2_unavailable", str(c_sel.exception))

        # git worktree enumeration timeout MUST fail closed (never silently return a 1-root list!)
        real_run = lc.subprocess.run

        def timeout_on_worktree(cmd, *a, **kw):
            if isinstance(cmd, (list, tuple)) and "worktree" in cmd:
                raise subprocess.TimeoutExpired(cmd=list(cmd), timeout=5)
            return real_run(cmd, *a, **kw)

        with patch.object(lc.subprocess, "run", side_effect=timeout_on_worktree):
            with self.assertRaises(RuntimeError) as c_to:
                lc._load_trusted_host_project_roots(v2_argv)
        self.assertIn("probe_b2_unavailable", str(c_to.exception))

        # Non-zero git worktree exit code MUST ALSO fail closed!
        def fail_on_worktree(cmd, *a, **kw):
            if isinstance(cmd, (list, tuple)) and "worktree" in cmd:
                return subprocess.CompletedProcess(list(cmd), 128, "", "fatal: corrupted worktree metadata")
            return real_run(cmd, *a, **kw)

        with patch.object(lc.subprocess, "run", side_effect=fail_on_worktree):
            with self.assertRaises(RuntimeError) as c_rc:
                lc._load_trusted_host_project_roots(v2_argv)
        self.assertIn("probe_b2_unavailable", str(c_rc.exception))

    def test_r4_p2_02_default_dry_run_checkout_readonly_legacy_ds_store_and_forged_schema(self) -> None:
        # (a) Default `cmd_upgrade --dry-run` (WITHOUT --skip-git-sync!) MUST leave consumer checkout AND `.git/` byte-identical!
        profile_path, base_dir, _releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"
        bare_remote = self.root / "r4-origin.git"
        _git(self.root, "init", "--bare", "-b", "main", str(bare_remote))

        work_push = self.root / "r4-push-work"
        _git(self.root, "clone", str(bare_remote), str(work_push))
        _git(work_push, "config", "user.email", "tester@example.com")
        _git(work_push, "config", "user.name", "Tester")
        _git(work_push, "checkout", "-B", "main")
        rel_v066 = json.loads(self._write_test_releases_json("0.6.6").read_text(encoding="utf-8"))
        (work_push / "RELEASES.json").write_text(json.dumps(rel_v066, indent=2) + "\n", encoding="utf-8")
        _git(work_push, "add", "RELEASES.json")
        _git(work_push, "commit", "-m", "initial 0.6.6 releases")
        _git(work_push, "push", "-u", "origin", "main")

        consumer_repo = self.root / "r4-consumer-repo"
        _git(self.root, "clone", "--branch", "main", str(bare_remote), str(consumer_repo))

        # Advance origin/main by 1 commit with new file + current_stable=0.6.7
        rel_v067 = json.loads(
            self._write_test_releases_json(
                "0.6.7",
                extra_entries={"0.6.7": self._make_release_entry("0.6.7", self.v067_tier0_manifest)},
            ).read_text(encoding="utf-8")
        )
        (work_push / "RELEASES.json").write_text(json.dumps(rel_v067, indent=2) + "\n", encoding="utf-8")
        (work_push / "upstream-marker.txt").write_text("only-on-origin-main\n", encoding="utf-8")
        _git(work_push, "add", "RELEASES.json", "upstream-marker.txt")
        _git(work_push, "commit", "-m", "advance origin main to 0.6.7")
        _git(work_push, "push", "origin", "main")

        # Point consumer host profile at consumer_repo
        prof = json.loads(profile_path.read_text(encoding="utf-8"))
        prof["repo_dir"] = str(consumer_repo)
        lc.atomic_write_json(profile_path, prof, mode=0o600)

        def _snapshot_tree(root_dir: Path) -> dict[str, str]:
            snap: dict[str, str] = {}
            for p in sorted(root_dir.rglob("*")):
                if p.is_file() and not p.is_symlink():
                    snap[p.relative_to(root_dir).as_posix()] = lc.sha256_bytes(p.read_bytes())
            return snap

        tree_before = _snapshot_tree(consumer_repo)
        head_before = _git(consumer_repo, "rev-parse", "HEAD")
        dry_tmp_before = set(Path("/private/tmp").glob("peters-dry-sync-*"))

        svc = _FakeServiceController(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        svc.bind_runtime_link(runtime_current)

        # Default upgrade --dry-run (NO --skip-git-sync, NO --releases!): resolves 0.6.7 from origin/main read-only preview!
        dry_adv = lc.cmd_upgrade(
            lc.build_parser().parse_args([
                "upgrade", "--profile", str(profile_path),
                "--candidate-dir", str(self.v067_tier0_cand),
                "--dry-run", "--json",
            ]),
            service=svc,
        )
        self.assertTrue(dry_adv["ok"] and dry_adv["dry_run"], dry_adv)
        self.assertEqual(dry_adv["target_version"], "0.6.7")
        self.assertEqual(dry_adv["target_fingerprint"], self.v067_tier0_manifest["content_fingerprint"])
        self.assertEqual(_git(consumer_repo, "rev-parse", "HEAD"), head_before)
        self.assertFalse((consumer_repo / "upstream-marker.txt").exists())
        self.assertEqual(_snapshot_tree(consumer_repo), tree_before)
        self.assertEqual(set(Path("/private/tmp").glob("peters-dry-sync-*")), dry_tmp_before)

        # No-op default --dry-run (NO --skip-git-sync) MUST ALSO leave checkout & .git/ byte-identical!
        dry_noop = lc.cmd_upgrade(
            lc.build_parser().parse_args([
                "upgrade", "--profile", str(profile_path), "--version", "0.6.6", "--dry-run", "--json",
            ]),
            service=svc,
        )
        self.assertTrue(dry_noop["ok"] and dry_noop["dry_run"] and dry_noop["idempotent_noop"], dry_noop)
        self.assertEqual(_snapshot_tree(consumer_repo), tree_before)
        self.assertEqual(set(Path("/private/tmp").glob("peters-dry-sync-*")), dry_tmp_before)

        # (b) Legacy v0.6.5 host with regular `.DS_Store` in `runtime/`: dry-run succeeds AND leaves `.DS_Store` untouched;
        # symlinked `.DS_Store` STILL fails closed!
        leg_profile, leg_base, leg_svc, _audit = self._build_legacy_v065_host()
        leg_releases = self._write_test_releases_json("0.6.6")
        ds_path = leg_base / "runtime" / ".DS_Store"
        self.assertTrue(ds_path.is_file() and not ds_path.is_symlink())
        ds_bytes_before = ds_path.read_bytes()

        leg_dry = lc.cmd_upgrade(
            lc.build_parser().parse_args([
                "upgrade", "--profile", str(leg_profile), "--releases", str(leg_releases),
                "--version", "0.6.6", "--candidate-dir", str(self.v066_cand),
                "--skip-git-sync", "--dry-run", "--json",
            ]),
            service=leg_svc,
        )
        self.assertTrue(leg_dry["ok"] and leg_dry["dry_run"], leg_dry)
        self.assertTrue(ds_path.is_file() and not ds_path.is_symlink())
        self.assertEqual(ds_path.read_bytes(), ds_bytes_before)

        # Symlinked .DS_Store inside legacy runtime/ MUST STILL FAIL even on dry-run!
        ds_path.unlink()
        ds_target = self.root / "ds-link-target"
        ds_target.write_bytes(b"symlinked-ds")
        os.symlink(ds_target, ds_path)
        with self.assertRaises(RuntimeError) as c_sym:
            lc.cmd_upgrade(
                lc.build_parser().parse_args([
                    "upgrade", "--profile", str(leg_profile), "--releases", str(leg_releases),
                    "--version", "0.6.6", "--candidate-dir", str(self.v066_cand),
                    "--skip-git-sync", "--dry-run", "--json",
                ]),
                service=leg_svc,
            )
        self.assertIn("Unexpected symlink inside payload", str(c_sym.exception))

        # (c) Forged 18-tool schema digest at approved payload fingerprint MUST FAIL on `upgrade --dry-run` no-op!
        forged_dir = self.root / "forged-18-dryrun"
        shutil.copytree(runtime_current.resolve(), forged_dir)
        for p in forged_dir.rglob("*"):
            os.chmod(p, 0o700 if p.is_dir() else 0o600)
        os.chmod(forged_dir, 0o700)
        m = json.loads((forged_dir / "manifest.json").read_bytes())
        m["tool_schema_digests"]["18"] = "0" * 64
        (forged_dir / "manifest.json").write_bytes(lc._manifest_json(m))
        lc.atomic_swap_symlink(runtime_current, forged_dir)
        svc_forged = _FakeServiceController(initial_runtime_dir=forged_dir.resolve(), origin_port=8766)
        svc_forged.bind_runtime_link(runtime_current)
        with self.assertRaises(RuntimeError) as c_forged:
            lc.cmd_upgrade(
                lc.build_parser().parse_args([
                    "upgrade", "--profile", str(profile_path), "--releases", str(leg_releases),
                    "--version", "0.6.6", "--skip-git-sync", "--dry-run", "--json",
                ]),
                service=svc_forged,
            )
        self.assertIn("tool_schema_digests", str(c_forged.exception))

    def test_r4_p2_03_skip_launchd_rollback_records_serving_confirmed_false(self) -> None:
        # (a) `cmd_upgrade --skip-launchd` auto-rollback MUST report on_disk_restored=True,
        # service_check_skipped=True, serving_status="skipped", and serving_confirmed=False!
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"

        with patch.object(lc, "run_probe_b1", side_effect=RuntimeError("injected_b1_failure_skip_launchd")):
            res = lc.cmd_upgrade(
                lc.build_parser().parse_args([
                    "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
                    "--version", "0.6.7", "--candidate-dir", str(self.v067_tier0_cand),
                    "--skip-launchd", "--skip-git-sync", "--skip-external-https", "--yes", "--json",
                ]),
            )
        self.assertFalse(res["ok"], res)
        self.assertTrue(res["auto_rolled_back"], res)
        self.assertTrue(res["on_disk_restored"], res)
        self.assertEqual(res["observed_on_disk_fingerprint"], self.v066_manifest["content_fingerprint"])
        self.assertTrue(res["service_check_skipped"], res)
        self.assertEqual(res["serving_status"], "skipped")
        self.assertFalse(res["serving_confirmed"], res)
        self.assertTrue(res["rollback"]["service"]["skipped"])
        receipt = json.loads(Path(res["rollback_receipt_path"]).read_text(encoding="utf-8"))
        self.assertTrue(receipt["on_disk_restored"])
        self.assertTrue(receipt["service_check_skipped"])
        self.assertEqual(receipt["serving_status"], "skipped")
        self.assertFalse(receipt["serving_confirmed"])
        self.assertEqual(receipt["restored_fingerprint"], self.v066_manifest["content_fingerprint"])
        report_text = lc.format_human_report(res)
        self.assertIn("service check skipped", report_text.lower())
        self.assertNotIn("serving confirmed", report_text.lower())

        # (b) `cmd_rollback --skip-launchd` failure recovery MUST ALSO set serving_confirmed=False!
        # First perform a clean --skip-launchd upgrade to v0.6.7 so `previous` points to v0.6.6.
        up_ok = lc.cmd_upgrade(
            lc.build_parser().parse_args([
                "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
                "--version", "0.6.7", "--candidate-dir", str(self.v067_tier0_cand),
                "--skip-launchd", "--skip-git-sync", "--skip-external-https", "--yes", "--json",
            ]),
        )
        self.assertTrue(up_ok["ok"], up_ok)
        self.assertEqual(lc.verify_payload(runtime_current.resolve())["content_fingerprint"], self.v067_tier0_manifest["content_fingerprint"])

        real_load_profile = lc._load_profile_dict
        load_calls = {"n": 0}

        def fail_on_post_rollback_check(p: Path) -> dict[str, Any]:
            load_calls["n"] += 1
            doc = real_load_profile(p)
            if load_calls["n"] >= 2:
                doc["python_bin"] = "/nonexistent/mismatched/python"
            return doc

        with patch.object(lc, "_load_profile_dict", side_effect=fail_on_post_rollback_check):
            with self.assertRaises(lc.RollbackRecoveryError) as c_rb:
                lc.cmd_rollback(
                    lc.build_parser().parse_args([
                        "rollback", "--profile", str(profile_path), "--releases", str(releases_path),
                        "--skip-launchd", "--yes", "--json",
                    ]),
                )
        err = c_rb.exception
        self.assertTrue(err.details["on_disk_restored"], err.details)
        self.assertTrue(err.details["reverted_cleanly"], err.details)
        self.assertTrue(err.details["service_check_skipped"], err.details)
        self.assertEqual(err.details["serving_status"], "skipped")
        self.assertFalse(err.details["serving_confirmed"], err.details)
        self.assertTrue(err.details["recovery_service"]["skipped"])
        self.assertIn("serving_confirmed=False", str(err))
        self.assertNotIn("serving confirmed", str(err).lower())

    def test_live_probe_b1_codeg_unsupported_types_and_uninitialized_vs_corrupted_db(self) -> None:
        profile_path, base_dir, _releases_path = self._setup_immutable_v066_sandbox()
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_doc = plistlib.loads(Path(profile["origin_plist"]).read_bytes())
        runtime_dir = Path(profile["runtime_dir"]).resolve()
        proj_dir = self.root / "chaos-workspaces" / "alpha"
        desc_path = base_dir / "private" / "serving-v2" / "policy.json"
        codeg_dir = base_dir / "private" / "history-sources" / "codeg"
        codeg_dir.mkdir(parents=True, exist_ok=True)
        (codeg_dir / "cache").mkdir(exist_ok=True)
        (codeg_dir / "skills").mkdir(exist_ok=True)

        env = lc._py_env({"PYTHONPATH": str(runtime_dir)})
        show_doc = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
            cwd=str(runtime_dir), env=env, text=True,
        ))["document"]
        show_doc["sources"]["codeg"] = {
            "adapter": "codeg",
            "root": str(codeg_dir),
            "format": "0.45.0",
            "enabled": True,
            "instance_id": "probe-codeg-test",
            "denied_threads": [],
        }
        mod_doc = self.root / "enable-codeg-live.json"
        lc.atomic_write_json(mod_doc, show_doc, mode=0o600)
        prev = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview", "--descriptor", str(desc_path), "--document", str(mod_doc)],
            cwd=str(runtime_dir), env=env, text=True,
        ))
        prev_file = self.root / "enable-codeg-live-prev.json"
        lc.atomic_write_json(prev_file, prev, mode=0o600)
        subprocess.run(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate", "--descriptor", str(desc_path), "--preview", str(prev_file), "--preview-sha256", prev["sha256"]],
            cwd=str(runtime_dir), env=env, check=True, capture_output=True, text=True,
        )

        # Case A: Uninitialized Codeg root (cache/skills only, no codeg.db) -> absent (uninitialized_local_store)
        b1_uninit = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=Path(profile["python_bin"]),
            env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
        )
        self.assertTrue(b1_uninit["ok"], b1_uninit)
        self.assertEqual(b1_uninit["source_sample_states"]["codeg"], "absent")
        self.assertEqual(b1_uninit["history_notes"]["codeg"].get("absent_reason"), "uninitialized_local_store")
        self.assertFalse(b1_uninit["history_notes"]["codeg"]["sampled_thread"])

        # Case B: Healthy codeg.db containing ONLY unsupported third-party agent_type -> absent (only_unsupported_agent_types)
        db_path = codeg_dir / "codeg.db"
        with sqlite3.connect(db_path) as db:
            db.execute(
                "CREATE TABLE folder (id INTEGER PRIMARY KEY, path TEXT, parent_id INTEGER, kind TEXT, deleted_at TEXT)"
            )
            db.execute(
                "CREATE TABLE conversation (id INTEGER PRIMARY KEY, folder_id INTEGER, parent_id INTEGER, kind TEXT, "
                "deleted_at TEXT, title TEXT, updated_at TEXT, agent_type TEXT, external_id TEXT, origin_cwd TEXT)"
            )
            db.execute("INSERT INTO folder VALUES (1, ?, NULL, 'regular', NULL)", (str(proj_dir.resolve()),))
            db.execute(
                "INSERT INTO conversation VALUES (1, 1, NULL, 'regular', NULL, 'AG thread', '2026-12-08T00:00:00Z', 'antigravity', 'ext-1', ?)",
                (str(proj_dir.resolve()),),
            )
            db.commit()
        b1_unsup = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=Path(profile["python_bin"]),
            env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
        )
        self.assertTrue(b1_unsup["ok"], b1_unsup)
        self.assertEqual(b1_unsup["source_sample_states"]["codeg"], "absent")
        self.assertEqual(b1_unsup["history_notes"]["codeg"].get("absent_reason"), "only_unsupported_agent_types")
        self.assertEqual(b1_unsup["history_notes"]["codeg"].get("unsupported_agent_types"), ["antigravity"])
        self.assertFalse(b1_unsup["history_notes"]["codeg"]["sampled_thread"])

        # Case C: Corrupted codeg.db on disk MUST still fail closed as unavailable (ok=False)!
        db_path.write_bytes(b"not a valid sqlite database file at all")
        with self.assertRaises(lc.ProbeB1Error) as c_bad:
            lc.run_probe_b1(
                runtime_dir=runtime_dir,
                server_argv=plist_doc["ProgramArguments"],
                python_bin=Path(profile["python_bin"]),
                env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
            )
        self.assertFalse(c_bad.exception.result["ok"])
        self.assertEqual(c_bad.exception.result["source_sample_states"]["codeg"], "unavailable")

    def test_live_probe_b2_large_directory_project_with_exclude_and_over_4096_dirs(self) -> None:
        ws_root = self.root / "large-dir-proj"
        ws_root.mkdir(mode=0o700)
        excl_dir = ws_root / "excluded_assets"
        excl_dir.mkdir()
        for i in range(60):
            (excl_dir / f"ex_{i}").mkdir()
        # Create 4,150 ordinary subdirs (> old 4096 cap) under a clean subdir + 1 nested git repo with linked worktree
        bulk = ws_root / "research"
        bulk.mkdir()
        for b in range(42):
            sub = bulk / f"bucket_{b:02d}"
            sub.mkdir()
            for j in range(100):
                (sub / f"d_{j:03d}").mkdir()
        nested_repo = ws_root / "nested_repo"
        nested_repo.mkdir()
        subprocess.run(["git", "init", "-q", str(nested_repo)], check=True)
        subprocess.run(["git", "-C", str(nested_repo), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(nested_repo), "config", "user.name", "Test"], check=True)
        (nested_repo / "README.md").write_text("hi\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(nested_repo), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(nested_repo), "commit", "-q", "-m", "init"], check=True)
        linked_wt = self.root / "large-dir-linked-wt"
        subprocess.run(["git", "-C", str(nested_repo), "worktree", "add", "-q", "-b", "wt-large", str(linked_wt)], check=True)

        v1_cfg = self.root / "large-dir-v1-projects.json"
        v1_cfg.write_text(
            json.dumps({"projects": [{"id": "large-dir", "name": "Large", "root": str(ws_root), "exclude": ["excluded_assets"]}]}),
            encoding="utf-8",
        )
        v1_argv = [sys.executable, "-B", "run_release.py", "--config", str(v1_cfg), "--port", "8766"]
        loaded = [str(p) for p in lc._load_trusted_host_project_roots(v1_argv)]
        self.assertIn(str(ws_root.resolve()), loaded)
        self.assertIn(str(nested_repo.resolve()), loaded)
        self.assertIn(str(linked_wt.resolve()), loaded)

        # Verify scan budget guard still fails closed when exceeded
        with patch.object(lc, "_MAX_CONTAINED_SCAN_DIRS", 50):
            with self.assertRaises(RuntimeError) as c_cap:
                lc._load_trusted_host_project_roots(v1_argv)
            self.assertIn("probe_b2_unavailable:directory_project_scan_budget_exceeded", str(c_cap.exception))

    def test_issue38_probe_b1_large_codex_multi_worktree_and_qos_timeout_and_stall_fail_closed(self) -> None:
        # 1. Unit verification of QoS-aware timeout resolver & validation
        with patch.object(lc, "detect_qos", return_value="normal"):
            self.assertEqual(lc.resolve_probe_b1_source_timeout(None), lc.DEFAULT_PROBE_B1_SOURCE_TIMEOUT_S)
            self.assertEqual(lc.resolve_probe_b1_source_timeout(3.25), 3.25)
        with patch.object(lc, "detect_qos", return_value="background"):
            self.assertEqual(
                lc.resolve_probe_b1_source_timeout(None),
                lc.DEFAULT_PROBE_B1_SOURCE_TIMEOUT_S * lc.BG_QOS_PROBE_B1_TIMEOUT_MULTIPLIER,
            )
            self.assertEqual(lc.resolve_probe_b1_source_timeout(0.5), 0.5)
        with self.assertRaises(ValueError):
            lc.resolve_probe_b1_source_timeout(0.0)
        with self.assertRaises(ValueError):
            lc.resolve_probe_b1_source_timeout(-1.0)

        # 2. Multi-worktree + 6,500-row Codex SQLite fixture (1,200 non-archived + 5,300 archived)
        profile_path, base_dir, _releases_path = self._setup_immutable_v066_sandbox()
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_doc = plistlib.loads(Path(profile["origin_plist"]).read_bytes())
        runtime_dir = Path(profile["runtime_dir"]).resolve()
        proj_dir = self.root / "chaos-workspaces" / "alpha"
        desc_path = base_dir / "private" / "serving-v2" / "policy.json"
        codex_dir = base_dir / "private" / "history-sources" / "codex"
        codex_dir.mkdir(parents=True, exist_ok=True)
        (codex_dir / "sessions").mkdir(parents=True, exist_ok=True)

        # Add linked worktrees on the authorized repo to mirror multi-worktree consumer hosts
        for idx in range(4):
            wt_dir = self.root / f"issue38-wt-{idx}"
            subprocess.run(
                ["git", "-C", str(proj_dir), "worktree", "add", "-q", "-b", f"issue38-wt-{idx}", str(wt_dir)],
                check=True,
            )

        # Enable codex and codeg (2 enabled sources -> verify _configuration runs ONCE per project)
        env = lc._py_env({"PYTHONPATH": str(runtime_dir)})
        show_doc = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
            cwd=str(runtime_dir), env=env, text=True,
        ))["document"]
        show_doc["sources"]["codex"]["enabled"] = True
        cg_dir = base_dir / "private" / "history-sources" / "codeg-issue38"
        (cg_dir / "cache").mkdir(parents=True, exist_ok=True)
        show_doc["sources"]["codeg"] = {
            "adapter": "codeg",
            "root": str(cg_dir),
            "format": "0.45.0",
            "enabled": True,
            "instance_id": "probe-issue38-codeg",
            "denied_threads": [],
        }
        mod_doc = self.root / "enable-codex-issue38.json"
        lc.atomic_write_json(mod_doc, show_doc, mode=0o600)
        prev = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview", "--descriptor", str(desc_path), "--document", str(mod_doc)],
            cwd=str(runtime_dir), env=env, text=True,
        ))
        prev_file = self.root / "enable-codex-issue38-prev.json"
        lc.atomic_write_json(prev_file, prev, mode=0o600)
        subprocess.run(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate", "--descriptor", str(desc_path), "--preview", str(prev_file), "--preview-sha256", prev["sha256"]],
            cwd=str(runtime_dir), env=env, check=True, capture_output=True, text=True,
        )

        # Populate 6,500 rows (5,300 archived + 1,199 non-archived outside + 1 real authorized rollout)
        synth_tid = "-".join(("44556677", "8899", "4aaa", "bbbb", "ccddeeff0011"))
        rollout = codex_dir / "sessions" / f"rollout-issue38-{synth_tid}.jsonl"
        ts = "2026-12-08T20:00:00+00:00"
        rollout.write_text("\n".join([
            json.dumps({"timestamp": ts, "type": "session_meta", "payload": {"id": synth_tid, "cwd": str(proj_dir.resolve()), "timestamp": ts}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Issue 38 large db user prompt"}]}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "assistant", "phase": "final", "content": [{"type": "output_text", "text": "Issue 38 large db assistant reply"}]}}),
        ]) + "\n", encoding="utf-8")
        db_path = codex_dir / "state_5.sqlite"
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, updated_at INTEGER, archived INTEGER)")
            bulk_rows = []
            for i in range(6499):
                tid_i = f"{i:08x}-0000-4000-8000-{i:012x}"
                archived_flag = 1 if i < 5300 else 0
                bulk_rows.append((tid_i, str(codex_dir / "sessions" / f"rollout-other-{tid_i}.jsonl"), "/nonexistent/unrelated/project", f"Other thread {i}", 1000 + i, archived_flag))
            bulk_rows.append((synth_tid, str(rollout), str(proj_dir.resolve()), "Issue 38 Target Thread", 999999, 0))
            db.executemany("INSERT INTO threads VALUES (?,?,?,?,?,?)", bulk_rows)
            db.commit()

        # Default run_probe_b1 MUST pass cleanly with pre-warmed scopes & timing metadata
        b1_res = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=Path(profile["python_bin"]),
            env_overrides=dict(plist_doc.get("EnvironmentVariables") or {}),
        )
        self.assertTrue(b1_res["ok"], b1_res)
        self.assertEqual(b1_res["source_sample_states"]["codex"], "inspected")
        self.assertEqual(b1_res["redaction_leaks_found"], 0)
        self.assertGreaterEqual(b1_res["scanned_message_bodies"], 2)
        self.assertIn("config_warmup_ms", b1_res)
        self.assertGreaterEqual(b1_res["config_warmup_ms"], 0.0)
        self.assertIn("elapsed_ms", b1_res["history_notes"]["codex"])
        self.assertGreaterEqual(b1_res["per_source_timeout_s"], lc.DEFAULT_PROBE_B1_SOURCE_TIMEOUT_S)

        # 3. Verify slow startup (>1.5s old limit) passes under default budget, _configuration runs ONCE per project,
        # and a genuinely stalled source still fails closed!
        slow_site = self.root / "issue38-slow-site"
        slow_site.mkdir(mode=0o700)
        cfg_log_path = self.root / "issue38-cfg-calls.log"
        (slow_site / "sitecustomize.py").write_text(
            "import os, time\n"
            "delay = float(os.environ.get('ISSUE38_START_BROWSE_DELAY_S', '0') or '0')\n"
            "cfg_log = os.environ.get('ISSUE38_CFG_LOG', '')\n"
            "if delay > 0 or cfg_log:\n"
            "    import peters_mcp.agent_history as _ah\n"
            "    _orig_cfg = _ah.AgentHistoryCore._configuration\n"
            "    _orig_sb = _ah.AgentHistoryCore._start_browse\n"
            "    def _wrapped_cfg(self, project, actor, policy_actor):\n"
            "        if cfg_log:\n"
            "            with open(cfg_log, 'a', encoding='utf-8') as fh:\n"
            "                fh.write(f'{project}\\n')\n"
            "        return _orig_cfg(self, project, actor, policy_actor)\n"
            "    def _wrapped_sb(self, scope, name, agent):\n"
            "        if name == 'codex' and delay > 0:\n"
            "            step = 0.2\n"
            "            rem = delay\n"
            "            while rem > 0:\n"
            "                time.sleep(min(step, rem))\n"
            "                rem -= step\n"
            "                yield {'phase': 'scanning'}\n"
            "        return (yield from _orig_sb(self, scope, name, agent))\n"
            "    _ah.AgentHistoryCore._configuration = _wrapped_cfg\n"
            "    _ah.AgentHistoryCore._start_browse = _wrapped_sb\n",
            encoding="utf-8",
        )
        base_env = dict(plist_doc.get("EnvironmentVariables") or {})
        slow_env = {
            **base_env,
            "PYTHONPATH": f"{slow_site}{os.pathsep}{runtime_dir}",
            "ISSUE38_START_BROWSE_DELAY_S": "1.8",
            "ISSUE38_CFG_LOG": str(cfg_log_path),
        }
        b1_slow_ok = lc.run_probe_b1(
            runtime_dir=runtime_dir,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=Path(profile["python_bin"]),
            env_overrides=slow_env,
        )
        self.assertTrue(b1_slow_ok["ok"], b1_slow_ok)
        self.assertEqual(b1_slow_ok["source_sample_states"]["codex"], "inspected")
        self.assertGreaterEqual(len(b1_slow_ok["sources_checked"]), 2)
        alpha_cfg_calls = [ln.strip() for ln in cfg_log_path.read_text(encoding="utf-8").splitlines() if ln.strip() == "alpha"]
        self.assertEqual(alpha_cfg_calls, ["alpha"], f"Expected 1 _configuration call for 'alpha' across all sources, got {alpha_cfg_calls}")

        # Genuinely stalled source exceeding explicit budget MUST still fail closed as timed_out (ok=False)!
        stall_env = {**base_env, "PYTHONPATH": f"{slow_site}{os.pathsep}{runtime_dir}", "ISSUE38_START_BROWSE_DELAY_S": "2.0"}
        with self.assertRaises(lc.ProbeB1Error) as c_stall:
            lc.run_probe_b1(
                runtime_dir=runtime_dir,
                server_argv=plist_doc["ProgramArguments"],
                python_bin=Path(profile["python_bin"]),
                env_overrides=stall_env,
                per_source_timeout=0.35,
            )
        self.assertFalse(c_stall.exception.result["ok"])
        self.assertEqual(c_stall.exception.result["source_sample_states"]["codex"], "timed_out")

        # Verify CLI parser accepts --probe-source-timeout on install/upgrade/doctor/verify
        for subcmd, extra in (
            ("install", ["--probe-source-timeout", "12.0"]),
            ("upgrade", ["--profile", str(profile_path), "--probe-source-timeout", "12.0"]),
            ("doctor", ["--profile", str(profile_path), "--deep", "--probe-source-timeout", "12.0"]),
            ("verify", ["--profile", str(profile_path), "--probe-source-timeout", "12.0"]),
        ):
            parsed = lc.build_parser().parse_args([subcmd, *extra])
            self.assertEqual(parsed.probe_source_timeout, 12.0)

    def test_issue38_r1_deadline_overrun_fail_closed_and_upfront_timeout_validation(self) -> None:
        # 1. Upfront rejection of 0, negative, NaN, inf, -inf, bool, PollSelector-overflowing, and >600s values
        self.assertEqual(lc.resolve_probe_b1_source_timeout(lc.MAX_PROBE_B1_SOURCE_TIMEOUT_S), lc.MAX_PROBE_B1_SOURCE_TIMEOUT_S)
        for bad_val in (0.0, -0.5, float("nan"), float("inf"), float("-inf"), 600.1, 1_000_000.0, 1e9, 1e100, 1e308, True, False):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad_val!r}"):
                lc.resolve_probe_b1_source_timeout(bad_val)

        # CLI parser rejects all invalid values before any preview or filesystem write across all 4 subcommands
        for bad_str in ("0", "-1", "nan", "inf", "-inf", "600.1", "1000000", "1e100", "1e308"):
            for argv in (
                ["install", f"--probe-source-timeout={bad_str}", "--dry-run", "--yes"],
                ["upgrade", "--profile", "/tmp/none.json", f"--probe-source-timeout={bad_str}", "--dry-run"],
                ["doctor", f"--probe-source-timeout={bad_str}"],
                ["verify", "--profile", "/tmp/none.json", f"--probe-source-timeout={bad_str}"],
            ):
                with self.assertRaises(SystemExit) as c_ex:
                    lc.build_parser().parse_args(argv)
                self.assertNotEqual(c_ex.exception.code, 0, argv)

        # Even direct cmd_install invocation with invalid Namespace writes ZERO files/directories
        fresh_base = self.root / "issue38-r1-invalid-install-base"
        fresh_la = self.root / "issue38-r1-invalid-la"
        releases_path = self._write_test_releases_json("0.6.6")
        for bad_val in (0.0, float("nan"), float("inf"), 1_000_000.0, 1e308):
            ns = lc.build_parser().parse_args([
                "install", "--base-dir", str(fresh_base), "--launch-agents-dir", str(fresh_la),
                "--releases", str(releases_path), "--version", "0.6.6",
                "--candidate-dir", str(self.v066_cand), "--skip-venv", "--no-launchd",
                "--skip-external-https", "--yes", "--json",
            ])
            ns.probe_source_timeout = bad_val
            with self.assertRaises(ValueError):
                lc.cmd_install(ns)
            self.assertFalse(fresh_base.exists(), f"cmd_install mutated base_dir on invalid {bad_val!r}")
            self.assertFalse(fresh_la.exists(), f"cmd_install mutated launch_agents_dir on invalid {bad_val!r}")

        # 2. v2 final-slice synchronous overrun inside _read MUST fail closed as timed_out (not inspected/ok=True)
        profile_path, base_dir, _ = self._setup_immutable_v066_sandbox()
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_doc = plistlib.loads(Path(profile["origin_plist"]).read_bytes())
        runtime_dir = Path(profile["runtime_dir"]).resolve()
        proj_dir = self.root / "chaos-workspaces" / "alpha"
        desc_path = base_dir / "private" / "serving-v2" / "policy.json"
        codex_dir = base_dir / "private" / "history-sources" / "codex"
        (codex_dir / "sessions").mkdir(parents=True, exist_ok=True)
        env = lc._py_env({"PYTHONPATH": str(runtime_dir)})
        show_doc = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
            cwd=str(runtime_dir), env=env, text=True,
        ))["document"]
        show_doc["sources"]["codex"]["enabled"] = True
        cg_dir = base_dir / "private" / "history-sources" / "codeg-r1"
        (cg_dir / "cache").mkdir(parents=True, exist_ok=True)
        show_doc["sources"]["codeg"] = {
            "adapter": "codeg", "root": str(cg_dir), "format": "0.45.0",
            "enabled": True, "instance_id": "probe-r1-codeg", "denied_threads": [],
        }
        mod_doc = self.root / "enable-r1-v2.json"
        lc.atomic_write_json(mod_doc, show_doc, mode=0o600)
        prev = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview", "--descriptor", str(desc_path), "--document", str(mod_doc)],
            cwd=str(runtime_dir), env=env, text=True,
        ))
        prev_file = self.root / "enable-r1-v2-prev.json"
        lc.atomic_write_json(prev_file, prev, mode=0o600)
        subprocess.run(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate", "--descriptor", str(desc_path), "--preview", str(prev_file), "--preview-sha256", prev["sha256"]],
            cwd=str(runtime_dir), env=env, check=True, capture_output=True, text=True,
        )
        synth_tid = "-".join(("77665544", "3322", "4111", "8222", "aabbccddeeff"))
        rollout = codex_dir / "sessions" / f"rollout-r1-{synth_tid}.jsonl"
        ts = "2026-12-09T07:00:00+00:00"
        rollout.write_text("\n".join([
            json.dumps({"timestamp": ts, "type": "session_meta", "payload": {"id": synth_tid, "cwd": str(proj_dir.resolve()), "timestamp": ts}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "R1 overrun user prompt"}]}}),
            json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "message", "role": "assistant", "phase": "final", "content": [{"type": "output_text", "text": "R1 overrun assistant reply"}]}}),
        ]) + "\n", encoding="utf-8")
        with sqlite3.connect(codex_dir / "state_5.sqlite") as db:
            db.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, updated_at INTEGER, archived INTEGER)")
            db.execute("INSERT INTO threads VALUES (?,?,?,?,?,0)", (synth_tid, str(rollout), str(proj_dir.resolve()), "R1 Overrun Thread", 999999))
            db.commit()

        inject_site = self.root / "issue38-r1-inject-site"
        inject_site.mkdir(mode=0o700)
        (inject_site / "sitecustomize.py").write_text(
            "import os, time\n"
            "mode = os.environ.get('ISSUE38_R1_OVERRUN_MODE', '')\n"
            "delay = float(os.environ.get('ISSUE38_R1_OVERRUN_DELAY_S', '0') or '0')\n"
            "if mode == 'v2_read_final' and delay > 0:\n"
            "    import peters_mcp.agent_history as _ah\n"
            "    _orig_read = _ah.AgentHistoryCore._read\n"
            "    def _wrapped_read(self, *a, **kw):\n"
            "        res = (yield from _orig_read(self, *a, **kw))\n"
            "        time.sleep(delay)\n"
            "        return res\n"
            "    _ah.AgentHistoryCore._read = _wrapped_read\n"
            "elif mode in ('v1_find', 'v1_read') and delay > 0:\n"
            "    import peters_mcp.history as _h\n"
            "    if mode == 'v1_find':\n"
            "        _orig = _h.HistoryAccess.find_codex_threads\n"
            "        def _w(self, *a, **kw):\n"
            "            res = _orig(self, *a, **kw)\n"
            "            time.sleep(delay)\n"
            "            return res\n"
            "        _h.HistoryAccess.find_codex_threads = _w\n"
            "    else:\n"
            "        _orig = _h.HistoryAccess.read_codex_thread\n"
            "        def _w(self, *a, **kw):\n"
            "            res = _orig(self, *a, **kw)\n"
            "            time.sleep(delay)\n"
            "            return res\n"
            "        _h.HistoryAccess.read_codex_thread = _w\n",
            encoding="utf-8",
        )
        base_env = dict(plist_doc.get("EnvironmentVariables") or {})
        v2_env = {
            **base_env,
            "PYTHONPATH": f"{inject_site}{os.pathsep}{runtime_dir}",
            "ISSUE38_R1_OVERRUN_MODE": "v2_read_final",
            "ISSUE38_R1_OVERRUN_DELAY_S": "0.65",
        }
        with self.assertRaises(lc.ProbeB1Error) as c_v2:
            lc.run_probe_b1(
                runtime_dir=runtime_dir,
                server_argv=plist_doc["ProgramArguments"],
                python_bin=Path(profile["python_bin"]),
                env_overrides=v2_env,
                per_source_timeout=0.45,
            )
        r_v2 = c_v2.exception.result
        self.assertFalse(r_v2["ok"], r_v2)
        self.assertEqual(r_v2["source_sample_states"]["codex"], "timed_out", r_v2)
        self.assertTrue(r_v2["history_notes"]["codex"]["bounded_timeout"], r_v2)
        self.assertFalse(r_v2["history_notes"]["codex"]["coverage_complete"], r_v2)
        self.assertEqual(r_v2["source_sample_states"]["codeg"], "absent", r_v2)

        # 3. v1 discovery overrun & v1 body-read overrun MUST both fail closed as timed_out (ok=False)
        v1_dir = self.root / "issue38-r1-v1"
        v1_dir.mkdir(mode=0o700)
        v1_projects = v1_dir / "projects.json"
        v1_projects.write_text(json.dumps({"projects": [{"id": "alpha", "name": "Alpha", "root": str(proj_dir.resolve())}]}), encoding="utf-8")
        v1_history = v1_dir / "history.json"
        v1_history.write_text(json.dumps({
            "version": 2, "codex_home": str(codex_dir.resolve()),
            "state_db": "state_5.sqlite", "inherit_projects": True, "threads": [], "denied_threads": [],
        }), encoding="utf-8")
        v1_access = base_dir / "private" / "access.local.json"
        v1_file_cfg = plist_doc["ProgramArguments"][plist_doc["ProgramArguments"].index("--file-config") + 1]
        v1_argv = [
            profile["python_bin"], "-B", str(runtime_dir / "run_release.py"),
            "--config", str(v1_projects), "--access-config", str(v1_access),
            "--file-config", v1_file_cfg,
            "--history-config", str(v1_history), "--history-policy-mode", "v1", "--port", "8766",
        ]
        for v1_mode in ("v1_find", "v1_read"):
            v1_env = {
                **base_env,
                "PYTHONPATH": f"{inject_site}{os.pathsep}{runtime_dir}",
                "ISSUE38_R1_OVERRUN_MODE": v1_mode,
                "ISSUE38_R1_OVERRUN_DELAY_S": "0.65",
            }
            with self.assertRaises(lc.ProbeB1Error, msg=f"v1 mode {v1_mode} must fail closed") as c_v1:
                lc.run_probe_b1(
                    runtime_dir=runtime_dir,
                    server_argv=v1_argv,
                    python_bin=Path(profile["python_bin"]),
                    env_overrides=v1_env,
                    per_source_timeout=0.45,
                )
            r_v1 = c_v1.exception.result
            self.assertFalse(r_v1["ok"], r_v1)
            self.assertEqual(r_v1["source_sample_states"]["codex"], "timed_out", r_v1)
            self.assertTrue(r_v1["history_notes"]["codex"]["bounded_timeout"], r_v1)
            self.assertFalse(r_v1["history_notes"]["codex"]["coverage_complete"], r_v1)

    def test_upgrade_uses_live_pre_security_digest_not_stale_cached_snapshot(self) -> None:
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        prof = json.loads(profile_path.read_text(encoding="utf-8"))
        snap_path = Path(prof["state_dir"]) / "hosts" / prof["host_id"] / "snapshot.json"
        cached_snap = json.loads(snap_path.read_bytes())
        stale_sec_digest = (cached_snap.get("policy") or {}).get("host_security_boundary_digest")
        self.assertIsNotNone(stale_sec_digest)

        # Simulate normal engineering activity AFTER the last ops refresh: a linked git worktree
        # is added to authorized repo `alpha`, legitimately changing the live
        # host_security_boundary_digest while cached snapshot.json remains stale.
        alpha_root = self.root / "chaos-workspaces" / "alpha"
        wt_after = self.root / "chaos-workspaces" / "alpha-wt-after-refresh"
        subprocess.run(
            ["git", "-C", str(alpha_root), "worktree", "add", "-q", "-b", "wt-after-refresh", str(wt_after)],
            check=True, capture_output=True,
        )

        live_pre = lc._compute_live_security_snapshot(prof, skip_live_service_checks=True)
        live_sec_digest = (live_pre.get("policy") or {}).get("host_security_boundary_digest")
        self.assertIsNotNone(live_sec_digest)
        self.assertNotEqual(live_sec_digest, stale_sec_digest, "Added git worktree must change live security digest")
        # Confirm cached snapshot.json is still stale before upgrade starts
        self.assertEqual(
            (json.loads(snap_path.read_bytes()).get("policy") or {}).get("host_security_boundary_digest"),
            stale_sec_digest,
        )

        runtime_current = base_dir / "runtime" / "current"
        svc = _FakeServiceController(
            initial_runtime_dir=runtime_current.resolve(),
            origin_port=8766,
            tunnel_pid=88802,
        )
        svc.bind_runtime_link(runtime_current)

        # 1) --dry-run MUST NOT invoke _compute_live_security_snapshot at all
        dry_args = lc.build_parser().parse_args([
            "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
            "--version", "0.6.7", "--candidate-dir", str(self.v067_tier0_cand),
            "--skip-git-sync", "--skip-external-https", "--dry-run", "--yes", "--json",
        ])
        with patch.object(lc, "_compute_live_security_snapshot", side_effect=AssertionError("dry-run must not run live security snapshot")):
            dry_res = lc.cmd_upgrade(dry_args, service=svc)
        self.assertTrue(dry_res["ok"], dry_res)

        # 2) Real upgrade MUST compute live pre-cutover digest (skip_live_service_checks=True),
        #    MUST NOT false-rollback against stale cached snapshot.json, and MUST bind the signed
        #    Layer B attestation to the live digest so ops embeds it in one pass.
        seen_skip_flags: list[bool] = []
        orig_compute = lc._compute_live_security_snapshot

        def _spy_compute(profile_arg: dict, *, skip_live_service_checks: bool = False) -> dict:
            seen_skip_flags.append(skip_live_service_checks)
            return orig_compute(profile_arg, skip_live_service_checks=skip_live_service_checks)

        up_args = lc.build_parser().parse_args([
            "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
            "--version", "0.6.7", "--candidate-dir", str(self.v067_tier0_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        with patch.object(lc, "_compute_live_security_snapshot", side_effect=_spy_compute):
            up_res = lc.cmd_upgrade(up_args, service=svc)
        self.assertTrue(up_res["ok"], up_res)
        self.assertEqual(seen_skip_flags, [True])
        att_doc = json.loads(Path(up_res["attestation_path"]).read_text(encoding="utf-8"))
        self.assertEqual(att_doc["host_security_boundary_digest"], live_sec_digest)
        post_snap = json.loads(snap_path.read_bytes())
        self.assertEqual((post_snap.get("policy") or {}).get("host_security_boundary_digest"), live_sec_digest)
        self.assertIsNotNone(post_snap.get("host_probe_attestation"))
        self.assertEqual(post_snap["host_probe_attestation"]["host_security_boundary_digest"], live_sec_digest)

        # 3) Genuine mid-upgrade security boundary mutation between preflight and ops_publish
        #    MUST STILL fail closed and trigger automatic rollback!
        orig_b2 = lc.run_probe_b2

        def _mutate_workspace_mid_upgrade(*a, **kw):
            res = orig_b2(*a, **kw)
            wt_mid = self.root / "chaos-workspaces" / "alpha-wt-mid-upgrade"
            subprocess.run(
                ["git", "-C", str(alpha_root), "worktree", "add", "-q", "-b", "wt-mid-upgrade", str(wt_mid)],
                check=True, capture_output=True,
            )
            return res

        up_mut_args = lc.build_parser().parse_args([
            "upgrade", "--profile", str(profile_path), "--releases", str(releases_path),
            "--version", "0.6.6", "--candidate-dir", str(self.v066_cand),
            "--skip-git-sync", "--skip-external-https", "--yes", "--json",
        ])
        with patch.object(lc, "run_probe_b2", side_effect=_mutate_workspace_mid_upgrade):
            mut_res = lc.cmd_upgrade(up_mut_args, service=svc)
        self.assertFalse(mut_res["ok"], mut_res)
        self.assertTrue(mut_res["auto_rolled_back"], mut_res)
        self.assertTrue(mut_res["on_disk_restored"], mut_res)
        self.assertIn("host_security_boundary_digest mutated unexpectedly", mut_res["error"])
        self.assertEqual(
            lc.verify_payload(runtime_current.resolve())["content_fingerprint"],
            self.v067_tier0_manifest["content_fingerprint"],
        )

        # 4) Missing/invalid live pre-cutover security digest MUST fail closed BEFORE cutover
        #    (no runtime switch, no restart, no preservation attestation or snapshot mutation).
        restarts_before_missing = len(svc.restart_history)
        snap_bytes_before_missing = snap_path.read_bytes()
        probe_att_path = Path(prof["output_dir"]) / ".local-host-probe.json"
        self.assertFalse(probe_att_path.exists())
        for bad_pre in (None, "", "not-a-sha256"):
            bad_pre_snap = {
                "policy": {"host_security_boundary_digest": bad_pre, "v2_pointer_sha256": None},
                "probe_error_code": "runtime_untrusted_for_probe",
                "runtime": {"error_code": None},
            }
            with patch.object(lc, "_compute_live_security_snapshot", return_value=bad_pre_snap):
                with self.assertRaises(RuntimeError) as ctx_bad_pre:
                    lc.cmd_upgrade(up_mut_args, service=svc)
            self.assertIn("Unable to establish live pre-cutover host_security_boundary_digest", str(ctx_bad_pre.exception))
            self.assertEqual(len(svc.restart_history), restarts_before_missing)
            self.assertEqual(
                lc.verify_payload(runtime_current.resolve())["content_fingerprint"],
                self.v067_tier0_manifest["content_fingerprint"],
            )
            self.assertFalse(probe_att_path.exists())
            self.assertEqual(snap_path.read_bytes(), snap_bytes_before_missing)

        # 5) Missing post-cutover host_security_boundary_digest when valid pre baseline exists
        #    MUST also fail closed and auto-rollback.
        orig_refresh = lc.call_ops_refresh
        calls_seen = {"n": 0}

        def _missing_post_digest_once(*a, **kw):
            calls_seen["n"] += 1
            res = orig_refresh(*a, **kw)
            if calls_seen["n"] == 1:
                mutated = dict(res)
                snap_copy = dict(res.get("snapshot") or {})
                pol_copy = dict(snap_copy.get("policy") or {})
                pol_copy["host_security_boundary_digest"] = None
                snap_copy["policy"] = pol_copy
                mutated["snapshot"] = snap_copy
                return mutated
            return res

        with patch.object(lc, "call_ops_refresh", side_effect=_missing_post_digest_once):
            miss_post_res = lc.cmd_upgrade(up_mut_args, service=svc)
        self.assertFalse(miss_post_res["ok"], miss_post_res)
        self.assertTrue(miss_post_res["auto_rolled_back"], miss_post_res)
        self.assertTrue(miss_post_res["on_disk_restored"], miss_post_res)
        self.assertIn("host_security_boundary_digest mutated unexpectedly", miss_post_res["error"])
        self.assertFalse(probe_att_path.exists())
        self.assertEqual(
            lc.verify_payload(runtime_current.resolve())["content_fingerprint"],
            self.v067_tier0_manifest["content_fingerprint"],
        )

    def test_issue43_active_bundle_mbp_scale_git_continuity_probe_b1_and_upgrade(self) -> None:
        """Gate against Issue #43 regressions on the actual active version bundle.

        Verifies that the active/latest version candidate bundle passes BOTH:
        1. Direct ``run_probe_b1`` under default timeout budgets on an MBP-scale
           6-project / 16-worktree + partial-clone + 2,500-row Codex DB WITH
           ``git_sha`` / ``git_origin_url`` (>2,000 continuity candidates), asserting
           ``O(1)`` request-scoped stamp revalidation and zero promisor lazy-fetches.
        2. Full legacy ``v0.6.5 -> active_version`` ``cmd_upgrade`` with default
           Probe B1 budget, zero auto-rollback, intact v2 policy, and valid Layer B
           attestation.
        """
        trap = bench_gc._PromisorTrapServer()
        self.addCleanup(trap.close)

        fixture_root = self.root / "issue43-fixture"
        fixture_root.mkdir(mode=0o700)
        fixture = bench_gc.build_synthetic_fixture(
            fixture_root,
            scenario="with_partial_clone",
            total_rows=2500,
            continuity_candidates=2050,
            promisor_port=trap.port,
        )

        # Install legacy v0.6.5 host with all 6 authorized projects (16 worktrees total)
        base_dir = self.root / "issue43-legacy-host"
        launch_dir = self.root / "LaunchAgents-issue43"
        releases_path = self._write_test_releases_json(
            self.active_version,
            extra_entries={
                self.active_version: self._make_release_entry(
                    self.active_version,
                    self.active_manifest,
                    version_dir=f"versions/{self.active_version}",
                ),
            },
        )
        install_argv = [
            "install",
            "--base-dir", str(base_dir),
            "--repo-dir", str(REPO_ROOT),
            "--releases", str(releases_path),
            "--version", "0.6.5",
            "--python", sys.executable,
            "--host-id", "issue43-consumer",
            "--display-name", "Issue 43 Consumer",
            "--host-role", "consumer",
            "--hostname", "mcp-issue43.example.com",
            "--team-domain", "https://demo-team.cloudflareaccess.com",
            "--aud", "e" * 64,
            "--allowed-email", "owner@example.com",
            "--launch-agents-dir", str(launch_dir),
            "--candidate-dir", str(self.v065_cand),
            "--yes", "--no-launchd", "--skip-venv", "--skip-external-https", "--json",
        ]
        for proj in fixture["projects"]:
            install_argv.extend(["--project", f"{proj['id']}={proj['root']}"])
        inst = lc.cmd_install(lc.build_parser().parse_args(install_argv))
        self.assertTrue(inst["ok"], inst)
        self.assertEqual(inst["layout"], "legacy_inplace")

        profile_path = Path(inst["profile_path"])
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        plist_doc = plistlib.loads(Path(profile["origin_plist"]).read_bytes())
        runtime_dir = base_dir / "runtime"
        desc_path = base_dir / "private" / "serving-v2" / "policy.json"

        # Enable Codex pointing at the 2,500-row / >2,000-Git-continuity DB
        env_admin = lc._py_env({"PYTHONPATH": str(self.active_cand)})
        show_doc = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "show", "--descriptor", str(desc_path)],
            cwd=str(self.active_cand),
            env=env_admin,
            text=True,
        ))["document"]
        codex_root = Path(fixture["codex_home"]).resolve()
        show_doc["sources"]["codex"]["enabled"] = True
        show_doc["sources"]["codex"]["root"] = str(codex_root)
        show_doc["sources"]["codex"].pop("root_identity", None)
        show_doc["legacy_history"] = {
            "codex_home": str(codex_root),
            "state_db": "state_5.sqlite",
            "tool_evidence": [],
        }
        mod_doc = self.root / "enable-codex-issue43.json"
        lc.atomic_write_json(mod_doc, show_doc, mode=0o600)
        prev = json.loads(subprocess.check_output(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "preview", "--descriptor", str(desc_path), "--document", str(mod_doc)],
            cwd=str(self.active_cand),
            env=env_admin,
            text=True,
        ))
        prev_file = self.root / "enable-codex-issue43-prev.json"
        lc.atomic_write_json(prev_file, prev, mode=0o600)
        subprocess.run(
            [sys.executable, "-B", "-m", "peters_mcp.agent_history_admin", "activate", "--descriptor", str(desc_path), "--preview", str(prev_file), "--preview-sha256", prev["sha256"]],
            cwd=str(self.active_cand),
            env=env_admin,
            check=True,
            capture_output=True,
            text=True,
        )

        # Part 1: Direct Probe B1 on active_cand under DEFAULT budget with structural call-count sitecustomize
        counter_site = self.root / "issue43-counter-site"
        counter_site.mkdir(mode=0o700)
        counts_file = self.root / "issue43-counts.json"
        (counter_site / "sitecustomize.py").write_text(
            "import atexit, json, os\n"
            "out_path = os.environ.get('ISSUE43_COUNTS_FILE', '')\n"
            "if out_path:\n"
            "    import peters_mcp.git_continuity as _gc\n"
            "    _counts = {'match_by_git_continuity': 0, '_invalidate_stale_projects': 0, '_compute_project_stamp': 0, '_git_remote_urls': 0}\n"
            "    for _m in ('match_by_git_continuity', '_invalidate_stale_projects', '_compute_project_stamp'):\n"
            "        _orig = getattr(_gc.ProjectGitIndex, _m, None)\n"
            "        if _orig is not None:\n"
            "            def _mk_m(orig, key):\n"
            "                def _w(self, *a, **kw):\n"
            "                    _counts[key] += 1\n"
            "                    return orig(self, *a, **kw)\n"
            "                return _w\n"
            "            setattr(_gc.ProjectGitIndex, _m, _mk_m(_orig, _m))\n"
            "    _orig_rem = getattr(_gc, '_git_remote_urls', None)\n"
            "    if _orig_rem is not None:\n"
            "        def _w_rem(*a, **kw):\n"
            "            _counts['_git_remote_urls'] += 1\n"
            "            return _orig_rem(*a, **kw)\n"
            "        _gc._git_remote_urls = _w_rem\n"
            "    def _flush():\n"
            "        with open(out_path, 'w', encoding='utf-8') as fh:\n"
            "            json.dump(_counts, fh)\n"
            "    atexit.register(_flush)\n",
            encoding="utf-8",
        )
        base_env = dict(plist_doc.get("EnvironmentVariables") or {})
        probe_env = {
            **base_env,
            "PYTHONPATH": f"{counter_site}{os.pathsep}{self.active_cand}",
            "ISSUE43_COUNTS_FILE": str(counts_file),
        }
        active_argv = [
            str(self.active_cand / "run_release.py") if str(a).endswith("run_release.py") else a
            for a in plist_doc["ProgramArguments"]
        ]
        trap.reset_hits()
        b1_res = lc.run_probe_b1(
            runtime_dir=self.active_cand,
            server_argv=active_argv,
            python_bin=Path(profile["python_bin"]),
            env_overrides=probe_env,
        )
        self.assertTrue(b1_res["ok"], b1_res)
        self.assertEqual(b1_res["source_sample_states"]["codex"], "inspected", b1_res)
        self.assertFalse(b1_res["history_notes"]["codex"]["bounded_timeout"], b1_res)
        self.assertEqual(b1_res["redaction_leaks_found"], 0, b1_res)
        self.assertEqual(b1_res["per_source_timeout_s"], lc.resolve_probe_b1_source_timeout(None))
        self.assertEqual(trap.get_hits(), 0, "Partial clone triggered promisor fetch during active Probe B1")

        counts = json.loads(counts_file.read_text(encoding="utf-8"))
        self.assertGreaterEqual(
            counts["match_by_git_continuity"],
            2000,
            f"Expected >=2000 Git continuity candidates in Probe B1, got {counts}",
        )
        self.assertLessEqual(
            counts["_invalidate_stale_projects"],
            2,
            f"Per-candidate stamp revalidation regression detected! counts={counts}",
        )
        self.assertLessEqual(
            counts["_compute_project_stamp"],
            18,
            f"Project stamp computation scaled beyond O(N_projects)! counts={counts}",
        )
        self.assertLessEqual(
            counts["_git_remote_urls"],
            12,
            f"Unexpected git remote subprocess amplification! counts={counts}",
        )

        # Part 2: Full legacy v0.6.5 -> active_version cmd_upgrade under DEFAULT Probe B1 budget
        pre_policy_bytes = desc_path.read_bytes()
        svc = _FakeServiceController(
            initial_runtime_dir=runtime_dir,
            origin_port=8766,
            origin_label=lc.DEFAULT_ORIGIN_LABEL,
            tunnel_label=lc.DEFAULT_TUNNEL_LABEL,
            tunnel_pid=77743,
        )
        svc.bind_runtime_link(runtime_dir)
        trap.reset_hits()
        class _FakeHttpsResp43:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self._body = body

            def read(self, size: int = -1) -> bytes:
                return self._body if size < 0 else self._body[:size]

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def https_401_opener_43(req, timeout=8.0):
            url = req.full_url
            if url.endswith("/mcp"):
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, io.BytesIO(b"{}"))
            return _FakeHttpsResp43(
                200,
                json.dumps({
                    "resource": "https://mcp-issue43.example.com/mcp",
                    "authorization_servers": ["https://demo-team.cloudflareaccess.com"],
                }).encode(),
            )

        up_args = lc.build_parser().parse_args([
            "upgrade",
            "--profile", str(profile_path),
            "--releases", str(releases_path),
            "--version", self.active_version,
            "--candidate-dir", str(self.active_cand),
            "--skip-git-sync", "--yes", "--json",
        ])
        up_res = lc.cmd_upgrade(up_args, service=svc, opener=https_401_opener_43)
        self.assertTrue(up_res["ok"], up_res)
        self.assertEqual(up_res["active_fingerprint"], self.active_manifest["content_fingerprint"])
        self.assertEqual(desc_path.read_bytes(), pre_policy_bytes)
        self.assertEqual(svc.tunnel_pid, 77743)
        self.assertEqual(trap.get_hits(), 0, "Partial clone triggered promisor fetch during cmd_upgrade")
        att_doc = json.loads(Path(up_res["attestation_path"]).read_text(encoding="utf-8"))
        self.assertTrue(lc.verify_self_sha256(att_doc))
        self.assertTrue(att_doc["all_passed"], att_doc)
        self.assertTrue(att_doc["probe_b1_ok"], att_doc)
        self.assertTrue(att_doc["probe_b2_ok"], att_doc)
        self.assertTrue(att_doc["external_https_401_ok"], att_doc)
        self.assertEqual(att_doc["source_sample_states"]["codex"], "inspected")
        self.assertEqual(att_doc["runtime_fingerprint"], self.active_manifest["content_fingerprint"])

    def test_v070_semantic_tiers_core_save_full_probe_b2_and_legacy_compat(self) -> None:
        # 1. Verify active v0.7.0 bundle carries semantic {"core", "save", "full"} tool_schema_digests
        #    and passes 3-tier schema authentication alongside legacy v0.6.6 {"14", "18", "27"}.
        self.assertEqual(set(self.active_manifest["tool_schema_digests"]), {"core", "save", "full"})
        self.assertEqual(set(self.v066_manifest["tool_schema_digests"]), {"14", "18", "27"})
        lc._verify_tool_schema_digests_3tier(self.active_cand, self.active_manifest, Path(sys.executable))
        lc._verify_tool_schema_digests_3tier(self.v066_cand, self.v066_manifest, Path(sys.executable))

        # 2. Forged "full" digest fails closed.
        forged = json.loads(json.dumps(self.active_manifest))
        forged["tool_schema_digests"]["full"] = "0" * 64
        with self.assertRaisesRegex(RuntimeError, "Forged or mismatched tool_schema_digests"):
            lc._verify_tool_schema_digests_3tier(self.active_cand, forged, Path(sys.executable))

        # 3. Legacy v0.6.6 -> v0.7.0 classifies as tier2_major (tool_schema_digests_changed).
        cls = lc.classify_tier(self.v066_manifest, self.active_manifest)
        self.assertEqual(cls["tier"], "tier2_major")
        self.assertIn("tool_schema_digests_changed", cls["reasons"])

        # 4. Probe B2 on v0.7.0 verifies exact 16-tool 'core' and 29-tool 'full' surfaces + digests!
        tmp_ref = self.root / "v070-b2-ref"
        tmp_ref.mkdir(mode=0o700)
        f_cfg = tmp_ref / "files.json"
        f_cfg.write_text(json.dumps({"enabled": True}), encoding="utf-8")
        e_cfg = tmp_ref / "exports.json"
        e_cfg.write_text(json.dumps({"enabled": True}), encoding="utf-8")
        core_argv = [sys.executable, "-B", "run_release.py", "--file-config", str(f_cfg), "--file-inspection-only"]
        full_argv = [sys.executable, "-B", "run_release.py", "--file-config", str(f_cfg), "--file-export-config", str(e_cfg)]

        b2_core = lc.run_probe_b2(
            runtime_dir=self.active_cand,
            server_argv=core_argv,
            python_bin=Path(sys.executable),
            reference_dir=tmp_ref,
            manifest=self.active_manifest,
            extra_forbidden_roots=[],
        )
        self.assertEqual(b2_core["tier"], "core")
        self.assertEqual(b2_core["tool_count"], 16)
        self.assertIn("read_files", b2_core["tool_names"])
        self.assertIn("git_inspect", b2_core["tool_names"])
        self.assertEqual(b2_core["observed_tool_schema_digest"], self.active_manifest["tool_schema_digests"]["core"])

        b2_full = lc.run_probe_b2(
            runtime_dir=self.active_cand,
            server_argv=full_argv,
            python_bin=Path(sys.executable),
            reference_dir=tmp_ref,
            manifest=self.active_manifest,
            extra_forbidden_roots=[],
        )
        self.assertEqual(b2_full["tier"], "full")
        self.assertEqual(b2_full["tool_count"], 29)
        self.assertIn("read_files", b2_full["tool_names"])
        self.assertIn("git_inspect", b2_full["tool_names"])
        self.assertIn("find_files", b2_full["tool_names"])
        self.assertEqual(b2_full["observed_tool_schema_digest"], self.active_manifest["tool_schema_digests"]["full"])

    def test_v071_probe_b2_http_transport_contract_saturation_doctor_and_tier2(self) -> None:
        # 1. Active v0.7.1 bundle passes Probe B2 HTTP transport contract on BOTH core & full tiers
        #    (unauth 401, auth GET/DELETE -> 405 + Allow: POST + Connection: close, auth POST 200 + Connection: close).
        tmp_ref = self.root / "v071-b2-ref"
        tmp_ref.mkdir(mode=0o700)
        f_cfg = tmp_ref / "files.json"
        f_cfg.write_text(json.dumps({"enabled": True}), encoding="utf-8")
        e_cfg = tmp_ref / "exports.json"
        e_cfg.write_text(json.dumps({"enabled": True}), encoding="utf-8")
        core_argv = [sys.executable, "-B", "run_release.py", "--file-config", str(f_cfg), "--file-inspection-only"]
        full_argv = [sys.executable, "-B", "run_release.py", "--file-config", str(f_cfg), "--file-export-config", str(e_cfg)]

        b2_core = lc.run_probe_b2(
            runtime_dir=self.active_cand,
            server_argv=core_argv,
            python_bin=Path(sys.executable),
            reference_dir=tmp_ref,
            manifest=self.active_manifest,
            extra_forbidden_roots=[],
        )
        self.assertTrue(b2_core["http_transport_contract_ok"], b2_core)
        self.assertTrue(b2_core["stateless_get_rejected_405"], b2_core)
        self.assertTrue(b2_core["http_transport_connection_close"], b2_core)
        self.assertTrue(b2_core["http_transport_detail"]["init_ok"], b2_core)
        self.assertTrue(b2_core["http_transport_detail"]["tools_list_ok"], b2_core)
        self.assertTrue(b2_core["http_transport_detail"]["tools_call_list_projects_ok"], b2_core)
        self.assertTrue(b2_core["http_transport_detail"]["tools_call_read_file_ok"], b2_core)
        self.assertTrue(b2_core["http_transport_detail"]["tools_call_ok"], b2_core)

        b2_full = lc.run_probe_b2(
            runtime_dir=self.active_cand,
            server_argv=full_argv,
            python_bin=Path(sys.executable),
            reference_dir=tmp_ref,
            manifest=self.active_manifest,
            extra_forbidden_roots=[],
        )
        self.assertTrue(b2_full["http_transport_contract_ok"], b2_full)
        self.assertTrue(b2_full["stateless_get_rejected_405"], b2_full)
        self.assertTrue(b2_full["http_transport_connection_close"], b2_full)
        self.assertTrue(b2_full["http_transport_detail"]["tools_call_ok"], b2_full)

        # Legacy v0.6.6 bundle still passes Probe B2 (verifies unauth 401 + auth POST RPC semantics & read_file; skips GET 405 cleanly).
        b2_legacy = lc.run_probe_b2(
            runtime_dir=self.v066_cand,
            server_argv=core_argv,
            python_bin=Path(sys.executable),
            reference_dir=tmp_ref,
            manifest=self.v066_manifest,
            extra_forbidden_roots=[],
        )
        self.assertTrue(b2_legacy["http_transport_contract_ok"], b2_legacy)
        self.assertTrue(b2_legacy["http_transport_detail"]["tools_call_ok"], b2_legacy)
        self.assertIsNone(b2_legacy["stateless_get_rejected_405"])

        # 1b. R1 P1 negative controls: HTTP 200 carrying JSON-RPC error -32603 on initialize, tools/list,
        #     or tools/call (and isError=True on tools/call) MUST ALL fail closed in Probe B2!
        marker = "        from starlette.testclient import TestClient"
        self.assertIn(marker, lc._PROBE_B2_SCRIPT)
        for bad_method, bad_body in (
            ("initialize", '{"jsonrpc":"2.0","id":doc.get("id"),"error":{"code":-32603,"message":"init err"}}'),
            ("tools/list", '{"jsonrpc":"2.0","id":doc.get("id"),"error":{"code":-32603,"message":"list err"}}'),
            ("tools/call", '{"jsonrpc":"2.0","id":doc.get("id"),"error":{"code":-32603,"message":"call err"}}'),
            ("tools/call", '{"jsonrpc":"2.0","id":doc.get("id"),"result":{"isError":True,"content":[{"type":"text","text":"boom"}]}}'),
        ):
            inj = (
                f"\n        _orig_post = TestClient.post\n"
                f"        def _bad_post(self, *a, **kw):\n"
                f"            r = _orig_post(self, *a, **kw)\n"
                f"            doc = kw.get('json') or {{}}\n"
                f"            if doc.get('method') == {bad_method!r} and r.status_code == 200:\n"
                f"                payload = {bad_body}\n"
                f"                r._content = json.dumps(payload).encode()\n"
                f"                r.json = lambda _p=payload: _p\n"
                f"            return r\n"
                f"        TestClient.post = _bad_post\n"
            )
            patched_script = lc._PROBE_B2_SCRIPT.replace(marker, marker + inj, 1)
            with patch.object(lc, "_PROBE_B2_SCRIPT", patched_script):
                with self.assertRaisesRegex(RuntimeError, "HTTP transport contract check failed"):
                    lc.run_probe_b2(
                        runtime_dir=self.active_cand,
                        server_argv=core_argv,
                        python_bin=Path(sys.executable),
                        reference_dir=tmp_ref,
                        manifest=self.active_manifest,
                        extra_forbidden_roots=[],
                    )

        # 2. Broken v0.7.1 bundle whose StatelessPostOnlyMiddleware stops rejecting GET /mcp MUST fail closed in Probe B2!
        broken_dir = self.root / "broken-http-transport"
        shutil.copytree(self.active_cand, broken_dir)
        for p in broken_dir.rglob("*"):
            os.chmod(p, 0o700 if p.is_dir() else 0o600)
        os.chmod(broken_dir, 0o700)
        ht_path = broken_dir / "peters_mcp" / "http_transport.py"
        ht_src = ht_path.read_text(encoding="utf-8")
        # Mutate method rejection to return 200 instead of 405 (simulates regression of Issue #46 without hanging TestClient).
        self.assertIn("status_code=405", ht_src)
        ht_path.write_text(ht_src.replace("status_code=405", "status_code=200", 1), encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, "HTTP transport contract check failed"):
            lc.run_probe_b2(
                runtime_dir=broken_dir,
                server_argv=core_argv,
                python_bin=Path(sys.executable),
                reference_dir=tmp_ref,
                manifest=self.active_manifest,
                extra_forbidden_roots=[],
            )

        # 3. R1 P1/P2 diagnostics: separate elevated active load (12/16, HTTP 401 -> ok=True + warning),
        #    transient 503 recovery ([503, 401] -> ok=True + warning), and persistent 503 ([503, 503, 503] -> ok=False)!
        profile_path, base_dir, releases_path = self._setup_immutable_v066_sandbox()
        runtime_current = base_dir / "runtime" / "current"

        # 3a) Legitimate elevated load (12/16 active connections, loopback 401) -> MUST stay ok=True with advisory warning!
        class _Active12Service(_FakeServiceController):
            def check_http_loopback(self, host: str, port: int, *, timeout: float = 1.5) -> int | None:
                return 401

            def get_established_tcp_count(self, pid: int | None, port: int) -> int | None:
                return 12

        a12_svc = _Active12Service(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        a12_svc.bind_runtime_link(runtime_current)
        st_12 = lc.cmd_status(
            lc.build_parser().parse_args(["status", "--profile", str(profile_path), "--releases", str(releases_path), "--json"]),
            service=a12_svc,
        )
        self.assertTrue(st_12["ok"], st_12)
        self.assertEqual(st_12["origin_pressure"], "elevated")
        self.assertEqual(st_12["origin_headroom"], 4)
        self.assertIn("origin_connections_elevated:12", st_12["warnings"])
        self.assertEqual(st_12["availability"]["current_live"]["live_business_status"], "not_probed_live")

        doc_12 = lc.cmd_doctor(
            lc.build_parser().parse_args(["doctor", "--profile", str(profile_path), "--releases", str(releases_path), "--json"]),
            service=a12_svc,
        )
        self.assertTrue(doc_12["ok"], doc_12)
        c12 = {c["check"]: c for c in doc_12["checks"]}
        self.assertTrue(c12["origin_connection_headroom"]["ok"])
        self.assertEqual(c12["origin_connection_headroom"].get("severity"), "warning")
        self.assertIn("established=12/16", c12["origin_connection_headroom"]["detail"])

        # 3b) Transient single 503 recovering on recheck ([503, 401]) -> ok=True + transient_busy warning!
        class _Transient503Service(_FakeServiceController):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._seq = iter([503, 401, 503, 401])

            def check_http_loopback(self, host: str, port: int, *, timeout: float = 1.5) -> int | None:
                return next(self._seq, 401)

            def get_established_tcp_count(self, pid: int | None, port: int) -> int | None:
                return 12

        tr_svc = _Transient503Service(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        tr_svc.bind_runtime_link(runtime_current)
        st_tr = lc.cmd_status(
            lc.build_parser().parse_args(["status", "--profile", str(profile_path), "--releases", str(releases_path), "--json"]),
            service=tr_svc,
        )
        self.assertTrue(st_tr["ok"], st_tr)
        self.assertIs(st_tr["origin_saturated"], False)
        self.assertIs(st_tr["origin_transient_busy"], True)
        self.assertEqual(st_tr["origin_loopback_state"], "transient_busy")
        self.assertEqual(st_tr["origin_http_probe_statuses"], [503, 401])
        self.assertIn("origin_transient_503_recovered", st_tr["warnings"])

        doc_tr = lc.cmd_doctor(
            lc.build_parser().parse_args(["doctor", "--profile", str(profile_path), "--releases", str(releases_path), "--json"]),
            service=tr_svc,
        )
        self.assertTrue(doc_tr["ok"], doc_tr)
        ctr = {c["check"]: c for c in doc_tr["checks"]}
        self.assertTrue(ctr["loopback_http_401"]["ok"])
        self.assertEqual(ctr["loopback_http_401"].get("severity"), "warning")

        # 3c) Persistent 503 saturation ([503, 503, 503]) -> MUST fail status & doctor!
        class _SaturatedService(_FakeServiceController):
            def check_http_loopback(self, host: str, port: int, *, timeout: float = 1.5) -> int | None:
                return 503

            def get_established_tcp_count(self, pid: int | None, port: int) -> int | None:
                return 14

        sat_svc = _SaturatedService(initial_runtime_dir=runtime_current.resolve(), origin_port=8766)
        sat_svc.bind_runtime_link(runtime_current)
        st_res = lc.cmd_status(
            lc.build_parser().parse_args(["status", "--profile", str(profile_path), "--releases", str(releases_path), "--json"]),
            service=sat_svc,
        )
        self.assertFalse(st_res["ok"])
        self.assertEqual(st_res["http_status"], 503)
        self.assertEqual(st_res["origin_loopback_state"], "persistent_saturated")
        self.assertIs(st_res["origin_saturated"], True)
        self.assertEqual(st_res["origin_established_connections"], 14)

        doc_res = lc.cmd_doctor(
            lc.build_parser().parse_args(["doctor", "--profile", str(profile_path), "--releases", str(releases_path), "--json"]),
            service=sat_svc,
        )
        self.assertFalse(doc_res["ok"])
        checks_by_name = {c["check"]: c for c in doc_res["checks"]}
        self.assertFalse(checks_by_name["loopback_http_401"]["ok"])
        self.assertIn("503", checks_by_name["loopback_http_401"].get("hint", ""))
        self.assertIn("limit_concurrency=16", checks_by_name["loopback_http_401"].get("hint", ""))
        self.assertFalse(checks_by_name["origin_connection_headroom"]["ok"])
        self.assertIn("established=14/16", checks_by_name["origin_connection_headroom"]["detail"])

        # 4. v0.7.0 -> v0.7.1 classifies as tier2_major with http_transport.py tracked in TIER2_UNMAPPED_ENTRYPOINTS.
        self.assertIn("peters_mcp/http_transport.py", lc.TIER2_UNMAPPED_ENTRYPOINTS)
        v070_dir = REPO_ROOT / "versions" / "0.7.0"
        if (v070_dir / "BUILD_SPEC.json").is_file() and self.active_version == "0.7.1":
            _, m070 = lc._build_local_candidate(
                REPO_ROOT, "versions/0.7.0", self.root / "cand-v070-t46", Path(sys.executable)
            )
            tier_res = lc.classify_tier(m070, self.active_manifest)
            self.assertEqual(tier_res["tier"], "tier2_major", tier_res)
            self.assertIn("unmapped_entrypoint_changed:peters_mcp/http_transport.py", tier_res["reasons"])

    def test_privacy_hygiene_and_zero_bytecode_in_owned_files(self) -> None:
        owned_files = [
            REPO_ROOT / "tools" / "mcp_lifecycle.py",
            REPO_ROOT / "tools" / "benchmark_git_continuity.py",
            REPO_ROOT / "tools" / "benchmark_project_evidence.py",
            REPO_ROOT / "tools" / "benchmark_transport_soak.py",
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
