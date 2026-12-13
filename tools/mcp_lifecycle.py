#!/usr/bin/env python3
"""Universal, zero-Agent-dependency product lifecycle CLI for Peters ChatGPT MCP Server.

Designed for any macOS user/machine to perform first-time installation (`install`),
idempotent atomic upgrades (`upgrade`), safe rollbacks (`rollback`), live status (`status`),
diagnostics (`doctor`), standalone read-only verification (`verify`), immutable symlink
layout migration (`migrate-layout`), and emergency legacy rollback (`rollback-legacy`)
directly from GitHub Releases or a local Git checkout — using only Python 3.12+ standard
library and read-only repo `ops/` helpers.

Invariants:
- Zero third-party imports at top level (runs cleanly before `.venv` exists).
- Always passes `-B` and `PYTHONDONTWRITEBYTECODE=1` to child Python processes.
- Never modifies `serving-v2` policy generations, `runtime/work/`, or the Cloudflare Tunnel.
- Never forges independent acceptance (`passed_real`); Layer B writes only a signed
  `output_dir/.local-host-probe.json` attestation validated independently by `ops/`.
- Every command reports apples-to-apples timing telemetry (`--json` + human table)
  explicitly separating mechanical local execution time from external waits.
"""

from __future__ import annotations

import argparse
import ast
from contextlib import contextmanager
import ctypes
from datetime import datetime, timezone
import gzip
import hashlib
import http.client
import json
import math
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

DEFAULT_ORIGIN_LABEL = "com.peters.chatgpt-mcp.origin"
DEFAULT_TUNNEL_LABEL = "com.peters.chatgpt-mcp.tunnel"
DEFAULT_ORIGIN_HOST = "127.0.0.1"
DEFAULT_ORIGIN_PORT = 8766
DEFAULT_EXPECTED_HTTP = 401
DEFAULT_SERVER_NAME = "Peters ChatGPT MCP Server"
ORIGIN_CONCURRENCY_LIMIT = 16
ORIGIN_CONCURRENCY_WARN_THRESHOLD = 12
HTTP_503_RECHECK_ATTEMPTS = 2
HTTP_503_RECHECK_INTERVAL_S = 0.25
THROTTLE_INTERVAL_SECONDS = 10.0
MIN_PYTHON = (3, 12)
EXPORT_PROTOCOL_VERSION = "2026-07-28"
_DEFAULT_USER_AGENT = "curl/8.7.1"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HOST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

CANONICAL_MANIFEST_DOMAINS = frozenset({
    "core_auth",
    "project_files_read",
    "candidate_markdown",
    "native_file_save",
    "original_file_export",
    "chunked_file_export",
    "agent_history",
    "unauthorized_project_isolation",
    "private_exclude_isolation",
    "revocation_and_denied_threads",
    "non_public_content_redaction",
})
CANONICAL_TOOL_TIERS = frozenset({"14", "18", "27"})
SEMANTIC_TOOL_TIERS = frozenset({"core", "save", "full"})
VALID_TOOL_TIER_SETS = (CANONICAL_TOOL_TIERS, SEMANTIC_TOOL_TIERS)
LEGACY_TO_SEMANTIC_TIER = {"14": "core", "18": "save", "27": "full"}
SEMANTIC_TO_LEGACY_TIER = {"core": "14", "save": "18", "full": "27"}


def _is_valid_tool_schema_digests(tsd: Any) -> bool:
    return (
        isinstance(tsd, dict)
        and set(tsd) in VALID_TOOL_TIER_SETS
        and all(isinstance(v, str) and SHA256_RE.fullmatch(v) for v in tsd.values())
    )
EXPORT_PROTOCOL_PATHS = (
    "peters_mcp/chunked_export_config.py",
    "peters_mcp/file_export.py",
    "peters_mcp/file_export_tools.py",
    "peters_mcp/native_chunk_receiver.py",
    "peters_mcp/transport_asset.py",
    "tools/native_receiver_loader.py",
)
TIER2_UNMAPPED_ENTRYPOINTS = frozenset({
    "peters_mcp/cloudflare.py",
    "peters_mcp/http_transport.py",
    "peters_mcp/_file_release_mode.py",
    "run_release.py",
})
_MANIFEST_V2_KEYS = frozenset({
    "code_fingerprint",
    "requirements_sha256",
    "server_wiring_digest",
    "history_core_digest",
    "export_protocol_digest",
    "tool_schema_digests",
    "domain_code_digests",
    "domain_code_modules",
})
_DOMAIN_SPECS: tuple[tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...]], ...] = (
    ("core_auth", ("cloudflare_auth",), (), ("_version",)),
    ("project_files_read", ("catalog", "workspaces", "fs_identity", "project_guard"), (), ("_version",)),
    ("candidate_markdown", ("candidates",), (), ("_version",)),
    (
        "native_file_save",
        ("file_config", "file_tools", "file_jobs", "file_receiver", "file_source", "file_targets", "file_discovery", "private_roots"),
        (),
        ("_version",),
    ),
    ("original_file_export", ("file_export", "file_export_tools", "transport_asset"), (), ("_version",)),
    (
        "chunked_file_export",
        ("chunked_export_config", "native_chunk_receiver", "file_export", "file_export_tools"),
        ("tools/native_receiver_loader.py",),
        ("_version",),
    ),
    ("agent_history", ("agent_history_service", "agent_history", "agent_history_aggregate"), (), ("_version",)),
    ("unauthorized_project_isolation", ("catalog", "workspaces", "agent_history_policy", "project_guard"), (), ("_version",)),
    ("private_exclude_isolation", ("catalog", "workspaces", "private_roots", "project_guard"), (), ("_version",)),
    (
        "revocation_and_denied_threads",
        (
            "agent_history_policy",
            "project_guard",
            "catalog",
            "agent_history_service",
            "agent_history",
            "agent_history_aggregate",
            "history",
            "history_process",
        ),
        (),
        ("_version", "history_redaction"),
    ),
    (
        "non_public_content_redaction",
        (
            "history_redaction",
            "history_projection",
            "history_scan",
            "agent_history_antigravity",
            "agent_history_antigravity_native",
            "agent_history_codeg",
            "agent_history_deepseek",
            "agent_history",
        ),
        (),
        ("_version",),
    ),
)
MAX_TARBALL_COMPRESSED_BYTES = 16 * 1024 * 1024
MAX_TARBALL_EXTRACT_BYTES = 32 * 1024 * 1024
MAX_TARBALL_MEMBERS = 512
MAX_SHA256SUMS_BYTES = 64 * 1024

# Public privacy redaction rules mirrored from build_file_release.py (static repo hygiene scan)
SCAN_RULES = (
    ("personal_home", re.compile(r"/(?:Users|home)/[^\s/\"'<>]+")),
    ("local_drive", re.compile(r"[A-Za-z]:[\\/]Users[\\/][^\s\\/\"']+")),
    ("conversation_identifier", re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I)),
    ("temporary_endpoint", re.compile(r"https?://[^\s\"']*\.(?:trycloudflare\.com|ngrok(?:-free)?\.app)\b", re.I)),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("provider_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b")),
    ("jwt_value", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("signed_download", re.compile(r"https?://[^\s\"']*[?&](?:sig|signature|token|X-Amz-Signature)=[^\s\"'&]{8,}", re.I)),
)

CORE_14_TOOLS = frozenset({
    "list_projects",
    "list_worktrees",
    "list_files",
    "search",
    "read_file",
    "prepare_candidate",
    "save_candidate",
    "find_codex_threads",
    "read_codex_thread",
    "read_codex_thread_item",
    "find_agent_threads",
    "read_agent_thread",
    "get_write_capabilities",
    "get_file_save_status",
})
SAVE_4_TOOLS = frozenset({
    "inspect_file_destination",
    "save_generated_file",
    "refresh_file_source",
    "cancel_file_save",
})
EXPORT_9_TOOLS = frozenset({
    "find_files",
    "export_file",
    "get_file_export_status",
    "prepare_chunked_export",
    "get_chunked_export_status",
    "get_chunked_export_plan",
    "materialize_chunked_export_receiver",
    "materialize_chunked_export_part",
    "cancel_chunked_export",
})
CORE_V070_TOOLS = CORE_14_TOOLS | frozenset({"read_files", "git_inspect"})
EXPECTED_TOOLS_BY_TIER = {
    "14": CORE_14_TOOLS,
    "18": CORE_14_TOOLS | SAVE_4_TOOLS,
    "27": CORE_14_TOOLS | SAVE_4_TOOLS | EXPORT_9_TOOLS,
    "core": CORE_V070_TOOLS,
    "save": CORE_V070_TOOLS | SAVE_4_TOOLS,
    "full": CORE_V070_TOOLS | SAVE_4_TOOLS | EXPORT_9_TOOLS,
}

TIMING_PHASE_KEYS = (
    "sync_and_resolve",
    "stage_and_verify",
    "venv_sync",
    "preflight",
    "cutover_swap",
    "origin_restart_and_drain",
    "layer_b_probe_b1",
    "layer_b_probe_b2",
    "external_https_probe",
    "ops_publish_and_render",
)
EXTERNAL_WAIT_KEYS = (
    "github_download",
    "pip_install",
    "public_https_probe",
    "human_confirm",
)


# ---------------------------------------------------------------------------
# Basic utilities, QoS detection, Timing telemetry, Atomic I/O
# ---------------------------------------------------------------------------

def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha256_canonical(obj: Any) -> str:
    return sha256_bytes(canonical_bytes(obj))


def with_self_sha256(doc: dict[str, Any]) -> dict[str, Any]:
    body = {k: v for k, v in doc.items() if k != "self_sha256"}
    out = dict(body)
    out["self_sha256"] = sha256_canonical(body)
    return out


def verify_self_sha256(doc: dict[str, Any]) -> bool:
    expected = doc.get("self_sha256")
    if not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
        return False
    body = {k: v for k, v in doc.items() if k != "self_sha256"}
    return sha256_canonical(body) == expected


def detect_qos() -> str:
    """Detect whether the current process is running under macOS Background QoS (`taskpolicy -b`)."""
    if sys.platform != "darwin":
        return "normal"
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        # PRIO_DARWIN_PROCESS = 4; returns 1 (PRIO_DARWIN_BG) when launched under taskpolicy -b
        if int(libc.getpriority(4, 0)) == 1:
            return "background"
        # IOPOL_TYPE_DISK = 0, IOPOL_SCOPE_PROCESS = 0; IOPOL_THROTTLE = 3
        if int(libc.getiopolicy_np(0, 0)) == 3:
            return "background"
    except Exception:
        pass
    return "normal"


class TimingTracker:
    """Tracks per-phase timings and separates mechanical local execution from external waits."""

    def __init__(self, operation: str, scenario: str = "noop") -> None:
        self.operation = operation
        self.scenario = scenario
        self.qos = detect_qos()
        self._start = time.perf_counter()
        self.phases_ms: dict[str, float] = {k: 0.0 for k in TIMING_PHASE_KEYS}
        self.external_wait_ms: dict[str, float] = {k: 0.0 for k in EXTERNAL_WAIT_KEYS}

    @contextmanager
    def phase(self, name: str):
        t0 = time.perf_counter()
        try:
            yield
        finally:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.phases_ms[name] = round(self.phases_ms.get(name, 0.0) + elapsed_ms, 2)

    @contextmanager
    def external_wait(self, name: str):
        t0 = time.perf_counter()
        try:
            yield
        finally:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.external_wait_ms[name] = round(self.external_wait_ms.get(name, 0.0) + elapsed_ms, 2)

    def add_external_wait(self, name: str, ms: float) -> None:
        self.external_wait_ms[name] = round(self.external_wait_ms.get(name, 0.0) + max(0.0, float(ms)), 2)

    def to_dict(self) -> dict[str, Any]:
        total_wall_ms = round((time.perf_counter() - self._start) * 1000.0, 2)
        ext_total = round(sum(self.external_wait_ms[k] for k in EXTERNAL_WAIT_KEYS), 2)
        mechanical_local_ms = round(max(0.0, total_wall_ms - ext_total), 2)
        return {
            "operation": self.operation,
            "scenario": self.scenario,
            "qos": self.qos,
            "total_wall_ms": total_wall_ms,
            "mechanical_local_ms": mechanical_local_ms,
            "external_wait_ms": {
                "total": ext_total,
                **{k: round(self.external_wait_ms[k], 2) for k in EXTERNAL_WAIT_KEYS},
            },
            "phases_ms": {k: round(self.phases_ms[k], 2) for k in TIMING_PHASE_KEYS},
        }


def _py_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def ensure_private_dir(path: Path, mode: int = 0o700) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, mode)
    return path


class ExternalHttpsProbeError(RuntimeError):
    """Structured error carrying independent MCP 401 and OAuth discovery results (P2-04)."""

    def __init__(self, message: str, *, mcp_401_ok: bool, oauth_discovery_ok: bool) -> None:
        super().__init__(message)
        self.mcp_401_ok = bool(mcp_401_ok)
        self.oauth_discovery_ok = bool(oauth_discovery_ok)


class ProbeB1Error(RuntimeError):
    """Structured error carrying full Probe B1 report (including source_sample_states, R2-P1-2)."""

    def __init__(self, message: str, *, result: dict[str, Any]) -> None:
        super().__init__(message)
        self.result = result


class RollbackRecoveryError(RuntimeError):
    """Structured error preserving primary + recovery errors and on-disk vs serving state (R2-P2-5)."""

    def __init__(self, message: str, *, details: dict[str, Any]) -> None:
        super().__init__(message)
        self.details = details


def _validate_canonical_non_symlink_work_dir_readonly(raw_path: Path) -> None:
    """Read-only P1-10 check rejecting any symlinked ancestor, symlinked work_dir, non-dir, or foreign owner."""
    if not raw_path.is_absolute() or ".." in raw_path.parts:
        raise RuntimeError(f"work_dir must be an explicit canonical absolute path: {raw_path}")
    cur = Path(raw_path.anchor)
    for part in raw_path.parts[1:-1]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError as exc:
            raise RuntimeError(f"work_dir parent directory does not exist: {cur}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"Refusing non-canonical or symlinked ancestor in work_dir path: {cur}")
    if os.path.lexists(raw_path):
        w_st = os.lstat(raw_path)
        if stat.S_ISLNK(w_st.st_mode):
            raise RuntimeError(f"Refusing symlinked work_dir: {raw_path}")
        if not stat.S_ISDIR(w_st.st_mode):
            raise RuntimeError(f"work_dir is not a directory: {raw_path}")
        if w_st.st_uid != os.getuid():
            raise RuntimeError(f"work_dir is not owned by current user: {raw_path}")


def ensure_canonical_private_work_dir(raw_path: Path) -> Path:
    """Create or tighten a canonical 0700 work directory without following symlinks (P1-10)."""
    _validate_canonical_non_symlink_work_dir_readonly(raw_path)
    try:
        os.lstat(raw_path)
    except FileNotFoundError:
        os.mkdir(raw_path, 0o700)

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(raw_path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISDIR(fst.st_mode) or fst.st_uid != os.getuid():
            raise RuntimeError(f"work_dir failed O_NOFOLLOW ownership/directory verification: {raw_path}")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)

    if raw_path.resolve() != raw_path:
        raise RuntimeError(f"work_dir resolved path differs from canonical path: {raw_path}")
    return raw_path


def _restore_raw_symlink(link_path: Path, raw_target: str) -> None:
    """Atomically restore a symlink with its exact verbatim link target, preserving relative targets (P1-05)."""
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = link_path.parent / f".{link_path.name}.restore.{os.getpid()}.{secrets.token_hex(4)}"
    try:
        os.symlink(raw_target, tmp_link)
        os.replace(tmp_link, link_path)
    finally:
        if os.path.lexists(tmp_link):
            try:
                os.unlink(tmp_link)
            except OSError:
                pass


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600, dir_mode: int = 0o700) -> None:
    if not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, dir_mode)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".mcp-lc-")
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), mode)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def atomic_write_json(path: Path, doc: dict[str, Any], *, mode: int = 0o600) -> None:
    payload = (json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(path, payload, mode=mode)


def atomic_copy_file(src: Path, dst: Path, *, mode: int | None = None) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    data = src.read_bytes()
    file_mode = mode if mode is not None else stat.S_IMODE(src.stat().st_mode)
    atomic_write_bytes(dst, data, mode=file_mode)


def remove_tree_safe(path: Path) -> None:
    """Remove a directory tree even if immutable 0500/0400 permissions were applied."""
    if not os.path.lexists(path):
        return
    if os.path.islink(path) or path.is_file():
        try:
            os.unlink(path)
        except PermissionError:
            os.chmod(path.parent, 0o700)
            os.unlink(path)
        return

    def _on_error(func, target, _exc_info):
        try:
            os.chmod(os.path.dirname(target), 0o700)
        except OSError:
            pass
        try:
            os.chmod(target, 0o700)
        except OSError:
            pass
        func(target)

    for root, dirs, files in os.walk(path, topdown=True):
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
        for d in dirs:
            dp = os.path.join(root, d)
            if not os.path.islink(dp):
                try:
                    os.chmod(dp, 0o700)
                except OSError:
                    pass
        for f in files:
            fp = os.path.join(root, f)
            if not os.path.islink(fp):
                try:
                    os.chmod(fp, 0o600)
                except OSError:
                    pass
    shutil.rmtree(path, onerror=_on_error)


def paths_overlap(a: Path, b: Path) -> bool:
    ra = a.expanduser().resolve()
    rb = b.expanduser().resolve()
    return ra == rb or ra.is_relative_to(rb) or rb.is_relative_to(ra)


def _normalize_preserved_path(raw: str | Path) -> str:
    """Normalize path via abspath without dereferencing symlinks (preserves runtime/current & .venv/bin/python)."""
    return os.path.abspath(os.path.expanduser(str(raw)))


def _parse_semver(version: str | None) -> tuple[int, ...]:
    if not isinstance(version, str):
        return (0, 0, 0)
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", version.strip())
    if not m:
        return (0, 0, 0)
    return tuple(int(part) for part in m.groups())


def _clean_regular_ds_store(root: Path) -> list[str]:
    """Remove Finder .DS_Store files inside root ONLY when they are regular non-symlink files."""
    removed: list[str] = []
    if not root.is_dir():
        return removed
    for entry in root.rglob(".DS_Store"):
        try:
            st = entry.lstat()
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            try:
                entry.unlink()
                removed.append(entry.relative_to(root).as_posix())
            except OSError:
                pass
    return sorted(removed)


def _python_version_tuple(python_bin: Path) -> tuple[int, int, int]:
    proc = subprocess.run(
        [str(python_bin), "-B", "-c", "import sys, json; print(json.dumps(list(sys.version_info[:3])))"],
        capture_output=True,
        text=True,
        env=_py_env(),
        timeout=10,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Unable to execute Python interpreter {python_bin}: {proc.stderr.strip()}")
    parts = json.loads(proc.stdout)
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def validate_python_312(python_bin: Path) -> tuple[int, int, int]:
    ver = _python_version_tuple(python_bin)
    if ver[:2] < MIN_PYTHON:
        raise RuntimeError(
            f"Python >= {MIN_PYTHON[0]}.{MIN_PYTHON[1]} is required; {python_bin} reported {ver[0]}.{ver[1]}.{ver[2]}"
        )
    return ver


def resolve_base_python(python_bin: Path) -> Path:
    """Resolve the underlying Python framework binary so new venvs preserve macOS TCC grants."""
    real = Path(os.path.realpath(str(python_bin)))
    if not real.is_file():
        raise RuntimeError(f"Resolved base Python binary not found: {real}")
    return real


# ---------------------------------------------------------------------------
# Payload verification, GitHub/offline release staging, & atomic swaps
# ---------------------------------------------------------------------------

def _manifest_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _extract_version_from_ast(tree: ast.AST) -> str:
    for node in getattr(tree, "body", ()):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "VERSION":
                    if (
                        isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, str)
                        and re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._-]{0,63}", node.value.value)
                    ):
                        return node.value.value
                    raise RuntimeError("Invalid VERSION constant in peters_mcp/_version.py")
    raise RuntimeError("Missing VERSION constant in peters_mcp/_version.py")


def _verify_v2_manifest_metadata(
    resolved: Path,
    manifest: dict[str, Any],
    rows: list[dict[str, Any]],
    expected_map: dict[str, dict[str, Any]],
) -> None:
    """Authenticate manifest v2 metadata against verified payload files on disk (P1-01 & P1-02)."""
    version_rel = "peters_mcp/_version.py"
    has_version_module = version_rel in expected_map
    has_any_v2 = (
        has_version_module
        or manifest.get("manifest_schema_version") is not None
        or any(k in manifest for k in _MANIFEST_V2_KEYS)
    )
    if not has_any_v2:
        return
    schema_ver = manifest.get("manifest_schema_version")
    if type(schema_ver) is not int or schema_ver != 2:
        raise RuntimeError(f"Invalid or stripped manifest_schema_version in {resolved}: {schema_ver!r}")

    for k in ("code_fingerprint", "requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest"):
        val = manifest.get(k)
        if not isinstance(val, str) or not SHA256_RE.fullmatch(val):
            raise RuntimeError(f"Missing or invalid manifest v2 field {k!r} in {resolved}")

    tsd = manifest.get("tool_schema_digests")
    if not _is_valid_tool_schema_digests(tsd):
        raise RuntimeError(f"Incomplete or invalid tool_schema_digests in {resolved}")

    dcd = manifest.get("domain_code_digests")
    if (
        not isinstance(dcd, dict)
        or set(dcd) != CANONICAL_MANIFEST_DOMAINS
        or any(not isinstance(v, str) or not SHA256_RE.fullmatch(v) for v in dcd.values())
    ):
        raise RuntimeError(f"Incomplete or invalid domain_code_digests in {resolved}")

    dcm = manifest.get("domain_code_modules")
    if not isinstance(dcm, dict) or set(dcm) != CANONICAL_MANIFEST_DOMAINS:
        raise RuntimeError(f"Incomplete or invalid domain_code_modules in {resolved}")

    # Verify bundle_mode matches generated _file_release_mode.py marker
    mode = manifest.get("bundle_mode")
    marker_rel = "peters_mcp/_file_release_mode.py"
    if mode in ("candidate", "rollback") and marker_rel in expected_map:
        marker_text = (resolved / marker_rel).read_text(encoding="utf-8")
        want_insp = "INSPECTION_ONLY = True" if mode == "rollback" else "INSPECTION_ONLY = False"
        if want_insp not in marker_text:
            raise RuntimeError(f"bundle_mode ({mode}) conflicts with {marker_rel} in {resolved}")

    # Recompute exact payload-bound v2 digests from verified file rows
    recomputed_code_fp = sha256_bytes(_manifest_json([r for r in rows if r["path"].endswith(".py")]))
    if recomputed_code_fp != manifest["code_fingerprint"]:
        raise RuntimeError(f"Manifest code_fingerprint mismatch in {resolved}")

    if "requirements.lock" not in expected_map or expected_map["requirements.lock"]["sha256"] != manifest["requirements_sha256"]:
        raise RuntimeError(f"Manifest requirements_sha256 mismatch in {resolved}")

    if "peters_mcp/server.py" not in expected_map or expected_map["peters_mcp/server.py"]["sha256"] != manifest["server_wiring_digest"]:
        raise RuntimeError(f"Manifest server_wiring_digest mismatch in {resolved}")

    if not all(ep in expected_map for ep in EXPORT_PROTOCOL_PATHS):
        raise RuntimeError(f"Manifest missing export protocol files in {resolved}")
    recomputed_exp_proto = sha256_bytes(_manifest_json([expected_map[ep] for ep in sorted(EXPORT_PROTOCOL_PATHS)]))
    if recomputed_exp_proto != manifest["export_protocol_digest"]:
        raise RuntimeError(f"Manifest export_protocol_digest mismatch in {resolved}")

    # Recompute exact AST transitive-closure domain maps from verified peters_mcp/*.py on disk
    pkg_modules: dict[str, ast.AST] = {}
    for rel in sorted(expected_map):
        if rel.startswith("peters_mcp/") and rel.endswith(".py"):
            mod = PurePosixPath(rel).stem
            try:
                pkg_modules[mod] = ast.parse((resolved / rel).read_bytes())
            except (SyntaxError, ValueError) as exc:
                raise RuntimeError(f"Invalid Python AST in {rel}: {exc}") from None

    if has_version_module:
        expected_ver = _extract_version_from_ast(pkg_modules["_version"])
        if manifest.get("release_version") != expected_ver:
            raise RuntimeError(
                f"Manifest release_version ({manifest.get('release_version')!r}) != _version.py ({expected_ver!r}) in {resolved}"
            )

    graph: dict[str, set[str]] = {}
    for mod, tree in pkg_modules.items():
        deps: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                if node.level == 1:
                    if node.module:
                        deps.add(node.module.split(".")[0])
                    else:
                        for alias in node.names:
                            if alias.name in pkg_modules:
                                deps.add(alias.name)
                elif node.level == 0 and node.module:
                    if node.module == "peters_mcp":
                        for alias in node.names:
                            if alias.name in pkg_modules:
                                deps.add(alias.name)
                    elif node.module.startswith("peters_mcp."):
                        deps.add(node.module.split(".")[1])
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("peters_mcp."):
                        deps.add(alias.name.split(".")[1])
        graph[mod] = deps

    for domain, seeds, extras, excluded in _DOMAIN_SPECS:
        excluded_set = frozenset(excluded)
        seed_paths = [f"peters_mcp/{m}.py" for m in seeds] + list(extras)
        if not all(p in expected_map for p in seed_paths):
            raise RuntimeError(f"Missing required seed files for domain {domain!r} in {resolved}")
        visited: set[str] = set()
        stack = list(seeds)
        while stack:
            current = stack.pop()
            if current in visited or current in excluded_set or current not in pkg_modules:
                continue
            visited.add(current)
            for nxt in graph.get(current, ()):
                if nxt not in visited and nxt not in excluded_set:
                    stack.append(nxt)
        expected_paths = sorted({f"peters_mcp/{m}.py" for m in visited} | set(extras))
        if dcm[domain] != expected_paths:
            raise RuntimeError(
                f"Forged or mismatched domain_code_modules[{domain!r}] in {resolved}"
            )
        recomputed_dom = sha256_bytes(_manifest_json([expected_map[p] for p in expected_paths]))
        if recomputed_dom != dcd[domain]:
            raise RuntimeError(f"Forged or mismatched domain_code_digests[{domain!r}] in {resolved}")

    hist_core_paths = [
        p for p in dcm["agent_history"] if p not in ("peters_mcp/history_redaction.py", "peters_mcp/_version.py")
    ]
    recomputed_hist_core = sha256_bytes(_manifest_json([expected_map[p] for p in hist_core_paths]))
    if recomputed_hist_core != manifest["history_core_digest"]:
        raise RuntimeError(f"Manifest history_core_digest mismatch in {resolved}")


def _verify_manifest_against_release_entry(manifest: dict[str, Any], release_entry: dict[str, Any] | None) -> None:
    """Cross-check staged manifest v2 fields against trusted RELEASES.json / BUILD_SPEC.json entry."""
    if not isinstance(release_entry, dict):
        return
    for key in (
        "source_content_fingerprint",
        "code_fingerprint",
        "requirements_sha256",
        "server_wiring_digest",
        "history_core_digest",
        "export_protocol_digest",
        "tool_schema_digests",
        "domain_code_digests",
    ):
        expected = release_entry.get(key)
        if expected is not None and manifest.get(key) != expected:
            raise RuntimeError(f"Staged manifest {key} does not match trusted release registry")


_TOOL_SCHEMA_AUTH_SCRIPT = r"""
import asyncio, hashlib, json, sys, tempfile
from pathlib import Path
from types import SimpleNamespace

stage_dir = sys.argv[1]
sys.path.insert(0, stage_dir)

from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.catalog import Catalog
from peters_mcp.file_export_tools import PROTOCOL as EXPORT_PROTOCOL
from peters_mcp.fs_identity import persistent_identity
from peters_mcp.server import create_server

def _digest_tier(instructions, export_protocol_version, tools):
    normalized = []
    for tool in tools:
        row = tool.model_dump(by_alias=True, exclude_none=True)
        annotations = row.get("annotations")
        if hasattr(annotations, "model_dump"):
            annotations = annotations.model_dump(by_alias=True, exclude_none=True)
        normalized.append({
            "name": row.get("name"),
            "description": row.get("description"),
            "inputSchema": row.get("inputSchema"),
            "annotations": annotations,
        })
    normalized.sort(key=lambda item: item["name"] or "")
    payload = {"instructions": instructions, "export_protocol_version": export_protocol_version, "tools": normalized}
    raw = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

with tempfile.TemporaryDirectory(prefix="peters-schema-auth-") as tmp:
    root = Path(tmp).resolve()
    proj = root / "project"
    proj.mkdir()
    ctrl = root / "control"
    ctrl.mkdir(mode=0o700)
    doc = {
        "version": 2,
        "projects": [{"id": "synthetic", "name": "Synthetic", "root": str(proj), "directory_identity": persistent_identity(proj)}],
        "sources": {},
        "legacy_history": None,
    }
    store = initialize_store(ctrl / "generations")
    pv, dg = preview_activation(doc)
    activate_preview(store, pv, dg, initial=True)
    desc = ctrl / "policy.json"
    write_descriptor(desc, store)
    policy = AgentPolicy(desc, mode="v2", read_only=True)
    try:
        catalog = Catalog.from_policy(policy)
        catalog.set_agent_history_policy(policy)
        files_stub = SimpleNamespace(close=lambda: None, inspection_only=False)
        exports_stub = SimpleNamespace(protocol=None, close=lambda: {"state": "stopped"}, start_lifespan=None, close_lifespan=None)
        out = {}
        mode = sys.argv[2] if len(sys.argv) > 2 else "legacy"
        if mode == "semantic":
            tiers = (
                ("core", dict(agent_policy=policy, files=files_stub, file_inspection_only=True, exports=None), None),
                ("save", dict(agent_policy=policy, files=files_stub, file_inspection_only=False, exports=None), None),
                ("full", dict(agent_policy=policy, files=files_stub, file_inspection_only=False, exports=exports_stub), EXPORT_PROTOCOL),
            )
        else:
            tiers = (
                ("14", dict(agent_policy=policy, files=files_stub, file_inspection_only=True, exports=None), None),
                ("18", dict(agent_policy=policy, files=files_stub, file_inspection_only=False, exports=None), None),
                ("27", dict(agent_policy=policy, files=files_stub, file_inspection_only=False, exports=exports_stub), EXPORT_PROTOCOL),
            )
        counts_seen = {}
        for label, kwargs, proto in tiers:
            srv = create_server(catalog, **kwargs)
            tools = asyncio.run(srv.list_tools())
            counts_seen[label] = len(tools)
            if mode != "semantic" and str(len(tools)) != label:
                raise RuntimeError(f"tier_count_mismatch:{label}:{len(tools)}")
            out[label] = _digest_tier(srv.instructions, proto, tools)
        if mode == "semantic":
            if (counts_seen["core"] < 16
                    or counts_seen["save"] != counts_seen["core"] + 4
                    or counts_seen["full"] != counts_seen["save"] + 9):
                raise RuntimeError(f"semantic_tier_count_mismatch:{counts_seen}")
        print(json.dumps(out, sort_keys=True))
    finally:
        policy.store.locations.close()
"""


def _verify_tool_schema_digests_3tier(resolved: Path, manifest: dict[str, Any], python_bin: Path) -> None:
    """Authenticate all 3 tiers ({14,18,27} or {core,save,full}) of tool_schema_digests against verified code."""
    if manifest.get("manifest_schema_version") != 2:
        return
    declared = manifest.get("tool_schema_digests")
    if not _is_valid_tool_schema_digests(declared):
        raise RuntimeError(f"Incomplete tool_schema_digests in {resolved}")
    schema_mode = "semantic" if set(declared) == SEMANTIC_TOOL_TIERS else "legacy"
    env = _py_env()
    env.pop("PETERS_MCP_SERVER_NAME", None)
    proc = subprocess.run(
        [str(python_bin), "-B", "-c", _TOOL_SCHEMA_AUTH_SCRIPT, str(resolved), schema_mode],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Tool schema 3-tier authentication failed in {resolved}: {(proc.stderr or proc.stdout).strip()}")
    computed = json.loads(proc.stdout)
    if computed != declared:
        raise RuntimeError(f"Forged or mismatched tool_schema_digests in {resolved}")


def verify_payload(
    root: Path,
    *,
    ignore_top: tuple[str, ...] = (),
    ignore_regular_names: tuple[str, ...] = (),
    expected_release_entry: dict[str, Any] | None = None,
    verify_tool_schemas_python: Path | None = None,
) -> dict[str, Any]:
    """Byte-for-byte manifest + v2 metadata check refusing symlinks, bytecode, drift, or forged v2 digests."""
    try:
        resolved = root.resolve()
        manifest_path = resolved / "manifest.json"
        if not manifest_path.is_file() or manifest_path.is_symlink():
            raise RuntimeError(f"Missing or symlinked manifest.json in {resolved}")
        manifest = json.loads(manifest_path.read_bytes(), object_pairs_hook=_unique_json_pairs)
        if not isinstance(manifest, dict):
            raise RuntimeError(f"Invalid manifest root object in {resolved}")
        rows = manifest.get("files")
        if not isinstance(rows, list) or not rows:
            raise RuntimeError(f"Invalid manifest files list in {resolved}")
        if rows != sorted(rows, key=lambda r: r.get("path", "") if isinstance(r, dict) else ""):
            raise RuntimeError(f"Unsorted manifest files list in {resolved}")
        expected_map: dict[str, dict[str, Any]] = {}
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("path"), str) or not row["path"]:
                raise RuntimeError(f"Invalid manifest entry in {resolved}")
            rel = row["path"]
            if rel in expected_map:
                raise RuntimeError(f"Duplicate manifest entry: {rel}")
            expected_map[rel] = row

        actual_files: set[str] = set()
        for entry in resolved.rglob("*"):
            rel_parts = entry.relative_to(resolved).parts
            if rel_parts[0] in ignore_top:
                continue
            rel = entry.relative_to(resolved).as_posix()
            if entry.is_symlink():
                raise RuntimeError(f"Unexpected symlink inside payload: {rel}")
            if "__pycache__" in entry.parts or entry.suffix == ".pyc":
                raise RuntimeError(f"Bytecode artifact pollutes payload: {rel}")
            if entry.is_file():
                if ignore_regular_names and entry.name in ignore_regular_names:
                    continue
                actual_files.add(rel)

        expected_all = set(expected_map) | {"manifest.json"}
        extra = sorted(actual_files - expected_all)
        missing = sorted(expected_all - actual_files)
        if extra or missing:
            raise RuntimeError(f"Payload file mismatch in {resolved}: extra={extra[:5]} missing={missing[:5]}")

        for rel, row in expected_map.items():
            data = (resolved / rel).read_bytes()
            if len(data) != row["bytes"] or sha256_bytes(data) != row["sha256"]:
                raise RuntimeError(f"Digest mismatch for {rel} in {resolved}")

        recomputed = sha256_bytes(_manifest_json(rows))
        if recomputed != manifest.get("content_fingerprint"):
            raise RuntimeError(f"Manifest content_fingerprint mismatch in {resolved}")
        source_rows = [r for r in rows if r["path"] not in ("peters_mcp/_file_release_mode.py", "run_release.py")]
        if "source_content_fingerprint" in manifest:
            if sha256_bytes(_manifest_json(source_rows)) != manifest.get("source_content_fingerprint"):
                raise RuntimeError(f"Manifest source_content_fingerprint mismatch in {resolved}")
        # Authenticate generated release mode marker, bundle_mode, and mandatory envelope invariants
        marker_rel = "peters_mcp/_file_release_mode.py"
        if marker_rel in expected_map:
            mode = manifest.get("bundle_mode")
            if (
                manifest.get("format_version") != 1
                or manifest.get("startup_module") != "peters_mcp.cloudflare"
                or manifest.get("explicit_file_config_required") is not True
                or manifest.get("require_private_config") is not True
                or manifest.get("deployment_status") != "prepared-not-deployed"
                or mode not in ("candidate", "rollback")
            ):
                raise RuntimeError(f"Invalid manifest envelope or bundle_mode ({mode!r}) in {resolved}")
            expected_marker = (
                "# Generated immutable release mode.\nINSPECTION_ONLY = "
                + ("True" if mode == "rollback" else "False")
                + "\nREQUIRE_PRIVATE_CONFIG = True\n"
            ).encode("utf-8")
            if (resolved / marker_rel).read_bytes() != expected_marker:
                raise RuntimeError(f"bundle_mode ({mode}) conflicts with {marker_rel} in {resolved}")
            if mode == "rollback" and (
                manifest.get("rollback_mode") != "inspection-only" or manifest.get("background_writer_enabled") is not False
            ):
                raise RuntimeError(f"Invalid rollback manifest mode flags in {resolved}")
            if mode == "candidate" and (
                manifest.get("rollback_mode") is not None or manifest.get("background_writer_enabled") != "operator-configured"
            ):
                raise RuntimeError(f"Invalid candidate manifest mode flags in {resolved}")
        _verify_v2_manifest_metadata(resolved, manifest, rows, expected_map)
        _verify_manifest_against_release_entry(manifest, expected_release_entry)
        if verify_tool_schemas_python is not None:
            _verify_tool_schema_digests_3tier(resolved, manifest, verify_tool_schemas_python)
        return manifest
    except RuntimeError:
        raise
    except (ValueError, KeyError, TypeError, OSError) as exc:
        raise RuntimeError(f"Corrupt or unreadable release payload in {root}: {exc}") from exc


def requirements_sha256_of_bundle(bundle_root: Path, manifest: dict[str, Any] | None = None) -> str | None:
    if isinstance(manifest, dict) and isinstance(manifest.get("requirements_sha256"), str):
        if SHA256_RE.fullmatch(manifest["requirements_sha256"]):
            return manifest["requirements_sha256"]
    req_path = bundle_root.resolve() / "requirements.lock"
    if req_path.is_file() and not req_path.is_symlink():
        return sha256_bytes(req_path.read_bytes())
    return None


def supports_work_dir_env(bundle_root: Path, manifest: dict[str, Any] | None = None) -> bool:
    """Return True if the bundle supports PETERS_MCP_WORK_DIR (>= v0.6.6)."""
    if isinstance(manifest, dict):
        rel_ver = manifest.get("release_version")
        if isinstance(rel_ver, str) and _parse_semver(rel_ver) >= (0, 6, 6):
            return True
    cf_path = bundle_root.resolve() / "peters_mcp" / "cloudflare.py"
    if cf_path.is_file():
        try:
            return "PETERS_MCP_WORK_DIR" in cf_path.read_text(encoding="utf-8")
        except OSError:
            return False
    return False


def _derive_github_release_base_url(repo_dir: Path) -> str | None:
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_dir), "remote", "get-url", "origin"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0:
            return None
        url = res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.match(r"^(?:https://github\.com/|git@github\.com:)([^/]+/[^/]+?)(?:\.git)?$", url)
    if not m:
        return None
    return f"https://github.com/{m.group(1)}/releases/download"


class _BoundedDecompressStream:
    """Wrap a decompressed stream enforcing a strict cumulative byte ceiling BEFORE any parser reads bytes (R2-P2-3)."""

    def __init__(self, raw_fh, max_bytes: int) -> None:
        self._fh = raw_fh
        self._max_bytes = max_bytes
        self.total_read = 0

    def read_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            want = n - len(buf)
            remaining = self._max_bytes - self.total_read
            if want > remaining:
                # Read up to remaining+1 to distinguish legitimate EOF from budget overflow
                chunk = self._fh.read(min(65536, max(1, remaining + 1)))
                if not chunk:
                    break
                self.total_read += len(chunk)
                if self.total_read > self._max_bytes:
                    raise RuntimeError(
                        f"Release tarball exceeds decompressed stream limit of {self._max_bytes} bytes"
                    )
                buf.extend(chunk)
                continue
            chunk = self._fh.read(min(65536, want))
            if not chunk:
                break
            self.total_read += len(chunk)
            if self.total_read > self._max_bytes:
                raise RuntimeError(
                    f"Release tarball exceeds decompressed stream limit of {self._max_bytes} bytes"
                )
            buf.extend(chunk)
        return bytes(buf)

    def discard_exact(self, n: int) -> None:
        rem = n
        while rem > 0:
            got = self.read_exact(min(65536, rem))
            if not got:
                raise RuntimeError("Unexpected EOF while skipping tar padding")
            rem -= len(got)


def _parse_tar_octal_or_base256(field: bytes) -> int:
    if field and (field[0] & 0x80):
        return int.from_bytes(bytes([field[0] & 0x7F]) + field[1:], "big")
    cleaned = field.split(b"\x00", 1)[0].strip()
    if not cleaned:
        return 0
    return int(cleaned, 8)


def _verify_tar_header_checksum(block: bytes) -> None:
    try:
        declared = _parse_tar_octal_or_base256(block[148:156])
    except ValueError as exc:
        raise RuntimeError(f"Malformed tar header checksum: {exc}") from None
    unsigned_sum = sum(block[:148]) + 8 * 32 + sum(block[156:])
    if declared == unsigned_sum:
        return
    signed_sum = sum((b if b < 128 else b - 256) for b in block[:148]) + 8 * 32 + sum(
        (b if b < 128 else b - 256) for b in block[156:]
    )
    if declared != signed_sum:
        raise RuntimeError("Invalid tar header checksum")


def extract_release_tarball(tarball_path: Path, dest_dir: Path) -> Path:
    """Strictly bounded streaming GNU/USTAR tar.gz extractor rejecting PAX/extended headers, links, and bombs (R2-P2-3)."""
    ensure_private_dir(dest_dir, 0o700)
    raw_dir = Path(tempfile.mkdtemp(prefix=".tar-stream-", dir=str(dest_dir.parent)))
    os.chmod(raw_dir, 0o700)
    # Total decompressed budget = regular file cap + bounded per-member 512B header/padding overhead (max 2 MiB)
    max_stream_bytes = MAX_TARBALL_EXTRACT_BYTES + min(2 * 1024 * 1024, (MAX_TARBALL_MEMBERS + 4) * 1024)
    try:
        member_count = 0
        declared_total = 0
        extracted_total = 0
        zero_blocks = 0
        with gzip.GzipFile(filename=str(tarball_path), mode="rb") as gz:
            stream = _BoundedDecompressStream(gz, max_bytes=max_stream_bytes)
            while True:
                block = stream.read_exact(512)
                if not block:
                    break
                if len(block) != 512:
                    raise RuntimeError("Truncated tar header block in release tarball")
                if block == b"\x00" * 512:
                    zero_blocks += 1
                    if zero_blocks >= 2:
                        break
                    continue
                zero_blocks = 0
                _verify_tar_header_checksum(block)

                # Reject PAX/extended/GNU-longname headers BEFORE reading a single byte of extended metadata!
                typeflag = block[156:157]
                if typeflag in (b"x", b"g", b"X", b"L", b"K"):
                    raise RuntimeError(
                        f"Disallowed PAX/extended tar header typeflag ({typeflag!r}) in release tarball"
                    )
                if typeflag not in (b"0", b"\x00", b"5"):
                    raise RuntimeError(f"Disallowed tar member type ({typeflag!r}) in release tarball")

                member_count += 1
                if member_count > MAX_TARBALL_MEMBERS:
                    raise RuntimeError(f"Release tarball exceeds {MAX_TARBALL_MEMBERS} member limit")

                try:
                    raw_name = block[0:100].split(b"\x00", 1)[0].decode("utf-8")
                    magic = block[257:263]
                    if magic == b"ustar\x00":
                        prefix = block[345:500].split(b"\x00", 1)[0].decode("utf-8")
                        if prefix:
                            raw_name = f"{prefix}/{raw_name}"
                except UnicodeDecodeError as exc:
                    raise RuntimeError(f"Invalid UTF-8 tar member name: {exc}") from None

                try:
                    size = _parse_tar_octal_or_base256(block[124:136])
                except ValueError as exc:
                    raise RuntimeError(f"Invalid tar member size for {raw_name!r}: {exc}") from None
                if size < 0:
                    raise RuntimeError(f"Invalid negative member size in tarball: {raw_name}")
                if "\\" in raw_name or "\x00" in raw_name:
                    raise RuntimeError(f"Unsafe path characters in tarball: {raw_name}")

                norm = PurePosixPath(raw_name)
                if norm.is_absolute() or ".." in norm.parts:
                    raise RuntimeError(f"Unsafe path in tarball: {raw_name}")
                parts = [p for p in norm.parts if p not in ("", ".")]
                if not parts:
                    if size > 0:
                        raise RuntimeError(f"Non-empty root directory member in tarball: {raw_name}")
                    continue
                if any(p in ("..", "", ".") or p == "__pycache__" for p in parts):
                    raise RuntimeError(f"Disallowed member path: {raw_name}")

                if typeflag in (b"0", b"\x00"):
                    declared_total += size
                    if declared_total > MAX_TARBALL_EXTRACT_BYTES:
                        raise RuntimeError(
                            f"Release tarball exceeds {MAX_TARBALL_EXTRACT_BYTES // (1024 * 1024)} MiB extracted size limit"
                        )
                    target = raw_dir.joinpath(*parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    remaining_file = size
                    chunks: list[bytes] = []
                    while remaining_file > 0:
                        chunk = stream.read_exact(min(65536, remaining_file))
                        if not chunk:
                            raise RuntimeError(f"Truncated tar file member: {raw_name}")
                        remaining_file -= len(chunk)
                        extracted_total += len(chunk)
                        if extracted_total > MAX_TARBALL_EXTRACT_BYTES:
                            raise RuntimeError(
                                f"Release tarball exceeds {MAX_TARBALL_EXTRACT_BYTES // (1024 * 1024)} MiB extracted size limit"
                            )
                        chunks.append(chunk)
                    pad = (512 - (size % 512)) % 512
                    if pad:
                        stream.discard_exact(pad)
                    atomic_write_bytes(target, b"".join(chunks), mode=0o600)
                elif typeflag == b"5":
                    if size != 0:
                        raise RuntimeError(f"Directory tar member has non-zero size ({size}): {raw_name}")
                    raw_dir.joinpath(*parts).mkdir(parents=True, exist_ok=True)

        if member_count == 0:
            raise RuntimeError("Empty release tarball")

        # Handle either direct top-level manifest.json or single top-level wrapper folder
        top_entries = list(raw_dir.iterdir())
        if (raw_dir / "manifest.json").is_file():
            source_root = raw_dir
        elif len(top_entries) == 1 and top_entries[0].is_dir() and (top_entries[0] / "manifest.json").is_file():
            source_root = top_entries[0]
        else:
            source_root = raw_dir

        for child in list(source_root.iterdir()):
            dst_child = dest_dir / child.name
            if dst_child.exists():
                remove_tree_safe(dst_child)
            shutil.move(str(child), str(dst_child))
        return dest_dir
    finally:
        remove_tree_safe(raw_dir)


def _download_bytes(
    url: str,
    *,
    timeout: float = 20.0,
    max_bytes: int = MAX_TARBALL_COMPRESSED_BYTES,
    chunk_size: int = 65536,
    opener=urllib.request.urlopen,
) -> bytes:
    """Download bounded bytes via chunked reads (never unbounded .read(-1), P2-08)."""
    req = urllib.request.Request(url, headers={"User-Agent": _DEFAULT_USER_AGENT})
    with opener(req, timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        if status != 200:
            raise RuntimeError(f"HTTP {status} fetching {url}")
        buf = bytearray()
        while True:
            remaining = max_bytes - len(buf)
            to_read = min(chunk_size, remaining + 1)
            chunk = resp.read(to_read)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise RuntimeError(f"Download from {url} exceeds compressed limit of {max_bytes} bytes")
        return bytes(buf)


def _parse_sha256sums(text: str, filename: str) -> str | None:
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and SHA256_RE.fullmatch(parts[0]):
            candidate_name = parts[-1].lstrip("*")
            if candidate_name == filename or PurePosixPath(candidate_name).name == filename:
                return parts[0]
    return None


def _build_local_candidate(
    repo_dir: Path,
    version_dir: str,
    staging_root: Path,
    python_bin: Path,
) -> tuple[Path, dict[str, Any]]:
    src_dir = (repo_dir / version_dir).resolve()
    spec_path = src_dir / "BUILD_SPEC.json"
    builder_path = src_dir / "tools" / "build_file_release.py"
    if not spec_path.is_file() or not builder_path.is_file():
        raise RuntimeError(f"Missing BUILD_SPEC.json or build_file_release.py in {src_dir}")
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    ensure_private_dir(staging_root, 0o700)
    out_dir = staging_root.resolve() / "local-build"
    cmd = [
        str(python_bin),
        "-B",
        str(builder_path),
        "--source",
        str(src_dir),
        "--output",
        str(out_dir),
        "--snapshot-id",
        spec["snapshot_id"],
    ]
    for inc in spec["include"]:
        cmd.extend(["--include", inc])
    proc = subprocess.run(cmd, capture_output=True, text=True, env=_py_env(), timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"Local build_file_release.py failed: {(proc.stderr or proc.stdout).strip()}")
    cand_dir = out_dir / "candidate"
    manifest = verify_payload(cand_dir)
    return cand_dir, manifest


def stage_release_bundle(
    *,
    repo_dir: Path,
    release_entry: dict[str, Any],
    staging_root: Path,
    python_bin: Path,
    timing: TimingTracker,
    offline: bool = False,
    candidate_dir: Path | None = None,
    release_base_url: str | None = None,
    opener=urllib.request.urlopen,
) -> dict[str, Any]:
    """Fetch release bundle from GitHub Releases or fall back cleanly to local git build, verifying fingerprint."""
    expected_fp = release_entry.get("candidate_fingerprint")
    version = release_entry["version"]
    tag = release_entry.get("tag") or f"v{version}"
    fallback_reason: str | None = None
    source_used = "local_git_build"
    ensure_private_dir(staging_root, 0o700)

    if candidate_dir is not None:
        cand = Path(candidate_dir).expanduser().resolve()
        manifest = verify_payload(cand, expected_release_entry=release_entry)
        if expected_fp and manifest["content_fingerprint"] != expected_fp:
            raise RuntimeError(
                f"Explicit --candidate-dir fingerprint {manifest['content_fingerprint']} "
                f"does not match expected {expected_fp}"
            )
        return {
            "bundle_dir": cand,
            "manifest": manifest,
            "source": "explicit_candidate_dir",
            "fallback_reason": None,
        }

    if not offline:
        base_url = release_base_url or _derive_github_release_base_url(repo_dir)
        if base_url:
            tar_name = f"peters-mcp-{tag}-candidate.tar.gz"
            tar_url = f"{base_url.rstrip('/')}/{tag}/{tar_name}"
            sums_url = f"{base_url.rstrip('/')}/{tag}/SHA256SUMS"
            try:
                with timing.external_wait("github_download"):
                    tar_bytes = _download_bytes(tar_url, timeout=20.0, max_bytes=MAX_TARBALL_COMPRESSED_BYTES, opener=opener)
                    sums_expected: str | None = None
                    try:
                        sums_bytes = _download_bytes(sums_url, timeout=10.0, max_bytes=MAX_SHA256SUMS_BYTES, opener=opener)
                        sums_expected = _parse_sha256sums(sums_bytes.decode("utf-8", errors="replace"), tar_name)
                    except Exception:
                        sums_expected = None
                if sums_expected is not None and sha256_bytes(tar_bytes) != sums_expected:
                    raise RuntimeError("Downloaded tarball SHA-256 mismatch against SHA256SUMS")
                tar_file = staging_root / tar_name
                atomic_write_bytes(tar_file, tar_bytes, mode=0o600)
                extracted = extract_release_tarball(tar_file, staging_root / "downloaded-candidate")
                manifest = verify_payload(extracted, expected_release_entry=release_entry)
                if expected_fp and manifest["content_fingerprint"] != expected_fp:
                    raise RuntimeError(
                        f"Downloaded bundle fingerprint {manifest['content_fingerprint']} "
                        f"does not match RELEASES.json {expected_fp}"
                    )
                return {
                    "bundle_dir": extracted,
                    "manifest": manifest,
                    "source": "github_release_tarball",
                    "fallback_reason": None,
                }
            except Exception as exc:
                fallback_reason = f"github_download_fallback:{type(exc).__name__}"
        else:
            fallback_reason = "no_github_origin_remote"

    cand_dir, manifest = _build_local_candidate(repo_dir, release_entry["version_dir"], staging_root, python_bin)
    _verify_manifest_against_release_entry(manifest, release_entry)
    if expected_fp and manifest["content_fingerprint"] != expected_fp:
        raise RuntimeError(
            f"Local build fingerprint {manifest['content_fingerprint']} "
            f"does not match RELEASES.json {expected_fp}"
        )
    return {
        "bundle_dir": cand_dir,
        "manifest": manifest,
        "source": "offline_local_build" if offline else source_used,
        "fallback_reason": fallback_reason,
    }


def _apply_immutable_permissions(root: Path) -> None:
    """Lock staged immutable release tree to 0400 files / 0500 dirs (bottom-up)."""
    for dirpath, _dirnames, filenames in os.walk(root, topdown=False):
        for fname in filenames:
            fp = os.path.join(dirpath, fname)
            if not os.path.islink(fp):
                os.chmod(fp, 0o400)
        os.chmod(dirpath, 0o500)


def stage_immutable_release(source_bundle: Path, releases_root: Path, version: str) -> tuple[Path, dict[str, Any]]:
    """Stage verified bundle into immutable <releases_root>/<ver>-<fp12>/ (0500/0400, zero work/)."""
    manifest = verify_payload(source_bundle)
    fp = manifest["content_fingerprint"]
    ensure_private_dir(releases_root, 0o700)
    target = releases_root / f"{version}-{fp[:12]}"
    if target.exists() and not target.is_symlink():
        try:
            existing = verify_payload(target)
            if existing["content_fingerprint"] == fp:
                return target, existing
        except Exception:
            pass
        remove_tree_safe(target)

    tmp_stage = Path(tempfile.mkdtemp(dir=releases_root, prefix=f".stage-{version}-"))
    try:
        os.chmod(tmp_stage, 0o700)
        for row in manifest["files"]:
            rel = row["path"]
            dst = tmp_stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            data = (source_bundle / rel).read_bytes()
            atomic_write_bytes(dst, data, mode=0o600)
        atomic_copy_file(source_bundle / "manifest.json", tmp_stage / "manifest.json", mode=0o600)
        verified = verify_payload(tmp_stage)
        if verified["content_fingerprint"] != fp:
            raise RuntimeError("Staged immutable release fingerprint mismatch")
        _apply_immutable_permissions(tmp_stage)
        os.replace(tmp_stage, target)
        return target, verified
    except Exception:
        remove_tree_safe(tmp_stage)
        raise


def atomic_swap_symlink(link_path: Path, target_dir: Path) -> None:
    """Atomically replace symlink link_path -> target_dir via sibling temp symlink + os.replace (~0.10 ms)."""
    link_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_target = str(target_dir.resolve())
    tmp_link = link_path.parent / f".{link_path.name}.swap.{os.getpid()}.{secrets.token_hex(4)}"
    try:
        os.symlink(resolved_target, tmp_link)
        os.replace(tmp_link, link_path)
    finally:
        if os.path.lexists(tmp_link):
            try:
                os.unlink(tmp_link)
            except OSError:
                pass


def sync_legacy_payload(source_bundle: Path, runtime_dir: Path) -> dict[str, Any]:
    """Replace code files in writable legacy runtime_dir while strictly preserving runtime_dir/work/."""
    manifest = verify_payload(source_bundle)
    resolved = runtime_dir.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    for child in list(resolved.iterdir()):
        if child.name == "work":
            continue
        if child.is_symlink():
            child.unlink()
        elif child.is_dir():
            remove_tree_safe(child)
        else:
            child.unlink()
    for row in manifest["files"]:
        rel = row["path"]
        atomic_copy_file(source_bundle / rel, resolved / rel)
    atomic_copy_file(source_bundle / "manifest.json", resolved / "manifest.json")
    return verify_payload(resolved, ignore_top=("work",))


def copy_runtime_as_rollback_bundle(runtime_dir: Path, dst_bundle: Path) -> dict[str, Any]:
    """Snapshot a verified legacy runtime_dir (excluding work/) into an immutable rollback bundle dir."""
    manifest = verify_payload(runtime_dir, ignore_top=("work",))
    fp = manifest["content_fingerprint"]
    if dst_bundle.exists() and not dst_bundle.is_symlink():
        try:
            existing = verify_payload(dst_bundle)
            if existing["content_fingerprint"] == fp:
                return existing
        except Exception:
            pass
        remove_tree_safe(dst_bundle)
    ensure_private_dir(dst_bundle.parent, 0o700)
    tmp_dir = Path(tempfile.mkdtemp(dir=dst_bundle.parent, prefix=".rb-stage-"))
    try:
        os.chmod(tmp_dir, 0o700)
        resolved = runtime_dir.resolve()
        for row in manifest["files"]:
            rel = row["path"]
            atomic_copy_file(resolved / rel, tmp_dir / rel, mode=0o600)
        atomic_copy_file(resolved / "manifest.json", tmp_dir / "manifest.json", mode=0o600)
        verified = verify_payload(tmp_dir)
        os.replace(tmp_dir, dst_bundle)
        return verified
    except Exception:
        remove_tree_safe(tmp_dir)
        raise


def detect_layout(profile_runtime_dir: str | Path) -> str:
    """Return 'immutable_symlink' or 'legacy_inplace'."""
    raw = Path(_normalize_preserved_path(profile_runtime_dir))
    if os.path.islink(raw):
        return "immutable_symlink"
    if raw.name == "current" and (raw.parent.parent / "releases").is_dir():
        return "immutable_symlink"
    return "legacy_inplace"


# ---------------------------------------------------------------------------
# Tier Classification & Read-Only ops/ Adapters
# ---------------------------------------------------------------------------

def classify_tier(
    prev_manifest: dict[str, Any] | None,
    next_manifest: dict[str, Any] | None,
    *,
    plist_changed: bool = False,
) -> dict[str, Any]:
    """Classify upgrade into tier0_patch / tier1_core / tier2_major using ops.releases when available."""
    try:
        from ops.releases import classify_upgrade_tier as _ops_classify  # type: ignore[attr-defined]
        return _ops_classify(prev_manifest, next_manifest, plist_changed=plist_changed)
    except (ImportError, AttributeError):
        pass

    reasons: list[str] = []
    changed_domains: list[str] = []
    if plist_changed:
        reasons.append("plist_changed")
    if not isinstance(prev_manifest, dict) or not isinstance(next_manifest, dict):
        reasons.append("missing_manifest")
        return {"tier": "tier2_major", "changed_domains": changed_domains, "reasons": reasons}

    prev_domains = prev_manifest.get("domain_code_digests")
    next_domains = next_manifest.get("domain_code_digests")
    if (
        not isinstance(prev_domains, dict)
        or not isinstance(next_domains, dict)
        or set(prev_domains) != CANONICAL_MANIFEST_DOMAINS
        or set(next_domains) != CANONICAL_MANIFEST_DOMAINS
        or any(not isinstance(v, str) or not SHA256_RE.fullmatch(v) for v in prev_domains.values())
        or any(not isinstance(v, str) or not SHA256_RE.fullmatch(v) for v in next_domains.values())
    ):
        reasons.append("incomplete_v2_domain_digests")
        return {"tier": "tier2_major", "changed_domains": changed_domains, "reasons": sorted(set(reasons))}

    for m_label, m_doc in (("prev", prev_manifest), ("next", next_manifest)):
        tsd = m_doc.get("tool_schema_digests")
        if not _is_valid_tool_schema_digests(tsd):
            reasons.append(f"incomplete_tool_schema_digests:{m_label}")
            return {"tier": "tier2_major", "changed_domains": changed_domains, "reasons": sorted(set(reasons))}
        for req_key in ("requirements_sha256", "server_wiring_digest", "history_core_digest", "export_protocol_digest"):
            val = m_doc.get(req_key)
            if not isinstance(val, str) or not SHA256_RE.fullmatch(val):
                reasons.append(f"missing_v2_field:{m_label}:{req_key}")
                return {"tier": "tier2_major", "changed_domains": changed_domains, "reasons": sorted(set(reasons))}

    for key in sorted(set(prev_domains) | set(next_domains)):
        if prev_domains.get(key) != next_domains.get(key):
            changed_domains.append(key)

    tier2 = bool(plist_changed)
    if prev_manifest.get("requirements_sha256") != next_manifest.get("requirements_sha256"):
        tier2 = True
        reasons.append("requirements_sha256_changed")
    if prev_manifest.get("tool_schema_digests") != next_manifest.get("tool_schema_digests"):
        tier2 = True
        reasons.append("tool_schema_digests_changed")
    if "core_auth" in changed_domains:
        tier2 = True
        reasons.append("domain_changed:core_auth")
    prev_exp = prev_manifest.get("export_protocol_digest")
    next_exp = next_manifest.get("export_protocol_digest")
    if prev_exp is not None and next_exp is not None:
        if prev_exp != next_exp:
            tier2 = True
            reasons.append("export_protocol_digest_changed")
    else:
        export_proto_files = (
            "peters_mcp/file_export.py",
            "peters_mcp/file_export_tools.py",
            "peters_mcp/chunked_export_config.py",
            "peters_mcp/native_chunk_receiver.py",
            "peters_mcp/transport_asset.py",
            "tools/native_receiver_loader.py",
        )
        p_files = prev_manifest.get("files")
        n_files = next_manifest.get("files")
        if isinstance(p_files, list) and isinstance(n_files, list):
            pm = {r["path"]: r.get("sha256") for r in p_files if isinstance(r, dict) and isinstance(r.get("path"), str)}
            nm = {r["path"]: r.get("sha256") for r in n_files if isinstance(r, dict) and isinstance(r.get("path"), str)}
            if any(pm.get(ep) != nm.get(ep) for ep in export_proto_files):
                tier2 = True
                reasons.append("export_protocol_files_changed")
        elif "original_file_export" in changed_domains or "chunked_file_export" in changed_domains:
            tier2 = True
            reasons.append("export_protocol_digest_unavailable")
    # Unmapped .py fail-closed guard aligned with ops/releases.py (R2-P1-1 / R2-P2-1)
    p_files = prev_manifest.get("files")
    n_files = next_manifest.get("files")
    p_mods = prev_manifest.get("domain_code_modules")
    n_mods = next_manifest.get("domain_code_modules")
    tier1 = False
    if isinstance(p_files, list) and isinstance(n_files, list) and isinstance(p_mods, dict) and isinstance(n_mods, dict):
        p_map = {r["path"]: r.get("sha256") for r in p_files if isinstance(r, dict) and isinstance(r.get("path"), str)}
        n_map = {r["path"]: r.get("sha256") for r in n_files if isinstance(r, dict) and isinstance(r.get("path"), str)}
        mapped_paths: set[str] = {"peters_mcp/_version.py", "peters_mcp/server.py"}
        for mod_map in (p_mods, n_mods):
            for plist in mod_map.values():
                if isinstance(plist, list):
                    mapped_paths.update(p for p in plist if isinstance(p, str))
        for rel in sorted(set(p_map) | set(n_map)):
            if not rel.endswith(".py") or rel in mapped_paths:
                continue
            if p_map.get(rel) != n_map.get(rel):
                if rel in TIER2_UNMAPPED_ENTRYPOINTS:
                    tier2 = True
                    reasons.append(f"unmapped_entrypoint_changed:{rel}")
                else:
                    tier1 = True
                    reasons.append(f"unmapped_code_changed:{rel}")
    else:
        p_ue = prev_manifest.get("unmapped_entrypoints_digest")
        n_ue = next_manifest.get("unmapped_entrypoints_digest")
        p_uo = prev_manifest.get("unmapped_other_code_digest")
        n_uo = next_manifest.get("unmapped_other_code_digest")
        has_ue = isinstance(p_ue, str) and bool(SHA256_RE.fullmatch(p_ue)) and isinstance(n_ue, str) and bool(SHA256_RE.fullmatch(n_ue))
        has_uo = isinstance(p_uo, str) and bool(SHA256_RE.fullmatch(p_uo)) and isinstance(n_uo, str) and bool(SHA256_RE.fullmatch(n_uo))
        if has_ue and has_uo:
            if p_ue != n_ue:
                tier2 = True
                reasons.append("unmapped_entrypoints_digest_changed")
            if p_uo != n_uo:
                tier1 = True
                reasons.append("unmapped_other_code_digest_changed")
        elif prev_manifest.get("code_fingerprint") != next_manifest.get("code_fingerprint"):
            tier2 = True
            reasons.append("unmapped_entrypoints_unverifiable_from_summary")

    if tier2:
        return {"tier": "tier2_major", "changed_domains": changed_domains, "reasons": sorted(set(reasons))}

    if prev_manifest.get("server_wiring_digest") != next_manifest.get("server_wiring_digest"):
        tier1 = True
        reasons.append("server_wiring_digest_changed")
    if prev_manifest.get("history_core_digest") != next_manifest.get("history_core_digest"):
        tier1 = True
        reasons.append("history_core_digest_changed")
    for dom in (
        "project_files_read",
        "candidate_markdown",
        "native_file_save",
        "unauthorized_project_isolation",
        "private_exclude_isolation",
        "revocation_and_denied_threads",
    ):
        if dom in changed_domains:
            tier1 = True
            reasons.append(f"domain_changed:{dom}")
    if tier1:
        return {"tier": "tier1_core", "changed_domains": changed_domains, "reasons": sorted(set(reasons))}

    if changed_domains:
        reasons.extend(f"domain_changed:{d}" for d in changed_domains)
    else:
        reasons.append("non_code_or_version_only")
    return {"tier": "tier0_patch", "changed_domains": changed_domains, "reasons": sorted(set(reasons))}


def load_releases_file(releases_path: Path) -> dict[str, Any]:
    from ops.releases import load_releases
    return load_releases(releases_path)


def call_ops_refresh(
    profile: dict[str, Any],
    *,
    releases_path: Path,
    skip_live_service_checks: bool = False,
    direct_argv: list[str] | None = None,
    no_materialize: bool = False,
) -> dict[str, Any]:
    """Call read-only ops/ in-process to publish host snapshot and render offline dashboard."""
    import ops.mcp_ops as mcp_ops_mod
    from ops.acceptance import compute_dashboard_model, load_state_bundle
    from ops.inspect_host import inspect_host
    from ops.render_dashboard import write_dashboard_outputs

    state_dir = Path(profile["state_dir"]).expanduser().resolve()
    output_dir = Path(profile["output_dir"]).expanduser().resolve()

    if hasattr(mcp_ops_mod, "refresh_host_ops"):
        res = mcp_ops_mod.refresh_host_ops(
            profile,
            releases_path=releases_path,
            probe_coverage=False,
            no_materialize=no_materialize,
            direct_argv=direct_argv,
            skip_live_service_checks=skip_live_service_checks,
        )
        snap_path = state_dir / "hosts" / profile["host_id"] / "snapshot.json"
        if snap_path.is_file() and not snap_path.is_symlink():
            try:
                res["snapshot"] = json.loads(snap_path.read_bytes())
            except Exception:
                pass
        return res

    snap = inspect_host(
        profile,
        probe_coverage=False,
        direct_argv=direct_argv,
        skip_live_service_checks=skip_live_service_checks,
        write_snapshot=True,
        state_dir_override=state_dir,
        output_dir_override=output_dir,
    )
    releases_doc = load_releases_file(releases_path)
    bundle = load_state_bundle(
        state_dir,
        materialize_icloud=not no_materialize,
        watermark_path=output_dir / ".observed-watermarks.json",
        persist_watermarks=True,
        local_status_path=output_dir / ".local-inspect-status.json",
        local_host_id=profile["host_id"],
    )
    model = compute_dashboard_model(bundle, releases_doc)
    outputs = write_dashboard_outputs(model, output_dir)
    return {
        "ok": snap["health"]["ok"],
        "host_id": snap["host_id"],
        "snapshot_seq": snap["snapshot_seq"],
        "captured_at_utc": snap["captured_at_utc"],
        "runtime_fingerprint": snap["runtime"]["content_fingerprint"],
        "runtime_binding_verified": snap["runtime"]["runtime_binding_verified"],
        "health": snap["health"],
        "summary": model["summary"],
        "outputs": outputs,
        "snapshot": snap,
    }


# ---------------------------------------------------------------------------
# Venv creation / Tier 2 venv staging (preserving macOS TCC base Python)
# ---------------------------------------------------------------------------

def stage_venv(
    venv_dir: Path,
    base_python: Path,
    requirements_lock: Path,
    *,
    timing: TimingTracker,
    wheel_dir: Path | None = None,
) -> Path:
    """Create isolated venv using the same Python framework binary and install requirements.lock."""
    validate_python_312(base_python)
    framework_python = resolve_base_python(base_python)
    venv_python = venv_dir / "bin" / "python"
    if not venv_python.exists():
        ensure_private_dir(venv_dir.parent, 0o700)
        proc = subprocess.run(
            [str(framework_python), "-B", "-m", "venv", str(venv_dir)],
            capture_output=True,
            text=True,
            env=_py_env(),
            timeout=120,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"venv creation failed at {venv_dir}: {(proc.stderr or proc.stdout).strip()}")
    pip_cmd = [
        str(venv_python),
        "-B",
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--no-compile",
        "-q",
        "-r",
        str(requirements_lock),
    ]
    if wheel_dir is not None:
        pip_cmd.extend(["--no-index", "--find-links", str(wheel_dir.expanduser().resolve())])
    with timing.external_wait("pip_install"):
        proc = subprocess.run(pip_cmd, capture_output=True, text=True, env=_py_env(), timeout=600)
    if proc.returncode != 0:
        raise RuntimeError(f"pip install failed for {requirements_lock}: {(proc.stderr or proc.stdout).strip()}")
    return venv_python


# ---------------------------------------------------------------------------
# Plist & Server Argv Parsing / Generation
# ---------------------------------------------------------------------------

def parse_server_argv(argv: list[str]) -> tuple[argparse.Namespace, list[str], int]:
    """Parse peters_mcp.cloudflare / run_release.py arguments from plist ProgramArguments."""
    idx = 0
    for i, tok in enumerate(argv):
        base = os.path.basename(tok)
        if base == "run_release.py" or tok in ("peters_mcp.cloudflare", "peters_mcp"):
            idx = i + 1
            break
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--access-config", type=Path)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--history-config", type=Path)
    parser.add_argument("--agent-history-config", type=Path)
    parser.add_argument("--history-policy-mode", choices=("v1", "v2"), default="v1")
    parser.add_argument("--file-config", type=Path)
    parser.add_argument("--file-export-config", type=Path)
    parser.add_argument("--chunked-export-config", type=Path)
    parser.add_argument("--file-inspection-only", action="store_true")
    parser.add_argument("--port", type=int, default=DEFAULT_ORIGIN_PORT)
    ns, unknown = parser.parse_known_args(argv[idx:])
    return ns, unknown, idx


def determine_host_tool_tier(argv: list[str], bundle_root: Path, manifest: dict[str, Any] | None = None) -> str:
    """Determine host's effective MCP tool tier ('core'/'save'/'full' or legacy '14'/'18'/'27')."""
    ns, _, _ = parse_server_argv(argv)
    bundle_insp = False
    mode_file = bundle_root.resolve() / "peters_mcp" / "_file_release_mode.py"
    if mode_file.is_file():
        try:
            bundle_insp = "INSPECTION_ONLY = True" in mode_file.read_text(encoding="utf-8")
        except OSError:
            pass
    effective_insp = bool(ns.file_inspection_only or bundle_insp)
    save_enabled = False
    if not effective_insp and ns.file_config is not None:
        try:
            cfg = json.loads(Path(ns.file_config).read_text(encoding="utf-8"))
            save_enabled = bool(cfg.get("enabled") is True)
        except Exception:
            save_enabled = False
    export_enabled = False
    if not effective_insp and ns.file_export_config is not None:
        try:
            ecfg = json.loads(Path(ns.file_export_config).read_text(encoding="utf-8"))
            export_enabled = bool(ecfg.get("enabled") is True)
        except Exception:
            export_enabled = False
    tsd = (manifest or {}).get("tool_schema_digests")
    use_semantic = isinstance(tsd, dict) and set(tsd.keys()) == SEMANTIC_TOOL_TIERS
    if export_enabled and save_enabled:
        return "full" if use_semantic else "27"
    if save_enabled:
        return "save" if use_semantic else "18"
    return "core" if use_semantic else "14"


def build_origin_plist(
    *,
    label: str,
    python_bin: str,
    entry_script: str,
    working_dir: str,
    work_dir: str,
    access_config: str,
    policy_descriptor: str,
    file_config: str,
    port: int,
    use_work_dir_env: bool = True,
    server_name: str | None = None,
    file_inspection_only: bool = True,
) -> dict[str, Any]:
    argv = [
        python_bin,
        "-B",
        entry_script,
        "--access-config",
        access_config,
        "--history-policy-mode",
        "v2",
        "--agent-history-config",
        policy_descriptor,
        "--file-config",
        file_config,
        "--port",
        str(port),
    ]
    if file_inspection_only:
        argv.append("--file-inspection-only")
    env_vars: dict[str, str] = {"PYTHONDONTWRITEBYTECODE": "1"}
    if use_work_dir_env:
        env_vars["PETERS_MCP_WORK_DIR"] = work_dir
    if server_name:
        env_vars["PETERS_MCP_SERVER_NAME"] = server_name
    return {
        "Label": label,
        "ProgramArguments": argv,
        "WorkingDirectory": working_dir,
        "EnvironmentVariables": env_vars,
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": int(THROTTLE_INTERVAL_SECONDS),
        "Umask": 0o077,
        "ProcessType": "Background",
        "StandardOutPath": str(Path(work_dir) / f"{label}.out.log"),
        "StandardErrorPath": str(Path(work_dir) / f"{label}.err.log"),
    }


def validate_origin_plist_doc(plist_doc: dict[str, Any], plist_path: Path) -> dict[str, Any]:
    argv = list(plist_doc.get("ProgramArguments") or [])
    if "-B" not in argv:
        raise RuntimeError(f"LaunchAgent plist {plist_path} is missing -B flag")
    proc_type = plist_doc.get("ProcessType")
    if proc_type != "Background":
        raise RuntimeError(f"LaunchAgent plist {plist_path} ProcessType must be 'Background', got {proc_type!r}")
    return {
        "path": str(plist_path),
        "label": plist_doc.get("Label"),
        "uses_B": True,
        "process_type": proc_type,
        "working_directory": plist_doc.get("WorkingDirectory"),
        "env": dict(plist_doc.get("EnvironmentVariables") or {}),
        "argv": argv,
    }


# ---------------------------------------------------------------------------
# Origin-only Service Controller (with clean drain & ThrottleInterval handling)
# ---------------------------------------------------------------------------

class ServiceController:
    """Encapsulates origin-only launchd management, PID drain, CWD binding, and HTTP probing.

    Never touches the Cloudflare Tunnel service! Can be subclassed/mocked in isolated tests.
    """

    def __init__(self, *, dry_run: bool = False, ops_skip_live_service_checks: bool = False) -> None:
        self.dry_run = dry_run
        self.ops_skip_live_service_checks = ops_skip_live_service_checks
        self._last_restart_monotonic: float | None = None

    def get_pid(self, label: str | None) -> int | None:
        if not label:
            return None
        domain = f"gui/{os.getuid()}"
        res = subprocess.run(
            ["/bin/launchctl", "print", f"{domain}/{label}"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode != 0:
            return None
        m = re.search(r"^\s*pid = (\d+)$", res.stdout, re.MULTILINE)
        return int(m.group(1)) if m else None

    def pid_alive(self, pid: int) -> bool:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    def wait_pid_exit(self, old_pid: int | None, *, tick_s: float = 0.025, timeout_s: float = 10.0) -> bool:
        if old_pid is None or old_pid <= 0:
            return True
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if not self.pid_alive(old_pid):
                return True
            time.sleep(tick_s)
        return not self.pid_alive(old_pid)

    def get_live_cwd(self, pid: int) -> Path | None:
        try:
            res = subprocess.run(
                ["/usr/sbin/lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if res.returncode != 0:
                return None
            for line in res.stdout.splitlines():
                if line.startswith("n") and len(line) > 1:
                    return Path(line[1:]).resolve()
        except (OSError, subprocess.SubprocessError):
            return None
        return None

    def check_http_loopback(self, host: str, port: int, *, timeout: float = 1.5) -> int | None:
        try:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            try:
                conn.request("POST", "/mcp", b"{}", headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                resp.read()
                return resp.status
            finally:
                conn.close()
        except OSError:
            return None

    def get_established_tcp_count(self, pid: int | None, port: int) -> int | None:
        """Count inbound ESTABLISHED TCP sockets bound to local `:<port>` for `pid` (read-only via lsof)."""
        if pid is None or pid <= 0 or not (1 <= int(port) <= 65535):
            return None
        lsof_bin = "/usr/sbin/lsof" if Path("/usr/sbin/lsof").is_file() else "lsof"
        try:
            res = subprocess.run(
                [lsof_bin, "-nP", "-a", "-p", str(pid), f"-iTCP:{int(port)}", "-FnT"],
                capture_output=True,
                text=True,
                timeout=3,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if res.returncode != 0:
            return None
        count = 0
        current_name: str | None = None
        suffix = f":{int(port)}"
        for line in res.stdout.splitlines():
            if line.startswith("n"):
                current_name = line[1:]
            elif line == "TST=ESTABLISHED" and current_name and "->" in current_name:
                if current_name.split("->", 1)[0].endswith(suffix):
                    count += 1
        return count

    def probe_http_loopback_state(
        self,
        host: str,
        port: int,
        expected_http: int = DEFAULT_EXPECTED_HTTP,
        *,
        recheck_attempts: int = HTTP_503_RECHECK_ATTEMPTS,
        recheck_interval_s: float = HTTP_503_RECHECK_INTERVAL_S,
    ) -> dict[str, Any]:
        """Probe loopback HTTP once, doing a bounded recheck ONLY on HTTP 503 to separate
        momentary burst (transient_busy) from sustained saturation (persistent_saturated).
        """
        statuses: list[int | None] = []
        first = self.check_http_loopback(host, port)
        statuses.append(first)
        if first == expected_http:
            return {
                "http_status": first,
                "statuses": statuses,
                "state": "ready",
                "ready": True,
                "saturated": False,
                "transient_busy": False,
            }
        if first == 503:
            for _ in range(max(0, recheck_attempts)):
                if recheck_interval_s > 0:
                    time.sleep(recheck_interval_s)
                nxt = self.check_http_loopback(host, port)
                statuses.append(nxt)
                if nxt == expected_http:
                    return {
                        "http_status": nxt,
                        "statuses": statuses,
                        "state": "transient_busy",
                        "ready": True,
                        "saturated": False,
                        "transient_busy": True,
                    }
                if nxt != 503:
                    return {
                        "http_status": nxt,
                        "statuses": statuses,
                        "state": "unreachable" if nxt is None else "unexpected_status",
                        "ready": False,
                        "saturated": False,
                        "transient_busy": False,
                    }
            return {
                "http_status": 503,
                "statuses": statuses,
                "state": "persistent_saturated",
                "ready": False,
                "saturated": True,
                "transient_busy": False,
            }
        return {
            "http_status": first,
            "statuses": statuses,
            "state": "unreachable" if first is None else "unexpected_status",
            "ready": False,
            "saturated": False,
            "transient_busy": False,
        }

    def bootout_bootstrap_origin(self, label: str, plist_path: Path) -> None:
        domain = f"gui/{os.getuid()}"
        target = f"{domain}/{label}"
        subprocess.run(
            ["/bin/launchctl", "bootout", target],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
        )
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            chk = subprocess.run(
                ["/bin/launchctl", "print", target],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
            if chk.returncode != 0:
                break
            time.sleep(0.05)
        res = subprocess.run(
            ["/bin/launchctl", "bootstrap", domain, str(plist_path)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if res.returncode != 0:
            raise RuntimeError(f"launchctl bootstrap failed for {label}: {(res.stderr or res.stdout).strip()}")

    def kickstart_origin(self, label: str) -> None:
        domain = f"gui/{os.getuid()}"
        res = subprocess.run(
            ["/bin/launchctl", "kickstart", "-k", f"{domain}/{label}"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if res.returncode != 0:
            raise RuntimeError(f"launchctl kickstart failed for {label}: {(res.stderr or res.stdout).strip()}")

    def within_throttle_window(self) -> bool:
        if self._last_restart_monotonic is None:
            return False
        return (time.monotonic() - self._last_restart_monotonic) < THROTTLE_INTERVAL_SECONDS

    def restart_origin_and_verify(
        self,
        *,
        label: str,
        plist_path: Path | None,
        host: str,
        port: int,
        expected_runtime_dir: Path,
        expected_status: int = DEFAULT_EXPECTED_HTTP,
        use_bootout_bootstrap: bool = False,
        timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        old_pid = self.get_pid(label)
        force_bootout = use_bootout_bootstrap or self.within_throttle_window()
        if force_bootout:
            if plist_path is None:
                raise RuntimeError("origin bootout+bootstrap requires plist_path")
            self.bootout_bootstrap_origin(label, plist_path)
            method = "bootout_bootstrap"
        else:
            self.kickstart_origin(label)
            method = "kickstart_k"
        self._last_restart_monotonic = time.monotonic()

        # Drain old PID cleanly so exports.close() and file locks release before probing new PID
        old_drained = self.wait_pid_exit(old_pid, tick_s=0.025, timeout_s=10.0)
        if not old_drained:
            raise RuntimeError(f"Old origin PID {old_pid} failed to exit cleanly within 10s drain cap")

        # Adaptive poll 10ms -> 20ms -> 35ms -> 50ms until HTTP 401 + new PID + live CWD matches
        resolved_expected = expected_runtime_dir.resolve()
        deadline = time.monotonic() + timeout_s
        delays = (0.01, 0.02, 0.035, 0.05)
        attempt = 0
        last_http: int | None = None
        last_pid: int | None = None
        last_cwd: Path | None = None
        while True:
            pid = self.get_pid(label)
            if pid is not None:
                last_pid = pid
            http_status = self.check_http_loopback(host, port)
            if http_status is not None:
                last_http = http_status
            if (
                http_status == expected_status
                and isinstance(pid, int)
                and pid > 0
                and (old_pid is None or pid != old_pid)
            ):
                cwd = self.get_live_cwd(pid)
                last_cwd = cwd
                if cwd is not None and cwd.resolve() == resolved_expected:
                    return {
                        "label": label,
                        "method": method,
                        "old_pid": old_pid,
                        "old_pid_drained": old_drained,
                        "pid": pid,
                        "http_status": http_status,
                        "expected_http_status": expected_status,
                        "live_cwd": str(cwd),
                        "runtime_cwd_verified": True,
                        "healthy": True,
                    }
            if time.monotonic() >= deadline:
                break
            time.sleep(delays[min(attempt, len(delays) - 1)])
            attempt += 1

        raise RuntimeError(
            f"Origin health/binding check failed for {label} on {host}:{port}: "
            f"expected HTTP {expected_status} + CWD {resolved_expected}, "
            f"observed http={last_http!r}, pid={last_pid!r}, cwd={str(last_cwd) if last_cwd else None!r}"
        )


# ---------------------------------------------------------------------------
# Policy Decode Check & Candidate --check
# ---------------------------------------------------------------------------

def check_policy_decode(bundle_root: Path, descriptor_path: Path, python_bin: Path) -> dict[str, Any]:
    """Verify in a clean -B read-only subprocess that bundle_root decodes live v2 policy with 0 lint errors."""
    code = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from peters_mcp.agent_history_policy import AgentPolicy\n"
        "pol = AgentPolicy(Path(sys.argv[2]), mode='v2', read_only=True)\n"
        "doc, digest = pol.snapshot()\n"
        "out = {'generation_sha256': digest, 'projects': len(doc['projects']), "
        "'enabled_sources': sorted(k for k, v in doc['sources'].items() if v.get('enabled'))}\n"
        "try:\n"
        "  from peters_mcp.agent_history_admin import lint_policy\n"
        "except ImportError:\n"
        "  lint_policy = None\n"
        "out['lint'] = lint_policy(doc) if lint_policy is not None else []\n"
        "print(json.dumps(out))\n"
    )
    proc = subprocess.run(
        [str(python_bin), "-B", "-c", code, str(bundle_root.resolve()), str(descriptor_path.resolve())],
        capture_output=True,
        text=True,
        env=_py_env(),
        timeout=25,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Bundle {bundle_root} failed to decode v2 policy {descriptor_path}: {(proc.stderr or proc.stdout).strip()}"
        )
    res = json.loads(proc.stdout)
    lint = res.get("lint") or []
    errors = [f for f in lint if isinstance(f, dict) and f.get("severity") in ("error", "warning")]
    if errors:
        raise RuntimeError(f"Policy lint reported {len(errors)} finding(s): {[e.get('code') for e in errors[:5]]}")
    return res


def run_candidate_check(
    bundle_root: Path,
    server_argv: list[str],
    python_bin: Path,
    *,
    env_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute candidate's run_release.py with exact host server args + --check."""
    _, _, idx = parse_server_argv(server_argv)
    tail_args = [a for a in server_argv[idx:] if a != "--check"]
    launcher = bundle_root.resolve() / "run_release.py"
    if not launcher.is_file():
        raise RuntimeError(f"Missing run_release.py in {bundle_root}")
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(python_bin), "-B", str(launcher), *tail_args, "--check"],
        cwd=str(bundle_root.resolve()),
        capture_output=True,
        text=True,
        env=_py_env(env_overrides),
        timeout=30,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Candidate --check failed (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
        )
    return {"ok": True, "elapsed_ms": elapsed_ms, "stdout": proc.stdout.strip()}


# ---------------------------------------------------------------------------
# Split Layer B Zero-Contention Self-Probe (Probe B1 + Probe B2 + External HTTPS)
# ---------------------------------------------------------------------------

_PROBE_B1_SCRIPT = r"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
import tempfile
import time

# Runtime prose redaction leak rules aligned with history_redaction.py (P2-02):
# - Never false-positive on generic UUIDs or sanctioned https web URLs with user path segments
# - Catch unredacted local home paths, file-scheme user paths, tilde home shorthand, Windows drive
#   user paths, private keys, provider tokens, JWTs, signed download URLs, temporary endpoints, and
#   unstripped internal prompt blocks.
_WEB_URL_RE = re.compile(r"(?i:https?://)[^\s\"'<>`\]\)]+")
_GLOBAL_LEAK_RULES = (
    ("temporary_endpoint", re.compile(r"https?://[^\s\"']*\.(?:trycloudflare\.com|ngrok(?:-free)?\.app)\b", re.I)),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("provider_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b")),
    ("jwt_value", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("signed_download", re.compile(r"https?://[^\s\"']*[?&](?:sig|signature|token|X-Amz-Signature)=[^\s\"'&]{8,}", re.I)),
    ("internal_prompt_block", re.compile(
        r"<(?:environment_context|user_instructions|permissions_instructions|system-reminder|developer_instructions)\b[^>]*>"
        r"[\s\S]*?</(?:environment_context|user_instructions|permissions_instructions|system-reminder|developer_instructions)>",
        re.I,
    )),
)
_LOCAL_PATH_LEAK_RULES = (
    ("personal_home", re.compile(r"(?:(?i:file://(?:localhost)?)/+|(?<![A-Za-z0-9_./:])/+)(?:Users|home)/[^\s/\"'<>]+")),
    ("home_shorthand", re.compile(r"(?<![A-Za-z0-9_./~])~/+(?:\.(?:[^\s/\"'<>:;,!?&|(\[{.]|/[^\s/\"'<>:;,!?&|(\[{])|[^\s/\"'<>:;,!?&|(\[{.])[^\s/\"'<>]*")),
    ("local_drive", re.compile(r"[A-Za-z]:[\\/]Users[\\/][^\s\\/\"']+")),
)
PROSE_LEAK_RULES = _GLOBAL_LEAK_RULES + _LOCAL_PATH_LEAK_RULES

def _extract_args(argv):
    idx = 0
    for i, tok in enumerate(argv):
        base = os.path.basename(tok)
        if base == "run_release.py" or tok in ("peters_mcp.cloudflare", "peters_mcp"):
            idx = i + 1
            break
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--access-config", type=Path)
    p.add_argument("--config", type=Path)
    p.add_argument("--history-config", type=Path)
    p.add_argument("--agent-history-config", type=Path)
    p.add_argument("--history-policy-mode", choices=("v1", "v2"), default="v1")
    p.add_argument("--file-config", type=Path)
    p.add_argument("--file-export-config", type=Path)
    p.add_argument("--chunked-export-config", type=Path)
    p.add_argument("--file-inspection-only", action="store_true")
    p.add_argument("--port", type=int, default=8766)
    ns, _ = p.parse_known_args(argv[idx:])
    return ns

def _scan_text_leaks(text):
    hits = []
    if not isinstance(text, str) or not text:
        return hits
    for label, pat in _GLOBAL_LEAK_RULES:
        if pat.search(text):
            hits.append(label)
    without_web = _WEB_URL_RE.sub(" ", text)
    for label, pat in _LOCAL_PATH_LEAK_RULES:
        if pat.search(without_web):
            hits.append(label)
    return hits

def _drain_bounded(gen, deadline):
    while True:
        if time.monotonic() >= deadline:
            return None, True
        try:
            next(gen)
        except StopIteration as done:
            if time.monotonic() >= deadline:
                return None, True
            return done.value, False

def main():
    import math
    runtime_dir = Path(sys.argv[1]).resolve()
    server_argv = json.loads(sys.argv[2])
    per_source_timeout = float(sys.argv[3])
    if not math.isfinite(per_source_timeout) or per_source_timeout <= 0.0 or per_source_timeout > 600.0:
        raise ValueError(f"per_source_timeout must be in (0, 600.0], got {sys.argv[3]!r}")
    sys.path.insert(0, str(runtime_dir))
    ns = _extract_args(server_argv)

    from peters_mcp.agent_history_policy import AgentPolicy
    from peters_mcp.agent_history_source import SourceRoot
    from peters_mcp.catalog import AccessError, Catalog
    from peters_mcp.history import HistoryAccess
    from peters_mcp.file_config import load_file_service
    from peters_mcp.file_export import load_export_service

    tmp_root = Path(tempfile.mkdtemp(prefix="peters-probe-b1-", dir="/private/tmp" if Path("/private/tmp").is_dir() else None)).resolve()
    os.chmod(tmp_root, 0o700)
    files = exports = legacy = None
    try:
        scratch = tmp_root / "scratch"
        scratch.mkdir(mode=0o700)
        os.chmod(scratch, 0o700)

        mode = ns.history_policy_mode
        policy_doc = None
        policy_digest = None
        if mode == "v2":
            policy = AgentPolicy(ns.agent_history_config, mode="v2", read_only=True)
            policy.scratch = scratch
            policy.scratch_identity = SourceRoot(scratch).identity
            policy_doc, policy_digest = policy.snapshot()
            catalog = Catalog.from_policy(policy)
            catalog.set_agent_history_policy(policy)
            legacy = HistoryAccess(catalog=catalog, unified_policy=policy)
            enabled_sources = sorted(k for k, v in policy_doc["sources"].items() if v.get("enabled"))
        else:
            policy = AgentPolicy(ns.agent_history_config, mode="v1", read_only=True) if ns.agent_history_config else AgentPolicy(None, mode="v1", read_only=True)
            if policy.path is not None:
                policy.scratch = scratch
                policy.scratch_identity = SourceRoot(scratch).identity
            catalog = Catalog.from_config(ns.config)
            if policy.path is not None:
                catalog.set_agent_history_policy(policy)
            legacy = HistoryAccess(ns.history_config, catalog.projects, catalog=catalog)
            enabled_sources = []
            if legacy.configured:
                enabled_sources.append("codex")
            if policy.path is not None:
                entries, _ = policy.config()
                enabled_sources.extend(sorted(k for k, v in entries.items() if v.enabled))
            enabled_sources = sorted(set(enabled_sources))

        # Inspection-only load guarantees ZERO SQLite writer contention with live daemon
        _, files = load_file_service(ns.file_config, catalog, legacy, inspection_only=True)
        work_env = os.environ.get("PETERS_MCP_WORK_DIR")
        work_prot = Path(work_env).resolve() if work_env else (runtime_dir / "work")
        exports = load_export_service(
            ns.file_export_config,
            catalog,
            legacy,
            files=files,
            protected_paths=(ns.access_config, ns.config or policy.path, work_prot),
            inspection_only=True,
            chunked_config_path=ns.chunked_export_config,
        )

        # 1. Projects, worktrees, and SHA-256 sample read_file per file-accessible project (P2-01)
        listed = catalog.list_projects()
        projects = listed.get("projects") or []
        worktree_map = catalog.repositories.discover_all()
        sha_checks = []
        for proj in projects:
            pid = proj["id"]
            if proj.get("files_all_excluded"):
                sha_checks.append({"project_id": pid, "path": None, "status": "files_all_excluded", "sha256_ok": None})
                continue
            wt_info = worktree_map.get(pid) or {}
            default_wt = next((w for w in wt_info.get("worktrees", ()) if w.get("is_default") and w.get("state") == "valid"), None)
            if default_wt is None:
                sha_checks.append({"project_id": pid, "path": None, "status": "no_valid_default_worktree", "sha256_ok": None})
                continue

            def _is_eligible_sample(ent):
                if ent.get("type") != "file":
                    return False
                if ent.get("format_supported") is not True:
                    return False
                if ent.get("readable_size") is not True:
                    return False
                size_val = ent.get("bytes")
                return isinstance(size_val, int) and 0 <= size_val <= 262144

            lf = catalog.list_files(project_id=pid, limit=100)
            entries = lf.get("entries") or ()
            sample_rel = None
            for ent in entries:
                if _is_eligible_sample(ent):
                    sample_rel = ent["path"]
                    break
            if sample_rel is None:
                subdirs = [e for e in entries if e.get("type") == "directory" and not e.get("repository_boundary")][:5]
                for sub in subdirs:
                    sub_lf = catalog.list_files(project_id=pid, directory=sub["path"], limit=50)
                    for ent in sub_lf.get("entries") or ():
                        if _is_eligible_sample(ent):
                            sample_rel = ent["path"]
                            break
                    if sample_rel is not None:
                        break
            if sample_rel is not None:
                rf = catalog.read_file(project_id=pid, path=sample_rel)
                actual_bytes = (Path(default_wt["root"]) / sample_rel).read_bytes()
                expected_sha = hashlib.sha256(actual_bytes).hexdigest()
                if rf.get("sha256") != expected_sha:
                    raise RuntimeError(f"read_file SHA-256 mismatch for {pid}/{sample_rel}")
                sha_checks.append({"project_id": pid, "path": sample_rel, "status": "verified", "sha256_ok": True})
            else:
                sha_checks.append({"project_id": pid, "path": None, "status": "no_eligible_sample", "sha256_ok": None})

        # 2. Bounded 1-thread/source read-only history projection + ACTUAL message-body scanning (P1-04)
        # Issue #38: Pre-warm shared per-project `core._configuration()` scopes ONCE outside the
        # per-source deadline loop so shared catalog/workspace/policy warmup is neither duplicated
        # across sources nor charged against any individual source's browse budget.
        sources_checked = []
        redaction_leaks = 0
        total_scanned_bodies = 0
        history_notes = {}
        source_sample_states = {}
        config_warmup_ms = 0.0
        if enabled_sources and projects:
            from peters_mcp.agent_history import AgentHistoryCore
            actor = secrets.token_hex(32)
            core = None
            if mode == "v2" or policy.path is not None:
                core = AgentHistoryCore(policy, catalog, legacy, secrets.token_bytes(32))

            scope_by_proj = {}
            scope_errors = {}
            if core is not None:
                warmup_t0 = time.monotonic()
                for proj in projects:
                    pid = proj["id"]
                    try:
                        scope_by_proj[pid] = core._configuration(pid, actor, "local")
                    except AccessError as exc:
                        scope_errors[pid] = exc
                config_warmup_ms = round((time.monotonic() - warmup_t0) * 1000.0, 2)

            for source_id in enabled_sources:
                src_t0 = time.monotonic()
                src_deadline = src_t0 + per_source_timeout
                sources_checked.append(source_id)
                bodies_scanned = 0
                timed_out = False
                saw_unavailable = False
                title_scanned = False
                report_warnings = set()
                unsupported_types_seen = set()
                unverified_candidates_total = 0

                if mode == "v1" and source_id == "codex" and legacy.configured:
                    for proj in projects:
                        if time.monotonic() >= src_deadline:
                            timed_out = True
                            break
                        try:
                            found = legacy.find_codex_threads(query="", project_id=proj["id"], limit=5)
                            if time.monotonic() >= src_deadline:
                                timed_out = True
                                break
                            found_warnings = found.get("warnings") or ()
                            if found.get("coverage_complete") is not True or bool(found_warnings):
                                saw_unavailable = True
                                for w in found_warnings:
                                    report_warnings.add(w.get("reason") if isinstance(w, dict) else str(w))
                            threads = found.get("threads") or ()
                            if not threads:
                                continue
                            t0 = threads[0]
                            title_scanned = True
                            redaction_leaks += len(_scan_text_leaks(t0.get("title")))
                            tid = t0.get("thread_id")
                            if tid:
                                if time.monotonic() >= src_deadline:
                                    timed_out = True
                                    break
                                read_res = legacy.read_codex_thread(thread_id=tid, limit=20)
                                if time.monotonic() >= src_deadline:
                                    timed_out = True
                                    break
                                for ent in (read_res.get("entries") or ()):
                                    txt = ent.get("text") if isinstance(ent, dict) else getattr(ent, "text", None)
                                    if isinstance(txt, str):
                                        redaction_leaks += len(_scan_text_leaks(txt))
                                        bodies_scanned += 1
                            if bodies_scanned > 0:
                                break
                        except AccessError as exc:
                            if time.monotonic() >= src_deadline:
                                timed_out = True
                                break
                            if exc.code not in ("unauthorized", "scope_revoked"):
                                saw_unavailable = True
                                report_warnings.add(str(exc.code or "access_error"))
                            continue
                elif core is not None:
                    for proj in projects:
                        if time.monotonic() >= src_deadline:
                            timed_out = True
                            break
                        pid = proj["id"]
                        if pid in scope_errors:
                            exc = scope_errors[pid]
                            if exc.code not in ("unauthorized", "scope_revoked"):
                                saw_unavailable = True
                                report_warnings.add(str(exc.code or "access_error"))
                            continue
                        scope = scope_by_proj.get(pid)
                        if scope is None:
                            continue
                        try:
                            sess, to1 = _drain_bounded(core._start_browse(scope, source_id, ""), src_deadline)
                            if to1 or sess is None or time.monotonic() >= src_deadline:
                                timed_out = True
                                break
                            _, to2 = _drain_bounded(
                                core._advance_browse(sess, scope, 1, page_seconds=max(0.1, src_deadline - time.monotonic())),
                                src_deadline,
                            )
                            if to2 or time.monotonic() >= src_deadline:
                                timed_out = True
                                break
                            browse_rep = core._browse_report(sess) if hasattr(core, "_browse_report") else {}
                            rep_warnings = list(browse_rep.get("warnings") or ())
                            rep_unverified = int(browse_rep.get("unverified_project_candidates") or 0)
                            rep_state = browse_rep.get("state")
                            rep_unsupported = [
                                str(t) for t in (browse_rep.get("unsupported_agent_types") or ()) if t
                            ]
                            for t in rep_unsupported:
                                unsupported_types_seen.add(t)
                            unverified_candidates_total += rep_unverified
                            only_unsupported_types = (
                                rep_state == "coverage_unverified"
                                and rep_warnings == ["coverage_unverified"]
                                and rep_unverified == 0
                                and bool(rep_unsupported)
                            )
                            if (
                                not only_unsupported_types
                                and (
                                    browse_rep.get("coverage_complete") is not True
                                    or bool(rep_warnings)
                                    or rep_unverified > 0
                                )
                            ):
                                saw_unavailable = True
                            for w in rep_warnings:
                                report_warnings.add(str(w))
                            if rep_unverified > 0 and not rep_warnings:
                                report_warnings.add("unverified_project_candidates")
                            if sess.rows:
                                summary, _vouchers, _canon, _primary = sess.rows[0]
                                title_scanned = True
                                redaction_leaks += len(_scan_text_leaks(summary.get("title")))
                                thread_ref = summary.get("thread_ref")
                                if thread_ref:
                                    if time.monotonic() >= src_deadline:
                                        timed_out = True
                                        break
                                    prepared, to3 = _drain_bounded(
                                        core._read(thread_ref, "all", "", "", 20, 40000, actor, "local"),
                                        src_deadline,
                                    )
                                    if to3 or time.monotonic() >= src_deadline:
                                        timed_out = True
                                        break
                                    if isinstance(prepared, dict):
                                        for ent in (prepared.get("entries") or ()):
                                            txt = ent.get("text") if isinstance(ent, dict) else getattr(ent, "text", None)
                                            if isinstance(txt, str):
                                                redaction_leaks += len(_scan_text_leaks(txt))
                                                bodies_scanned += 1
                                if bodies_scanned > 0:
                                    break
                        except AccessError as exc:
                            if time.monotonic() >= src_deadline:
                                timed_out = True
                                break
                            if exc.code not in ("unauthorized", "scope_revoked"):
                                saw_unavailable = True
                                report_warnings.add(str(exc.code or "access_error"))
                            continue

                total_scanned_bodies += bodies_scanned
                absent_reason = None
                if timed_out:
                    sample_state = "timed_out"
                elif bodies_scanned > 0:
                    sample_state = "inspected"
                elif saw_unavailable:
                    # Honest fail-closed distinction for uninitialized local Codeg store:
                    # When adapter=="codeg" has no codeg.db (nor -wal/-shm sidecars) on disk
                    # and reports only source_unavailable/coverage_unverified with 0 unverified
                    # candidates, the app DB was never initialized on this host (not a regression).
                    # If codeg.db exists (even broken symlink/corrupted/unreadable), stay unavailable!
                    uninit_codeg = False
                    if (
                        mode == "v2"
                        and isinstance(policy_doc, dict)
                        and unverified_candidates_total == 0
                        and report_warnings.issubset({"source_unavailable", "coverage_unverified"})
                    ):
                        src_cfg = (policy_doc.get("sources") or {}).get(source_id)
                        if isinstance(src_cfg, dict) and src_cfg.get("adapter") == "codeg":
                            raw_root = src_cfg.get("root")
                            if isinstance(raw_root, str) and raw_root:
                                croot = Path(raw_root).expanduser()
                                if not os.path.lexists(croot):
                                    uninit_codeg = True
                                elif (
                                    croot.is_dir()
                                    and not croot.is_symlink()
                                    and not os.path.lexists(croot / "codeg.db")
                                    and not os.path.lexists(croot / "codeg.db-wal")
                                    and not os.path.lexists(croot / "codeg.db-shm")
                                ):
                                    uninit_codeg = True
                    if uninit_codeg:
                        sample_state = "absent"
                        absent_reason = "uninitialized_local_store"
                    else:
                        sample_state = "unavailable"
                else:
                    sample_state = "absent"
                    if unsupported_types_seen:
                        absent_reason = "only_unsupported_agent_types"
                source_sample_states[source_id] = sample_state
                note_entry = {
                    "state": sample_state,
                    "sampled_thread": (sample_state == "inspected" and bodies_scanned > 0),
                    "scanned_message_bodies": bodies_scanned,
                    "title_scanned": title_scanned,
                    "bounded_timeout": timed_out,
                    "elapsed_ms": round((time.monotonic() - src_t0) * 1000.0, 2),
                    "coverage_complete": (not saw_unavailable and not timed_out and not report_warnings),
                    "warnings": sorted(report_warnings),
                    "unverified_project_candidates": unverified_candidates_total,
                }
                if unsupported_types_seen:
                    note_entry["unsupported_agent_types"] = sorted(unsupported_types_seen)
                if absent_reason is not None:
                    note_entry["absent_reason"] = absent_reason
                history_notes[source_id] = note_entry

        # 3. Negative security checks (never mutates live serving-v2 or live v1 configs!)
        negative_passed = []
        # 3a. unauthorized_project_isolation
        try:
            catalog.list_files(project_id="__nonexistent_probe_proj__")
            raise RuntimeError("unauthorized_project_isolation failed: allowed nonexistent project")
        except AccessError:
            negative_passed.append("unauthorized_project_isolation")

        # 3b. private_exclude_isolation
        excl_ok = True
        for proj in projects:
            pid = proj["id"]
            try:
                catalog.read_file(project_id=pid, path="../outside-probe.txt")
                excl_ok = False
            except AccessError:
                pass
            p_obj = catalog.projects.get(pid)
            if p_obj is not None and p_obj.exclude:
                for pat in p_obj.exclude:
                    if not pat.startswith("!") and "*" not in pat and "?" not in pat:
                        try:
                            catalog.read_file(project_id=pid, path=f"{pat.strip('/')}/probe.txt")
                            excl_ok = False
                        except AccessError:
                            pass
                        break
        if excl_ok:
            negative_passed.append("private_exclude_isolation")

        # 3c. revocation_and_denied_threads: real positive-before / negative-after in isolated synthetic fixture (P1-04)
        rev_ok = False
        import sqlite3
        rev_root = tmp_root / "rev-fixture"
        rev_root.mkdir(mode=0o700)
        os.chmod(rev_root, 0o700)
        rev_proj = rev_root / "proj"
        rev_proj.mkdir(mode=0o700)
        (rev_proj / "hello.txt").write_text("positive before revoke\n", encoding="utf-8")
        rev_codex = rev_root / "codex"
        (rev_codex / "sessions").mkdir(parents=True, mode=0o700)
        os.chmod(rev_codex, 0o700)
        synth_tid = "-".join(("11223344", "5566", "4777", "8888", "99aabbccddee"))
        rollout_path = rev_codex / "sessions" / f"rollout-probe-{synth_tid}.jsonl"
        ts_val = "2026-12-08T10:00:00+00:00"
        rollout_path.write_text("\n".join([
            json.dumps({"timestamp": ts_val, "type": "session_meta", "payload": {"id": synth_tid, "cwd": str(rev_proj), "timestamp": ts_val}}),
            json.dumps({"timestamp": ts_val, "type": "response_item", "payload": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "positive before revoke user"}]}}),
            json.dumps({"timestamp": ts_val, "type": "response_item", "payload": {"type": "message", "role": "assistant", "phase": "final", "content": [{"type": "output_text", "text": "positive before revoke answer"}]}}),
        ]) + "\n", encoding="utf-8")
        with sqlite3.connect(rev_codex / "state_5.sqlite") as db:
            db.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, updated_at INTEGER, archived INTEGER)")
            db.execute("INSERT INTO threads VALUES (?,?,?,?,?,?)", (synth_tid, str(rollout_path), str(rev_proj), "Revocation Probe Thread", 100, 0))
            db.commit()

        if mode == "v2":
            from peters_mcp.agent_history import AgentHistoryCore
            from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
            from peters_mcp.agent_history_generation import initialize_store
            rev_store_dir = rev_root / "generations-state"
            rev_desc = rev_root / "policy.json"
            rev_scratch = rev_root / "rev-scratch"
            rev_scratch.mkdir(mode=0o700)
            os.chmod(rev_scratch, 0o700)
            base_doc = {
                "version": 2,
                "projects": [{"id": "probe-rev-proj", "name": "Probe Rev", "root": str(rev_proj), "exclude": []}],
                "sources": {
                    "codex": {
                        "adapter": "codex",
                        "root": str(rev_codex),
                        "format": "public-jsonl-stream-v4",
                        "enabled": True,
                        "instance_id": "probe-rev-codex",
                        "denied_threads": [],
                    }
                },
                "legacy_history": {"codex_home": str(rev_codex), "state_db": "state_5.sqlite", "tool_evidence": []},
            }
            p1, p1_sha = preview_activation(base_doc, previous=None)
            st = initialize_store(rev_store_dir)
            activate_preview(st, p1, p1_sha, initial=True)
            write_descriptor(rev_desc, st)
            cpol = AgentPolicy(rev_desc, mode="v2", read_only=True)
            cpol.scratch = rev_scratch
            cpol.scratch_identity = SourceRoot(rev_scratch).identity
            cleg = None
            try:
                ccat = Catalog.from_policy(cpol)
                ccat.set_agent_history_policy(cpol)
                cleg = HistoryAccess(catalog=ccat, unified_policy=cpol)
                ccore = AgentHistoryCore(cpol, ccat, cleg, secrets.token_bytes(32))
                rev_actor = secrets.token_hex(32)
                # Phase A (Positive-before): file readable AND thread readable via public _read
                pos_file = ccat.read_file(project_id="probe-rev-proj", path="hello.txt")
                pos_scope = ccore._configuration("probe-rev-proj", rev_actor, "local")
                pos_sess, _ = _drain_bounded(ccore._start_browse(pos_scope, "codex", ""), time.monotonic() + 5.0)
                _drain_bounded(ccore._advance_browse(pos_sess, pos_scope, 1, page_seconds=3.0), time.monotonic() + 5.0)
                pos_ref = pos_sess.rows[0][0]["thread_ref"] if (pos_sess and pos_sess.rows) else None
                pos_read, _ = _drain_bounded(ccore._read(pos_ref, "all", "", "", 20, 40000, rev_actor, "local"), time.monotonic() + 5.0) if pos_ref else (None, False)
                pos_texts = [e.get("text", "") for e in (pos_read.get("entries") or ())] if isinstance(pos_read, dict) else []
                pos_ok = ("positive before revoke" in pos_file.get("text", "")) and any("positive before revoke" in t for t in pos_texts)

                # Phase B (Negative-after: denied_threads): activate gen2 denying synth_tid -> read MUST fail & browse returns 0
                doc_deny = json.loads(json.dumps(base_doc))
                doc_deny["sources"]["codex"]["denied_threads"] = [synth_tid]
                p2, p2_sha = preview_activation(doc_deny, previous=cpol.snapshot())
                activate_preview(st, p2, p2_sha)
                deny_blocked = False
                try:
                    _drain_bounded(ccore._read(pos_ref, "all", "", "", 20, 40000, rev_actor, "local"), time.monotonic() + 5.0)
                except AccessError:
                    deny_scope = ccore._configuration("probe-rev-proj", rev_actor, "local")
                    deny_sess, _ = _drain_bounded(ccore._start_browse(deny_scope, "codex", ""), time.monotonic() + 5.0)
                    _drain_bounded(ccore._advance_browse(deny_sess, deny_scope, 1, page_seconds=2.0), time.monotonic() + 5.0)
                    deny_blocked = (deny_sess is not None and len(deny_sess.rows) == 0)

                # Phase C (Negative-after: project revocation): activate gen3 removing project -> file read MUST fail
                doc_rev = json.loads(json.dumps(doc_deny))
                doc_rev["projects"] = []
                p3, p3_sha = preview_activation(doc_rev, previous=cpol.snapshot())
                activate_preview(st, p3, p3_sha)
                proj_revoked = False
                try:
                    ccat.read_file(project_id="probe-rev-proj", path="hello.txt")
                except AccessError:
                    proj_revoked = True
                rev_ok = bool(pos_ok and deny_blocked and proj_revoked)
            finally:
                if cleg is not None:
                    try:
                        cleg.close()
                    except Exception:
                        pass
                cpol.store.locations.close()
        else:
            # v1 positive-before / negative-after in isolated temp fixture
            v1_proj_cfg = rev_root / "v1-projects.json"
            v1_hist_cfg = rev_root / "v1-history.json"
            v1_proj_cfg.write_text(json.dumps({"projects": [{"id": "probe-rev-proj", "name": "Probe Rev", "root": str(rev_proj)}]}), encoding="utf-8")
            v1_hist_cfg.write_text(json.dumps({
                "version": 2,
                "codex_home": str(rev_codex),
                "state_db": "state_5.sqlite",
                "inherit_projects": True,
                "threads": [],
                "denied_threads": [],
            }), encoding="utf-8")
            ccat = Catalog.from_config(v1_proj_cfg)
            cleg = HistoryAccess(v1_hist_cfg, ccat.projects, catalog=ccat)
            try:
                pos_file = ccat.read_file(project_id="probe-rev-proj", path="hello.txt")
                pos_found = cleg.find_codex_threads(query="", project_id="probe-rev-proj", limit=5)
                pos_read = cleg.read_codex_thread(thread_id=synth_tid, limit=20)
                pos_texts = [e.get("text", "") for e in (pos_read.get("entries") or ())]
                pos_ok = ("positive before revoke" in pos_file.get("text", "")) and bool(pos_found.get("threads")) and any("positive before revoke" in t for t in pos_texts)

                # Negative-after (denied_threads)
                v1_hist_cfg.write_text(json.dumps({
                    "version": 2,
                    "codex_home": str(rev_codex),
                    "state_db": "state_5.sqlite",
                    "inherit_projects": True,
                    "threads": [],
                    "denied_threads": [synth_tid],
                }), encoding="utf-8")
                deny_blocked = False
                try:
                    cleg.read_codex_thread(thread_id=synth_tid, limit=20)
                except AccessError:
                    deny_blocked = True

                # Negative-after (project revocation: remove probe-rev-proj while keeping another authorized project)
                other_proj = rev_root / "other-proj"
                other_proj.mkdir(mode=0o700, exist_ok=True)
                v1_proj_cfg.write_text(json.dumps({"projects": [{"id": "other-proj", "name": "Other", "root": str(other_proj)}]}), encoding="utf-8")
                ccat2 = Catalog.from_config(v1_proj_cfg)
                proj_revoked = False
                try:
                    ccat2.read_file(project_id="probe-rev-proj", path="hello.txt")
                except AccessError:
                    proj_revoked = True
                rev_ok = bool(pos_ok and deny_blocked and proj_revoked)
            finally:
                try:
                    cleg.close()
                except Exception:
                    pass

        if rev_ok:
            negative_passed.append("revocation_and_denied_threads")

        # R2-P2-2: Collect real project + git worktree roots from trusted local catalog/policy (never public catalog.list_projects()!)
        trusted_project_roots = set()
        for p_obj in catalog.projects.values():
            proot = getattr(p_obj, "root", None)
            if proot is not None:
                trusted_project_roots.add(str(Path(proot).resolve()))
        for wt_info in worktree_map.values():
            for wt in (wt_info.get("worktrees") or ()):
                wroot = wt.get("root") if isinstance(wt, dict) else None
                if isinstance(wroot, str) and wroot:
                    trusted_project_roots.add(str(Path(wroot).resolve()))
        if mode == "v2" and isinstance(policy_doc, dict):
            for p_entry in (policy_doc.get("projects") or ()):
                if isinstance(p_entry, dict) and isinstance(p_entry.get("root"), str) and p_entry["root"]:
                    trusted_project_roots.add(str(Path(p_entry["root"]).resolve()))

        # R2-P1-2: Any unavailable or timed_out enabled history source MUST fail Probe B1 (ok=False)!
        any_source_failed = any(st in ("unavailable", "timed_out") for st in source_sample_states.values())
        ok = (
            redaction_leaks == 0
            and not any_source_failed
            and set(negative_passed) == {
                "unauthorized_project_isolation",
                "private_exclude_isolation",
                "revocation_and_denied_threads",
            }
        )
        print(json.dumps({
            "ok": ok,
            "mode": mode,
            "policy_digest": policy_digest,
            "projects_checked": len(projects),
            "project_roots": sorted(trusted_project_roots),
            "project_roots_inventory_verified": True,
            "sha_checks": sha_checks,
            "sources_checked": sources_checked,
            "history_notes": history_notes,
            "source_sample_states": source_sample_states,
            "scanned_message_bodies": total_scanned_bodies,
            "redaction_leaks_found": redaction_leaks,
            "negative_checks_passed": sorted(negative_passed),
            "config_warmup_ms": config_warmup_ms,
            "per_source_timeout_s": per_source_timeout,
        }))
    finally:
        if exports is not None:
            try:
                exports.close()
            except Exception:
                pass
        if files is not None:
            try:
                files.close()
            except Exception:
                pass
        if legacy is not None:
            try:
                legacy.close()
            except Exception:
                pass
        if "policy" in locals() and getattr(policy, "store", None) is not None:
            try:
                policy.store.locations.close()
            except Exception:
                pass
        shutil.rmtree(tmp_root, ignore_errors=True)

if __name__ == "__main__":
    main()
"""

_PROBE_B2_SCRIPT = r"""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

def canonical_sha(obj):
    raw = json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def main():
    runtime_dir = Path(sys.argv[1]).resolve()
    tier = sys.argv[2]
    sandbox_parent = Path(sys.argv[3]).resolve()
    expected_server_name = sys.argv[4]
    sys.path.insert(0, str(runtime_dir))

    from mcp.client import Client
    from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
    from peters_mcp.agent_history_generation import initialize_store
    from peters_mcp.agent_history_policy import AgentPolicy
    from peters_mcp.catalog import AccessError, Catalog
    from peters_mcp.file_config import load_file_service, read_file_config, validate_infrastructure_scope
    from peters_mcp.file_export import load_export_service
    from peters_mcp.file_setup import bootstrap_file_service
    from peters_mcp.history import HistoryAccess
    from peters_mcp.server import create_server

    sandbox = Path(tempfile.mkdtemp(prefix="peters-probe-b2-", dir=str(sandbox_parent))).resolve()
    os.chmod(sandbox, 0o700)
    files = exports = http_exports = legacy = None
    try:
        proj_dir = sandbox / "project"
        proj_dir.mkdir(mode=0o700)
        (proj_dir / "README.md").write_text("# Sandbox Probe\n", encoding="utf-8")

        codex_dir = sandbox / "codex"
        codex_dir.mkdir(mode=0o700)
        os.chmod(codex_dir, 0o700)

        infra_dir = sandbox / "infra"
        infra_dir.mkdir(mode=0o700)
        os.chmod(infra_dir, 0o700)
        ctrl_dir = infra_dir / "control"
        spool_dir = infra_dir / "spool"
        exp_spool = infra_dir / "exp-spool"

        # Initialize v2 policy in sandbox
        store_dir = sandbox / "serving-v2" / "generations-state"
        store_dir.parent.mkdir(mode=0o700)
        os.chmod(store_dir.parent, 0o700)
        desc_path = sandbox / "serving-v2" / "policy.json"
        doc = {
            "version": 2,
            "projects": [{"id": "probe-proj", "name": "Probe Project", "root": str(proj_dir), "exclude": []}],
            "sources": {
                "codex": {
                    "adapter": "codex",
                    "root": str(codex_dir),
                    "format": "public-jsonl-stream-v4",
                    "enabled": True,
                    "instance_id": "probe-codex",
                    "denied_threads": [],
                }
            },
            "legacy_history": {"codex_home": str(codex_dir), "state_db": "state_5.sqlite", "tool_evidence": []},
        }
        prev, prev_sha = preview_activation(doc, previous=None)
        st = initialize_store(store_dir)
        activate_preview(st, prev, prev_sha, initial=True)
        write_descriptor(desc_path, st)

        policy = AgentPolicy(desc_path, mode="v2")
        catalog = Catalog.from_policy(policy)
        catalog.set_agent_history_policy(policy)
        legacy = HistoryAccess(catalog=catalog, unified_policy=policy)

        save_enabled = tier in ("18", "27", "save", "full")
        export_enabled = tier in ("27", "full")
        spool_roots = []
        if save_enabled:
            spool_roots.append(str(spool_dir))
        if export_enabled:
            spool_roots.append(str(exp_spool))
        file_cfg_path = sandbox / "original-files.json"
        file_cfg_path.write_text(json.dumps({
            "version": 1,
            "enabled": save_enabled,
            "control_directory": str(ctrl_dir),
            "spool_roots": spool_roots,
            "sources": {"files.example.com": None} if save_enabled else {},
            "special_exceptions": [],
            "min_free_bytes": 0,
            "max_workers": 1,
        }), encoding="utf-8")
        os.chmod(file_cfg_path, 0o600)
        bootstrap_file_service(file_cfg_path, catalog, legacy)

        # Verify private_root_overlap rejection!
        overlap_cfg = sandbox / "overlap-files.json"
        overlap_cfg.write_text(json.dumps({
            "version": 1,
            "enabled": True,
            "control_directory": str(proj_dir / "nested-control"),
            "spool_roots": [],
            "sources": {},
            "special_exceptions": [],
            "min_free_bytes": 0,
            "max_workers": 1,
        }), encoding="utf-8")
        os.chmod(overlap_cfg, 0o600)
        overlap_rejected = False
        try:
            validate_infrastructure_scope(read_file_config(overlap_cfg), catalog, legacy)
        except AccessError as exc:
            overlap_rejected = (exc.code == "private_root_overlap")

        file_insp_only = tier in ("14", "core")
        _, files = load_file_service(file_cfg_path, catalog, legacy, inspection_only=file_insp_only)

        export_cfg_path = None
        if export_enabled:
            export_cfg_path = sandbox / "original-exports.json"
            export_cfg_path.write_text(json.dumps({
                "version": 1,
                "enabled": True,
                "spool_root": str(exp_spool),
                "profile_id": "chatgpt-web-gpt56sol-high-mcp-resource-20261003-v1",
                "max_file_bytes": 12659780,
                "min_free_bytes": 0,
            }), encoding="utf-8")
            os.chmod(export_cfg_path, 0o600)
            exports = load_export_service(
                export_cfg_path,
                catalog,
                legacy,
                files=files,
                protected_paths=(desc_path, sandbox / "work"),
                inspection_only=False,
            )

        server = create_server(
            catalog,
            None,
            legacy,
            files=files,
            file_inspection_only=file_insp_only,
            exports=exports,
            agent_policy=policy,
            server_name=expected_server_name or None,
        )

        async def _probe_mcp():
            async with Client(server) as client:
                listing = await client.list_tools()
                init_res = getattr(client, "_initialize_result", None) or getattr(client, "initialize_result", None)
                server_info_name = None
                if init_res is not None and getattr(init_res, "serverInfo", None) is not None:
                    server_info_name = init_res.serverInfo.name
                tools_payload = []
                for t in listing.tools:
                    row = t.model_dump(by_alias=True, exclude_none=True)
                    ann = row.get("annotations")
                    if hasattr(ann, "model_dump"):
                        ann = ann.model_dump(by_alias=True, exclude_none=True)
                    tools_payload.append({
                        "name": row.get("name"),
                        "description": row.get("description"),
                        "inputSchema": row.get("inputSchema"),
                        "annotations": ann,
                    })
                tools_payload.sort(key=lambda item: item["name"] or "")
                return server_info_name, tools_payload

        server_info_name, tools_payload = asyncio.run(_probe_mcp())
        instructions = getattr(server, "instructions", None) or getattr(getattr(server, "_lowlevel_server", None), "instructions", "") or ""
        export_proto = "2026-07-28" if exports is not None else None
        schema_digest = canonical_sha({
            "instructions": instructions,
            "export_protocol_version": export_proto,
            "tools": tools_payload,
        })

        # In-process ASGI HTTP transport contract check against the bundle's real cloudflare.build_app(...)
        # Closes the Probe B2 blind spot (~30 ms, zero network/ports, verifies real auth + HTTP method/lifecycle contract).
        import inspect
        import time
        from types import SimpleNamespace
        from cryptography.hazmat.primitives.asymmetric import rsa
        import jwt
        from starlette.testclient import TestClient
        from peters_mcp.cloudflare import AccessSettings, build_app

        has_http_transport = (runtime_dir / "peters_mcp" / "http_transport.py").is_file()
        priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        probe_settings = AccessSettings(
            "https://probe-team.cloudflareaccess.com",
            "a" * 64,
            "probe.example.invalid",
            ("probe@example.invalid",),
        )
        now_ts = int(time.time())
        probe_token = jwt.encode(
            {
                "iss": probe_settings.team_domain,
                "aud": [probe_settings.audience],
                "exp": now_ts + 300,
                "iat": now_ts - 10,
                "sub": "probe-b2-user",
                "email": "probe@example.invalid",
            },
            priv_key,
            algorithm="RS256",
            headers={"kid": "probe-b2-kid"},
        )
        if export_enabled and export_cfg_path is not None:
            http_exports = load_export_service(
                export_cfg_path,
                catalog,
                legacy,
                files=files,
                protected_paths=(desc_path, sandbox / "work"),
                inspection_only=False,
            )
        build_kwargs = {
            "audit": None,
            "history": legacy,
            "files": files,
            "file_inspection_only": file_insp_only,
            "exports": http_exports,
        }
        if "agent_policy" in inspect.signature(build_app).parameters:
            build_kwargs["agent_policy"] = policy
        http_app = build_app(catalog, probe_settings, **build_kwargs)
        cur = http_app
        access_mw = None
        for _ in range(8):
            if hasattr(cur, "verifier"):
                access_mw = cur
                break
            nxt = getattr(cur, "app", None)
            if nxt is None or nxt is cur:
                break
            cur = nxt
        if access_mw is None:
            raise RuntimeError("http_transport_probe_missing_access_middleware")
        access_mw.verifier.keys = SimpleNamespace(
            get_signing_key_from_jwt=lambda _tok: SimpleNamespace(key=priv_key.public_key())
        )

        auth_hdrs = {
            "Host": probe_settings.public_hostname,
            "CF-Access-JWT-Assertion": probe_token,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-11-25",
        }
        def _parse_jsonrpc_ok(resp, expected_id):
            if resp.status_code != 200:
                return False, None
            try:
                doc = resp.json()
            except Exception:
                return False, None
            if (
                not isinstance(doc, dict)
                or doc.get("jsonrpc") != "2.0"
                or doc.get("id") != expected_id
                or "error" in doc
                or not isinstance(doc.get("result"), dict)
            ):
                return False, None
            return True, doc["result"]

        def _extract_tool_json(call_res):
            if not isinstance(call_res, dict) or call_res.get("isError") is True:
                return False, None
            content = call_res.get("content")
            if not isinstance(content, list) or not content:
                return False, None
            first_text = next(
                (item.get("text") for item in content if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str)),
                None,
            )
            if first_text is None:
                return False, None
            try:
                return True, json.loads(first_text)
            except Exception:
                return False, None

        expected_tool_names = [t["name"] for t in tools_payload]
        expected_http_server_name = server_info_name or getattr(server, "name", "")
        with TestClient(http_app, base_url=f"https://{probe_settings.public_hostname}") as hc:
            r_unauth_post = hc.post("/mcp", content=b"{}", headers={"Content-Type": "application/json"})
            r_unauth_get = hc.get("/mcp", headers={"Accept": "text/event-stream"})
            unauth_ok = (
                r_unauth_post.status_code == 401
                and r_unauth_get.status_code == 401
                and "no-store" in r_unauth_post.headers.get("cache-control", "")
                and "no-store" in r_unauth_get.headers.get("cache-control", "")
            )
            r_init = hc.post(
                "/mcp",
                headers=auth_hdrs,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "probe-b2", "version": "1.0"},
                    },
                },
            )
            init_rpc_ok, init_res = _parse_jsonrpc_ok(r_init, 1)
            init_ok = bool(
                init_rpc_ok
                and isinstance(init_res.get("protocolVersion"), str)
                and bool(init_res.get("protocolVersion"))
                and isinstance(init_res.get("capabilities"), dict)
                and isinstance(init_res.get("serverInfo"), dict)
                and (
                    not expected_http_server_name
                    or init_res["serverInfo"].get("name") == expected_http_server_name
                )
            )
            r_list = hc.post(
                "/mcp",
                headers=auth_hdrs,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            list_rpc_ok, list_res = _parse_jsonrpc_ok(r_list, 2)
            post_tools_count = None
            list_ok = False
            if list_rpc_ok:
                raw_tools = list_res.get("tools")
                if isinstance(raw_tools, list) and all(isinstance(x, dict) and isinstance(x.get("name"), str) for x in raw_tools):
                    post_tools_count = len(raw_tools)
                    list_ok = sorted(x["name"] for x in raw_tools) == expected_tool_names
                else:
                    post_tools_count = -1

            # Low-cost authenticated read-only sandbox tools/call verification (list_projects + read_file).
            r_lp = hc.post(
                "/mcp",
                headers=auth_hdrs,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "list_projects", "arguments": {}},
                },
            )
            lp_rpc_ok, lp_res = _parse_jsonrpc_ok(r_lp, 3)
            lp_body_ok, lp_data = _extract_tool_json(lp_res) if lp_rpc_ok else (False, None)
            lp_ok = bool(
                lp_body_ok
                and isinstance(lp_data, dict)
                and isinstance(lp_data.get("projects"), list)
                and any(isinstance(p, dict) and p.get("id") == "probe-proj" for p in lp_data["projects"])
            )

            r_rf = hc.post(
                "/mcp",
                headers=auth_hdrs,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"project_id": "probe-proj", "path": "README.md"}},
                },
            )
            rf_rpc_ok, rf_res = _parse_jsonrpc_ok(r_rf, 4)
            rf_body_ok, rf_data = _extract_tool_json(rf_res) if rf_rpc_ok else (False, None)
            rf_ok = bool(
                rf_body_ok
                and isinstance(rf_data, dict)
                and rf_data.get("project") == "probe-proj"
                and rf_data.get("path") == "README.md"
                and isinstance(rf_data.get("text"), str)
                and "# Sandbox Probe" in rf_data["text"]
            )
            tools_call_ok = bool(lp_ok and rf_ok)

            post_ok = bool(init_ok and list_ok and tools_call_ok)
            post_close_ok = all(
                r.headers.get("connection") == "close"
                for r in (r_unauth_post, r_unauth_get, r_init, r_list, r_lp, r_rf)
            )
            stateless_get_rejected_405 = None
            get_status = None
            delete_status = None
            if has_http_transport:
                r_get = hc.get(
                    "/mcp",
                    headers={**auth_hdrs, "Accept": "text/event-stream"},
                )
                r_del = hc.delete("/mcp", headers=auth_hdrs)
                get_status = r_get.status_code
                delete_status = r_del.status_code
                stateless_get_rejected_405 = bool(
                    r_get.status_code == 405
                    and r_get.headers.get("allow") == "POST"
                    and "no-store" in r_get.headers.get("cache-control", "")
                    and r_get.headers.get("connection") == "close"
                    and r_del.status_code == 405
                    and r_del.headers.get("allow") == "POST"
                    and r_del.headers.get("connection") == "close"
                )
                http_transport_contract_ok = bool(unauth_ok and post_ok and post_close_ok and stateless_get_rejected_405)
            else:
                http_transport_contract_ok = bool(unauth_ok and post_ok)

        print(json.dumps({
            "ok": bool(overlap_rejected and http_transport_contract_ok),
            "tier": tier,
            "server_name": server_info_name or getattr(server, "name", ""),
            "tool_names": [t["name"] for t in tools_payload],
            "tool_count": len(tools_payload),
            "observed_tool_schema_digest": schema_digest,
            "private_root_overlap_rejected": overlap_rejected,
            "http_transport_contract_ok": http_transport_contract_ok,
            "stateless_get_rejected_405": stateless_get_rejected_405,
            "http_transport_connection_close": post_close_ok if has_http_transport else None,
            "http_transport_detail": {
                "has_http_transport": has_http_transport,
                "unauth_post": r_unauth_post.status_code,
                "unauth_get": r_unauth_get.status_code,
                "init_status": r_init.status_code,
                "init_ok": init_ok,
                "tools_list_status": r_list.status_code,
                "tools_list_ok": list_ok,
                "tools_list_count": post_tools_count,
                "tools_call_list_projects_ok": lp_ok,
                "tools_call_read_file_ok": rf_ok,
                "tools_call_ok": tools_call_ok,
                "get_status": get_status,
                "delete_status": delete_status,
                "connection_close": post_close_ok,
            },
        }))
    finally:
        if http_exports is not None:
            try:
                http_exports.close()
            except Exception:
                pass
        if exports is not None:
            try:
                exports.close()
            except Exception:
                pass
        if files is not None:
            try:
                files.close()
            except Exception:
                pass
        if legacy is not None:
            try:
                legacy.close()
            except Exception:
                pass
        if "policy" in locals() and getattr(policy, "store", None) is not None:
            try:
                policy.store.locations.close()
            except Exception:
                pass
        shutil.rmtree(sandbox, ignore_errors=True)

if __name__ == "__main__":
    main()
"""


def _select_same_volume_sandbox_parent(reference_dir: Path, forbidden_roots: list[Path]) -> Path:
    """Choose a verified same-volume writable parent outside ALL forbidden roots; fail closed if none qualifies (P2-03)."""
    ref_resolved = reference_dir.resolve()
    ref_dev = ref_resolved.stat().st_dev
    candidates = [Path("/private/tmp"), Path(tempfile.gettempdir())]
    seen: set[Path] = set()
    for cand in candidates:
        if not cand.is_dir():
            continue
        rc = cand.resolve()
        if rc in seen:
            continue
        seen.add(rc)
        try:
            st = rc.stat()
            if (
                st.st_dev == ref_dev
                and os.access(rc, os.W_OK | os.X_OK)
                and not any(paths_overlap(rc, fr) for fr in forbidden_roots)
            ):
                return rc
        except OSError:
            continue
    raise RuntimeError(
        f"probe_b2_unavailable:no_same_volume_isolated_parent (ref_dev={ref_dev}, reference_dir={ref_resolved})"
    )


_CONTAINED_REPO_SKIP_NAMES = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv", ".next", ".nuxt",
    ".turbo", ".cache", ".parcel-cache", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".tox", ".nox", ".gradle", ".cargo", "pods",
    "deriveddata", ".npm", ".yarn", ".pnpm-store", ".trash",
    ".spotlight-v100", ".fseventsd",
})
_MAX_CONTAINED_REPO_DEPTH = 32
_MAX_CONTAINED_SCAN_DIRS = 100_000


def _load_trusted_host_project_roots(server_argv: list[str]) -> list[Path]:
    """Read complete authorized project + nested-repo + git worktree roots from local policy (R2-P2-2 / R3-P2-1).

    Matches B1's directory-project nested-repository coverage and FAILS CLOSED (`probe_b2_unavailable`)
    on any git worktree enumeration error, timeout, or directory scan failure.
    """
    ns, _, _ = parse_server_argv(server_argv)
    roots: list[Path] = []
    seen: set[Path] = set()

    def _record_root(p: Path) -> None:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            roots.append(rp)

    def _enumerate_repo_worktrees(repo_root: Path) -> None:
        _record_root(repo_root)
        try:
            wt_proc = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(repo_root), "worktree", "list", "--porcelain"],
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(
                f"probe_b2_unavailable:git_worktree_enumeration_failed:{repo_root}:{type(exc).__name__}"
            ) from exc
        if wt_proc.returncode != 0:
            detail = (wt_proc.stderr or wt_proc.stdout).strip()[:200]
            raise RuntimeError(
                f"probe_b2_unavailable:git_worktree_enumeration_failed:{repo_root}:rc={wt_proc.returncode}:{detail}"
            )
        for line in wt_proc.stdout.splitlines():
            if line.startswith("worktree "):
                _record_root(Path(line[len("worktree "):].strip()))

    def _add_root_and_worktrees(raw_root: str, exclude: list[str] | tuple[str, ...] | None = None) -> None:
        rp = Path(raw_root).expanduser().resolve()
        _record_root(rp)
        if not rp.is_dir():
            return
        if os.path.lexists(rp / ".git"):
            _enumerate_repo_worktrees(rp)
            return
        # Prune simple literal relative exclude prefixes (when no negated carveout exists) matching workspaces.py.
        excl_prefixes: set[str] = set()
        raw_excl = [str(p).strip() for p in (exclude or ()) if isinstance(p, str) and p.strip()]
        if raw_excl and not any(p.startswith("!") for p in raw_excl):
            for pat in raw_excl:
                if "*" not in pat and "?" not in pat and "[" not in pat:
                    norm = pat.strip("/")
                    if norm:
                        excl_prefixes.add(norm)
        # Directory project: BFS walk non-symlink subdirs to discover every nested git repository + linked worktrees
        queue: list[tuple[Path, int, str]] = [(rp, 0, "")]
        scanned_dirs = 0
        while queue:
            cur_dir, depth, rel_prefix = queue.pop(0)
            scanned_dirs += 1
            if scanned_dirs > _MAX_CONTAINED_SCAN_DIRS:
                raise RuntimeError(f"probe_b2_unavailable:directory_project_scan_budget_exceeded:{rp}")
            if depth >= _MAX_CONTAINED_REPO_DEPTH:
                continue
            try:
                with os.scandir(cur_dir) as it:
                    children = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                raise RuntimeError(f"probe_b2_unavailable:directory_project_scan_failed:{cur_dir}:{exc}") from exc
            for entry in children:
                try:
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                except OSError as exc:
                    raise RuntimeError(f"probe_b2_unavailable:directory_project_stat_failed:{entry.path}:{exc}") from exc
                if entry.name.casefold() in _CONTAINED_REPO_SKIP_NAMES:
                    continue
                child_rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
                if child_rel in excl_prefixes:
                    continue
                child_path = Path(entry.path)
                if os.path.lexists(child_path / ".git"):
                    _enumerate_repo_worktrees(child_path)
                else:
                    queue.append((child_path, depth + 1, child_rel))

    try:
        if ns.history_policy_mode == "v2":
            if not ns.agent_history_config:
                raise RuntimeError("probe_b2_unavailable:missing_v2_policy_descriptor")
            desc_path = Path(ns.agent_history_config).expanduser().resolve()
            if not desc_path.is_file():
                raise RuntimeError(f"probe_b2_unavailable:unreadable_v2_descriptor:{desc_path}")
            desc = json.loads(desc_path.read_text(encoding="utf-8"))
            store_raw = desc.get("generation_directory") or desc.get("store_directory") or desc.get("store")
            if not isinstance(store_raw, str) or not store_raw:
                raise RuntimeError(f"probe_b2_unavailable:invalid_v2_descriptor:{desc_path}")
            store_dir = Path(store_raw).expanduser().resolve()
            ptr_path = store_dir / "active.json"
            if not ptr_path.is_file():
                ptr_path = store_dir / "current.json"
            if not ptr_path.is_file():
                raise RuntimeError(f"probe_b2_unavailable:missing_v2_active_pointer:{store_dir}")
            ptr = json.loads(ptr_path.read_text(encoding="utf-8"))
            gen_file: Path | None = None
            gen_id = ptr.get("generation_id") or ptr.get("active_generation") or ptr.get("sha256")
            if isinstance(ptr.get("policy_path"), str):
                gen_file = Path(ptr["policy_path"]).expanduser().resolve()
            elif isinstance(gen_id, str) and gen_id:
                for cand in (
                    store_dir / "generations" / f"{gen_id}.json",
                    store_dir / "generations" / gen_id / "policy.json",
                    store_dir / f"{gen_id}.json",
                ):
                    if cand.is_file():
                        gen_file = cand
                        break
            if gen_file is None or not gen_file.is_file():
                raise RuntimeError(f"probe_b2_unavailable:missing_v2_active_generation:{store_dir}")
            pol_doc = json.loads(gen_file.read_text(encoding="utf-8"))
            if isinstance(pol_doc, dict) and isinstance(pol_doc.get("document"), dict):
                pol_doc = pol_doc["document"]
            proj_rows = pol_doc.get("projects") if isinstance(pol_doc, dict) else None
            if not isinstance(proj_rows, list):
                raise RuntimeError(f"probe_b2_unavailable:invalid_v2_projects:{gen_file}")
            for row in proj_rows:
                if isinstance(row, dict) and isinstance(row.get("root"), str) and row["root"]:
                    _add_root_and_worktrees(row["root"], exclude=row.get("exclude"))
            return roots
        else:
            if not ns.config:
                raise RuntimeError("probe_b2_unavailable:missing_v1_projects_config")
            cfg_path = Path(ns.config).expanduser().resolve()
            if not cfg_path.is_file():
                raise RuntimeError(f"probe_b2_unavailable:unreadable_v1_projects_config:{cfg_path}")
            cfg_doc = json.loads(cfg_path.read_text(encoding="utf-8"))
            proj_rows = cfg_doc.get("projects") if isinstance(cfg_doc, dict) else None
            if not isinstance(proj_rows, list):
                raise RuntimeError(f"probe_b2_unavailable:invalid_v1_projects_config:{cfg_path}")
            for row in proj_rows:
                if isinstance(row, dict) and isinstance(row.get("root"), str) and row["root"]:
                    _add_root_and_worktrees(row["root"], exclude=row.get("exclude"))
            return roots
    except RuntimeError:
        raise
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise RuntimeError(f"probe_b2_unavailable:local_project_inventory_error:{exc}") from exc


DEFAULT_PROBE_B1_SOURCE_TIMEOUT_S = 8.0
BG_QOS_PROBE_B1_TIMEOUT_MULTIPLIER = 2.5
MAX_PROBE_B1_SOURCE_TIMEOUT_S = 600.0


def resolve_probe_b1_outer_timeout(eff_timeout: float) -> float:
    """Compute a guaranteed-finite, OS-poll-safe outer subprocess timeout for Probe B1."""
    if isinstance(eff_timeout, bool) or not isinstance(eff_timeout, (int, float)):
        raise ValueError(f"per_source_timeout must be a finite positive number, got {eff_timeout!r}")
    val = float(eff_timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_PROBE_B1_SOURCE_TIMEOUT_S:
        raise ValueError(
            f"per_source_timeout must be a finite number in (0, {MAX_PROBE_B1_SOURCE_TIMEOUT_S}], got {eff_timeout!r}"
        )
    outer = max(45.0, val * 4.0 + 30.0)
    if not math.isfinite(outer):
        raise ValueError(f"per_source_timeout overflows outer probe timeout: {eff_timeout!r}")
    return outer


def resolve_probe_b1_source_timeout(per_source_timeout: float | None = None) -> float:
    """Resolve effective per-source browse timeout for Probe B1 (Issue #38).

    Uses a bounded QoS-aware default (8.0s normal QoS, 20.0s under macOS Background QoS)
    while honoring any finite explicit override in (0, MAX_PROBE_B1_SOURCE_TIMEOUT_S],
    rejecting invalid, non-finite, or PollSelector-overflowing values upfront before any
    preview or filesystem write.
    """
    if per_source_timeout is not None:
        if isinstance(per_source_timeout, bool) or not isinstance(per_source_timeout, (int, float)):
            raise ValueError(f"per_source_timeout must be a finite positive number, got {per_source_timeout!r}")
        val = float(per_source_timeout)
        if not math.isfinite(val) or val <= 0.0 or val > MAX_PROBE_B1_SOURCE_TIMEOUT_S:
            raise ValueError(
                f"per_source_timeout must be a finite number in (0, {MAX_PROBE_B1_SOURCE_TIMEOUT_S}], got {per_source_timeout!r}"
            )
        resolve_probe_b1_outer_timeout(val)
        return val
    if detect_qos() == "background":
        return DEFAULT_PROBE_B1_SOURCE_TIMEOUT_S * BG_QOS_PROBE_B1_TIMEOUT_MULTIPLIER
    return DEFAULT_PROBE_B1_SOURCE_TIMEOUT_S


def _parse_probe_source_timeout(raw: str) -> float:
    """Strict argparse validator rejecting <=0, NaN, inf, and outer-timeout overflows upfront."""
    try:
        val = float(raw)
        return resolve_probe_b1_source_timeout(val)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def run_probe_b1(
    *,
    runtime_dir: Path,
    server_argv: list[str],
    python_bin: Path,
    env_overrides: dict[str, str] | None = None,
    per_source_timeout: float | None = None,
) -> dict[str, Any]:
    eff_timeout = resolve_probe_b1_source_timeout(per_source_timeout)
    outer_timeout = resolve_probe_b1_outer_timeout(eff_timeout)
    proc = subprocess.run(
        [
            str(python_bin),
            "-B",
            "-c",
            _PROBE_B1_SCRIPT,
            str(runtime_dir.resolve()),
            json.dumps(server_argv),
            str(eff_timeout),
        ],
        cwd=str(runtime_dir.resolve()),
        capture_output=True,
        text=True,
        env=_py_env(env_overrides),
        timeout=outer_timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Probe B1 failed: {(proc.stderr or proc.stdout).strip()}")
    result = json.loads(proc.stdout)
    if not result.get("ok"):
        raise ProbeB1Error(
            f"Probe B1 reported security/redaction/history failure: "
            f"leaks={result.get('redaction_leaks_found')}, "
            f"states={result.get('source_sample_states')}, "
            f"neg={result.get('negative_checks_passed')}",
            result=result,
        )
    return result


def run_probe_b2(
    *,
    runtime_dir: Path,
    server_argv: list[str],
    python_bin: Path,
    reference_dir: Path,
    manifest: dict[str, Any] | None = None,
    env_overrides: dict[str, str] | None = None,
    extra_forbidden_roots: list[Path] | None = None,
) -> dict[str, Any]:
    tier = determine_host_tool_tier(server_argv, runtime_dir, manifest=manifest)
    expected_server_name = (env_overrides or {}).get("PETERS_MCP_SERVER_NAME") or DEFAULT_SERVER_NAME
    # R2-P2-2: Require verified local project+worktree root inventory; fail closed when unavailable!
    trusted_roots: list[Path] = []
    if extra_forbidden_roots is not None:
        trusted_roots.extend(Path(p).resolve() for p in extra_forbidden_roots if p)
    else:
        trusted_roots.extend(_load_trusted_host_project_roots(server_argv))
    forbidden = [runtime_dir.resolve(), *trusted_roots]
    sandbox_parent = _select_same_volume_sandbox_parent(reference_dir, forbidden)
    proc = subprocess.run(
        [
            str(python_bin),
            "-B",
            "-c",
            _PROBE_B2_SCRIPT,
            str(runtime_dir.resolve()),
            tier,
            str(sandbox_parent),
            expected_server_name,
        ],
        cwd=str(runtime_dir.resolve()),
        capture_output=True,
        text=True,
        env=_py_env(env_overrides),
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Probe B2 failed: {(proc.stderr or proc.stdout).strip()}")
    result = json.loads(proc.stdout)
    if not result.get("private_root_overlap_rejected"):
        raise RuntimeError("Probe B2 failed: private_root_overlap was not rejected")
    observed_names = set(result.get("tool_names") or ())
    expected_names = EXPECTED_TOOLS_BY_TIER.get(tier)
    if expected_names is not None and observed_names != expected_names:
        raise RuntimeError(
            f"Probe B2 tool surface mismatch for tier {tier}: "
            f"missing={sorted(expected_names - observed_names)} extra={sorted(observed_names - expected_names)}"
        )
    if expected_server_name and result.get("server_name") != expected_server_name:
        raise RuntimeError(
            f"Probe B2 serverInfo.name mismatch: expected {expected_server_name!r}, got {result.get('server_name')!r}"
        )
    expected_digests = (manifest or {}).get("tool_schema_digests")
    if isinstance(expected_digests, dict) and isinstance(expected_digests.get(tier), str):
        if result.get("observed_tool_schema_digest") != expected_digests[tier]:
            raise RuntimeError(
                f"Probe B2 tool_schema_digest mismatch for tier {tier}: "
                f"observed={result.get('observed_tool_schema_digest')} expected={expected_digests[tier]}"
            )
    if result.get("http_transport_contract_ok") is not True:
        raise RuntimeError(
            f"Probe B2 failed: HTTP transport contract check failed ({result.get('http_transport_detail')})"
        )
    if (runtime_dir.resolve() / "peters_mcp" / "http_transport.py").is_file():
        if result.get("stateless_get_rejected_405") is not True:
            raise RuntimeError(
                f"Probe B2 failed: stateless GET /mcp was not rejected with 405 + Allow: POST + Connection: close "
                f"({result.get('http_transport_detail')})"
            )
    return result


def _validate_oauth_protected_resource_metadata(doc: Any, public_hostname: str) -> bool:
    """Strictly validate RFC 9728 OAuth protected-resource metadata issuer & host/resource binding (R2-P1-4)."""
    if not isinstance(doc, dict):
        return False
    auth_srvs = doc.get("authorization_servers")
    if not isinstance(auth_srvs, list) or not auth_srvs:
        return False
    for srv in auth_srvs:
        if not isinstance(srv, str) or not srv or any(ch.isspace() or ord(ch) < 32 for ch in srv):
            return False
        try:
            sp = urllib.parse.urlsplit(srv)
            _ = sp.port
        except ValueError:
            return False
        if (
            sp.scheme.lower() != "https"
            or not sp.hostname
            or sp.hostname.startswith(".")
            or sp.hostname.endswith(".")
            or ".." in sp.hostname
            or sp.username is not None
            or sp.password is not None
            or bool(sp.query)
            or bool(sp.fragment)
        ):
            return False

    resource = doc.get("resource")
    if not isinstance(resource, str) or not resource or any(ch.isspace() or ord(ch) < 32 for ch in resource):
        return False
    try:
        rp = urllib.parse.urlsplit(resource)
        res_port = rp.port
        exp = urllib.parse.urlsplit(f"https://{public_hostname}")
        exp_port = exp.port
    except ValueError:
        return False
    if not exp.hostname or not rp.hostname:
        return False
    if (
        rp.scheme.lower() != "https"
        or rp.hostname.lower() != exp.hostname.lower()
        or (res_port or 443) != (exp_port or 443)
        or rp.username is not None
        or rp.password is not None
        or bool(rp.query)
        or bool(rp.fragment)
    ):
        return False
    norm_path = rp.path.rstrip("/")
    if norm_path not in ("", "/mcp"):
        return False
    return True


def probe_external_https(
    public_hostname: str,
    *,
    timing: TimingTracker,
    attempts: int = 3,
    timeout: float = 8.0,
    opener=urllib.request.urlopen,
) -> dict[str, Any]:
    """Verify public https://<hostname>/mcp returns HTTP 401 AND valid RFC 9728 OAuth metadata (P2-04 / R2-P1-4)."""
    mcp_url = f"https://{public_hostname}/mcp"
    meta_url = f"https://{public_hostname}/.well-known/oauth-protected-resource"
    last_err: Exception | None = None
    last_mcp_401_ok = False
    last_oauth_ok = False
    with timing.phase("external_https_probe"), timing.external_wait("public_https_probe"):
        for attempt in range(attempts):
            try:
                req = urllib.request.Request(
                    mcp_url,
                    data=b"{}",
                    headers={"Content-Type": "application/json", "User-Agent": _DEFAULT_USER_AGENT},
                    method="POST",
                )
                status = None
                try:
                    with opener(req, timeout=timeout) as resp:
                        status = getattr(resp, "status", 200)
                except urllib.error.HTTPError as exc:
                    status = exc.code
                mcp_401_ok = (status == 401)
                last_mcp_401_ok = mcp_401_ok
                if not mcp_401_ok:
                    raise RuntimeError(f"Expected HTTP 401 on {mcp_url}, got HTTP {status}")

                oauth_discovery_ok = False
                for murl in (f"{meta_url}/mcp", meta_url):
                    try:
                        mreq = urllib.request.Request(
                            murl, headers={"Accept": "application/json", "User-Agent": _DEFAULT_USER_AGENT}
                        )
                        with opener(mreq, timeout=timeout) as mresp:
                            mstatus = getattr(mresp, "status", 200)
                            if mstatus != 200:
                                continue
                            doc = json.loads(mresp.read(65536).decode("utf-8", errors="replace"))
                            if _validate_oauth_protected_resource_metadata(doc, public_hostname):
                                oauth_discovery_ok = True
                                break
                    except Exception:
                        continue
                last_oauth_ok = oauth_discovery_ok
                if not oauth_discovery_ok:
                    raise ExternalHttpsProbeError(
                        f"External OAuth protected-resource discovery failed for {mcp_url} "
                        "(mcp_401_ok=True, oauth_discovery_ok=False)",
                        mcp_401_ok=True,
                        oauth_discovery_ok=False,
                    )
                return {
                    "ok": True,
                    "mcp_401_ok": True,
                    "oauth_discovery_ok": True,
                    "oauth_metadata_ok": True,
                    "mcp_url": mcp_url,
                    "unauthenticated_status": status,
                    "attempts": attempt + 1,
                }
            except Exception as exc:
                last_err = exc
                if attempt + 1 < attempts:
                    time.sleep(0.4 * (2 ** attempt))
    raise ExternalHttpsProbeError(
        f"External HTTPS probe failed for {mcp_url} after {attempts} attempts "
        f"(mcp_401_ok={last_mcp_401_ok}, oauth_discovery_ok={last_oauth_ok}): {last_err}",
        mcp_401_ok=last_mcp_401_ok,
        oauth_discovery_ok=last_oauth_ok,
    )


def write_host_probe_attestation(
    output_dir: Path,
    *,
    host_id: str,
    pid: int | None,
    runtime_fingerprint: str,
    host_security_boundary_digest: str | None,
    upgrade_tier: str,
    probe_b1: dict[str, Any],
    probe_b2: dict[str, Any],
    external_https_ok: bool,
    tunnel_pid_preserved: bool,
    policy_preserved_untouched: bool,
    external_mcp_401_ok: bool | None = None,
    external_oauth_discovery_ok: bool | None = None,
) -> Path:
    """Write signed local Layer B attestation (0600, with_self_sha256) enforcing R2-P1-2 & R2-P1-4 invariants."""
    raw_states = probe_b1.get("source_sample_states")
    source_sample_states = (
        {str(k): str(v) for k, v in raw_states.items()}
        if isinstance(raw_states, dict)
        else {}
    )
    scanned_bodies = int(probe_b1.get("scanned_message_bodies") or 0)
    neg_passed = list(probe_b1.get("negative_checks_passed") or [])
    neg_set = set(neg_passed)
    required_neg = {
        "unauthorized_project_isolation",
        "private_exclude_isolation",
        "revocation_and_denied_threads",
    }
    any_source_failed = any(v in ("unavailable", "timed_out") for v in source_sample_states.values())
    inspected_without_bodies = any(v == "inspected" for v in source_sample_states.values()) and scanned_bodies <= 0
    http_contract_ok = probe_b2.get("http_transport_contract_ok")
    if not isinstance(http_contract_ok, bool):
        http_contract_ok = None
    stateless_get_ok = probe_b2.get("stateless_get_rejected_405")
    if not isinstance(stateless_get_ok, bool):
        stateless_get_ok = None
    # R2-P1-4: Strictly require affirmative True on BOTH external_mcp_401_ok AND external_oauth_discovery_ok,
    # all 3 negative checks, and zero unavailable/timed_out sources for all_passed=True!
    all_passed = bool(
        probe_b1.get("ok") is True
        and probe_b2.get("ok") is True
        and http_contract_ok is not False
        and stateless_get_ok is not False
        and external_https_ok is True
        and external_mcp_401_ok is True
        and external_oauth_discovery_ok is True
        and tunnel_pid_preserved is True
        and policy_preserved_untouched is True
        and int(probe_b1.get("redaction_leaks_found", 1)) == 0
        and required_neg.issubset(neg_set)
        and not any_source_failed
        and not inspected_without_bodies
    )
    att_body: dict[str, Any] = {
        "schema_version": 1,
        "host_id": host_id,
        "captured_at_utc": utc_iso(),
        "pid": pid,
        "runtime_fingerprint": runtime_fingerprint,
        "host_security_boundary_digest": host_security_boundary_digest,
        "upgrade_tier": upgrade_tier,
        "probe_b1_ok": bool(probe_b1.get("ok")),
        "probe_b2_ok": bool(probe_b2.get("ok")),
        "external_https_401_ok": bool(external_https_ok),
        "external_mcp_401_ok": external_mcp_401_ok,
        "external_oauth_discovery_ok": external_oauth_discovery_ok,
        "tunnel_pid_preserved": bool(tunnel_pid_preserved),
        "policy_preserved_untouched": bool(policy_preserved_untouched),
        "tool_tier": str(probe_b2.get("tier") or "14"),
        "observed_tool_count": int(probe_b2.get("tool_count") or 0),
        "observed_tool_schema_digest": probe_b2.get("observed_tool_schema_digest"),
        "projects_checked": int(probe_b1.get("projects_checked") or 0),
        "sources_checked": list(probe_b1.get("sources_checked") or []),
        "source_sample_states": source_sample_states,
        "scanned_message_bodies": scanned_bodies,
        "redaction_leaks_found": int(probe_b1.get("redaction_leaks_found") or 0),
        "negative_checks_passed": neg_passed,
        "all_passed": all_passed,
    }
    if http_contract_ok is not None:
        att_body["http_transport_contract_ok"] = http_contract_ok
    if stateless_get_ok is not None:
        att_body["stateless_get_rejected_405"] = stateless_get_ok
    doc = with_self_sha256(att_body)
    out_path = output_dir / ".local-host-probe.json"
    atomic_write_json(out_path, doc, mode=0o600)
    return out_path


# ---------------------------------------------------------------------------
# Subcommand 1: install (Universal First-Time Installation)
# ---------------------------------------------------------------------------

def _prompt_with_default(label: str, default: str, timing: TimingTracker) -> str:
    with timing.external_wait("human_confirm"):
        val = input(f"{label} [{default}]: ").strip()
    return val or default


def _sanitize_host_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_-]+", "-", raw.strip().lower()).strip("-_")
    if not cleaned or not HOST_ID_RE.fullmatch(cleaned):
        return "my-mac"
    return cleaned[:64]


def _parse_project_specs(raw_specs: list[str]) -> list[dict[str, Any]]:
    projects: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for spec in raw_specs:
        if "=" in spec:
            pid, ppath = spec.split("=", 1)
            pid = pid.strip()
            resolved = Path(ppath).expanduser().resolve()
        else:
            resolved = Path(spec).expanduser().resolve()
            pid = _sanitize_host_id(resolved.name or "project")
        if not resolved.is_dir():
            raise RuntimeError(f"Authorized project directory does not exist: {resolved}")
        if pid in seen_ids:
            raise RuntimeError(f"Duplicate project id: {pid}")
        seen_ids.add(pid)
        projects.append({
            "id": pid,
            "name": resolved.name or pid,
            "root": str(resolved),
            "exclude": [],
        })
    return projects


def _init_starter_v2_policy(
    *,
    bundle_root: Path,
    python_bin: Path,
    serving_v2_dir: Path,
    projects: list[dict[str, Any]],
    sources_dir: Path,
) -> tuple[Path, str]:
    """Initialize a clean starter v2 policy store via peters_mcp.agent_history_admin."""
    ensure_private_dir(serving_v2_dir, 0o700)
    ensure_private_dir(sources_dir, 0o700)
    codex_dir = ensure_private_dir(sources_dir / "codex", 0o700)
    store_dir = serving_v2_dir / "generations-state"
    desc_path = serving_v2_dir / "policy.json"

    doc = {
        "version": 2,
        "projects": projects,
        "sources": {
            "codex": {
                "adapter": "codex",
                "root": str(codex_dir.resolve()),
                "format": "public-jsonl-stream-v4",
                "enabled": False,
                "instance_id": "codex-main",
                "denied_threads": [],
            }
        },
        "legacy_history": {
            "codex_home": str(codex_dir.resolve()),
            "state_db": "state_5.sqlite",
            "tool_evidence": [],
        },
    }
    tmp_dir = Path(tempfile.mkdtemp(prefix="peters-install-v2-", dir=str(serving_v2_dir.parent)))
    try:
        os.chmod(tmp_dir, 0o700)
        cand_path = tmp_dir / "starter-policy.json"
        atomic_write_json(cand_path, doc, mode=0o600)
        env = _py_env({"PYTHONPATH": str(bundle_root.resolve())})
        prev_proc = subprocess.run(
            [
                str(python_bin),
                "-B",
                "-m",
                "peters_mcp.agent_history_admin",
                "preview",
                "--initialize",
                str(store_dir),
                "--descriptor",
                str(desc_path),
                "--document",
                str(cand_path),
            ],
            cwd=str(bundle_root.resolve()),
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        if prev_proc.returncode != 0:
            raise RuntimeError(f"Starter v2 policy preview failed: {(prev_proc.stderr or prev_proc.stdout).strip()}")
        prev_obj = json.loads(prev_proc.stdout)
        prev_path = tmp_dir / "starter-preview.json"
        atomic_write_json(prev_path, prev_obj, mode=0o600)
        act_proc = subprocess.run(
            [
                str(python_bin),
                "-B",
                "-m",
                "peters_mcp.agent_history_admin",
                "activate",
                "--initialize",
                str(store_dir),
                "--descriptor",
                str(desc_path),
                "--preview",
                str(prev_path),
                "--preview-sha256",
                prev_obj["sha256"],
            ],
            cwd=str(bundle_root.resolve()),
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        if act_proc.returncode != 0:
            raise RuntimeError(f"Starter v2 policy activate failed: {(act_proc.stderr or act_proc.stdout).strip()}")
        act_obj = json.loads(act_proc.stdout)
        return desc_path, act_obj["sha256"]
    finally:
        remove_tree_safe(tmp_dir)


def _bootstrap_starter_file_config(
    *,
    bundle_root: Path,
    python_bin: Path,
    private_dir: Path,
    policy_descriptor: Path,
) -> Path:
    """Create starter original-files.local.json (enabled: false) and bootstrap 0700 control dir."""
    infra_parent = ensure_private_dir(private_dir / "file-infra", 0o700)
    ctrl_dir = infra_parent / "control"
    file_cfg_path = private_dir / "original-files.local.json"
    atomic_write_json(
        file_cfg_path,
        {
            "version": 1,
            "enabled": False,
            "control_directory": str(ctrl_dir.resolve()),
            "spool_roots": [],
            "sources": {},
            "special_exceptions": [],
            "min_free_bytes": 0,
            "max_workers": 1,
        },
        mode=0o600,
    )
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from peters_mcp.agent_history_policy import AgentPolicy\n"
        "from peters_mcp.catalog import Catalog\n"
        "from peters_mcp.file_setup import bootstrap_file_service\n"
        "from peters_mcp.history import HistoryAccess\n"
        "pol = AgentPolicy(Path(sys.argv[3]), mode='v2')\n"
        "cat = Catalog.from_policy(pol)\n"
        "cat.set_agent_history_policy(pol)\n"
        "hist = HistoryAccess(catalog=cat, unified_policy=pol)\n"
        "bootstrap_file_service(Path(sys.argv[2]), cat, hist)\n"
    )
    proc = subprocess.run(
        [str(python_bin), "-B", "-c", code, str(bundle_root.resolve()), str(file_cfg_path), str(policy_descriptor)],
        cwd=str(bundle_root.resolve()),
        capture_output=True,
        text=True,
        env=_py_env(),
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Starter file_setup bootstrap failed: {(proc.stderr or proc.stdout).strip()}")
    return file_cfg_path


def cmd_install(args: argparse.Namespace, *, service: ServiceController | None = None, opener=urllib.request.urlopen) -> dict[str, Any]:
    resolve_probe_b1_source_timeout(getattr(args, "probe_source_timeout", None))
    timing = TimingTracker("install", scenario="first_install")
    svc = service or ServiceController(dry_run=bool(args.dry_run))
    interactive = (not args.yes) and sys.stdin.isatty() and (not args.json)

    with timing.phase("sync_and_resolve"):
        repo_dir = Path(args.repo_dir).expanduser().resolve() if args.repo_dir else REPO_ROOT
        releases_path = Path(args.releases).expanduser().resolve() if getattr(args, "releases", None) else (repo_dir / "RELEASES.json")
        releases_doc = load_releases_file(releases_path)
        target_ver = args.version or releases_doc["current_stable"]
        if target_ver not in releases_doc["releases"]:
            raise RuntimeError(f"Version {target_ver!r} not found in {releases_path}")
        release_entry = releases_doc["releases"][target_ver]

        base_raw = args.base_dir or (
            _prompt_with_default("Install base directory", "~/peters-mcp", timing) if interactive else "~/peters-mcp"
        )
        base_dir = Path(base_raw).expanduser().resolve()
        python_raw = args.python or sys.executable
        python_input = Path(_normalize_preserved_path(python_raw))
        py_ver = validate_python_312(python_input)

        default_host_id = _sanitize_host_id(socket.gethostname().split(".")[0])
        host_id = args.host_id or (
            _prompt_with_default("Host ID (lowercase)", default_host_id, timing) if interactive else default_host_id
        )
        if not HOST_ID_RE.fullmatch(host_id):
            raise RuntimeError(f"Invalid host_id {host_id!r}")
        display_name = args.display_name or (
            _prompt_with_default("Host display name", host_id, timing) if interactive else host_id
        )
        port = int(args.port)
        if not 1 <= port <= 65535:
            raise RuntimeError(f"Invalid port: {port}")

        hostname = args.hostname or (
            _prompt_with_default("Cloudflare Access public hostname", "mcp.example.com", timing) if interactive else "mcp.example.com"
        )
        team_domain = args.team_domain or (
            _prompt_with_default("Cloudflare Access team domain", "https://your-team.cloudflareaccess.com", timing)
            if interactive
            else "https://your-team.cloudflareaccess.com"
        )
        aud = args.aud or (
            _prompt_with_default("Cloudflare Access 64-hex AUD tag", "0" * 64, timing) if interactive else ("0" * 64)
        )
        allowed_emails = list(args.allowed_email or [])
        if not allowed_emails:
            email_val = (
                _prompt_with_default("Allowed Access email", "owner@example.com", timing)
                if interactive
                else "owner@example.com"
            )
            allowed_emails = [email_val]

        private_dir = base_dir / "private"
        state_dir = Path(args.state_dir).expanduser().resolve() if args.state_dir else (private_dir / "ops-state")
        output_dir = Path(args.output_dir).expanduser().resolve() if args.output_dir else (private_dir / "ops-view")
        releases_root = base_dir / "releases"
        runtime_parent = base_dir / "runtime"
        runtime_work = runtime_parent / "work"

        projects = _parse_project_specs(list(args.project or []))
        created_starter_project = False
        if not projects:
            starter_dir = base_dir / "starter-project"
            projects = [{
                "id": "starter-project",
                "name": "Starter Project",
                "root": str(starter_dir.resolve()),
                "exclude": [],
            }]
            created_starter_project = True

        # Enforce strict boundary isolation: private/state/output/releases/work MUST NOT overlap any project!
        protected_infra = [private_dir, state_dir, output_dir, releases_root, runtime_parent]
        for proj in projects:
            proot = Path(proj["root"])
            for infra in protected_infra:
                if paths_overlap(proot, infra):
                    raise RuntimeError(
                        f"Boundary violation: project root {proot} overlaps private/runtime infrastructure {infra}"
                    )
        if paths_overlap(state_dir, output_dir):
            raise RuntimeError(f"Boundary violation: state_dir {state_dir} overlaps output_dir {output_dir}")

        launch_agents_dir = (
            Path(args.launch_agents_dir).expanduser().resolve()
            if args.launch_agents_dir
            else (Path.home() / "Library" / "LaunchAgents")
        )
        origin_label = args.origin_label or DEFAULT_ORIGIN_LABEL
        tunnel_label = args.tunnel_label or DEFAULT_TUNNEL_LABEL
        origin_plist_path = launch_agents_dir / f"{origin_label}.plist"

        # P1-07: Refuse repeat `install` over an existing installation BEFORE any disk/link/plist mutation!
        existing_artifacts = [
            str(p)
            for p in (
                private_dir / "access.local.json",
                private_dir / "host-profile.local.json",
                private_dir / "serving-v2" / "policy.json",
                private_dir / "serving-v2" / "generations-state",
                private_dir / "original-files.local.json",
                runtime_parent / "current",
                runtime_parent / "manifest.json",
                origin_plist_path,
            )
            if os.path.lexists(p)
        ]
        if existing_artifacts:
            raise RuntimeError(
                f"Refusing repeat install: existing installation artifacts detected ({', '.join(existing_artifacts[:4])}). "
                "Use `upgrade` to update an existing host or specify a fresh --base-dir / --origin-label."
            )

        if args.dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "operation": "install",
                "target_version": target_ver,
                "candidate_fingerprint": release_entry["candidate_fingerprint"],
                "base_dir": str(base_dir),
                "host_id": host_id,
                "host_role": args.host_role,
                "python_version": ".".join(str(x) for x in py_ver),
                "projects": [p["id"] for p in projects],
                "timing": timing.to_dict(),
            }

    # P2-09: Provision isolated .venv BEFORE offline/fallback local source build so clean consumers
    # with zero preinstalled third-party packages can build and probe tool schemas offline.
    active_python: Path = python_input
    pre_staged_req_sha: str | None = None
    if not args.skip_venv and (args.offline or args.candidate_dir is None):
        ver_dir = release_entry.get("version_dir")
        repo_req_lock = (repo_dir / ver_dir / "requirements.lock") if isinstance(ver_dir, str) else None
        if repo_req_lock is not None and repo_req_lock.is_file() and not repo_req_lock.is_symlink():
            ensure_private_dir(base_dir, 0o700)
            with timing.phase("venv_sync"):
                active_python = stage_venv(
                    base_dir / ".venv",
                    python_input,
                    repo_req_lock,
                    timing=timing,
                    wheel_dir=Path(args.wheel_dir) if args.wheel_dir else None,
                )
            pre_staged_req_sha = sha256_bytes(repo_req_lock.read_bytes())

    # Stage & authenticate release bundle (including P1-01 3-tier tool_schema_digests auth) in an
    # isolated temp dir BEFORE creating runtime/current, releases/, private configs, or LaunchAgent plist!
    stage_parent = Path("/private/tmp") if Path("/private/tmp").is_dir() else None
    tmp_stage = Path(tempfile.mkdtemp(prefix="peters-install-stage-", dir=str(stage_parent) if stage_parent else None))
    os.chmod(tmp_stage, 0o700)
    try:
        with timing.phase("stage_and_verify"):
            staged = stage_release_bundle(
                repo_dir=repo_dir,
                release_entry=release_entry,
                staging_root=tmp_stage,
                python_bin=active_python,
                timing=timing,
                offline=bool(args.offline),
                candidate_dir=Path(args.candidate_dir) if args.candidate_dir else None,
                release_base_url=args.release_base_url,
                opener=opener,
            )
            manifest = staged["manifest"]

        # Venv creation (skip if already staged with identical requirements.lock SHA-256 above)
        req_lock = staged["bundle_dir"].resolve() / "requirements.lock"
        bundle_req_sha = sha256_bytes(req_lock.read_bytes()) if req_lock.is_file() else None
        if not args.skip_venv and (pre_staged_req_sha is None or pre_staged_req_sha != bundle_req_sha):
            ensure_private_dir(base_dir, 0o700)
            with timing.phase("venv_sync"):
                active_python = stage_venv(
                    base_dir / ".venv",
                    python_input,
                    req_lock,
                    timing=timing,
                    wheel_dir=Path(args.wheel_dir) if args.wheel_dir else None,
                )
        active_python_str = _normalize_preserved_path(active_python)

        # P1-01: Authenticate all 3 tiers ({14,18,27}) of tool_schema_digests BEFORE any host/runtime/config mutations!
        with timing.phase("stage_and_verify"):
            _verify_tool_schema_digests_3tier(staged["bundle_dir"].resolve(), manifest, active_python)

            # Now safe to create base/private directories and materialize verified release layout
            ensure_private_dir(base_dir, 0o700)
            ensure_private_dir(private_dir, 0o700)
            ensure_private_dir(state_dir, 0o700)
            ensure_private_dir(output_dir, 0o700)
            if created_starter_project:
                starter_root = Path(projects[0]["root"])
                starter_root.mkdir(parents=True, exist_ok=True)
                readme = starter_root / "README.md"
                if not readme.exists():
                    readme.write_text("# Peters MCP Starter Project\n\nInitial connection test document.\n", encoding="utf-8")

            use_immutable = supports_work_dir_env(staged["bundle_dir"], manifest)
            if use_immutable:
                release_dir, manifest = stage_immutable_release(staged["bundle_dir"], releases_root, target_ver)
                ensure_private_dir(runtime_parent, 0o700)
                ensure_canonical_private_work_dir(runtime_parent.resolve() / "work")
                runtime_current = runtime_parent / "current"
                atomic_swap_symlink(runtime_current, release_dir)
                profile_runtime_dir = _normalize_preserved_path(runtime_current)
                live_runtime_resolved = release_dir.resolve()
            else:
                # Fallback clean writable layout for <= v0.6.5
                ensure_private_dir(runtime_parent, 0o700)
                ensure_canonical_private_work_dir(runtime_parent.resolve() / "work")
                manifest = sync_legacy_payload(staged["bundle_dir"], runtime_parent)
                profile_runtime_dir = _normalize_preserved_path(runtime_parent)
                live_runtime_resolved = runtime_parent.resolve()
    finally:
        remove_tree_safe(tmp_stage)

    # Private configs, starter v2 policy, starter file config, host profile, and LaunchAgent plist
    access_path = private_dir / "access.local.json"
    atomic_write_json(
        access_path,
        {
            "team_domain": team_domain.rstrip("/"),
            "audience": aud,
            "public_hostname": hostname,
            "allowed_emails": [e.strip().casefold() for e in allowed_emails],
        },
        mode=0o600,
    )
    policy_descriptor, policy_sha = _init_starter_v2_policy(
        bundle_root=live_runtime_resolved,
        python_bin=active_python,
        serving_v2_dir=private_dir / "serving-v2",
        projects=projects,
        sources_dir=private_dir / "history-sources",
    )
    file_config_path = _bootstrap_starter_file_config(
        bundle_root=live_runtime_resolved,
        python_bin=active_python,
        private_dir=private_dir,
        policy_descriptor=policy_descriptor,
    )

    launch_agents_dir.mkdir(parents=True, exist_ok=True)
    entry_script = str(Path(profile_runtime_dir) / "run_release.py")
    plist_doc = build_origin_plist(
        label=origin_label,
        python_bin=active_python_str,
        entry_script=entry_script,
        working_dir=profile_runtime_dir,
        work_dir=str(runtime_work.resolve()),
        access_config=str(access_path.resolve()),
        policy_descriptor=str(policy_descriptor.resolve()),
        file_config=str(file_config_path.resolve()),
        port=port,
        use_work_dir_env=use_immutable,
        server_name=args.server_name,
        file_inspection_only=True,
    )
    atomic_write_bytes(origin_plist_path, plistlib.dumps(plist_doc), mode=0o600)

    profile_path = private_dir / "host-profile.local.json"
    profile = {
        "schema_version": 1,
        "host_id": host_id,
        "host_role": args.host_role,
        "display_name": display_name,
        "chatgpt_plugin_name": args.chatgpt_plugin_name or "",
        "repo_dir": str(repo_dir),
        "runtime_dir": profile_runtime_dir,
        "python_bin": active_python_str,
        "origin_plist": str(origin_plist_path.resolve()),
        "origin_label": origin_label,
        "tunnel_label": tunnel_label,
        "origin_host": DEFAULT_ORIGIN_HOST,
        "origin_port": port,
        "expected_http_status": DEFAULT_EXPECTED_HTTP,
        "state_dir": str(state_dir),
        "output_dir": str(output_dir),
        "rollback_dir": None,
    }
    atomic_write_json(profile_path, profile, mode=0o600)

    # Preflight: validate plist, decode policy, run --check
    plist_env = dict(plist_doc.get("EnvironmentVariables") or {})
    with timing.phase("preflight"):
        validate_origin_plist_doc(plist_doc, origin_plist_path)
        policy_check = check_policy_decode(live_runtime_resolved, policy_descriptor, active_python)
        check_res = run_candidate_check(live_runtime_resolved, plist_doc["ProgramArguments"], active_python, env_overrides=plist_env)

    # Optional launchd bootstrap
    service_info: dict[str, Any] = {"skipped": bool(args.no_launchd)}
    live_pid: int | None = None
    if not args.no_launchd:
        with timing.phase("origin_restart_and_drain"):
            service_info = svc.restart_origin_and_verify(
                label=origin_label,
                plist_path=origin_plist_path,
                host=DEFAULT_ORIGIN_HOST,
                port=port,
                expected_runtime_dir=live_runtime_resolved,
                expected_status=DEFAULT_EXPECTED_HTTP,
                use_bootout_bootstrap=True,
            )
            live_pid = service_info.get("pid")

    # Split Layer B zero-contention self-probe
    with timing.phase("layer_b_probe_b1"):
        probe_b1 = run_probe_b1(
            runtime_dir=live_runtime_resolved,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=active_python,
            env_overrides=plist_env,
            per_source_timeout=getattr(args, "probe_source_timeout", None),
        )
    with timing.phase("layer_b_probe_b2"):
        probe_b2 = run_probe_b2(
            runtime_dir=live_runtime_resolved,
            server_argv=plist_doc["ProgramArguments"],
            python_bin=active_python,
            reference_dir=base_dir,
            manifest=manifest,
            env_overrides=plist_env,
            extra_forbidden_roots=(
                [Path(p) for p in probe_b1["project_roots"]]
                if probe_b1.get("project_roots_inventory_verified")
                else None
            ),
        )

    # External HTTPS probe only when a real non-placeholder hostname is given and not skipped
    is_placeholder_host = hostname.endswith(".example.com") or aud == ("0" * 64)
    ext_https_info: dict[str, Any] = {
        "skipped": True,
        "ok": False,
        "mcp_401_ok": None,
        "oauth_discovery_ok": None,
        "reason": "placeholder_or_skipped",
    }
    if not args.skip_external_https and not args.no_launchd and not is_placeholder_host:
        ext_https_info = probe_external_https(hostname, timing=timing, opener=opener)

    # Read-only ops snapshot + dashboard render
    with timing.phase("ops_publish_and_render"):
        ops_res = call_ops_refresh(
            profile,
            releases_path=releases_path,
            skip_live_service_checks=bool(args.no_launchd or svc.ops_skip_live_service_checks),
            no_materialize=True,
        )
        sec_digest = ((ops_res.get("snapshot") or {}).get("policy") or {}).get("host_security_boundary_digest")
        if not args.no_launchd and live_pid is not None:
            write_host_probe_attestation(
                output_dir,
                host_id=host_id,
                pid=live_pid,
                runtime_fingerprint=manifest["content_fingerprint"],
                host_security_boundary_digest=sec_digest,
                upgrade_tier="tier2_major",
                probe_b1=probe_b1,
                probe_b2=probe_b2,
                external_https_ok=bool(ext_https_info.get("ok")),
                tunnel_pid_preserved=True,
                policy_preserved_untouched=True,
                external_mcp_401_ok=ext_https_info.get("mcp_401_ok"),
                external_oauth_discovery_ok=ext_https_info.get("oauth_discovery_ok"),
            )

    next_steps = [
        f"1. Review and replace any placeholder values in {access_path} (team_domain, 64-hex audience, public_hostname, allowed_emails).",
        f"2. Configure Cloudflare Tunnel pointing https://{hostname}/mcp -> http://127.0.0.1:{port} and install tunnel LaunchAgent ({tunnel_label}).",
        "3. In Cloudflare Access Managed OAuth, allow ChatGPT/Gemini redirect URIs and test with `python3 -B tools/mcp_lifecycle.py doctor --profile ...`.",
        f"4. Open offline dashboard: {output_dir / 'dashboard.html'}",
    ]
    if args.no_launchd:
        next_steps.insert(0, f"0. Load origin LaunchAgent when ready: launchctl bootstrap gui/$(id -u) \"{origin_plist_path}\"")

    return {
        "ok": True,
        "operation": "install",
        "layout": "immutable_symlink" if use_immutable else "legacy_inplace",
        "version": target_ver,
        "candidate_fingerprint": manifest["content_fingerprint"],
        "bundle_source": staged["source"],
        "fallback_reason": staged["fallback_reason"],
        "base_dir": str(base_dir),
        "profile_path": str(profile_path),
        "origin_plist": str(origin_plist_path),
        "runtime_dir": profile_runtime_dir,
        "python_bin": active_python_str,
        "policy_descriptor": str(policy_descriptor),
        "policy_generation_sha256": policy_sha,
        "preflight": {"policy": policy_check, "check": check_res},
        "service": service_info,
        "layer_b": {"probe_b1": probe_b1, "probe_b2": probe_b2, "external_https": ext_https_info},
        "dashboard_html": str(output_dir / "dashboard.html"),
        "next_steps": next_steps,
        "timing": timing.to_dict(),
    }


# ---------------------------------------------------------------------------
# Subcommand 2: upgrade (Idempotent Atomic Upgrade + Auto-Rollback Guard)
# ---------------------------------------------------------------------------

def _observe_on_disk_fingerprint(runtime_link_path: Path, layout: str) -> str | None:
    """Rehash actual on-disk runtime payload after rollback attempt; returns None if corrupt/unreadable (R2-P2-5)."""
    try:
        resolved = runtime_link_path.resolve()
        m = verify_payload(resolved, ignore_top=("work",) if layout == "legacy_inplace" else ())
        fp = m.get("content_fingerprint")
        return fp if isinstance(fp, str) and SHA256_RE.fullmatch(fp) else None
    except Exception:
        return None


def _verify_manifest_against_build_spec(manifest: dict[str, Any], repo_dir: Path, release_entry: dict[str, Any] | None) -> None:
    """Cross-check manifest v2 fields against trusted repo versions/<ver>/BUILD_SPEC.json when available."""
    if not isinstance(release_entry, dict):
        return
    ver_dir = release_entry.get("version_dir")
    if not isinstance(ver_dir, str) or not ver_dir:
        return
    spec_path = (repo_dir / ver_dir / "BUILD_SPEC.json").resolve()
    if not spec_path.is_file():
        return
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    if not isinstance(spec, dict):
        return
    if spec.get("candidate_fingerprint") == manifest.get("content_fingerprint"):
        _verify_manifest_against_release_entry(manifest, spec)


def _load_profile_dict(profile_path: Path) -> dict[str, Any]:
    raw = Path(profile_path).expanduser().resolve()
    doc = json.loads(raw.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not doc.get("host_id") or not doc.get("runtime_dir"):
        raise RuntimeError(f"Invalid host profile: {raw}")
    return doc


def _read_public_hostname(argv: list[str]) -> str | None:
    ns, _, _ = parse_server_argv(argv)
    if ns.access_config and Path(ns.access_config).is_file():
        try:
            doc = json.loads(Path(ns.access_config).read_text(encoding="utf-8"))
            h = doc.get("public_hostname")
            return h if isinstance(h, str) and h else None
        except Exception:
            return None
    return None


def _read_policy_descriptor(argv: list[str]) -> tuple[str, Path | None]:
    ns, _, _ = parse_server_argv(argv)
    if ns.history_policy_mode == "v2" and ns.agent_history_config:
        return "v2", Path(ns.agent_history_config).expanduser().resolve()
    return "v1", None


def _compute_live_security_snapshot(
    profile: dict[str, Any],
    *,
    skip_live_service_checks: bool = False,
) -> dict[str, Any]:
    from ops.inspect_host import inspect_host
    return inspect_host(
        profile,
        probe_coverage=False,
        skip_live_service_checks=skip_live_service_checks,
        write_snapshot=False,
    )


def _update_plist_python(plist_doc: dict[str, Any], new_python: str) -> dict[str, Any]:
    updated = dict(plist_doc)
    argv = list(updated.get("ProgramArguments") or [])
    if argv:
        argv[0] = new_python
    updated["ProgramArguments"] = argv
    return updated


def _sync_git_main(repo_dir: Path, timing: TimingTracker) -> dict[str, Any]:
    """Fetch origin main --tags and fast-forward local main so RELEASES.json is fresh."""
    with timing.external_wait("github_download"):
        fetch = subprocess.run(
            ["git", "-C", str(repo_dir), "fetch", "origin", "main", "--tags"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    if fetch.returncode != 0:
        raise RuntimeError(
            f"git fetch origin main --tags failed in {repo_dir}: {(fetch.stderr or fetch.stdout).strip()}. "
            "Pass --skip-git-sync or --offline to use your current local checkout."
        )
    br = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    branch = br.stdout.strip() if br.returncode == 0 else ""
    if branch != "main":
        raise RuntimeError(
            f"Repository {repo_dir} is on branch {branch!r}, not 'main'; "
            "switch to 'main' for standard upgrades or pass --skip-git-sync."
        )
    st = subprocess.run(
        ["git", "-C", str(repo_dir), "status", "--porcelain"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if st.returncode != 0 or st.stdout.strip():
        raise RuntimeError(
            f"Repository {repo_dir} has uncommitted working-tree changes; "
            "commit/stash them or pass --skip-git-sync."
        )
    ff = subprocess.run(
        ["git", "-C", str(repo_dir), "merge", "--ff-only", "origin/main"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if ff.returncode != 0:
        raise RuntimeError(
            f"git merge --ff-only origin/main failed in {repo_dir}: {(ff.stderr or ff.stdout).strip()}. "
            "Reconcile local commits on main or pass --skip-git-sync."
        )
    # P2-05: verify post-sync HEAD matches fetched origin/main (reject local main ahead of origin/main!)
    head_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    origin_proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "origin/main"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    head_sha = head_proc.stdout.strip() if head_proc.returncode == 0 else ""
    origin_sha = origin_proc.stdout.strip() if origin_proc.returncode == 0 else ""
    if not head_sha or not origin_sha or head_sha != origin_sha:
        raise RuntimeError(
            f"Local 'main' HEAD ({head_sha[:12] or 'unknown'}) does not match fetched origin/main "
            f"({origin_sha[:12] or 'unknown'}); push/reset local commits or pass --skip-git-sync."
        )
    return {"synced": True, "branch": branch, "head_commit": head_sha}


def _preview_git_main_readonly(repo_dir: Path, timing: TimingTracker) -> tuple[Path, Path]:
    """Read-only dry-run equivalent of `_sync_git_main` that NEVER mutates the consumer checkout or `.git/` (R3-P2-2).

    Validates branch == 'main', clean working tree, and fast-forwardability to origin/main using a private
    ephemeral `/private/tmp` clone, returning `(tmp_root_to_clean, preview_repo_dir)`.
    """
    br = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    branch = br.stdout.strip() if br.returncode == 0 else ""
    if branch != "main":
        raise RuntimeError(
            f"Repository {repo_dir} is on branch {branch!r}, not 'main'; "
            "switch to 'main' for standard upgrades or pass --skip-git-sync."
        )
    st = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_dir), "status", "--porcelain"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if st.returncode != 0 or st.stdout.strip():
        raise RuntimeError(
            f"Repository {repo_dir} has uncommitted working-tree changes; "
            "commit/stash them or pass --skip-git-sync."
        )
    head_proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    local_head = head_proc.stdout.strip() if head_proc.returncode == 0 else ""
    rem_proc = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo_dir), "remote", "get-url", "origin"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if rem_proc.returncode != 0 or not rem_proc.stdout.strip():
        raise RuntimeError(
            f"Unable to read origin remote URL in {repo_dir}; pass --skip-git-sync or --offline."
        )
    origin_url = rem_proc.stdout.strip()
    if "://" not in origin_url and not re.match(r"^[^/\s]+@[^/\s]+:", origin_url) and not Path(origin_url).is_absolute():
        origin_url = str((repo_dir / origin_url).resolve())

    tmp_parent = Path("/private/tmp") if Path("/private/tmp").is_dir() else None
    tmp_root = Path(tempfile.mkdtemp(prefix="peters-dry-sync-", dir=str(tmp_parent) if tmp_parent else None))
    os.chmod(tmp_root, 0o700)
    tmp_clone = tmp_root / "repo"
    try:
        with timing.external_wait("github_download"):
            cl = subprocess.run(
                ["git", "clone", "--no-hardlinks", "--branch", "main", "--single-branch", origin_url, str(tmp_clone)],
                capture_output=True,
                text=True,
                timeout=30,
            )
        if cl.returncode != 0:
            raise RuntimeError(
                f"Dry-run read-only clone of origin/main failed for {repo_dir}: {(cl.stderr or cl.stdout).strip()}. "
                "Pass --skip-git-sync or --offline to use your current local checkout."
            )
        if local_head:
            anc = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(tmp_clone), "merge-base", "--is-ancestor", local_head, "HEAD"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if anc.returncode != 0:
                raise RuntimeError(
                    f"Local 'main' HEAD ({local_head[:12]}) does not match or fast-forward to origin/main; "
                    "reconcile local commits or pass --skip-git-sync."
                )
        return tmp_root, tmp_clone
    except Exception:
        remove_tree_safe(tmp_root)
        raise


def cmd_upgrade(args: argparse.Namespace, *, service: ServiceController | None = None, opener=urllib.request.urlopen) -> dict[str, Any]:
    resolve_probe_b1_source_timeout(getattr(args, "probe_source_timeout", None))
    timing = TimingTracker("upgrade", scenario="noop")
    svc = service or ServiceController(dry_run=bool(args.dry_run))
    profile_path = Path(args.profile).expanduser().resolve()
    profile = _load_profile_dict(profile_path)
    repo_dir = Path(profile["repo_dir"]).expanduser().resolve()
    releases_path = Path(args.releases).expanduser().resolve() if args.releases else (repo_dir / "RELEASES.json")
    runtime_link_path = Path(_normalize_preserved_path(profile["runtime_dir"]))
    layout = detect_layout(runtime_link_path)
    base_dir = (
        runtime_link_path.parent.parent
        if layout == "immutable_symlink"
        else runtime_link_path.parent
    )
    python_bin = Path(_normalize_preserved_path(profile["python_bin"]))
    origin_plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
    origin_label = profile.get("origin_label")
    tunnel_label = profile.get("tunnel_label")
    origin_host = profile.get("origin_host", DEFAULT_ORIGIN_HOST)
    origin_port = int(profile.get("origin_port", DEFAULT_ORIGIN_PORT))
    expected_http = int(profile.get("expected_http_status", DEFAULT_EXPECTED_HTTP))
    output_dir = Path(profile["output_dir"]).expanduser().resolve()
    skip_launchd = bool(getattr(args, "skip_launchd", False))
    ops_skip_live = bool(skip_launchd or svc.ops_skip_live_service_checks)

    dry_sync_tmp: Path | None = None
    effective_repo_dir = repo_dir
    effective_releases_path = releases_path
    try:
        # 1. sync_and_resolve + idempotency fast-path
        with timing.phase("sync_and_resolve"):
            if not args.skip_git_sync and not args.offline and (repo_dir / ".git").exists():
                if args.dry_run:
                    # R3-P2-2: Never mutate consumer checkout or .git/ during default `--dry-run`!
                    dry_sync_tmp, effective_repo_dir = _preview_git_main_readonly(repo_dir, timing)
                    if not args.releases:
                        effective_releases_path = effective_repo_dir / "RELEASES.json"
                else:
                    _sync_git_main(repo_dir, timing)
            releases_doc = load_releases_file(effective_releases_path)
            target_ver = args.version or releases_doc["current_stable"]
            if target_ver not in releases_doc["releases"]:
                raise RuntimeError(f"Version {target_ver!r} not found in {effective_releases_path}")
            release_entry = releases_doc["releases"][target_ver]
            target_fp = release_entry["candidate_fingerprint"]

            current_resolved = runtime_link_path.resolve()
            if layout == "legacy_inplace" and not args.dry_run:
                _clean_regular_ds_store(current_resolved)
            # R3-P2-2: Simulate supported regular `.DS_Store` cleanup in legacy dry-run without touching disk,
            # AND authenticate installed v2 3-tier tool_schema_digests + registry/BUILD_SPEC on preview/no-op too!
            ignore_reg = (".DS_Store",) if (layout == "legacy_inplace" and args.dry_run) else ()
            current_manifest = verify_payload(
                current_resolved,
                ignore_top=("work",) if layout == "legacy_inplace" else (),
                ignore_regular_names=ignore_reg,
                verify_tool_schemas_python=python_bin,
            )
            current_fp = current_manifest["content_fingerprint"]
            for _mver, _ment in releases_doc["releases"].items():
                if _ment.get("candidate_fingerprint") == current_fp:
                    _verify_manifest_against_release_entry(current_manifest, _ment)
                    _verify_manifest_against_build_spec(current_manifest, effective_repo_dir, _ment)
                    break

            # Check live health & binding for idempotency fast-path
            pre_origin_pid = None if skip_launchd else svc.get_pid(origin_label)
            pre_tunnel_pid = None if skip_launchd else svc.get_pid(tunnel_label)
            live_http = None if skip_launchd else svc.check_http_loopback(origin_host, origin_port)
            live_cwd_ok = True
            if not skip_launchd and pre_origin_pid:
                live_cwd = svc.get_live_cwd(pre_origin_pid)
                live_cwd_ok = bool(live_cwd is not None and live_cwd.resolve() == current_resolved)

            already_healthy = (
                current_fp == target_fp
                and not args.force
                and (skip_launchd or (live_http == expected_http and pre_origin_pid is not None and live_cwd_ok))
            )

        if already_healthy:
            timing.scenario = "noop"
            # R2-P2-4: Never write/increment ops snapshot during `--dry-run` no-op preview!
            if args.dry_run:
                return {
                    "ok": True,
                    "dry_run": True,
                    "operation": "upgrade",
                    "idempotent_noop": True,
                    "package_up_to_date": True,
                    "restarts_required": 0,
                    "layout": layout,
                    "version": target_ver,
                    "active_fingerprint": current_fp,
                    "next_step": "Dry-run: already running target release; zero restarts or persistent writes required.",
                    "timing": timing.to_dict(),
                }
            with timing.phase("ops_publish_and_render"):
                ops_res = call_ops_refresh(
                    profile,
                    releases_path=effective_releases_path,
                    skip_live_service_checks=ops_skip_live,
                    no_materialize=True,
                )
            # R2-Note: Propagate degraded ops/snapshot health separately from matching package & 0 restarts!
            ops_snap = ops_res.get("snapshot") or {}
            snap_health = (
                ops_res.get("health")
                if isinstance(ops_res.get("health"), dict)
                else (ops_snap.get("health") if isinstance(ops_snap, dict) else None)
            )
            ops_health_ok = bool(ops_res.get("ok")) and (
                not isinstance(snap_health, dict) or snap_health.get("ok") is not False
            )
            health_issues = list((snap_health or {}).get("issues") or []) if isinstance(snap_health, dict) else []
            if not ops_health_ok:
                issue_str = ", ".join(str(x) for x in health_issues) if health_issues else "ops_health_degraded"
                next_step = (
                    f"Package already matches target release (0 restarts required), "
                    f"but host health is DEGRADED ({issue_str}); run `doctor` to inspect."
                )
            else:
                next_step = "Already running target verified release; zero restart required."
            return {
                "ok": ops_health_ok,
                "operation": "upgrade",
                "idempotent_noop": True,
                "package_up_to_date": True,
                "restarts_required": 0,
                "health_ok": ops_health_ok,
                "health_issues": health_issues,
                "layout": layout,
                "version": target_ver,
                "active_fingerprint": current_fp,
                "ops": {"ok": bool(ops_res.get("ok")), "snapshot_seq": ops_res.get("snapshot_seq")},
                "next_step": next_step,
                "timing": timing.to_dict(),
            }

        # 2. stage_and_verify (R2-P2-4: keep `--dry-run` strictly inside ephemeral /private/tmp with ZERO persistent writes!)
        private_dir = profile_path.parent
        tmp_parent = (
            Path("/private/tmp")
            if (args.dry_run and Path("/private/tmp").is_dir())
            else (None if args.dry_run else private_dir)
        )
        tmp_stage = Path(tempfile.mkdtemp(prefix="peters-upgrade-stage-", dir=str(tmp_parent) if tmp_parent else None))
        os.chmod(tmp_stage, 0o700)
        try:
            with timing.phase("stage_and_verify"):
                staged = stage_release_bundle(
                    repo_dir=effective_repo_dir,
                    release_entry=release_entry,
                    staging_root=tmp_stage,
                    python_bin=python_bin,
                    timing=timing,
                    offline=bool(args.offline),
                    candidate_dir=Path(args.candidate_dir) if args.candidate_dir else None,
                    release_base_url=args.release_base_url,
                    opener=opener,
                )
                cand_manifest = staged["manifest"]
                if layout == "immutable_symlink":
                    if not supports_work_dir_env(staged["bundle_dir"], cand_manifest):
                        raise RuntimeError(
                            f"Target version {target_ver} does not support PETERS_MCP_WORK_DIR; "
                            "use `rollback-legacy` for <= v0.6.5 on an immutable symlink host."
                        )
                # Defer persistent `releases/` materialization until AFTER `--dry-run` returns!
                staged_release_dir = staged["bundle_dir"]

            # 3. Single-process preflight
            with timing.phase("preflight"):
                if origin_plist_path is None or not origin_plist_path.is_file():
                    raise RuntimeError(f"Missing origin LaunchAgent plist: {origin_plist_path}")
                orig_plist_bytes = origin_plist_path.read_bytes()
                plist_doc = plistlib.loads(orig_plist_bytes)
                plist_info = validate_origin_plist_doc(plist_doc, origin_plist_path)
                plist_argv = plist_info["argv"]
                plist_env = plist_info["env"]

                # Capture and require a valid LIVE pre-cutover on-disk security boundary & v2 pointer hash.
                # Never trust a cached snapshot.json here: normal worktree additions, sub-repo clones,
                # or permission updates since the last ops refresh legitimately change the live digest
                # and would otherwise trigger a false-positive auto-rollback (or mask a revert).
                # Use skip_live_service_checks=True so a pre-existing pending-restart mtime on the old
                # process does not false-fail once upgrade cleanly restarts the service.
                pre_sec_digest: str | None = None
                pre_v2_pointer: str | None = None
                if not args.dry_run:
                    pre_snap = _compute_live_security_snapshot(profile, skip_live_service_checks=True)
                    pre_sec_digest = (pre_snap.get("policy") or {}).get("host_security_boundary_digest")
                    pre_v2_pointer = (pre_snap.get("policy") or {}).get("v2_pointer_sha256")
                    if not isinstance(pre_sec_digest, str) or not SHA256_RE.fullmatch(pre_sec_digest):
                        probe_err = pre_snap.get("probe_error_code")
                        rt_err = (pre_snap.get("runtime") or {}).get("error_code")
                        raise RuntimeError(
                            "Unable to establish live pre-cutover host_security_boundary_digest "
                            f"(probe_error_code={probe_err}, runtime_error_code={rt_err}); "
                            "refusing cutover without a verifiable security boundary baseline."
                        )

                # Prepare/verify rollback source before cutover (never write persistent rollback copy on `--dry-run`!)
                if layout == "immutable_symlink":
                    rollback_bundle_dir = current_resolved
                    rollback_manifest = current_manifest
                else:
                    rb_raw = profile.get("rollback_dir")
                    if rb_raw and Path(rb_raw).is_dir():
                        try:
                            rb_m = verify_payload(Path(rb_raw))
                            if rb_m["content_fingerprint"] == current_fp:
                                rollback_bundle_dir = Path(rb_raw).resolve()
                                rollback_manifest = rb_m
                            elif args.dry_run:
                                rollback_bundle_dir = current_resolved
                                rollback_manifest = current_manifest
                            else:
                                rollback_bundle_dir = private_dir / f"rollback-{current_fp[:12]}"
                                rollback_manifest = copy_runtime_as_rollback_bundle(current_resolved, rollback_bundle_dir)
                        except Exception:
                            if args.dry_run:
                                rollback_bundle_dir = current_resolved
                                rollback_manifest = current_manifest
                            else:
                                rollback_bundle_dir = private_dir / f"rollback-{current_fp[:12]}"
                                rollback_manifest = copy_runtime_as_rollback_bundle(current_resolved, rollback_bundle_dir)
                    elif args.dry_run:
                        rollback_bundle_dir = current_resolved
                        rollback_manifest = current_manifest
                    else:
                        rollback_bundle_dir = private_dir / f"rollback-{current_fp[:12]}"
                        rollback_manifest = copy_runtime_as_rollback_bundle(current_resolved, rollback_bundle_dir)

                policy_mode, policy_desc = _read_policy_descriptor(plist_argv)
                cand_policy_check = None
                rb_policy_check = None
                if policy_mode == "v2" and policy_desc is not None:
                    cand_policy_check = check_policy_decode(staged_release_dir, policy_desc, python_bin)
                    rb_policy_check = check_policy_decode(rollback_bundle_dir, policy_desc, python_bin)
                    if pre_v2_pointer is None:
                        pre_v2_pointer = cand_policy_check.get("generation_sha256")

                cur_req_sha = requirements_sha256_of_bundle(current_resolved, current_manifest)
                new_req_sha = requirements_sha256_of_bundle(staged_release_dir, cand_manifest)
                deps_changed = bool(cur_req_sha and new_req_sha and cur_req_sha != new_req_sha)
                plist_changed = deps_changed

                tier_info = classify_tier(current_manifest, cand_manifest, plist_changed=plist_changed)
                tier = tier_info["tier"]
                timing.scenario = (
                    "routine_tier0" if tier == "tier0_patch"
                    else "routine_tier1" if tier == "tier1_core"
                    else "major_tier2"
                )

                # Verify candidate --check and 3-tier tool_schema_digests with current python (unless deps changed — then after venv_sync!)
                check_res = None
                if not deps_changed:
                    _verify_tool_schema_digests_3tier(staged_release_dir, cand_manifest, python_bin)
                    check_res = run_candidate_check(staged_release_dir, plist_argv, python_bin, env_overrides=plist_env)

            if args.dry_run:
                return {
                    "ok": True,
                    "dry_run": True,
                    "operation": "upgrade",
                    "layout": layout,
                    "from_fingerprint": current_fp,
                    "target_version": target_ver,
                    "target_fingerprint": cand_manifest["content_fingerprint"],
                    "bundle_source": staged["source"],
                    "fallback_reason": staged["fallback_reason"],
                    "deps_changed": deps_changed,
                    "tier": tier_info,
                    "preflight": {
                        "plist": plist_info,
                        "candidate_policy": cand_policy_check,
                        "rollback_policy": rb_policy_check,
                        "check": check_res,
                    },
                    "timing": timing.to_dict(),
                }

            # Now that preflight succeeded and this is NOT a dry-run, materialize immutable release dir into persistent releases/
            if layout == "immutable_symlink":
                with timing.phase("stage_and_verify"):
                    staged_release_dir, cand_manifest = stage_immutable_release(
                        staged["bundle_dir"], base_dir / "releases", target_ver
                    )

            # 4. Tier 2 venv staging if requirements_sha256 changed
            new_python_bin = python_bin
            updated_plist_doc = plist_doc
            with timing.phase("venv_sync"):
                if deps_changed and new_req_sha is not None:
                    new_venv_dir = base_dir / f".venv-{new_req_sha[:12]}"
                    new_python_bin = stage_venv(
                        new_venv_dir,
                        python_bin,
                        staged_release_dir / "requirements.lock",
                        timing=timing,
                        wheel_dir=Path(args.wheel_dir) if args.wheel_dir else None,
                    )
                    updated_plist_doc = _update_plist_python(plist_doc, _normalize_preserved_path(new_python_bin))
                    _verify_tool_schema_digests_3tier(staged_release_dir, cand_manifest, new_python_bin)
                    check_res = run_candidate_check(
                        staged_release_dir, updated_plist_doc["ProgramArguments"], new_python_bin, env_overrides=plist_env
                    )

            # 5 & 6. Full Atomic Transaction Boundary (cutover_swap + restart + Layer B + ops refresh)
            # Wrapped in Automatic Rollback Guard (P1-05) + Atomic Rollback Unit persistence (P1-06)!
            orig_profile = dict(profile)
            orig_profile_bytes = profile_path.read_bytes()
            previous_link_path = runtime_link_path.parent / "previous"
            orig_previous_target: str | None = (
                os.readlink(previous_link_path)
                if (layout == "immutable_symlink" and os.path.islink(previous_link_path))
                else None
            )
            rollback_unit_path = private_dir / "last-upgrade-rollback-unit.json"
            rollback_plist_bak_path = private_dir / "rollback-origin.plist.bak"
            orig_rb_unit_bytes = rollback_unit_path.read_bytes() if rollback_unit_path.is_file() else None
            orig_rb_plist_bak_bytes = rollback_plist_bak_path.read_bytes() if rollback_plist_bak_path.is_file() else None

            payload_mutated = False
            previous_mutated = False
            plist_mutated = False
            profile_mutated = False
            rb_unit_mutated = False
            service_restarted = False

            post_service: dict[str, Any] = {"skipped": skip_launchd}
            post_pid: int | None = None
            probe_b1: dict[str, Any] = {}
            probe_b2: dict[str, Any] = {}
            ext_https_res: dict[str, Any] = {"skipped": True, "ok": False, "mcp_401_ok": None, "oauth_discovery_ok": None}
            active_argv = updated_plist_doc["ProgramArguments"]

            try:
                with timing.phase("cutover_swap"):
                    # P1-06: Persist signed atomic rollback unit (code + prior python/venv + prior plist)
                    rb_unit_doc = with_self_sha256({
                        "schema_version": 1,
                        "recorded_at_utc": utc_iso(),
                        "host_id": profile["host_id"],
                        "layout": layout,
                        "previous_fingerprint": current_fp,
                        "previous_runtime_dir": str(rollback_bundle_dir.resolve()),
                        "previous_python_bin": _normalize_preserved_path(python_bin),
                        "previous_requirements_sha256": cur_req_sha,
                        "previous_plist_backup_path": str(rollback_plist_bak_path),
                        "previous_profile_runtime_dir": orig_profile.get("runtime_dir"),
                        "previous_profile_rollback_dir": orig_profile.get("rollback_dir"),
                        "target_fingerprint": cand_manifest["content_fingerprint"],
                        "target_python_bin": _normalize_preserved_path(new_python_bin),
                        "target_requirements_sha256": new_req_sha,
                        "deps_changed": deps_changed,
                        "plist_changed": plist_changed,
                    })
                    rb_unit_mutated = True
                    atomic_write_bytes(rollback_plist_bak_path, orig_plist_bytes, mode=0o600)
                    atomic_write_json(rollback_unit_path, rb_unit_doc, mode=0o600)

                    if layout == "immutable_symlink":
                        previous_mutated = True
                        atomic_swap_symlink(previous_link_path, current_resolved)
                        payload_mutated = True
                        atomic_swap_symlink(runtime_link_path, staged_release_dir)
                        active_resolved = staged_release_dir.resolve()
                    else:
                        payload_mutated = True
                        sync_legacy_payload(staged_release_dir, runtime_link_path)
                        active_resolved = runtime_link_path.resolve()
                        profile["rollback_dir"] = str(rollback_bundle_dir.resolve())
                        profile_mutated = True
                        atomic_write_json(profile_path, profile, mode=0o600)

                    if plist_changed:
                        plist_mutated = True
                        atomic_write_bytes(origin_plist_path, plistlib.dumps(updated_plist_doc), mode=0o600)
                        profile["python_bin"] = _normalize_preserved_path(new_python_bin)
                        profile_mutated = True
                        atomic_write_json(profile_path, profile, mode=0o600)

                if not skip_launchd:
                    with timing.phase("origin_restart_and_drain"):
                        service_restarted = True
                        post_service = svc.restart_origin_and_verify(
                            label=origin_label,
                            plist_path=origin_plist_path,
                            host=origin_host,
                            port=origin_port,
                            expected_runtime_dir=active_resolved,
                            expected_status=expected_http,
                            use_bootout_bootstrap=plist_changed,
                        )
                        post_pid = post_service.get("pid")
                        post_tunnel_pid = svc.get_pid(tunnel_label)
                        if pre_tunnel_pid is not None and post_tunnel_pid != pre_tunnel_pid:
                            raise RuntimeError(
                                f"Tunnel PID drift detected: pre={pre_tunnel_pid} post={post_tunnel_pid}"
                            )

                # Split Layer B self-probe (B1 + B2 + external HTTPS 401 + OAuth discovery)
                with timing.phase("layer_b_probe_b1"):
                    probe_b1 = run_probe_b1(
                        runtime_dir=active_resolved,
                        server_argv=active_argv,
                        python_bin=new_python_bin,
                        env_overrides=plist_env,
                        per_source_timeout=getattr(args, "probe_source_timeout", None),
                    )
                # Immediate v2 policy pointer preservation assertion (zero redundant git scans!)
                if pre_v2_pointer is not None and probe_b1.get("policy_digest") is not None:
                    if probe_b1["policy_digest"] != pre_v2_pointer:
                        raise RuntimeError(
                            f"v2 policy pointer mutated unexpectedly: pre={pre_v2_pointer} post={probe_b1['policy_digest']}"
                        )

                with timing.phase("layer_b_probe_b2"):
                    probe_b2 = run_probe_b2(
                        runtime_dir=active_resolved,
                        server_argv=active_argv,
                        python_bin=new_python_bin,
                        reference_dir=base_dir,
                        manifest=cand_manifest,
                        env_overrides=plist_env,
                        extra_forbidden_roots=(
                            [Path(p) for p in probe_b1["project_roots"]]
                            if probe_b1.get("project_roots_inventory_verified")
                            else None
                        ),
                    )

                pub_host = _read_public_hostname(active_argv)
                if pub_host and not args.skip_external_https:
                    ext_https_res = probe_external_https(pub_host, timing=timing, opener=opener)
                elif args.skip_external_https:
                    ext_https_res = {"skipped": True, "ok": False, "mcp_401_ok": None, "oauth_discovery_ok": None}

                # Write signed Layer B attestation bound to the live pre_sec_digest BEFORE single
                # in-process ops refresh so ops/inspect_host validates & embeds it in ONE pass.
                with timing.phase("ops_publish_and_render"):
                    att_path = write_host_probe_attestation(
                        output_dir,
                        host_id=profile["host_id"],
                        pid=None if ops_skip_live else post_pid,
                        runtime_fingerprint=cand_manifest["content_fingerprint"],
                        host_security_boundary_digest=pre_sec_digest,
                        upgrade_tier=tier,
                        probe_b1=probe_b1,
                        probe_b2=probe_b2,
                        external_https_ok=bool(ext_https_res.get("ok")),
                        tunnel_pid_preserved=True,
                        policy_preserved_untouched=True,
                        external_mcp_401_ok=ext_https_res.get("mcp_401_ok"),
                        external_oauth_discovery_ok=ext_https_res.get("oauth_discovery_ok"),
                    )
                    ops_res = call_ops_refresh(
                        profile,
                        releases_path=effective_releases_path,
                        skip_live_service_checks=ops_skip_live,
                        no_materialize=True,
                    )
                    post_snap = ops_res.get("snapshot") or {}
                    post_sec_digest = (post_snap.get("policy") or {}).get("host_security_boundary_digest")
                    post_v2_pointer = (post_snap.get("policy") or {}).get("v2_pointer_sha256")
                    if pre_v2_pointer is not None and post_v2_pointer != pre_v2_pointer:
                        raise RuntimeError(
                            f"v2 policy pointer mutated unexpectedly: pre={pre_v2_pointer} post={post_v2_pointer}"
                        )
                    if post_sec_digest != pre_sec_digest:
                        raise RuntimeError(
                            f"host_security_boundary_digest mutated unexpectedly: pre={pre_sec_digest} post={post_sec_digest}"
                        )

            except Exception as cutover_exc:
                # AUTOMATIC ROLLBACK GUARD (P1-05): covers EVERY mutation from cutover_swap through ops_publish!
                rb_started = time.perf_counter()
                rb_service: dict[str, Any] = {"skipped": skip_launchd}
                rb_error: str | None = None
                try:
                    if payload_mutated:
                        if layout == "immutable_symlink":
                            atomic_swap_symlink(runtime_link_path, current_resolved)
                        else:
                            sync_legacy_payload(rollback_bundle_dir, runtime_link_path)
                    if previous_mutated and layout == "immutable_symlink":
                        if orig_previous_target is not None:
                            _restore_raw_symlink(previous_link_path, orig_previous_target)
                        elif os.path.lexists(previous_link_path):
                            previous_link_path.unlink()
                    if plist_mutated:
                        atomic_write_bytes(origin_plist_path, orig_plist_bytes, mode=0o600)
                    if profile_mutated or profile_path.read_bytes() != orig_profile_bytes:
                        atomic_write_bytes(profile_path, orig_profile_bytes, mode=0o600)
                    if rb_unit_mutated:
                        if orig_rb_unit_bytes is not None:
                            atomic_write_bytes(rollback_unit_path, orig_rb_unit_bytes, mode=0o600)
                        elif os.path.lexists(rollback_unit_path):
                            rollback_unit_path.unlink()
                        if orig_rb_plist_bak_bytes is not None:
                            atomic_write_bytes(rollback_plist_bak_path, orig_rb_plist_bak_bytes, mode=0o600)
                        elif os.path.lexists(rollback_plist_bak_path):
                            rollback_plist_bak_path.unlink()

                    # Never leave a passing probe attestation after failure
                    probe_att_path = output_dir / ".local-host-probe.json"
                    if probe_att_path.exists():
                        probe_att_path.unlink()

                    if not skip_launchd:
                        if service_restarted or payload_mutated or plist_mutated:
                            # Within ThrottleInterval (10s) -> origin-only bootout+bootstrap avoids 10s throttle stall!
                            rb_service = svc.restart_origin_and_verify(
                                label=origin_label,
                                plist_path=origin_plist_path,
                                host=origin_host,
                                port=origin_port,
                                expected_runtime_dir=current_resolved,
                                expected_status=expected_http,
                                use_bootout_bootstrap=True,
                            )
                        else:
                            live_pid = svc.get_pid(origin_label)
                            live_http = svc.check_http_loopback(origin_host, origin_port)
                            live_cwd = svc.get_live_cwd(live_pid) if live_pid else None
                            live_cwd_ok = bool(live_cwd is not None and live_cwd.resolve() == current_resolved)
                            rb_service = {
                                "skipped": False,
                                "restarted": False,
                                "pid": live_pid,
                                "http_status": live_http,
                                "cwd_matches": live_cwd_ok,
                                "healthy": bool(live_pid is not None and live_http == expected_http and live_cwd_ok),
                            }
                except Exception as exc2:
                    rb_error = str(exc2)

                rb_elapsed_ms = round((time.perf_counter() - rb_started) * 1000.0, 2)
                # R2-P2-5 + R3-P2-3: Rehash actual on-disk runtime after rollback attempt & never report
                # serving_confirmed=True when launchd service verification was skipped!
                primary_error = str(cutover_exc)
                recovery_error = rb_error
                combined_errors = [primary_error] + ([recovery_error] if recovery_error else [])
                observed_on_disk_fp = _observe_on_disk_fingerprint(runtime_link_path, layout)
                on_disk_restored = (observed_on_disk_fp == current_fp)
                service_check_skipped = bool(skip_launchd)
                serving_confirmed = bool(
                    not service_check_skipped
                    and recovery_error is None
                    and on_disk_restored
                    and rb_service.get("healthy") is True
                )
                serving_status = (
                    "skipped"
                    if service_check_skipped
                    else ("confirmed" if serving_confirmed else "unconfirmed")
                )
                auto_rolled_back = bool(
                    recovery_error is None
                    and on_disk_restored
                    and (service_check_skipped or serving_confirmed)
                )
                rb_receipt = {
                    "operation": "auto_rollback",
                    "timestamp_utc": utc_iso(),
                    "trigger_error": primary_error,
                    "primary_error": primary_error,
                    "recovery_error": recovery_error,
                    "errors": combined_errors,
                    "layout": layout,
                    "failed_candidate_fingerprint": cand_manifest["content_fingerprint"],
                    "intended_target_fingerprint": current_fp,
                    "observed_on_disk_fingerprint": observed_on_disk_fp,
                    "on_disk_restored": on_disk_restored,
                    "service_check_skipped": service_check_skipped,
                    "serving_status": serving_status,
                    "serving_confirmed": serving_confirmed,
                    "restored_fingerprint": observed_on_disk_fp if on_disk_restored else None,
                    "policy_preserved_untouched": True,
                    "rollback_elapsed_ms": rb_elapsed_ms,
                    "service": rb_service,
                    "rollback_error": recovery_error,
                }
                rb_receipt_path = private_dir / "auto-rollback-receipt.json"
                try:
                    atomic_write_json(rb_receipt_path, rb_receipt, mode=0o600)
                except Exception as rec_write_exc:
                    rb_receipt["receipt_write_error"] = str(rec_write_exc)
                try:
                    call_ops_refresh(
                        orig_profile,
                        releases_path=effective_releases_path,
                        skip_live_service_checks=ops_skip_live,
                        no_materialize=True,
                    )
                except Exception:
                    pass
                return {
                    "ok": False,
                    "operation": "upgrade",
                    "auto_rolled_back": auto_rolled_back,
                    "error": primary_error,
                    "primary_error": primary_error,
                    "recovery_error": recovery_error,
                    "errors": combined_errors,
                    "intended_target_fingerprint": current_fp,
                    "observed_on_disk_fingerprint": observed_on_disk_fp,
                    "on_disk_restored": on_disk_restored,
                    "service_check_skipped": service_check_skipped,
                    "serving_status": serving_status,
                    "serving_confirmed": serving_confirmed,
                    "rollback_receipt_path": str(rb_receipt_path),
                    "rollback": rb_receipt,
                    "timing": timing.to_dict(),
                }

            receipt = {
                "operation": "upgrade",
                "timestamp_utc": utc_iso(),
                "layout": layout,
                "previous_fingerprint": current_fp,
                "active_fingerprint": cand_manifest["content_fingerprint"],
                "target_version": target_ver,
                "bundle_source": staged["source"],
                "fallback_reason": staged["fallback_reason"],
                "tier": tier_info,
                "policy_preserved_untouched": True,
                "tunnel_pid_preserved": True,
                "service": post_service,
                "attestation_path": str(att_path),
            }
            receipt_path = Path(args.receipt).expanduser().resolve() if args.receipt else (private_dir / "upgrade-receipt.json")
            atomic_write_json(receipt_path, receipt, mode=0o600)

            if tier == "tier0_patch":
                if bool(ext_https_res.get("ok")) and bool(probe_b1.get("ok")) and bool(probe_b2.get("ok")):
                    next_step = "Tier 0 patch complete: 0 manual Web prompts needed (consumer host auto-verified)."
                else:
                    next_step = (
                        "Tier 0 patch complete (local probes passed, but external HTTPS 401 + OAuth discovery was "
                        "not completed; attestation all_passed=false — run `verify` without --skip-external-https "
                        "before treating this host as auto-verified)."
                    )
            elif tier == "tier1_core":
                next_step = (
                    f"Tier 1 core upgrade complete: run 1 fast-model Web canary prompt on changed domains "
                    f"({', '.join(tier_info.get('changed_domains') or ['core'])}) and record `release_canary`."
                )
            else:
                next_step = (
                    "Tier 2 major/dep/schema upgrade complete: refresh ChatGPT/Gemini connector if tool schemas changed "
                    "and run targeted Web verification on changed surface."
                )

            return {
                "ok": True,
                "operation": "upgrade",
                "idempotent_noop": False,
                "layout": layout,
                "version": target_ver,
                "previous_fingerprint": current_fp,
                "active_fingerprint": cand_manifest["content_fingerprint"],
                "bundle_source": staged["source"],
                "fallback_reason": staged["fallback_reason"],
                "tier": tier_info,
                "deps_changed": deps_changed,
                "service": post_service,
                "layer_b": {"probe_b1": probe_b1, "probe_b2": probe_b2, "external_https": ext_https_res},
                "attestation_path": str(att_path),
                "receipt_path": str(receipt_path),
                "ops": {"ok": ops_res["ok"], "snapshot_seq": ops_res.get("snapshot_seq")},
                "next_step": next_step,
                "timing": timing.to_dict(),
            }
        finally:
            remove_tree_safe(tmp_stage)
    finally:
        if dry_sync_tmp is not None:
            remove_tree_safe(dry_sync_tmp)


# ---------------------------------------------------------------------------
# Subcommand 3: rollback
# ---------------------------------------------------------------------------

def cmd_rollback(args: argparse.Namespace, *, service: ServiceController | None = None) -> dict[str, Any]:
    timing = TimingTracker("rollback", scenario="routine_tier0")
    svc = service or ServiceController(dry_run=bool(args.dry_run))
    profile_path = Path(args.profile).expanduser().resolve()
    profile = _load_profile_dict(profile_path)
    orig_profile_bytes = profile_path.read_bytes()
    orig_profile = dict(profile)
    private_dir = profile_path.parent
    repo_dir = Path(profile["repo_dir"]).expanduser().resolve()
    releases_path = Path(args.releases).expanduser().resolve() if args.releases else (repo_dir / "RELEASES.json")
    runtime_link_path = Path(_normalize_preserved_path(profile["runtime_dir"]))
    layout = detect_layout(runtime_link_path)
    base_dir = (
        runtime_link_path.parent.parent
        if layout == "immutable_symlink"
        else runtime_link_path.parent
    )
    python_bin = Path(_normalize_preserved_path(profile["python_bin"]))
    origin_plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
    origin_label = profile.get("origin_label")
    tunnel_label = profile.get("tunnel_label")
    origin_host = profile.get("origin_host", DEFAULT_ORIGIN_HOST)
    origin_port = int(profile.get("origin_port", DEFAULT_ORIGIN_PORT))
    expected_http = int(profile.get("expected_http_status", DEFAULT_EXPECTED_HTTP))
    skip_launchd = bool(getattr(args, "skip_launchd", False))
    ops_skip_live = bool(skip_launchd or svc.ops_skip_live_service_checks)

    with timing.phase("preflight"):
        if args.rollback_dir:
            target_rb = Path(args.rollback_dir).expanduser().resolve()
        elif layout == "immutable_symlink":
            prev_link = runtime_link_path.parent / "previous"
            if not prev_link.exists():
                raise RuntimeError(f"No previous release symlink found at {prev_link}")
            target_rb = prev_link.resolve()
        else:
            rb_cfg = profile.get("rollback_dir")
            if not rb_cfg:
                raise RuntimeError("Profile has no rollback_dir; pass --rollback-dir explicitly")
            target_rb = Path(rb_cfg).expanduser().resolve()

        rb_manifest = verify_payload(target_rb)
        if layout == "immutable_symlink" and not supports_work_dir_env(target_rb, rb_manifest):
            raise RuntimeError(
                "Target rollback bundle is <= v0.6.5 (no PETERS_MCP_WORK_DIR support); "
                "use `rollback-legacy --rollback-dir ...` instead."
            )

        before_resolved = runtime_link_path.resolve()
        before_manifest: dict[str, Any] | None = None
        try:
            before_manifest = verify_payload(before_resolved, ignore_top=("work",) if layout == "legacy_inplace" else ())
            before_fp = before_manifest["content_fingerprint"]
        except Exception:
            before_fp = None

        cur_req_sha = requirements_sha256_of_bundle(before_resolved, before_manifest) if before_manifest else None
        rb_req_sha = requirements_sha256_of_bundle(target_rb, rb_manifest)

        orig_plist_bytes: bytes | None = None
        orig_plist_doc: dict[str, Any] | None = None
        if origin_plist_path and origin_plist_path.is_file():
            orig_plist_bytes = origin_plist_path.read_bytes()
            orig_plist_doc = plistlib.loads(orig_plist_bytes)
            validate_origin_plist_doc(orig_plist_doc, origin_plist_path)

        # P1-06: Atomic rollback unit resolution (code + prior .venv/python_bin + prior plist + profile)
        effective_python_bin = python_bin
        effective_plist_doc = orig_plist_doc
        restored_plist_bytes: bytes | None = None
        unit_restored = False
        rollback_unit_path = private_dir / "last-upgrade-rollback-unit.json"
        if rollback_unit_path.is_file():
            try:
                rb_unit = json.loads(rollback_unit_path.read_text(encoding="utf-8"))
            except Exception:
                rb_unit = None
            if (
                isinstance(rb_unit, dict)
                and verify_self_sha256(rb_unit)
                and rb_unit.get("previous_fingerprint") == rb_manifest["content_fingerprint"]
            ):
                prev_py_raw = rb_unit.get("previous_python_bin")
                prev_plist_raw = rb_unit.get("previous_plist_backup_path")
                if not isinstance(prev_py_raw, str) or not Path(prev_py_raw).is_file():
                    raise RuntimeError(
                        f"Rollback unit previous_python_bin is missing: {prev_py_raw!r}; "
                        "cannot atomically restore pre-upgrade interpreter."
                    )
                prev_py = Path(_normalize_preserved_path(prev_py_raw))
                validate_python_312(prev_py)
                if not isinstance(prev_plist_raw, str) or not Path(prev_plist_raw).is_file():
                    raise RuntimeError(
                        f"Rollback unit previous_plist_backup_path is missing: {prev_plist_raw!r}; "
                        "cannot atomically restore pre-upgrade LaunchAgent plist."
                    )
                prev_plist_bytes = Path(prev_plist_raw).read_bytes()
                prev_plist_doc = plistlib.loads(prev_plist_bytes)
                validate_origin_plist_doc(prev_plist_doc, Path(prev_plist_raw))
                if (prev_plist_doc.get("ProgramArguments") or [None])[0] != _normalize_preserved_path(prev_py):
                    raise RuntimeError(
                        "Rollback unit plist ProgramArguments[0] does not match previous_python_bin"
                    )
                effective_python_bin = prev_py
                effective_plist_doc = prev_plist_doc
                restored_plist_bytes = prev_plist_bytes
                unit_restored = True

        # Fail closed if rollback target requires a different dependency lock than current runtime and no matching unit/venv exists
        if rb_req_sha and cur_req_sha and rb_req_sha != cur_req_sha and not unit_restored:
            cand_venv_py = base_dir / f".venv-{rb_req_sha[:12]}" / "bin" / "python"
            if cand_venv_py.is_file() and orig_plist_doc is not None:
                validate_python_312(cand_venv_py)
                effective_python_bin = cand_venv_py
                effective_plist_doc = _update_plist_python(orig_plist_doc, _normalize_preserved_path(cand_venv_py))
                restored_plist_bytes = plistlib.dumps(effective_plist_doc)
                unit_restored = True
            else:
                raise RuntimeError(
                    f"Rollback target requires requirements_sha256={rb_req_sha[:12]} (current={cur_req_sha[:12]}) "
                    "and no matching rollback unit or matching .venv exists; refusing incompatible interpreter rollback."
                )

        if effective_plist_doc is not None:
            eff_plist_info = validate_origin_plist_doc(effective_plist_doc, origin_plist_path or Path("origin.plist"))
            policy_mode, policy_desc = _read_policy_descriptor(eff_plist_info["argv"])
            if policy_mode == "v2" and policy_desc is not None:
                check_policy_decode(target_rb, policy_desc, effective_python_bin)
            run_candidate_check(
                target_rb,
                eff_plist_info["argv"],
                effective_python_bin,
                env_overrides=eff_plist_info["env"],
            )
        pre_tunnel_pid = None if skip_launchd else svc.get_pid(tunnel_label)

    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "operation": "rollback",
            "layout": layout,
            "current_fingerprint": before_fp,
            "rollback_target": str(target_rb),
            "rollback_fingerprint": rb_manifest["content_fingerprint"],
            "rollback_unit_available": unit_restored,
            "effective_python_bin": _normalize_preserved_path(effective_python_bin),
            "timing": timing.to_dict(),
        }

    svc_info: dict[str, Any] = {"skipped": skip_launchd}
    payload_swapped = False
    plist_swapped = False
    profile_swapped = False
    tmp_rb_backup: Path | None = None
    legacy_before_backup: Path | None = None
    try:
        # P1-06: On legacy_inplace, snapshot pre-rollback runtime into an isolated backup BEFORE mutating
        # so mid-rollback failure restores cleanly without self-overwriting runtime_link_path!
        if layout == "legacy_inplace" and before_manifest is not None:
            tmp_rb_backup = Path(tempfile.mkdtemp(prefix="peters-rb-before-", dir=str(private_dir)))
            os.chmod(tmp_rb_backup, 0o700)
            legacy_before_backup = tmp_rb_backup / "before"
            copy_runtime_as_rollback_bundle(before_resolved, legacy_before_backup)

        with timing.phase("cutover_swap"):
            if layout == "immutable_symlink":
                payload_swapped = True
                atomic_swap_symlink(runtime_link_path, target_rb)
                active_resolved = target_rb.resolve()
            else:
                payload_swapped = True
                sync_legacy_payload(target_rb, runtime_link_path)
                active_resolved = runtime_link_path.resolve()

            if unit_restored:
                if origin_plist_path is not None and restored_plist_bytes is not None:
                    plist_swapped = True
                    atomic_write_bytes(origin_plist_path, restored_plist_bytes, mode=0o600)
                profile["python_bin"] = _normalize_preserved_path(effective_python_bin)
                profile_swapped = True
                atomic_write_json(profile_path, profile, mode=0o600)

        if not skip_launchd and origin_label:
            with timing.phase("origin_restart_and_drain"):
                svc_info = svc.restart_origin_and_verify(
                    label=origin_label,
                    plist_path=origin_plist_path,
                    host=origin_host,
                    port=origin_port,
                    expected_runtime_dir=active_resolved,
                    expected_status=expected_http,
                    use_bootout_bootstrap=True,
                )
                post_tunnel_pid = svc.get_pid(tunnel_label)
                if pre_tunnel_pid is not None and post_tunnel_pid != pre_tunnel_pid:
                    raise RuntimeError(f"Tunnel PID changed during rollback: pre={pre_tunnel_pid} post={post_tunnel_pid}")

        # P1-06: Verify restored effective interpreter in BOTH profile and plist after swap/restart!
        expected_py_str = _normalize_preserved_path(effective_python_bin)
        reloaded_profile = _load_profile_dict(profile_path)
        if _normalize_preserved_path(reloaded_profile.get("python_bin", "")) != expected_py_str:
            raise RuntimeError(
                f"Post-rollback profile python_bin mismatch: expected {expected_py_str!r}, got {reloaded_profile.get('python_bin')!r}"
            )
        if origin_plist_path is not None and origin_plist_path.is_file():
            reloaded_plist = plistlib.loads(origin_plist_path.read_bytes())
            plist_py = (reloaded_plist.get("ProgramArguments") or [None])[0]
            if not isinstance(plist_py, str) or _normalize_preserved_path(plist_py) != expected_py_str:
                raise RuntimeError(
                    f"Post-rollback plist ProgramArguments[0] mismatch: expected {expected_py_str!r}, got {plist_py!r}"
                )
    except Exception as rb_exc:
        # R2-P2-5 + R3-P2-3: Restore pre-rollback state and preserve BOTH primary + recovery errors,
        # without ever reporting serving_confirmed=True when service checks were skipped!
        primary_error = str(rb_exc)
        recovery_error: str | None = None
        service_check_skipped = bool(skip_launchd or not origin_label)
        rec_svc_info: dict[str, Any] = {"skipped": service_check_skipped}
        try:
            if payload_swapped:
                if layout == "immutable_symlink":
                    atomic_swap_symlink(runtime_link_path, before_resolved)
                elif legacy_before_backup is not None and legacy_before_backup.is_dir():
                    sync_legacy_payload(legacy_before_backup, runtime_link_path)
            if plist_swapped and origin_plist_path is not None and orig_plist_bytes is not None:
                atomic_write_bytes(origin_plist_path, orig_plist_bytes, mode=0o600)
            if profile_swapped:
                atomic_write_bytes(profile_path, orig_profile_bytes, mode=0o600)
            if not service_check_skipped:
                rec_svc_info = svc.restart_origin_and_verify(
                    label=origin_label,
                    plist_path=origin_plist_path,
                    host=origin_host,
                    port=origin_port,
                    expected_runtime_dir=before_resolved,
                    expected_status=expected_http,
                    use_bootout_bootstrap=True,
                )
        except Exception as rec_exc:
            recovery_error = str(rec_exc)
        observed_on_disk_fp = _observe_on_disk_fingerprint(runtime_link_path, layout)
        on_disk_restored = bool(before_fp is not None and observed_on_disk_fp == before_fp)
        serving_confirmed = bool(
            not service_check_skipped
            and recovery_error is None
            and on_disk_restored
            and rec_svc_info.get("healthy") is True
        )
        serving_status = (
            "skipped"
            if service_check_skipped
            else ("confirmed" if serving_confirmed else "unconfirmed")
        )
        reverted_cleanly = bool(
            recovery_error is None
            and on_disk_restored
            and (service_check_skipped or serving_confirmed)
        )
        combined_errors = [primary_error] + ([recovery_error] if recovery_error else [])
        details = {
            "primary_error": primary_error,
            "recovery_error": recovery_error,
            "errors": combined_errors,
            "intended_target_fingerprint": before_fp,
            "observed_on_disk_fingerprint": observed_on_disk_fp,
            "on_disk_restored": on_disk_restored,
            "service_check_skipped": service_check_skipped,
            "serving_status": serving_status,
            "serving_confirmed": serving_confirmed,
            "reverted_cleanly": reverted_cleanly,
            "recovery_service": rec_svc_info,
        }
        if reverted_cleanly and serving_confirmed:
            msg = f"Rollback failed and reverted to prior state (serving confirmed): {primary_error}"
        elif reverted_cleanly and service_check_skipped:
            msg = (
                f"Rollback failed and reverted on-disk state "
                f"(service check skipped; serving_confirmed=False): {primary_error}"
            )
        else:
            msg = (
                f"Rollback failed AND recovery did not confirm serving "
                f"(on_disk_restored={on_disk_restored}, serving_status={serving_status}, "
                f"serving_confirmed={serving_confirmed}): "
                f"primary={primary_error}; recovery={recovery_error}"
            )
        raise RollbackRecoveryError(msg, details=details) from rb_exc
    finally:
        if tmp_rb_backup is not None:
            remove_tree_safe(tmp_rb_backup)

    # Clear prior probe attestation since runtime changed
    att = Path(profile["output_dir"]).expanduser().resolve() / ".local-host-probe.json"
    if att.exists():
        att.unlink()

    with timing.phase("ops_publish_and_render"):
        ops_res = call_ops_refresh(
            profile,
            releases_path=releases_path,
            skip_live_service_checks=ops_skip_live,
            no_materialize=True,
        )

    receipt = {
        "operation": "rollback",
        "timestamp_utc": utc_iso(),
        "layout": layout,
        "previous_fingerprint": before_fp,
        "active_fingerprint": rb_manifest["content_fingerprint"],
        "rollback_unit_restored": unit_restored,
        "plist_restored": plist_swapped,
        "active_python_bin": _normalize_preserved_path(effective_python_bin),
        "active_requirements_sha256": rb_req_sha,
        "policy_preserved_untouched": True,
        "service": svc_info,
    }
    receipt_path = Path(args.receipt).expanduser().resolve() if args.receipt else (profile_path.parent / "rollback-receipt.json")
    atomic_write_json(receipt_path, receipt, mode=0o600)
    return {
        "ok": True,
        "operation": "rollback",
        "layout": layout,
        "previous_fingerprint": before_fp,
        "active_fingerprint": rb_manifest["content_fingerprint"],
        "rollback_unit_restored": unit_restored,
        "plist_restored": plist_swapped,
        "active_python_bin": _normalize_preserved_path(effective_python_bin),
        "active_requirements_sha256": rb_req_sha,
        "receipt_path": str(receipt_path),
        "service": svc_info,
        "ops": {"ok": ops_res["ok"], "snapshot_seq": ops_res.get("snapshot_seq")},
        "timing": timing.to_dict(),
    }


# ---------------------------------------------------------------------------
# Subcommand 4: status
# ---------------------------------------------------------------------------

def cmd_status(args: argparse.Namespace, *, service: ServiceController | None = None) -> dict[str, Any]:
    timing = TimingTracker("status", scenario="noop")
    svc = service or ServiceController(dry_run=True)
    profile_path = Path(args.profile).expanduser().resolve()
    profile = _load_profile_dict(profile_path)
    repo_dir = Path(profile["repo_dir"]).expanduser().resolve()
    releases_path = Path(args.releases).expanduser().resolve() if args.releases else (repo_dir / "RELEASES.json")
    runtime_link_path = Path(_normalize_preserved_path(profile["runtime_dir"]))
    layout = detect_layout(runtime_link_path)
    skip_launchd = bool(getattr(args, "skip_launchd", False))
    ops_skip_live = bool(skip_launchd or svc.ops_skip_live_service_checks)

    py_path = Path(_normalize_preserved_path(profile["python_bin"]))
    integrity_ok = False
    integrity_error: str | None = None
    manifest: dict[str, Any] | None = None
    active_fp: str | None = None
    matched_ver: str | None = None
    matched_entry: dict[str, Any] | None = None
    with timing.phase("sync_and_resolve"):
        releases_doc = load_releases_file(releases_path)
        current_stable = releases_doc["current_stable"]
        stable_entry = releases_doc["releases"][current_stable]
        resolved = runtime_link_path.resolve()
        # R2-P2-1: Authenticate installed payload + v2 metadata + 3-tier tool_schema_digests + registry/BUILD_SPEC!
        try:
            manifest = verify_payload(
                resolved,
                ignore_top=("work",) if layout == "legacy_inplace" else (),
                verify_tool_schemas_python=py_path,
            )
            active_fp = manifest["content_fingerprint"]
            for ver, ent in releases_doc["releases"].items():
                if ent.get("candidate_fingerprint") == active_fp:
                    matched_ver = ver
                    matched_entry = ent
                    break
            if matched_entry is not None:
                _verify_manifest_against_release_entry(manifest, matched_entry)
                _verify_manifest_against_build_spec(manifest, repo_dir, matched_entry)
            integrity_ok = True
        except Exception as exc:
            integrity_ok = False
            integrity_error = str(exc)

    with timing.phase("preflight"):
        origin_pid = None if skip_launchd else svc.get_pid(profile.get("origin_label"))
        tunnel_pid = None if skip_launchd else svc.get_pid(profile.get("tunnel_label"))
        origin_port = int(profile.get("origin_port", DEFAULT_ORIGIN_PORT))
        expected_http = int(profile.get("expected_http_status", 401))
        warnings: list[str] = []
        if skip_launchd:
            http_info = {
                "http_status": None,
                "statuses": None,
                "state": None,
                "ready": None,
                "saturated": None,
                "transient_busy": None,
            }
        else:
            http_info = svc.probe_http_loopback_state(
                profile.get("origin_host", DEFAULT_ORIGIN_HOST),
                origin_port,
                expected_http=expected_http,
            )
            if http_info["transient_busy"]:
                warnings.append("origin_transient_503_recovered")
        http_status = http_info["http_status"]
        est_conns = (
            None
            if (skip_launchd or not origin_pid)
            else getattr(svc, "get_established_tcp_count", lambda *_a, **_k: None)(origin_pid, origin_port)
        )
        headroom = None if est_conns is None else max(0, ORIGIN_CONCURRENCY_LIMIT - est_conns)
        if est_conns is not None and est_conns >= ORIGIN_CONCURRENCY_WARN_THRESHOLD:
            warnings.append(f"origin_connections_elevated:{est_conns}")
        if skip_launchd:
            origin_pressure = None
        elif http_info["saturated"]:
            origin_pressure = "saturated"
        elif http_info["transient_busy"]:
            origin_pressure = "transient_busy"
        elif est_conns is not None and est_conns >= ORIGIN_CONCURRENCY_WARN_THRESHOLD:
            origin_pressure = "elevated"
        elif http_info["ready"]:
            origin_pressure = "normal"
        else:
            origin_pressure = "unhealthy"
        live_cwd = None if (skip_launchd or not origin_pid) else svc.get_live_cwd(origin_pid)
        cwd_matches = None if live_cwd is None else (live_cwd.resolve() == resolved)
        prev_available = (
            (runtime_link_path.parent / "previous").exists()
            if layout == "immutable_symlink"
            else bool(profile.get("rollback_dir") and Path(profile["rollback_dir"]).is_dir())
        )

    service_ok = bool(
        skip_launchd
        or (
            origin_pid is not None
            and http_info["ready"] is True
            and cwd_matches is True
        )
    )
    out = {
        "ok": bool(integrity_ok and service_ok),
        "operation": "status",
        "host_id": profile["host_id"],
        "host_role": profile.get("host_role", "producer"),
        "layout": layout,
        "runtime_dir": str(runtime_link_path),
        "runtime_resolved": str(resolved),
        "integrity_ok": integrity_ok,
        "active_version": (matched_ver or (manifest.get("release_version") if manifest else None) or "custom") if integrity_ok else "unverified",
        "active_fingerprint": active_fp,
        "target_stable_version": current_stable,
        "target_stable_fingerprint": stable_entry["candidate_fingerprint"],
        "up_to_date": bool(integrity_ok and active_fp == stable_entry["candidate_fingerprint"]),
        "rollback_available": prev_available,
        "origin_pid": origin_pid,
        "tunnel_pid": tunnel_pid,
        "http_status": http_status,
        "origin_loopback_state": http_info["state"],
        "origin_http_probe_statuses": http_info["statuses"],
        "origin_saturated": http_info["saturated"],
        "origin_transient_busy": http_info["transient_busy"],
        "origin_established_connections": est_conns,
        "origin_concurrency_limit": ORIGIN_CONCURRENCY_LIMIT,
        "origin_headroom": headroom,
        "origin_pressure": origin_pressure,
        "warnings": sorted(set(warnings)),
        "availability": {
            "current_live": {
                "checked": not skip_launchd,
                "process_alive": None if skip_launchd else (origin_pid is not None),
                "origin_loopback_ready": http_info["ready"],
                "origin_loopback_state": http_info["state"],
                "origin_saturated": http_info["saturated"],
                "origin_transient_busy": http_info["transient_busy"],
                "origin_established_connections": est_conns,
                "origin_concurrency_limit": ORIGIN_CONCURRENCY_LIMIT,
                "origin_headroom": headroom,
                "origin_pressure": origin_pressure,
                "live_external_edge_checked": False,
                "live_business_rpc_checked": False,
                "live_business_status": "not_probed_live",
            },
        },
        "live_cwd_matches": cwd_matches,
        "supports_work_dir_env": supports_work_dir_env(resolved, manifest) if integrity_ok else False,
        "timing": timing.to_dict(),
    }
    if integrity_error is not None:
        out["error"] = integrity_error
    return out


# ---------------------------------------------------------------------------
# Subcommand 5: doctor
# ---------------------------------------------------------------------------

def cmd_doctor(args: argparse.Namespace, *, service: ServiceController | None = None, opener=urllib.request.urlopen) -> dict[str, Any]:
    resolve_probe_b1_source_timeout(getattr(args, "probe_source_timeout", None))
    timing = TimingTracker("doctor", scenario="noop")
    svc = service or ServiceController(dry_run=True)
    checks: list[dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str, hint: str = "", *, warning: bool = False) -> None:
        item: dict[str, Any] = {"check": name, "ok": ok, "detail": detail}
        if warning:
            item["severity"] = "warning"
        if (not ok or warning) and hint:
            item["hint"] = hint
        checks.append(item)

    profile: dict[str, Any] | None = None
    profile_path: Path | None = None
    with timing.phase("sync_and_resolve"):
        if args.profile:
            profile_path = Path(args.profile).expanduser().resolve()
            if profile_path.is_file():
                st = profile_path.stat()
                mode_ok = (stat.S_IMODE(st.st_mode) & 0o077) == 0
                add_check(
                    "profile_permissions",
                    mode_ok,
                    f"mode={oct(stat.S_IMODE(st.st_mode))}",
                    f"Run: chmod 600 \"{profile_path}\"",
                )
                profile = _load_profile_dict(profile_path)
            else:
                add_check("profile_exists", False, f"Missing {profile_path}", "Run `install` first.")

        repo_dir = Path(profile["repo_dir"]).expanduser().resolve() if profile else REPO_ROOT
        releases_path = Path(args.releases).expanduser().resolve() if args.releases else (repo_dir / "RELEASES.json")
        try:
            load_releases_file(releases_path)
            add_check("releases_json", True, str(releases_path))
        except Exception as exc:
            add_check("releases_json", False, str(exc), "Run `ops/mcp_ops.py validate-releases`.")

        py_path = Path(_normalize_preserved_path(profile["python_bin"])) if profile else Path(sys.executable)
        try:
            ver = validate_python_312(py_path)
            add_check("python_version", True, f"{py_path} ({ver[0]}.{ver[1]}.{ver[2]})")
        except Exception as exc:
            add_check("python_version", False, str(exc), "Install Python 3.12+ and recreate .venv.")

    if profile is not None:
        runtime_link = Path(_normalize_preserved_path(profile["runtime_dir"]))
        layout = detect_layout(runtime_link)
        resolved = runtime_link.resolve()
        with timing.phase("preflight"):
            try:
                manifest = verify_payload(
                    resolved,
                    ignore_top=("work",) if layout == "legacy_inplace" else (),
                    verify_tool_schemas_python=py_path,
                )
                add_check("runtime_payload", True, f"layout={layout} fp={manifest['content_fingerprint'][:12]}")
            except Exception as exc:
                manifest = None
                add_check("runtime_payload", False, str(exc), "Re-run `upgrade --force` or `rollback`.")

            plist_doc = None
            plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
            if plist_path and plist_path.is_file():
                try:
                    plist_doc = plistlib.loads(plist_path.read_bytes())
                    validate_origin_plist_doc(plist_doc, plist_path)
                    add_check("origin_plist", True, f"-B & ProcessType=Background verified ({plist_path.name})")
                    if layout == "immutable_symlink":
                        env_w = (plist_doc.get("EnvironmentVariables") or {}).get("PETERS_MCP_WORK_DIR")
                        add_check(
                            "work_dir_env",
                            bool(env_w),
                            f"PETERS_MCP_WORK_DIR={env_w}",
                            "Set PETERS_MCP_WORK_DIR via `migrate-layout`.",
                        )
                except Exception as exc:
                    add_check("origin_plist", False, str(exc), "Ensure -B and ProcessType=Background in origin plist.")
            else:
                add_check("origin_plist", False, f"Missing plist: {plist_path}", "Run `install` to generate LaunchAgent plist.")

            skip_launchd = bool(getattr(args, "skip_launchd", False))
            if not skip_launchd:
                pid = svc.get_pid(profile.get("origin_label"))
                origin_port = int(profile.get("origin_port", DEFAULT_ORIGIN_PORT))
                expected_http = int(profile.get("expected_http_status", DEFAULT_EXPECTED_HTTP))
                http_info = svc.probe_http_loopback_state(
                    profile.get("origin_host", DEFAULT_ORIGIN_HOST),
                    origin_port,
                    expected_http=expected_http,
                )
                http_code = http_info["http_status"]
                add_check("origin_service", bool(pid), f"pid={pid}", "Load origin LaunchAgent via `launchctl bootstrap`.")
                if http_info["saturated"]:
                    add_check(
                        "loopback_http_401",
                        False,
                        f"http=503 (persistent_saturated; probes={http_info['statuses']})",
                        f"Origin persistent HTTP 503: Uvicorn limit_concurrency={ORIGIN_CONCURRENCY_LIMIT} saturated (check established connections and origin stderr log).",
                    )
                elif http_info["transient_busy"]:
                    add_check(
                        "loopback_http_401",
                        True,
                        f"http={http_code} (recovered after transient 503; probes={http_info['statuses']})",
                        "Momentary concurrency burst recovered on recheck.",
                        warning=True,
                    )
                else:
                    add_check("loopback_http_401", http_info["ready"], f"http={http_code}", "Check origin stderr log.")
                if pid:
                    est_conns = getattr(svc, "get_established_tcp_count", lambda *_a, **_k: None)(pid, origin_port)
                    if est_conns is not None:
                        headroom = max(0, ORIGIN_CONCURRENCY_LIMIT - est_conns)
                        elevated = est_conns >= ORIGIN_CONCURRENCY_WARN_THRESHOLD
                        add_check(
                            "origin_connection_headroom",
                            not http_info["saturated"],
                            (
                                f"established={est_conns}/{ORIGIN_CONCURRENCY_LIMIT} (headroom={headroom}, elevated load)"
                                if elevated
                                else f"established={est_conns}/{ORIGIN_CONCURRENCY_LIMIT} (headroom={headroom})"
                            ),
                            f"Active connections elevated ({est_conns}/{ORIGIN_CONCURRENCY_LIMIT}); advisory unless loopback is persistently saturated.",
                            warning=bool(elevated and not http_info["saturated"]),
                        )
                    cwd = svc.get_live_cwd(pid)
                    add_check(
                        "live_cwd_binding",
                        bool(cwd and cwd.resolve() == resolved),
                        f"cwd={cwd}",
                        "Restart origin so live process binds to current runtime target.",
                    )

            if args.deep and manifest is not None and plist_doc is not None:
                plist_env = dict(plist_doc.get("EnvironmentVariables") or {})
                b1: dict[str, Any] | None = None
                try:
                    with timing.phase("layer_b_probe_b1"):
                        b1 = run_probe_b1(
                            runtime_dir=resolved,
                            server_argv=plist_doc["ProgramArguments"],
                            python_bin=py_path,
                            env_overrides=plist_env,
                            per_source_timeout=getattr(args, "probe_source_timeout", None),
                        )
                    add_check(
                        "layer_b_probe_b1",
                        True,
                        f"projects={b1['projects_checked']} bodies={b1.get('scanned_message_bodies', 0)} leaks={b1['redaction_leaks_found']}",
                    )
                except Exception as exc:
                    add_check("layer_b_probe_b1", False, str(exc))
                try:
                    with timing.phase("layer_b_probe_b2"):
                        b2 = run_probe_b2(
                            runtime_dir=resolved,
                            server_argv=plist_doc["ProgramArguments"],
                            python_bin=py_path,
                            reference_dir=profile_path.parent if profile_path else resolved.parent,
                            manifest=manifest,
                            env_overrides=plist_env,
                            extra_forbidden_roots=(
                                [Path(p) for p in b1["project_roots"]]
                                if (b1 and b1.get("project_roots_inventory_verified"))
                                else None
                            ),
                        )
                    b2_http_tag = (
                        f" http_contract=ok get_405={b2['stateless_get_rejected_405']}"
                        if b2.get("stateless_get_rejected_405") is not None
                        else " http_contract=ok"
                    )
                    add_check("layer_b_probe_b2", True, f"tier={b2['tier']} tools={b2['tool_count']}{b2_http_tag}")
                except Exception as exc:
                    add_check("layer_b_probe_b2", False, str(exc))

                pub_host = _read_public_hostname(plist_doc["ProgramArguments"])
                if pub_host and not args.skip_external_https:
                    try:
                        ext = probe_external_https(pub_host, timing=timing, opener=opener)
                        add_check("external_mcp_401", bool(ext.get("mcp_401_ok")), f"{ext['mcp_url']} HTTP {ext['unauthenticated_status']} (edge reachability)")
                        add_check("external_oauth_discovery", bool(ext.get("oauth_discovery_ok")), f"{ext['mcp_url']} RFC 9728 metadata OK")
                    except ExternalHttpsProbeError as exc:
                        add_check("external_mcp_401", exc.mcp_401_ok, f"mcp_401_ok={exc.mcp_401_ok}", "Verify Cloudflare Tunnel & origin.")
                        add_check(
                            "external_oauth_discovery",
                            exc.oauth_discovery_ok,
                            str(exc),
                            "Verify RFC 9728 /.well-known/oauth-protected-resource metadata & HTTPS_PROXY.",
                        )
                    except Exception as exc:
                        add_check("external_mcp_401", False, str(exc), "Verify Cloudflare Tunnel & HTTPS_PROXY.")
                        add_check("external_oauth_discovery", False, str(exc), "Verify RFC 9728 OAuth metadata.")

    all_ok = all(c["ok"] for c in checks)
    return {
        "ok": all_ok,
        "operation": "doctor",
        "checks": checks,
        "failed_count": sum(1 for c in checks if not c["ok"]),
        "timing": timing.to_dict(),
    }


# ---------------------------------------------------------------------------
# Subcommand 5b: verify (Standalone Zero-Mutation Verification, P2-07)
# ---------------------------------------------------------------------------

def cmd_verify(args: argparse.Namespace, *, service: ServiceController | None = None, opener=urllib.request.urlopen) -> dict[str, Any]:
    """Read-only verification of payload v2 auth, plist, live service binding, Split Layer B, and external HTTPS/OAuth."""
    resolve_probe_b1_source_timeout(getattr(args, "probe_source_timeout", None))
    timing = TimingTracker("verify", scenario="noop")
    svc = service or ServiceController(dry_run=True)
    checks: list[dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str, hint: str = "", *, warning: bool = False) -> None:
        item: dict[str, Any] = {"check": name, "ok": ok, "detail": detail}
        if warning:
            item["severity"] = "warning"
        if (not ok or warning) and hint:
            item["hint"] = hint
        checks.append(item)

    profile_path = Path(args.profile).expanduser().resolve()
    profile = _load_profile_dict(profile_path)
    repo_dir = Path(profile["repo_dir"]).expanduser().resolve()
    releases_path = Path(args.releases).expanduser().resolve() if args.releases else (repo_dir / "RELEASES.json")
    runtime_link = Path(_normalize_preserved_path(profile["runtime_dir"]))
    layout = detect_layout(runtime_link)
    resolved = runtime_link.resolve()
    py_path = Path(_normalize_preserved_path(profile["python_bin"]))
    skip_launchd = bool(getattr(args, "skip_launchd", False))

    matched_ver: str | None = None
    matched_release_entry: dict[str, Any] | None = None
    with timing.phase("sync_and_resolve"):
        st = profile_path.stat()
        add_check(
            "profile_permissions",
            (stat.S_IMODE(st.st_mode) & 0o077) == 0,
            f"mode={oct(stat.S_IMODE(st.st_mode))}",
            f"Run: chmod 600 \"{profile_path}\"",
        )
        releases_doc = load_releases_file(releases_path)
        add_check("releases_json", True, str(releases_path))
        ver = validate_python_312(py_path)
        add_check("python_version", True, f"{py_path} ({ver[0]}.{ver[1]}.{ver[2]})")

    manifest: dict[str, Any] | None = None
    plist_doc: dict[str, Any] | None = None
    with timing.phase("preflight"):
        try:
            manifest = verify_payload(
                resolved,
                ignore_top=("work",) if layout == "legacy_inplace" else (),
                verify_tool_schemas_python=py_path,
            )
            for k, ent in releases_doc["releases"].items():
                if ent.get("candidate_fingerprint") == manifest["content_fingerprint"]:
                    matched_ver = k
                    matched_release_entry = ent
                    break
            if matched_release_entry is not None:
                _verify_manifest_against_release_entry(manifest, matched_release_entry)
            add_check("runtime_payload", True, f"layout={layout} fp={manifest['content_fingerprint'][:12]}")
        except Exception as exc:
            add_check("runtime_payload", False, str(exc), "Re-run `upgrade --force` or `rollback`.")

        plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
        if plist_path and plist_path.is_file():
            try:
                plist_doc = plistlib.loads(plist_path.read_bytes())
                plist_info = validate_origin_plist_doc(plist_doc, plist_path)
                add_check("origin_plist", True, f"-B & ProcessType=Background verified ({plist_path.name})")
                if layout == "immutable_symlink":
                    env_w = (plist_doc.get("EnvironmentVariables") or {}).get("PETERS_MCP_WORK_DIR")
                    add_check(
                        "work_dir_env",
                        bool(env_w),
                        f"PETERS_MCP_WORK_DIR={env_w}",
                        "Set PETERS_MCP_WORK_DIR via `migrate-layout`.",
                    )
                if manifest is not None:
                    pmode, pdesc = _read_policy_descriptor(plist_info["argv"])
                    if pmode == "v2" and pdesc is not None:
                        check_policy_decode(resolved, pdesc, py_path)
                        add_check("policy_decode", True, f"v2 descriptor verified ({pdesc.name})")
                    run_candidate_check(resolved, plist_info["argv"], py_path, env_overrides=plist_info["env"])
                    add_check("candidate_check", True, "--check exited 0")
            except Exception as exc:
                add_check("origin_plist_and_check", False, str(exc), "Inspect origin plist & run_release.py --check.")
        else:
            add_check("origin_plist", False, f"Missing plist: {plist_path}", "Run `install` first.")

        if not skip_launchd:
            pid = svc.get_pid(profile.get("origin_label"))
            origin_port = int(profile.get("origin_port", DEFAULT_ORIGIN_PORT))
            expected_http = int(profile.get("expected_http_status", DEFAULT_EXPECTED_HTTP))
            http_info = svc.probe_http_loopback_state(
                profile.get("origin_host", DEFAULT_ORIGIN_HOST),
                origin_port,
                expected_http=expected_http,
            )
            http_code = http_info["http_status"]
            add_check("origin_service", bool(pid), f"pid={pid}", "Load origin LaunchAgent.")
            if http_info["saturated"]:
                add_check(
                    "loopback_http_401",
                    False,
                    f"http=503 (persistent_saturated; probes={http_info['statuses']})",
                    f"Origin persistent HTTP 503: Uvicorn limit_concurrency={ORIGIN_CONCURRENCY_LIMIT} saturated (check established connections and origin stderr log).",
                )
            elif http_info["transient_busy"]:
                add_check(
                    "loopback_http_401",
                    True,
                    f"http={http_code} (recovered after transient 503; probes={http_info['statuses']})",
                    "Momentary concurrency burst recovered on recheck.",
                    warning=True,
                )
            else:
                add_check("loopback_http_401", http_info["ready"], f"http={http_code}", "Check origin stderr log.")
            if pid:
                est_conns = getattr(svc, "get_established_tcp_count", lambda *_a, **_k: None)(pid, origin_port)
                if est_conns is not None:
                    headroom = max(0, ORIGIN_CONCURRENCY_LIMIT - est_conns)
                    elevated = est_conns >= ORIGIN_CONCURRENCY_WARN_THRESHOLD
                    add_check(
                        "origin_connection_headroom",
                        not http_info["saturated"],
                        (
                            f"established={est_conns}/{ORIGIN_CONCURRENCY_LIMIT} (headroom={headroom}, elevated load)"
                            if elevated
                            else f"established={est_conns}/{ORIGIN_CONCURRENCY_LIMIT} (headroom={headroom})"
                        ),
                        f"Active connections elevated ({est_conns}/{ORIGIN_CONCURRENCY_LIMIT}); advisory unless loopback is persistently saturated.",
                        warning=bool(elevated and not http_info["saturated"]),
                    )
                cwd = svc.get_live_cwd(pid)
                add_check(
                    "live_cwd_binding",
                    bool(cwd and cwd.resolve() == resolved),
                    f"cwd={cwd}",
                    "Restart origin so live process binds to current runtime target.",
                )

    probe_b1: dict[str, Any] | None = None
    probe_b2: dict[str, Any] | None = None
    ext_res: dict[str, Any] = {"skipped": True, "ok": False, "mcp_401_ok": None, "oauth_discovery_ok": None}
    if manifest is not None and plist_doc is not None:
        plist_env = dict(plist_doc.get("EnvironmentVariables") or {})
        try:
            with timing.phase("layer_b_probe_b1"):
                probe_b1 = run_probe_b1(
                    runtime_dir=resolved,
                    server_argv=plist_doc["ProgramArguments"],
                    python_bin=py_path,
                    env_overrides=plist_env,
                    per_source_timeout=getattr(args, "probe_source_timeout", None),
                )
            add_check(
                "layer_b_probe_b1",
                True,
                f"projects={probe_b1['projects_checked']} bodies={probe_b1.get('scanned_message_bodies', 0)} leaks={probe_b1['redaction_leaks_found']}",
            )
        except Exception as exc:
            add_check("layer_b_probe_b1", False, str(exc))

        try:
            with timing.phase("layer_b_probe_b2"):
                probe_b2 = run_probe_b2(
                    runtime_dir=resolved,
                    server_argv=plist_doc["ProgramArguments"],
                    python_bin=py_path,
                    reference_dir=profile_path.parent,
                    manifest=manifest,
                    env_overrides=plist_env,
                    extra_forbidden_roots=(
                        [Path(p) for p in probe_b1["project_roots"]]
                        if (probe_b1 and probe_b1.get("project_roots_inventory_verified"))
                        else None
                    ),
                )
            b2_http_tag = (
                f" http_contract=ok get_405={probe_b2['stateless_get_rejected_405']}"
                if probe_b2.get("stateless_get_rejected_405") is not None
                else " http_contract=ok"
            )
            add_check("layer_b_probe_b2", True, f"tier={probe_b2['tier']} tools={probe_b2['tool_count']}{b2_http_tag}")
        except Exception as exc:
            add_check("layer_b_probe_b2", False, str(exc))

        pub_host = _read_public_hostname(plist_doc["ProgramArguments"])
        if pub_host and not args.skip_external_https:
            try:
                ext_res = probe_external_https(pub_host, timing=timing, opener=opener)
                add_check("external_mcp_401", bool(ext_res.get("mcp_401_ok")), f"{ext_res['mcp_url']} HTTP {ext_res['unauthenticated_status']} (edge reachability)")
                add_check("external_oauth_discovery", bool(ext_res.get("oauth_discovery_ok")), f"{ext_res['mcp_url']} RFC 9728 metadata OK")
            except ExternalHttpsProbeError as exc:
                ext_res = {
                    "ok": False,
                    "mcp_401_ok": exc.mcp_401_ok,
                    "oauth_discovery_ok": exc.oauth_discovery_ok,
                    "error": str(exc),
                }
                add_check("external_mcp_401", exc.mcp_401_ok, f"mcp_401_ok={exc.mcp_401_ok}", "Verify Cloudflare Tunnel & origin.")
                add_check("external_oauth_discovery", exc.oauth_discovery_ok, str(exc), "Verify RFC 9728 OAuth metadata & HTTPS_PROXY.")
            except Exception as exc:
                ext_res = {"ok": False, "mcp_401_ok": False, "oauth_discovery_ok": False, "error": str(exc)}
                add_check("external_mcp_401", False, str(exc), "Verify Cloudflare Tunnel & HTTPS_PROXY.")
                add_check("external_oauth_discovery", False, str(exc), "Verify RFC 9728 OAuth metadata.")

    all_ok = all(c["ok"] for c in checks)
    return {
        "ok": all_ok,
        "operation": "verify",
        "host_id": profile["host_id"],
        "layout": layout,
        "active_version": matched_ver or (manifest.get("release_version") if manifest else None) or "custom",
        "active_fingerprint": manifest["content_fingerprint"] if manifest else None,
        "checks": checks,
        "failed_count": sum(1 for c in checks if not c["ok"]),
        "layer_b": {"probe_b1": probe_b1, "probe_b2": probe_b2, "external_https": ext_res},
        "timing": timing.to_dict(),
    }


# ---------------------------------------------------------------------------
# Subcommand 6: migrate-layout (Legacy runtime/ -> Immutable releases/ + symlinks)
# ---------------------------------------------------------------------------

def cmd_migrate_layout(args: argparse.Namespace, *, service: ServiceController | None = None) -> dict[str, Any]:
    timing = TimingTracker("migrate-layout", scenario="major_tier2")
    svc = service or ServiceController(dry_run=bool(args.dry_run))
    profile_path = Path(args.profile).expanduser().resolve()
    profile = _load_profile_dict(profile_path)
    repo_dir = Path(profile["repo_dir"]).expanduser().resolve()
    releases_path = Path(args.releases).expanduser().resolve() if args.releases else (repo_dir / "RELEASES.json")
    runtime_path = Path(_normalize_preserved_path(profile["runtime_dir"]))
    layout = detect_layout(runtime_path)
    skip_launchd = bool(getattr(args, "skip_launchd", False))
    ops_skip_live = bool(skip_launchd or svc.ops_skip_live_service_checks)

    if layout == "immutable_symlink":
        timing.scenario = "noop"
        return {
            "ok": True,
            "operation": "migrate-layout",
            "idempotent_noop": True,
            "layout": layout,
            "runtime_dir": str(runtime_path),
            "timing": timing.to_dict(),
        }

    base_dir = runtime_path.parent
    private_dir = profile_path.parent
    releases_root = base_dir / "releases"
    # P1-10: Keep ORIGINAL un-resolved runtime_path / "work" spelling so symlinked ancestors are caught!
    work_dir = runtime_path / "work"
    python_bin = Path(_normalize_preserved_path(profile["python_bin"]))
    origin_plist_path = Path(profile["origin_plist"]).expanduser().resolve() if profile.get("origin_plist") else None
    if origin_plist_path is None or not origin_plist_path.is_file():
        raise RuntimeError(f"Missing origin plist for migrate-layout: {origin_plist_path}")

    with timing.phase("preflight"):
        # P1-10: Refuse symlinked ancestor, symlinked runtime_path, or symlinked work_dir BEFORE ANY mutation!
        _validate_canonical_non_symlink_work_dir_readonly(work_dir)
        canonical_runtime = runtime_path.resolve()
        if canonical_runtime != runtime_path:
            raise RuntimeError(
                f"Refusing migrate-layout: runtime_dir is not canonical ({runtime_path} != {canonical_runtime})"
            )
        _clean_regular_ds_store(canonical_runtime)
        current_manifest = verify_payload(canonical_runtime, ignore_top=("work",))
        if not supports_work_dir_env(canonical_runtime, current_manifest):
            raise RuntimeError(
                "Refusing migrate-layout: current live runtime does not support PETERS_MCP_WORK_DIR. "
                "Upgrade to >= v0.6.6 in legacy layout first!"
            )
        releases_doc = load_releases_file(releases_path)
        ver = current_manifest.get("release_version")
        if not ver:
            for k, ent in releases_doc["releases"].items():
                if ent.get("candidate_fingerprint") == current_manifest["content_fingerprint"]:
                    ver = k
                    break
        ver = ver or "0.6.6"
        orig_plist_bytes = origin_plist_path.read_bytes()
        plist_doc = plistlib.loads(orig_plist_bytes)
        validate_origin_plist_doc(plist_doc, origin_plist_path)
        pre_tunnel_pid = None if skip_launchd else svc.get_pid(profile.get("tunnel_label"))

    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "operation": "migrate-layout",
            "from_layout": "legacy_inplace",
            "to_layout": "immutable_symlink",
            "version": ver,
            "fingerprint": current_manifest["content_fingerprint"],
            "releases_dir": str(releases_root / f"{ver}-{current_manifest['content_fingerprint'][:12]}"),
            "work_dir": str(work_dir),
            "timing": timing.to_dict(),
        }

    # P1-10: Canonical O_NOFOLLOW creation/tightening (os.fchmod(fd, 0o700)) BEFORE staging, backups, or --check!
    work_dir = ensure_canonical_private_work_dir(work_dir)

    # Stage current running release (excluding work/) into releases/<ver>-<fp12>
    tmp_copy = Path(tempfile.mkdtemp(prefix="peters-mig-copy-", dir=str(private_dir)))
    os.chmod(tmp_copy, 0o700)
    try:
        with timing.phase("stage_and_verify"):
            copy_runtime_as_rollback_bundle(canonical_runtime, tmp_copy / "bundle")
            staged_dir, staged_manifest = stage_immutable_release(tmp_copy / "bundle", releases_root, ver)
    finally:
        remove_tree_safe(tmp_copy)

    # Save pre-migration backups for emergency rollback-legacy
    backup_plist_path = private_dir / "pre-migration-origin.plist.bak"
    backup_profile_path = private_dir / "pre-migration-host-profile.json"
    legacy_state_path = private_dir / "pre-migration-legacy-state.json"
    atomic_write_bytes(backup_plist_path, orig_plist_bytes, mode=0o600)
    atomic_write_json(backup_profile_path, profile, mode=0o600)
    atomic_write_json(
        legacy_state_path,
        {
            "migrated_at_utc": utc_iso(),
            "legacy_runtime_dir": str(canonical_runtime),
            "work_dir": str(work_dir),
            "backup_plist_path": str(backup_plist_path),
            "backup_profile_path": str(backup_profile_path),
            "pre_migration_fingerprint": current_manifest["content_fingerprint"],
            "pre_migration_rollback_dir": profile.get("rollback_dir"),
        },
        mode=0o600,
    )

    # Build updated plist pointing at runtime/current + PETERS_MCP_WORK_DIR
    current_link = runtime_path / "current"
    previous_link = runtime_path / "previous"
    new_runtime_str = _normalize_preserved_path(current_link)
    new_plist = dict(plist_doc)
    new_argv = []
    old_rt_str = str(canonical_runtime)
    for tok in plist_doc["ProgramArguments"]:
        if tok == str(runtime_path / "run_release.py") or tok == f"{old_rt_str}/run_release.py":
            new_argv.append(f"{new_runtime_str}/run_release.py")
        else:
            new_argv.append(tok)
    new_plist["ProgramArguments"] = new_argv
    new_plist["WorkingDirectory"] = new_runtime_str
    env_vars = dict(plist_doc.get("EnvironmentVariables") or {})
    env_vars["PYTHONDONTWRITEBYTECODE"] = "1"
    env_vars["PETERS_MCP_WORK_DIR"] = str(work_dir)
    new_plist["EnvironmentVariables"] = env_vars

    # Validate --check on staged_dir with PETERS_MCP_WORK_DIR BEFORE mutating runtime/!
    with timing.phase("preflight"):
        run_candidate_check(staged_dir, new_argv, python_bin, env_overrides=env_vars)

    legacy_backup_dir = private_dir / "legacy-runtime-backup"
    moved_children: list[str] = []
    svc_info: dict[str, Any] = {"skipped": skip_launchd}
    try:
        with timing.phase("cutover_swap"):
            # Move legacy payload files out of runtime/ while leaving runtime/work/ 100% intact
            if legacy_backup_dir.exists():
                remove_tree_safe(legacy_backup_dir)
            ensure_private_dir(legacy_backup_dir, 0o700)
            for child in list(runtime_path.iterdir()):
                if child.name == "work":
                    continue
                shutil.move(str(child), str(legacy_backup_dir / child.name))
                moved_children.append(child.name)
            atomic_swap_symlink(previous_link, staged_dir)
            atomic_swap_symlink(current_link, staged_dir)
            atomic_write_bytes(origin_plist_path, plistlib.dumps(new_plist), mode=0o600)
            new_profile = dict(profile)
            new_profile["runtime_dir"] = new_runtime_str
            atomic_write_json(profile_path, new_profile, mode=0o600)

        if not skip_launchd:
            with timing.phase("origin_restart_and_drain"):
                svc_info = svc.restart_origin_and_verify(
                    label=profile["origin_label"],
                    plist_path=origin_plist_path,
                    host=profile.get("origin_host", DEFAULT_ORIGIN_HOST),
                    port=int(profile.get("origin_port", DEFAULT_ORIGIN_PORT)),
                    expected_runtime_dir=staged_dir.resolve(),
                    expected_status=int(profile.get("expected_http_status", DEFAULT_EXPECTED_HTTP)),
                    use_bootout_bootstrap=True,
                )
                post_tunnel_pid = svc.get_pid(profile.get("tunnel_label"))
                if pre_tunnel_pid is not None and post_tunnel_pid != pre_tunnel_pid:
                    raise RuntimeError(
                        f"Tunnel PID changed during migrate-layout: pre={pre_tunnel_pid} post={post_tunnel_pid}"
                    )
    except Exception as mig_exc:
        # Automatic rollback-on-failure: restore legacy runtime files, plist, profile, and origin service
        rb_err: str | None = None
        rb_svc_mig: dict[str, Any] = {"skipped": skip_launchd}
        try:
            for link_name in ("current", "previous"):
                lp = runtime_path / link_name
                if os.path.lexists(lp):
                    if os.path.islink(lp) or lp.is_file():
                        lp.unlink()
                    else:
                        remove_tree_safe(lp)
            for name in moved_children:
                src = legacy_backup_dir / name
                dst = runtime_path / name
                if os.path.lexists(src) and not os.path.lexists(dst):
                    shutil.move(str(src), str(dst))
            atomic_write_bytes(origin_plist_path, orig_plist_bytes, mode=0o600)
            atomic_write_json(profile_path, profile, mode=0o600)
            if not skip_launchd:
                rb_svc_mig = svc.restart_origin_and_verify(
                    label=profile["origin_label"],
                    plist_path=origin_plist_path,
                    host=profile.get("origin_host", DEFAULT_ORIGIN_HOST),
                    port=int(profile.get("origin_port", DEFAULT_ORIGIN_PORT)),
                    expected_runtime_dir=runtime_path.resolve(),
                    expected_status=int(profile.get("expected_http_status", DEFAULT_EXPECTED_HTTP)),
                    use_bootout_bootstrap=True,
                )
        except Exception as exc2:
            rb_err = str(exc2)
        observed_mig_fp = _observe_on_disk_fingerprint(runtime_path, "legacy_inplace")
        on_disk_restored = (observed_mig_fp == current_manifest["content_fingerprint"])
        service_check_skipped = bool(skip_launchd)
        serving_confirmed = bool(
            not service_check_skipped
            and rb_err is None
            and on_disk_restored
            and rb_svc_mig.get("healthy") is True
        )
        serving_status = (
            "skipped"
            if service_check_skipped
            else ("confirmed" if serving_confirmed else "unconfirmed")
        )
        auto_rolled_back = bool(
            rb_err is None and on_disk_restored and (service_check_skipped or serving_confirmed)
        )
        return {
            "ok": False,
            "operation": "migrate-layout",
            "auto_rolled_back": auto_rolled_back,
            "error": str(mig_exc),
            "rollback_error": rb_err,
            "intended_target_fingerprint": current_manifest["content_fingerprint"],
            "observed_on_disk_fingerprint": observed_mig_fp,
            "on_disk_restored": on_disk_restored,
            "service_check_skipped": service_check_skipped,
            "serving_status": serving_status,
            "serving_confirmed": serving_confirmed,
            "service": rb_svc_mig,
            "layout": "legacy_inplace" if on_disk_restored else "unknown",
            "timing": timing.to_dict(),
        }

    with timing.phase("ops_publish_and_render"):
        ops_res = call_ops_refresh(
            new_profile,
            releases_path=releases_path,
            skip_live_service_checks=ops_skip_live,
            no_materialize=True,
        )

    return {
        "ok": True,
        "operation": "migrate-layout",
        "layout": "immutable_symlink",
        "version": ver,
        "fingerprint": staged_manifest["content_fingerprint"],
        "release_dir": str(staged_dir),
        "runtime_dir": new_runtime_str,
        "work_dir": str(work_dir.resolve()),
        "legacy_state_path": str(legacy_state_path),
        "service": svc_info,
        "ops": {"ok": ops_res["ok"], "snapshot_seq": ops_res.get("snapshot_seq")},
        "timing": timing.to_dict(),
    }


# ---------------------------------------------------------------------------
# Subcommand 7: rollback-legacy (Emergency break-glass to <= v0.6.5 writable layout)
# ---------------------------------------------------------------------------

def cmd_rollback_legacy(args: argparse.Namespace, *, service: ServiceController | None = None) -> dict[str, Any]:
    timing = TimingTracker("rollback-legacy", scenario="major_tier2")
    svc = service or ServiceController(dry_run=bool(args.dry_run))
    profile_path = Path(args.profile).expanduser().resolve()
    profile = _load_profile_dict(profile_path)
    private_dir = profile_path.parent
    repo_dir = Path(profile["repo_dir"]).expanduser().resolve()
    releases_path = Path(args.releases).expanduser().resolve() if args.releases else (repo_dir / "RELEASES.json")
    legacy_state_path = private_dir / "pre-migration-legacy-state.json"
    if not legacy_state_path.is_file():
        raise RuntimeError(f"Missing pre-migration state metadata: {legacy_state_path}")
    legacy_state = json.loads(legacy_state_path.read_text(encoding="utf-8"))
    legacy_runtime_dir = Path(legacy_state["legacy_runtime_dir"])
    backup_plist_path = Path(legacy_state["backup_plist_path"])
    backup_profile_path = Path(legacy_state["backup_profile_path"])
    origin_plist_path = Path(profile["origin_plist"]).expanduser().resolve()
    skip_launchd = bool(getattr(args, "skip_launchd", False))
    ops_skip_live = bool(skip_launchd or svc.ops_skip_live_service_checks)

    with timing.phase("preflight"):
        if args.rollback_dir:
            source_bundle = Path(args.rollback_dir).expanduser().resolve()
        elif legacy_state.get("pre_migration_rollback_dir") and Path(legacy_state["pre_migration_rollback_dir"]).is_dir():
            source_bundle = Path(legacy_state["pre_migration_rollback_dir"]).resolve()
        elif (private_dir / "legacy-runtime-backup").is_dir():
            source_bundle = (private_dir / "legacy-runtime-backup").resolve()
        else:
            raise RuntimeError("No rollback bundle found; pass --rollback-dir explicitly.")
        rb_manifest = verify_payload(source_bundle)
        if not backup_plist_path.is_file() or not backup_profile_path.is_file():
            raise RuntimeError("Missing pre-migration plist or profile backup.")
        restored_plist_bytes = backup_plist_path.read_bytes()
        restored_profile = json.loads(backup_profile_path.read_text(encoding="utf-8"))
        pre_tunnel_pid = None if skip_launchd else svc.get_pid(profile.get("tunnel_label"))

    if args.dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "operation": "rollback-legacy",
            "target_layout": "legacy_inplace",
            "legacy_runtime_dir": str(legacy_runtime_dir),
            "source_bundle": str(source_bundle),
            "rollback_fingerprint": rb_manifest["content_fingerprint"],
            "timing": timing.to_dict(),
        }

    with timing.phase("cutover_swap"):
        # Remove current/previous symlinks inside runtime/, preserving runtime/work/!
        for link_name in ("current", "previous"):
            lp = legacy_runtime_dir / link_name
            if os.path.lexists(lp):
                if os.path.islink(lp) or lp.is_file():
                    lp.unlink()
                else:
                    remove_tree_safe(lp)
        sync_legacy_payload(source_bundle, legacy_runtime_dir)
        atomic_write_bytes(origin_plist_path, restored_plist_bytes, mode=0o600)
        atomic_write_json(profile_path, restored_profile, mode=0o600)

    svc_info: dict[str, Any] = {"skipped": skip_launchd}
    if not skip_launchd:
        with timing.phase("origin_restart_and_drain"):
            svc_info = svc.restart_origin_and_verify(
                label=restored_profile["origin_label"],
                plist_path=origin_plist_path,
                host=restored_profile.get("origin_host", DEFAULT_ORIGIN_HOST),
                port=int(restored_profile.get("origin_port", DEFAULT_ORIGIN_PORT)),
                expected_runtime_dir=legacy_runtime_dir.resolve(),
                expected_status=int(restored_profile.get("expected_http_status", DEFAULT_EXPECTED_HTTP)),
                use_bootout_bootstrap=True,
            )
            post_tunnel_pid = svc.get_pid(restored_profile.get("tunnel_label"))
            if pre_tunnel_pid is not None and post_tunnel_pid != pre_tunnel_pid:
                raise RuntimeError(f"Tunnel PID changed during rollback-legacy: pre={pre_tunnel_pid} post={post_tunnel_pid}")

    # Clear prior probe attestation consistently with `rollback` since runtime changed
    for out_raw in {profile.get("output_dir"), restored_profile.get("output_dir")}:
        if out_raw:
            att = Path(out_raw).expanduser().resolve() / ".local-host-probe.json"
            if att.exists():
                att.unlink()

    with timing.phase("ops_publish_and_render"):
        ops_res = call_ops_refresh(
            restored_profile,
            releases_path=releases_path,
            skip_live_service_checks=ops_skip_live,
            no_materialize=True,
        )

    return {
        "ok": True,
        "operation": "rollback-legacy",
        "layout": "legacy_inplace",
        "runtime_dir": str(legacy_runtime_dir),
        "active_fingerprint": rb_manifest["content_fingerprint"],
        "policy_preserved_untouched": True,
        "service": svc_info,
        "ops": {"ok": ops_res["ok"], "snapshot_seq": ops_res.get("snapshot_seq")},
        "timing": timing.to_dict(),
    }


# ---------------------------------------------------------------------------
# Human Formatting & CLI Entrypoint
# ---------------------------------------------------------------------------

def format_human_report(result: dict[str, Any]) -> str:
    lines: list[str] = []
    op = result.get("operation", "lifecycle")
    ok_badge = "OK" if result.get("ok") else "FAILED"
    lines.append(f"=== Peters MCP Lifecycle [{op}] : {ok_badge} ===")
    if result.get("dry_run"):
        lines.append("Mode: DRY-RUN (no files or services modified)")
    if result.get("version"):
        lines.append(f"Version: {result['version']}  Layout: {result.get('layout', '-')}")
    if result.get("active_fingerprint"):
        lines.append(f"Active Fingerprint: {result['active_fingerprint'][:16]}...")
    elif result.get("candidate_fingerprint"):
        lines.append(f"Candidate Fingerprint: {result['candidate_fingerprint'][:16]}...")
    if result.get("bundle_source"):
        fb = f" (fallback={result['fallback_reason']})" if result.get("fallback_reason") else ""
        lines.append(f"Bundle Source: {result['bundle_source']}{fb}")
    if isinstance(result.get("tier"), dict):
        t = result["tier"]
        lines.append(f"Upgrade Tier: {t.get('tier')}  Changed Domains: {', '.join(t.get('changed_domains') or ['none'])}")
    if result.get("error"):
        lines.append(f"Error: {result['error']}")
    if result.get("auto_rolled_back"):
        if result.get("service_check_skipped"):
            lines.append("Auto-Rollback: ON-DISK RESTORED (service check skipped; serving not confirmed; policy untouched)")
        elif result.get("serving_confirmed") is True:
            lines.append("Auto-Rollback: SUCCEEDED (previous release restored and serving confirmed; policy untouched)")
        else:
            lines.append("Auto-Rollback: ON-DISK RESTORED (previous release restored; policy untouched)")

    if isinstance(result.get("checks"), list):
        lines.append("")
        lines.append("Diagnostics:")
        for chk in result["checks"]:
            mark = "[PASS]" if chk["ok"] else "[FAIL]"
            lines.append(f"  {mark} {chk['check']}: {chk['detail']}")
            if chk.get("hint"):
                lines.append(f"         -> {chk['hint']}")

    timing = result.get("timing")
    if isinstance(timing, dict):
        ext = timing.get("external_wait_ms") or {}
        phases = timing.get("phases_ms") or {}
        lines.append("")
        lines.append(f"Timing Breakdown (scenario={timing.get('scenario')}, qos={timing.get('qos')}):")
        lines.append(f"  {'Total Wall Time':30s} {timing.get('total_wall_ms', 0.0):10.2f} ms")
        lines.append(f"  {'Mechanical Local Time':30s} {timing.get('mechanical_local_ms', 0.0):10.2f} ms")
        lines.append(f"  {'External Wait Total':30s} {ext.get('total', 0.0):10.2f} ms")
        for ek in EXTERNAL_WAIT_KEYS:
            val = ext.get(ek, 0.0)
            if val > 0.0:
                lines.append(f"    - {ek:26s} {val:10.2f} ms")
        lines.append("  Phases:")
        for pk in TIMING_PHASE_KEYS:
            val = phases.get(pk, 0.0)
            if val > 0.0:
                lines.append(f"    - {pk:26s} {val:10.2f} ms")

    if result.get("next_step"):
        lines.append("")
        lines.append(f"Next Step: {result['next_step']}")
    if isinstance(result.get("next_steps"), list) and result["next_steps"]:
        lines.append("")
        lines.append("Next Steps:")
        for step in result["next_steps"]:
            lines.append(f"  {step}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp_lifecycle.py",
        description="Universal zero-Agent-dependency install, atomic upgrade, rollback & diagnostics CLI for Peters MCP.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # install
    p_inst = sub.add_parser("install", help="First-time installation on any fresh macOS machine")
    p_inst.add_argument("--base-dir", help="Installation root directory (default: ~/peters-mcp)")
    p_inst.add_argument("--repo-dir", help="Local git clone directory (default: current repository)")
    p_inst.add_argument("--releases", help="Path to RELEASES.json")
    p_inst.add_argument("--version", help="Release version to install (default: current_stable)")
    p_inst.add_argument("--python", help="Python >= 3.12 interpreter path")
    p_inst.add_argument("--port", type=int, default=DEFAULT_ORIGIN_PORT)
    p_inst.add_argument("--host-id", help="Lowercase host identifier")
    p_inst.add_argument("--display-name", help="Human-friendly host display name")
    p_inst.add_argument("--server-name", help="Optional PETERS_MCP_SERVER_NAME for multi-host Gemini/ChatGPT clarity")
    p_inst.add_argument("--chatgpt-plugin-name", default="")
    p_inst.add_argument("--hostname", help="Cloudflare Access public DNS hostname")
    p_inst.add_argument("--team-domain", help="Cloudflare Access team origin (https://<team>.cloudflareaccess.com)")
    p_inst.add_argument("--aud", help="64-hex Cloudflare Access Application Audience tag")
    p_inst.add_argument("--allowed-email", action="append", default=[], help="Allowed Cloudflare Access email (repeatable)")
    p_inst.add_argument("--project", action="append", default=[], help="Authorized project root (`id=/path` or `/path`, repeatable)")
    p_inst.add_argument("--state-dir", help="Shared ops state directory (outside all project roots)")
    p_inst.add_argument("--output-dir", help="Local dashboard output directory")
    p_inst.add_argument("--origin-label", default=DEFAULT_ORIGIN_LABEL)
    p_inst.add_argument("--tunnel-label", default=DEFAULT_TUNNEL_LABEL)
    p_inst.add_argument("--launch-agents-dir", help="LaunchAgents directory override")
    p_inst.add_argument("--host-role", choices=("consumer", "producer"), default="consumer")
    p_inst.add_argument("--wheel-dir", help="Local pip wheel directory for offline venv install")
    p_inst.add_argument("--candidate-dir", help="Explicit verified candidate bundle directory")
    p_inst.add_argument("--release-base-url", help="GitHub Releases download base URL override")
    p_inst.add_argument("--yes", action="store_true", help="Non-interactive mode accepting defaults")
    p_inst.add_argument("--no-launchd", action="store_true", help="Stage plist without loading into launchd")
    p_inst.add_argument("--skip-venv", action="store_true", help="Reuse --python directly without creating .venv")
    p_inst.add_argument("--skip-external-https", action="store_true", help="Skip external Cloudflare HTTPS 401 probe")
    p_inst.add_argument("--probe-source-timeout", type=_parse_probe_source_timeout, default=None, help="Override Probe B1 per-source browse timeout in seconds")
    p_inst.add_argument("--offline", action="store_true", help="Build locally from git without GitHub Releases fetch")
    p_inst.add_argument("--dry-run", action="store_true")
    p_inst.add_argument("--json", action="store_true")

    # upgrade
    p_up = sub.add_parser("upgrade", help="Idempotent atomic upgrade with Split Layer B & auto-rollback guard")
    p_up.add_argument("--profile", required=True, help="Path to host-profile.local.json")
    p_up.add_argument("--version", help="Target version (default: current_stable)")
    p_up.add_argument("--releases", help="Path to RELEASES.json")
    p_up.add_argument("--candidate-dir", help="Explicit candidate bundle directory")
    p_up.add_argument("--release-base-url", help="GitHub Releases download base URL override")
    p_up.add_argument("--wheel-dir", help="Local pip wheel directory for Tier 2 venv updates")
    p_up.add_argument("--receipt", help="Upgrade receipt JSON path")
    p_up.add_argument("--offline", action="store_true", help="Skip GitHub Releases and build locally from git")
    p_up.add_argument("--skip-git-sync", action="store_true", help="Do not run git fetch before resolving")
    p_up.add_argument("--skip-external-https", action="store_true", help="Skip external Cloudflare HTTPS 401 probe")
    p_up.add_argument("--probe-source-timeout", type=_parse_probe_source_timeout, default=None, help="Override Probe B1 per-source browse timeout in seconds")
    p_up.add_argument("--skip-launchd", action="store_true", help="Sandbox mode without launchctl restart")
    p_up.add_argument("--force", action="store_true", help="Re-apply even if already on target fingerprint")
    p_up.add_argument("--yes", action="store_true")
    p_up.add_argument("--dry-run", action="store_true")
    p_up.add_argument("--json", action="store_true")

    # rollback
    p_rb = sub.add_parser("rollback", help="Safe rollback to previous verified release")
    p_rb.add_argument("--profile", required=True)
    p_rb.add_argument("--rollback-dir", help="Explicit rollback bundle directory")
    p_rb.add_argument("--releases", help="Path to RELEASES.json")
    p_rb.add_argument("--receipt", help="Rollback receipt JSON path")
    p_rb.add_argument("--skip-launchd", action="store_true")
    p_rb.add_argument("--yes", action="store_true")
    p_rb.add_argument("--dry-run", action="store_true")
    p_rb.add_argument("--json", action="store_true")

    # status
    p_st = sub.add_parser("status", help="Read-only live runtime & release status")
    p_st.add_argument("--profile", required=True)
    p_st.add_argument("--releases", help="Path to RELEASES.json")
    p_st.add_argument("--skip-launchd", action="store_true")
    p_st.add_argument("--json", action="store_true")

    # doctor
    p_doc = sub.add_parser("doctor", help="Zero-mutation health, permission & boundary diagnostics")
    p_doc.add_argument("--profile")
    p_doc.add_argument("--releases", help="Path to RELEASES.json")
    p_doc.add_argument("--deep", action="store_true", help="Also run Split Layer B probes (B1 + B2 + HTTPS)")
    p_doc.add_argument("--probe-source-timeout", type=_parse_probe_source_timeout, default=None, help="Override Probe B1 per-source browse timeout in seconds")
    p_doc.add_argument("--skip-external-https", action="store_true")
    p_doc.add_argument("--skip-launchd", action="store_true")
    p_doc.add_argument("--json", action="store_true")

    # verify (P2-07)
    p_ver = sub.add_parser("verify", help="Read-only payload, service binding, Split Layer B & HTTPS/OAuth verification")
    p_ver.add_argument("--profile", required=True)
    p_ver.add_argument("--releases", help="Path to RELEASES.json")
    p_ver.add_argument("--probe-source-timeout", type=_parse_probe_source_timeout, default=None, help="Override Probe B1 per-source browse timeout in seconds")
    p_ver.add_argument("--skip-external-https", action="store_true")
    p_ver.add_argument("--skip-launchd", action="store_true")
    p_ver.add_argument("--json", action="store_true")

    # migrate-layout
    p_mig = sub.add_parser("migrate-layout", help="Migrate legacy runtime/ to immutable releases/ + symlink swap")
    p_mig.add_argument("--profile", required=True)
    p_mig.add_argument("--releases", help="Path to RELEASES.json")
    p_mig.add_argument("--skip-launchd", action="store_true")
    p_mig.add_argument("--dry-run", action="store_true")
    p_mig.add_argument("--json", action="store_true")

    # rollback-legacy
    p_rbl = sub.add_parser("rollback-legacy", help="Emergency restore from immutable symlink layout back to legacy runtime/")
    p_rbl.add_argument("--profile", required=True)
    p_rbl.add_argument("--rollback-dir", help="Explicit legacy bundle directory (e.g. frozen v0.6.5)")
    p_rbl.add_argument("--releases", help="Path to RELEASES.json")
    p_rbl.add_argument("--skip-launchd", action="store_true")
    p_rbl.add_argument("--dry-run", action="store_true")
    p_rbl.add_argument("--json", action="store_true")

    return parser


def main(argv: list[str] | None = None, *, service: ServiceController | None = None, opener=urllib.request.urlopen) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "install":
            result = cmd_install(args, service=service, opener=opener)
        elif args.command == "upgrade":
            result = cmd_upgrade(args, service=service, opener=opener)
        elif args.command == "rollback":
            result = cmd_rollback(args, service=service)
        elif args.command == "status":
            result = cmd_status(args, service=service)
        elif args.command == "doctor":
            result = cmd_doctor(args, service=service, opener=opener)
        elif args.command == "verify":
            result = cmd_verify(args, service=service, opener=opener)
        elif args.command == "migrate-layout":
            result = cmd_migrate_layout(args, service=service)
        elif args.command == "rollback-legacy":
            result = cmd_rollback_legacy(args, service=service)
        else:
            raise RuntimeError(f"Unknown command: {args.command}")

        if getattr(args, "json", False):
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(format_human_report(result))
        return 0 if result.get("ok") else 1
    except Exception as exc:
        err_doc: dict[str, Any] = {"ok": False, "operation": getattr(args, "command", "unknown"), "error": str(exc)}
        if isinstance(exc, RollbackRecoveryError):
            err_doc.update(exc.details)
        if getattr(args, "json", False):
            print(json.dumps(err_doc, ensure_ascii=False, indent=2), file=sys.stderr)
        else:
            print(f"ERROR [{err_doc['operation']}]: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
