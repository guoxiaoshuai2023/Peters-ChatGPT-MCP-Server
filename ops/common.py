"""Shared atomic I/O, canonical hashing, path-exclusion boundary guards, and iCloud Drive helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from typing import Any

HOST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# Common macOS iCloud Drive / Finder conflict copy suffixes: "snapshot 2.json", "foo (2).json"
ICLOUD_CONFLICT_RE = re.compile(r"(?:\s+\d+|\s+\(\d+\)|\s+conflict[^/]*)\.[A-Za-z0-9]+$", re.IGNORECASE)
MAX_STATE_JSON_BYTES = 4 * 1024 * 1024

DEFAULT_OUTPUT_FILENAMES = (
    "dashboard.html",
    "acceptance-targets.json",
    ".observed-watermarks.json",
    ".local-inspect-status.json",
    ".local-host-probe.json",
    "last-inspect-error.local.txt",
)

HOST_ROLES = frozenset({"producer", "consumer"})
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def normalize_path_preserving_symlink(raw: str | Path) -> Path:
    """Normalize ~ and relative segments without dereferencing a final symlink (e.g. runtime/current, .venv/bin/python)."""
    return Path(os.path.abspath(os.path.expanduser(str(raw))))


def compute_ops_tool_provenance(ops_dir: Path | None = None) -> dict[str, Any]:
    """Compute deterministic ops/*.py source digest and best-effort Git commit provenance."""
    base = (ops_dir or Path(__file__).resolve().parent).resolve()
    repo_root = base.parent
    file_hashes: list[tuple[str, str]] = []
    for py_file in sorted(base.glob("*.py")):
        if py_file.is_file() and not py_file.is_symlink():
            file_hashes.append((py_file.name, sha256_bytes(py_file.read_bytes())))
    ops_files_sha = sha256_canonical(file_hashes)

    git_commit: str | None = None
    git_dirty: bool | None = None
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if head.returncode == 0:
            cand = head.stdout.strip()
            if re.fullmatch(r"[0-9a-f]{40}", cand):
                git_commit = cand
                st = subprocess.run(
                    ["git", "-C", str(repo_root), "status", "--porcelain", "--", "ops", "RELEASES.json"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if st.returncode == 0:
                    git_dirty = bool(st.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass

    return {
        "git_commit": git_commit,
        "git_dirty": git_dirty,
        "ops_files_sha256": ops_files_sha,
    }


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None, *, subsecond: bool = True) -> str:
    """Format UTC timestamp with microsecond precision by default for unambiguous event ordering."""
    value = (dt or utc_now()).astimezone(timezone.utc)
    if subsecond:
        return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError("Missing UTC timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp must include timezone: {value!r}")
    return dt.astimezone(timezone.utc)


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_canonical(obj: Any) -> str:
    return sha256_bytes(canonical_bytes(obj))


def validate_host_id(host_id: str) -> str:
    if not isinstance(host_id, str) or not HOST_ID_RE.fullmatch(host_id):
        raise ValueError(f"Invalid host_id {host_id!r}; expected lowercase [a-z0-9][a-z0-9_-]{{0,63}}")
    return host_id


def paths_overlap(a: Path, b: Path) -> bool:
    """Return True if resolved path a is equal to, ancestor of, or descendant of resolved path b."""
    ra = a.expanduser().resolve()
    rb = b.expanduser().resolve()
    return ra == rb or ra.is_relative_to(rb) or rb.is_relative_to(ra)


def _allow_parts(pattern: str) -> list[str]:
    raw = pattern[1:].strip("/")
    return [part.casefold() for part in raw.split("/") if part]


def catalog_path_excluded(rel_posix: str, patterns: tuple[str, ...] | list[str], *, positive_only: bool = False) -> bool:
    """Mirror versions/0.5.8/peters_mcp/catalog.py path_excluded semantics, including !allowlist rules."""
    if not patterns:
        return False
    parts = [part for part in rel_posix.strip("/").split("/") if part]
    if not parts:
        return False
    folded = [part.casefold() for part in parts]
    length = len(folded)
    for depth in range(1, length + 1):
        prefix = "/".join(folded[:depth])
        name = folded[depth - 1]
        matched_patterns: list[str] = []
        for pattern in patterns:
            if pattern.startswith("!"):
                if positive_only:
                    continue
                allow = _allow_parts(pattern)
                allow_len = len(allow)
                if allow_len and length >= allow_len and folded[:allow_len] == allow:
                    allow_prefix = "/".join(allow)
                    matched_patterns = [
                        pat_fold
                        for pat_fold in matched_patterns
                        if not (depth <= allow_len or fnmatchcase(allow_prefix, pat_fold))
                    ]
            else:
                pat_fold = pattern.casefold()
                if fnmatchcase(prefix, pat_fold) or fnmatchcase(name, pat_fold):
                    matched_patterns.append(pat_fold)
        if matched_patterns:
            return True
    return False


def check_target_boundary(
    target_path: Path,
    worktree_scopes: list[dict[str, Any]],
    *,
    allow_excluded_subdir: bool = False,
    forbid_overlap_with: Path | None = None,
    probe_filenames: tuple[str, ...] = DEFAULT_OUTPUT_FILENAMES,
) -> tuple[bool, list[str]]:
    """Verify target_path cannot be exposed via any authorized project root or valid worktree.

    - If forbid_overlap_with is provided, rejects any overlap with that directory (e.g. output_dir vs state_dir).
    - If allow_excluded_subdir is False (used for shared iCloud state_dir), ANY overlap with any
      project root or valid worktree root is rejected.
    - If allow_excluded_subdir is True (used for local output_dir), placing target_path inside a
      project root or worktree root is permitted ONLY when catalog_path_excluded excludes the
      directory AND every probe filename inside it (respecting !allowlist exceptions).
    """
    issues: list[str] = []
    resolved_target = target_path.expanduser().resolve()

    if forbid_overlap_with is not None and paths_overlap(resolved_target, forbid_overlap_with):
        issues.append("target_overlaps_forbidden_boundary")

    for scope in worktree_scopes:
        pid = scope.get("project_id") or "unknown"
        patterns = list(scope.get("exclude") or [])
        roots = list(scope.get("roots") or [])
        for raw_root in roots:
            wroot = Path(raw_root).expanduser().resolve()
            if not paths_overlap(resolved_target, wroot):
                continue
            if not allow_excluded_subdir:
                issues.append(f"overlaps_authorized_worktree:{pid}")
                continue
            # target_path must be strictly INSIDE wroot (never equal to or ancestor of wroot)
            if resolved_target == wroot or wroot.is_relative_to(resolved_target):
                issues.append(f"overlaps_authorized_worktree_root:{pid}")
                continue
            rel_dir = resolved_target.relative_to(wroot).as_posix()
            dir_excl = catalog_path_excluded(rel_dir, patterns)
            files_excl = all(
                catalog_path_excluded(f"{rel_dir}/{fname}", patterns)
                for fname in probe_filenames
            )
            if not (dir_excl and files_excl):
                issues.append(f"unexcluded_overlap_in_worktree:{pid}")

    return len(issues) == 0, sorted(set(issues))


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600, create_dir_mode: int = 0o700) -> None:
    if not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, create_dir_mode)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".ops-tmp-")
    try:
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), mode)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def atomic_write_json(path: Path, doc: dict[str, Any], *, mode: int = 0o600) -> None:
    payload = (json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_bytes(path, payload, mode=mode)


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


def read_json_strict(path: Path, *, max_bytes: int = MAX_STATE_JSON_BYTES) -> dict[str, Any]:
    """Read a regular non-symlink JSON object with bounded size."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink state file: {path}")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Not a regular file: {path}")
    if info.st_size > max_bytes:
        raise ValueError(f"State file exceeds {max_bytes} bytes: {path}")
    raw = path.read_bytes()
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return doc


def is_icloud_placeholder(name: str) -> bool:
    return name.startswith(".") and name.endswith(".icloud")


def icloud_placeholder_real_name(name: str) -> str:
    if is_icloud_placeholder(name):
        return name[1 : -len(".icloud")]
    return name


def try_materialize_icloud(path: Path, *, timeout_s: float = 5.0) -> bool:
    """Attempt best-effort macOS brctl download for an evicted .icloud stub."""
    brctl = shutil.which("brctl")
    if not brctl:
        return False
    try:
        subprocess.run([brctl, "download", str(path)], capture_output=True, text=True, timeout=timeout_s, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    real_path = path.parent / icloud_placeholder_real_name(path.name)
    return real_path.is_file() and not path.exists()


def verify_runtime_payload(root: Path, *, ignore_top: tuple[str, ...] = ("work",)) -> dict[str, Any]:
    """Byte-for-byte manifest check matching release_cutover.py guarantees."""
    root = root.resolve()
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise RuntimeError(f"Missing or symlinked manifest.json in {root}")
    manifest = json.loads(manifest_path.read_bytes())
    if not isinstance(manifest, dict):
        raise RuntimeError(f"Invalid manifest root object in {root}")
    rows = manifest.get("files")
    if not isinstance(rows, list) or not rows:
        raise RuntimeError(f"Invalid manifest files list in {root}")
    expected_map: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str) or not row["path"]:
            raise RuntimeError(f"Invalid manifest entry in {root}")
        rel = row["path"]
        if rel in expected_map:
            raise RuntimeError(f"Duplicate manifest entry: {rel}")
        expected_map[rel] = row

    actual_files: set[str] = set()
    for entry in root.rglob("*"):
        rel = entry.relative_to(root).as_posix()
        top = entry.relative_to(root).parts[0]
        if top in ignore_top:
            continue
        if entry.is_symlink():
            raise RuntimeError(f"Unexpected symlink inside runtime payload: {rel}")
        if "__pycache__" in entry.parts or entry.suffix == ".pyc":
            raise RuntimeError(f"Bytecode artifact pollutes runtime payload: {rel}")
        if entry.is_file():
            actual_files.add(rel)

    expected_all = set(expected_map) | {"manifest.json"}
    extra = sorted(actual_files - expected_all)
    missing = sorted(expected_all - actual_files)
    if extra or missing:
        raise RuntimeError(f"Runtime payload drift in {root}: extra={extra[:5]} missing={missing[:5]}")

    for rel, row in expected_map.items():
        data = (root / rel).read_bytes()
        if len(data) != row["bytes"] or sha256_bytes(data) != row["sha256"]:
            raise RuntimeError(f"Digest mismatch for {rel} in {root}")

    recomputed = sha256_bytes(
        json.dumps(rows, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    )
    if recomputed != manifest.get("content_fingerprint"):
        raise RuntimeError(f"Manifest content_fingerprint mismatch in {root}")

    # Validate optional manifest v2 cryptographic metadata when present (fail-closed on tampering).
    if manifest.get("manifest_schema_version") is not None:
        msv = manifest.get("manifest_schema_version")
        if type(msv) is not int or msv < 1:
            raise RuntimeError(f"Invalid manifest_schema_version in {root}: {msv!r}")
        if msv >= 2:
            req_sha = manifest.get("requirements_sha256")
            if not isinstance(req_sha, str) or not SHA256_RE.fullmatch(req_sha):
                raise RuntimeError(f"Invalid manifest requirements_sha256 in {root}")
            if "requirements.lock" in expected_map and expected_map["requirements.lock"]["sha256"] != req_sha:
                raise RuntimeError(f"Manifest requirements_sha256 mismatch in {root}")
            wiring_sha = manifest.get("server_wiring_digest")
            if not isinstance(wiring_sha, str) or not SHA256_RE.fullmatch(wiring_sha):
                raise RuntimeError(f"Invalid manifest server_wiring_digest in {root}")
            if "peters_mcp/server.py" in expected_map and expected_map["peters_mcp/server.py"]["sha256"] != wiring_sha:
                raise RuntimeError(f"Manifest server_wiring_digest mismatch in {root}")
            for field in ("code_fingerprint", "history_core_digest"):
                val = manifest.get(field)
                if not isinstance(val, str) or not SHA256_RE.fullmatch(val):
                    raise RuntimeError(f"Invalid manifest {field} in {root}")
            exp_proto = manifest.get("export_protocol_digest")
            if exp_proto is not None and (not isinstance(exp_proto, str) or not SHA256_RE.fullmatch(exp_proto)):
                raise RuntimeError(f"Invalid manifest export_protocol_digest in {root}")
            for map_field in ("tool_schema_digests", "domain_code_digests"):
                mapping = manifest.get(map_field)
                if not isinstance(mapping, dict) or not mapping or any(
                    not isinstance(k, str) or not isinstance(v, str) or not SHA256_RE.fullmatch(v)
                    for k, v in mapping.items()
                ):
                    raise RuntimeError(f"Invalid manifest {map_field} in {root}")
    return manifest
