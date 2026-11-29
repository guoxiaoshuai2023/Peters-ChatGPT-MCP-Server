"""Shared atomic I/O, canonical hashing, path safety, and iCloud Drive health helpers."""

from __future__ import annotations

from datetime import datetime, timezone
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


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    value = (dt or utc_now()).astimezone(timezone.utc)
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


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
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
    return manifest
