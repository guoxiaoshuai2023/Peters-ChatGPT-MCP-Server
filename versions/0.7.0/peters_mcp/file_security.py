"""Shared file security boundaries, deterministic text/encoding pipeline, and fast O_NOFOLLOW traversal.

Single source of truth imported by catalog.py, file_discovery.py, file_targets.py, and git_inspect.py
so sensitive-path, browser-profile, binary-format, encoding, and traversal invariants never drift.
"""

import codecs
from collections import OrderedDict, deque
from fnmatch import fnmatchcase
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import time
import unicodedata

from ._canonical import AccessError


# ---------------------------------------------------------------------------
# 1. Unified Security Boundaries
# ---------------------------------------------------------------------------

BLOCKED_NAMES = frozenset({
    # Core VCS / cloud / package / shell credential containers
    ".git", ".ssh", ".aws", ".azure", ".gnupg", ".npmrc", ".pypirc",
    ".netrc", ".kube", ".git-credentials",
    # Environment / shell / database / proxy secret files
    ".envrc", ".direnv", ".pgpass", ".htpasswd", ".dockercfg",
    ".s3cfg", ".my.cnf", ".vault-token", ".boto",
    # Standalone browser profile credential / session / state files
    "local state",
    "cookies", "cookies-journal", "cookies-wal", "cookies-shm",
    "login data", "login data-journal", "login data-wal", "login data-shm",
    "login data for account", "login data for account-journal",
    "login data for account-wal", "login data for account-shm",
    "secure preferences",
    "trust tokens", "trust tokens-journal", "trust tokens-wal", "trust tokens-shm",
    "network persistent state",
    "web data", "web data-journal", "web data-wal", "web data-shm",
    "logins.json", "key4.db", "cert9.db",
    "cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm", "cookies.sqlite-journal",
    "clientcertificates", "sessions_encrypted",
})

BLOCKED_EXACT_PATTERNS = frozenset({
    "id_rsa", "id_ed25519", "id_dsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519_sk",
    "credentials.json", "credentials.yaml", "credentials.yml", "credentials.toml",
    "secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml",
    "cookies.txt", "cookies.json",
    "kubeconfig", ".credentials.json", "oauth_creds.json", "google_accounts.json",
})

BLOCKED_SUFFIX_PATTERNS = (
    ".pem", ".key", ".p12", ".pfx", ".p8", ".token",
    ".keystore", ".jks", ".kdbx", ".ppk", ".ovpn",
    ".tfstate", ".tfstate.backup", ".tfvars",
    ".secret", ".secrets", ".kubeconfig",
)

BLOCKED_PREFIX_PATTERNS = (
    "id_rsa.", "id_ed25519.", "id_ecdsa.", "id_dsa.",
    "kubeconfig.",
)

BLOCKED_GLOB_PATTERNS = (
    "storage_state*.json", "storagestate*.json",
    "auth_state*.json", "authstate*.json",
    "service-account*.json", "service_account*.json",
)

# Publicly exported tuple preserving legacy interface (catalog / file_targets / file_discovery).
BLOCKED_PATTERNS = (
    "*.pem", "*.key", "*.p12", "*.pfx", "*.p8", "*.token",
    "*.keystore", "*.jks", "*.kdbx", "*.ppk", "*.ovpn",
    "*.tfstate", "*.tfstate.backup", "*.tfvars",
    "*.secret", "*.secrets", "*.kubeconfig",
    "id_rsa", "id_ed25519", "id_dsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519_sk",
    "id_rsa.*", "id_ed25519.*", "id_ecdsa.*", "id_dsa.*",
    "credentials.json", "credentials.yaml", "credentials.yml", "credentials.toml",
    "secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml",
    "cookies.txt", "cookies.json",
    "storage_state*.json", "storagestate*.json",
    "auth_state*.json", "authstate*.json",
    "kubeconfig", "kubeconfig.*",
    ".credentials.json", "oauth_creds.json", "google_accounts.json",
    "service-account*.json", "service_account*.json",
)

AUTH_PATHS = (
    (".docker", "config.json"),
    (".config", "gcloud", "application_default_credentials.json"),
    (".config", "gcloud", "legacy_credentials"),
    (".config", "gcloud", "credentials.db"),
    (".config", "gcloud", "access_tokens.db"),
    (".config", "gh", "hosts.yml"),
    (".config", "rclone", "rclone.conf"),
    (".claude", ".credentials.json"),
    (".claude", "credentials.json"),
    (".gemini", "oauth_creds.json"),
    (".gemini", "google_accounts.json"),
)

DB_SIDECARS = tuple(
    (*path[:-1], path[-1] + suffix)
    for path in AUTH_PATHS if path[-1].endswith(".db")
    for suffix in ("-wal", "-shm", "-journal")
)

ALL_AUTH_PATHS = AUTH_PATHS + DB_SIDECARS

_AUTH_BY_LEAF: dict[str, tuple[tuple[str, ...], ...]] = {}
for _ap in ALL_AUTH_PATHS:
    _AUTH_BY_LEAF.setdefault(_ap[-1], []).append(_ap)
_AUTH_BY_LEAF = {k: tuple(v) for k, v in _AUTH_BY_LEAF.items()}

CODEX_FIXED = frozenset({
    "auth.json", "sessions", "archived_sessions", "history.jsonl",
    "state_5.sqlite", "state_5.sqlite-wal", "state_5.sqlite-shm", "state_5.sqlite-journal",
})

SEARCH_SKIP_NAMES = frozenset({
    "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    ".next", ".nuxt", ".turbo", ".cache", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", ".nox", "coverage",
})

DISCOVERY_SKIP_NAMES = SEARCH_SKIP_NAMES - {"dist", "build"}

# Structural browser profile marker files/subdirs (case-folded for scandir, canonical for dir_fd stat).
_CHROME_PROFILE_SENSITIVE_MARKERS = frozenset({
    "cookies", "login data", "web data", "history", "network",
})
_CHROME_ROOT_CANONICAL = ("Local State", "Default", "First Run")
_CHROME_PROFILE_CANONICAL = ("Preferences", "Cookies", "Login Data", "Web Data", "History", "Network")
_FIREFOX_PROFILE_CANONICAL = ("key4.db", "logins.json", "cookies.sqlite", "places.sqlite")

ENV_SAFE_SUFFIXES = (".example", ".sample", ".template", ".md")
ENV_SAFE_ENDINGS = (".example.env", ".sample.env", ".template.env")


def fold_component(part: str) -> str:
    """Case-fold with NFKC normalization (fast-pathed for pure ASCII)."""
    if part.isascii():
        return part.lower()
    return unicodedata.normalize("NFKC", part).casefold()


def nfc_path_key(path: Path | str) -> tuple[str, ...]:
    """Canonical NFC casefolded path tuple matching private_roots._key / agent_history_policy._key."""
    p = path if isinstance(path, Path) else Path(path)
    out = []
    for part in p.parts:
        if part.isascii():
            out.append(part.lower())
        else:
            out.append(unicodedata.normalize("NFC", part.casefold()))
    return tuple(out)


def _is_env_sensitive(lower: str) -> bool:
    if lower == ".env":
        return True
    if lower.startswith(".env."):
        return not lower.endswith(ENV_SAFE_SUFFIXES)
    if lower.endswith(".env"):
        return not lower.endswith(ENV_SAFE_ENDINGS)
    return False


def _is_sensitive_name(lower: str) -> bool:
    if lower in BLOCKED_NAMES or lower in BLOCKED_EXACT_PATTERNS:
        return True
    if _is_env_sensitive(lower):
        return True
    if lower.endswith(BLOCKED_SUFFIX_PATTERNS):
        return True
    if lower.startswith(BLOCKED_PREFIX_PATTERNS):
        return True
    if any(fnmatchcase(lower, pat) for pat in BLOCKED_GLOB_PATTERNS):
        return True
    return False


def sensitive_reason_for_parts(parts: tuple[str, ...]) -> str | None:
    """Return a concise non-empty denial reason if any prefix of `parts` is a sensitive source, else None."""
    folded = [fold_component(p) for p in parts]
    for i, lower in enumerate(folded):
        auth_candidates = _AUTH_BY_LEAF.get(lower)
        if auth_candidates is not None:
            prefix = tuple(folded[:i + 1])
            for pattern in auth_candidates:
                if len(prefix) >= len(pattern) and prefix[-len(pattern):] == pattern:
                    return "Local authentication state is excluded."
        if _is_sensitive_name(lower):
            if _is_env_sensitive(lower):
                return "Environment credential files are excluded."
            return "Authentication/key/Git-internal source is excluded."
        if i and folded[i - 1] == ".codex" and lower in CODEX_FIXED:
            return "Codex internal state is not a project file interface."
    return None


def is_sensitive_parts(parts: tuple[str, ...]) -> bool:
    return sensitive_reason_for_parts(parts) is not None


def is_sensitive_step(folded_prefix: tuple[str, ...], child_lower: str) -> bool:
    """Incremental O(1) sensitivity check for a single child component under a verified parent prefix."""
    if _is_sensitive_name(child_lower):
        return True
    if folded_prefix and folded_prefix[-1] == ".codex" and child_lower in CODEX_FIXED:
        return True
    auth_candidates = _AUTH_BY_LEAF.get(child_lower)
    if auth_candidates is not None:
        full = (*folded_prefix, child_lower)
        for pattern in auth_candidates:
            if len(full) >= len(pattern) and full[-len(pattern):] == pattern:
                return True
    return False


def is_browser_profile_names(names_lower: set[str] | frozenset[str]) -> bool:
    """Zero-syscall structural browser-profile check on an in-memory set of casefolded directory entry names."""
    if "local state" in names_lower and (
        "default" in names_lower or "first run" in names_lower or bool(names_lower & _CHROME_PROFILE_SENSITIVE_MARKERS)
    ):
        return True
    if "preferences" in names_lower and bool(names_lower & _CHROME_PROFILE_SENSITIVE_MARKERS):
        return True
    if bool(names_lower & {"key4.db", "cert9.db"}) and bool(
        names_lower & {"logins.json", "prefs.js", "places.sqlite", "cookies.sqlite"}
    ):
        return True
    if "cookies.sqlite" in names_lower and "places.sqlite" in names_lower:
        return True
    return False


def _exists_at(dir_fd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        return True
    except OSError:
        return False


def is_browser_profile_dir(dir_fd: int) -> bool:
    """Fast structural check on an already-open dir_fd (~6.8 us) blocking Chrome/Chromium/Firefox profiles."""
    if _exists_at(dir_fd, "Local State") and (
        _exists_at(dir_fd, "Default") or _exists_at(dir_fd, "First Run")
        or any(_exists_at(dir_fd, marker) for marker in ("Cookies", "Login Data", "Web Data", "History", "Network"))
    ):
        return True
    if _exists_at(dir_fd, "Preferences") and any(
        _exists_at(dir_fd, marker) for marker in ("Cookies", "Login Data", "Web Data", "History", "Network")
    ):
        return True
    if (_exists_at(dir_fd, "key4.db") or _exists_at(dir_fd, "cert9.db")) and any(
        _exists_at(dir_fd, marker) for marker in ("logins.json", "prefs.js", "places.sqlite", "cookies.sqlite")
    ):
        return True
    if _exists_at(dir_fd, "cookies.sqlite") and _exists_at(dir_fd, "places.sqlite"):
        return True
    return False


def is_venv_dir_names(names_lower: set[str] | frozenset[str]) -> bool:
    """Detect PEP 405 Python virtual environments and Conda environments in-memory (0 extra syscalls)."""
    return "pyvenv.cfg" in names_lower or "conda-meta" in names_lower


def is_venv_dir_fd(dir_fd: int) -> bool:
    """Detect PEP 405 Python virtual environments or Conda environments via 1-2 fstatat checks."""
    return _exists_at(dir_fd, "pyvenv.cfg") or _exists_at(dir_fd, "conda-meta")


# ---------------------------------------------------------------------------
# 2. Format Classification, Magic Detection & Deterministic Encoding Pipeline
# ---------------------------------------------------------------------------

# Definite binary/media/archive/document/DB/compiled/weight extensions rejected in O(1) without open().
# Dual-mode suffixes (.stl, .plist, .bin, .dat, extensionless) stay OUT so FD sniffing distinguishes text vs binary.
DEFINITE_BINARY_SUFFIXES = frozenset({
    # Documents & office containers (served as originals via export_file)
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".odt", ".ods", ".odp", ".pages", ".numbers", ".key", ".epub", ".mobi",
    # Raster images & icons (note: .svg is XML text and intentionally NOT here)
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".icns",
    ".tif", ".tiff", ".heic", ".heif", ".avif", ".psd", ".raw", ".cr2", ".nef", ".exr", ".hdr",
    # Audio & video
    ".mp4", ".mov", ".mkv", ".webm", ".avi", ".m4v", ".flv", ".wmv", ".mpg", ".mpeg", ".ts_bin",
    ".mp3", ".wav", ".m4a", ".flac", ".ogg", ".opus", ".aac", ".wma", ".aiff", ".caf",
    # Archives & compressed containers
    ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".lz4", ".7z", ".rar",
    ".dmg", ".iso", ".pkg", ".deb", ".rpm", ".whl", ".egg", ".apk", ".ipa", ".jar", ".war", ".ear",
    # Databases & binary columnar / serialization / ML weights
    ".sqlite", ".sqlite3", ".sqlite-wal", ".sqlite-shm", ".sqlite-journal",
    ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal",
    ".db", ".db-wal", ".db-shm", ".db-journal", ".duckdb", ".mdb", ".ldb", ".sst",
    ".parquet", ".feather", ".arrow", ".orc", ".avro", ".hdf5", ".h5",
    ".npy", ".npz", ".pkl", ".pickle", ".joblib", ".sav",
    ".pt", ".pth", ".ckpt", ".onnx", ".safetensors", ".gguf", ".ggml", ".tflite", ".mlmodel",
    # Compiled code & binaries
    ".pyc", ".pyo", ".pyd", ".so", ".dylib", ".dll", ".exe", ".o", ".a", ".lib",
    ".obj_bin", ".wasm", ".class", ".beam", ".rlib", ".dSYM",
    # Fonts
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    # Binary 3D / CAD containers (note: .step/.gcode/.obj/ASCII .stl stay sniffable)
    ".3mf", ".glb", ".blend", ".blend1", ".fbx", ".usdz", ".usdc", ".c4d", ".max",
    # OS metadata
    ".ds_store",
})

# Expanded set of known text/source suffixes (used as a fast hint; unknown suffixes are sniffed on open FD).
TEXT_SUFFIXES = frozenset({
    ".md", ".mdx", ".txt", ".rst", ".adoc", ".org", ".tex", ".bib",
    ".py", ".pyi", ".pyx", ".pxd", ".pxi",
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
    ".json", ".jsonl", ".jsonc", ".json5", ".ndjson", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".config",
    ".csv", ".tsv", ".log", ".out", ".err", ".diff", ".patch", ".lock", ".sha256", ".md5",
    ".html", ".htm", ".xml", ".xhtml", ".svg", ".css", ".scss", ".sass", ".less", ".liquid", ".vue", ".svelte", ".astro",
    ".ejs", ".hbs", ".jinja", ".jinja2", ".j2", ".mustache", ".twig",
    ".sql", ".graphql", ".gql", ".proto", ".prisma", ".avsc",
    ".sh", ".zsh", ".bash", ".fish", ".csh", ".ps1", ".bat", ".cmd",
    ".go", ".rs", ".java", ".kt", ".kts", ".scala", ".swift", ".dart", ".zig", ".nim", ".v", ".ex", ".exs", ".erl", ".hrl",
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".m", ".mm", ".cu", ".cuh", ".metal", ".glsl", ".wgsl", ".hlsl", ".osl",
    ".cs", ".fs", ".rb", ".php", ".pl", ".pm", ".lua", ".r", ".jl", ".tcl", ".f", ".f90", ".f95",
    ".cmake", ".mk", ".gradle", ".bazel", ".bzl", ".nix", ".tf", ".hcl", ".dockerfile",
    ".ipynb", ".mermaid", ".mmd", ".mdc", ".properties", ".plist", ".srt", ".vtt", ".ass", ".otio", ".step", ".stp", ".gcode",
})

TEXT_NAMES = frozenset({
    "readme", "license", "notice", "copying", "authors", "changelog", "history", "todo",
    "dockerfile", "containerfile", "makefile", "gnumakefile", "justfile", "rakefile",
    "gemfile", "brewfile", "procfile", "vagrantfile", "codeowners", "sha256sums", "md5sums",
    ".gitignore", ".gitattributes", ".gitmodules", ".dockerignore", ".editorconfig",
    ".prettierignore", ".eslintignore", ".prettierrc", ".eslintrc", ".babelrc", ".nvmrc",
    ".python-version", ".node-version", ".tool-versions", ".windsurfrules", ".cursorrules",
})

# Binary magic prefixes checked on head[:64] before text/encoding decoding.
_MAGIC_PREFIXES: tuple[tuple[bytes, str], ...] = (
    (b"%PDF-", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"PK\x07\x08", "zip"),
    (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"bplist00", "bplist"),
    (b"\x7fELF", "elf"),
    (b"\xcf\xfa\xed\xfe", "macho"),
    (b"\xce\xfa\xed\xfe", "macho"),
    (b"\xfe\xed\xfa\xcf", "macho"),
    (b"\xfe\xed\xfa\xce", "macho"),
    (b"\xca\xfe\xba\xbe", "macho_fat"),
    (b"wOF2", "woff2"),
    (b"wOFF", "woff"),
    (b"\x00asm", "wasm"),
    (b"glTF", "glb"),
    (b"OggS", "ogg"),
    (b"fLaC", "flac"),
    (b"ID3", "mp3"),
    (b"\x1a\x45\xdf\xa3", "webm_mkv"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2"),
    (b"\x93NUMPY", "npy"),
    (b"PAR1", "parquet"),
)

# Printable ASCII + allowed control chars (\t, \n, \r, \f, \x1b) + all high bytes >= 0x80 (UTF-8 / multibyte).
_GOOD_TEXT_BYTES = bytes([9, 10, 12, 13, 27, *range(32, 127), *range(128, 256)])
_CTRL_RATIO_LIMIT = 0.02

# Allowed explicit encoding parameter values (normalized canonical names).
EXPLICIT_ENCODING_MAP = {
    "auto": "auto",
    "utf-8": "utf-8",
    "utf8": "utf-8",
    "utf-8-sig": "utf-8-sig",
    "utf-16": "utf-16",
    "utf-16-le": "utf-16-le",
    "utf-16-be": "utf-16-be",
    "utf-32": "utf-32",
    "utf-32-le": "utf-32-le",
    "utf-32-be": "utf-32-be",
    "gb18030": "gb18030",
    "gbk": "gbk",
    "gb2312": "gb18030",
    "big5": "big5",
    "shift_jis": "shift_jis",
    "shift-jis": "shift_jis",
    "sjis": "shift_jis",
    "euc-jp": "euc-jp",
    "euc-kr": "euc-kr",
    "iso-8859-1": "iso-8859-1",
    "latin-1": "iso-8859-1",
    "latin1": "iso-8859-1",
    "cp1252": "cp1252",
    "windows-1252": "cp1252",
    "utf-8-replace": "utf-8-replace",
}

# Safe allowlist for declared coding headers (PEP 263 / XML / HTML) — excludes raw binary/meta codecs.
_DECLARED_CODEC_MAP = {k: v for k, v in EXPLICIT_ENCODING_MAP.items() if v not in ("auto", "utf-8-replace")}
_DECLARED_CODEC_MAP.update({
    "ascii": "ascii",
    "us-ascii": "ascii",
    "utf_8": "utf-8",
    "utf_16": "utf-16",
    "utf_16_le": "utf-16-le",
    "utf_16_be": "utf-16-be",
    "utf_32": "utf-32",
    "iso8859-1": "iso-8859-1",
    "iso_8859_1": "iso-8859-1",
    "iso-8859-2": "iso-8859-2",
    "iso-8859-15": "iso-8859-15",
    "cp1250": "cp1250",
    "cp1251": "cp1251",
    "windows-1251": "cp1251",
    "koi8-r": "koi8-r",
    "euc_jp": "euc-jp",
    "euc_kr": "euc-kr",
})

_PEP263_RE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)", re.ASCII)
_XML_ENC_RE = re.compile(rb"<\?xml\b[^>]{0,200}\bencoding\s*=\s*['\"]([A-Za-z0-9._-]+)['\"]", re.I | re.ASCII)
_HTML_CHARSET_RE = re.compile(
    rb"<meta\b[^>]{0,200}\b(?:charset\s*=\s*['\"]?([A-Za-z0-9._-]+)|content\s*=\s*['\"][^'\"]{0,120}\bcharset=([A-Za-z0-9._-]+))",
    re.I | re.ASCII,
)

FULL_HASH_MAX_BYTES = 8 * 1024 * 1024
MAX_STREAM_FILE_BYTES = 512 * 1024 * 1024
WINDOW_MAX_BYTES = 256 * 1024
MAX_LINE_SCAN_BYTES = 64 * 1024 * 1024
MAX_OUTLINE_FILE_BYTES = 2 * 1024 * 1024


def is_definite_binary_path(path: str | Path) -> bool:
    """O(1) zero-open check for known binary/media/document/archive/DB extensions."""
    name = Path(path).name.casefold()
    if name == ".ds_store":
        return True
    if name.endswith((
        ".sqlite-wal", ".sqlite-shm", ".sqlite-journal",
        ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal",
        ".db-wal", ".db-shm", ".db-journal",
    )):
        return True
    suffix = Path(name).suffix
    return suffix in DEFINITE_BINARY_SUFFIXES


def is_known_text_path(path: str | Path) -> bool:
    """Fast filename hint for well-known text/code formats."""
    name = Path(path).name.casefold()
    return (
        Path(name).suffix in TEXT_SUFFIXES
        or name in TEXT_NAMES
        or (name.startswith(".env.") and name.endswith(ENV_SAFE_SUFFIXES))
        or name.endswith(ENV_SAFE_ENDINGS)
    )


def detect_binary_magic(head: bytes) -> str | None:
    """Return detected binary container label if `head` begins with a known binary magic signature."""
    if not head:
        return None
    for prefix, label in _MAGIC_PREFIXES:
        if head.startswith(prefix):
            return label
    # RIFF....WAVE / WEBP / AVI
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] in (b"WAVE", b"WEBP", b"AVI "):
        return head[8:12].decode("ascii").strip().lower()
    # ISO BMFF (MP4 / MOV / HEIC / AVIF): bytes 4..8 == b'ftyp'
    if len(head) >= 12 and head[4:8] == b"ftyp":
        return "iso_bmff"
    return None


def bad_control_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    bad = len(data.translate(None, _GOOD_TEXT_BYTES))
    return bad / len(data)


def detect_bom(head: bytes) -> tuple[str | None, int]:
    """Return `(codec_name, bom_byte_length)` if head begins with a deterministic Unicode BOM."""
    if head.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32-le", 4
    if head.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32-be", 4
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig", 3
    if head.startswith(b"\xff\xfe"):
        return "utf-16-le", 2
    if head.startswith(b"\xfe\xff"):
        return "utf-16-be", 2
    return None, 0


def detect_declared_encoding(head: bytes) -> str | None:
    """Detect an explicit, reliable encoding declaration (PEP 263 / XML / HTML) in head[:512]."""
    sample = head[:512]
    # 1. PEP 263 on lines 1-2
    lines = sample.splitlines()[:2]
    for line in lines:
        m = _PEP263_RE.match(line)
        if m:
            raw_name = m.group(1).decode("ascii", "ignore").lower()
            mapped = _DECLARED_CODEC_MAP.get(raw_name)
            if mapped:
                return mapped
    # 2. XML declaration near start
    stripped = sample.lstrip()
    if stripped.startswith(b"<?xml"):
        m = _XML_ENC_RE.search(stripped[:256])
        if m:
            raw_name = m.group(1).decode("ascii", "ignore").lower()
            mapped = _DECLARED_CODEC_MAP.get(raw_name)
            if mapped:
                return mapped
    # 3. HTML <meta charset=...>
    if b"<meta" in sample.lower():
        m = _HTML_CHARSET_RE.search(sample)
        if m:
            raw_name = (m.group(1) or m.group(2) or b"").decode("ascii", "ignore").lower()
            mapped = _DECLARED_CODEC_MAP.get(raw_name)
            if mapped:
                return mapped
    return None


def _is_valid_utf8_prefix(sample: bytes) -> bool:
    if not sample:
        return True
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        # Handle a valid multibyte UTF-8 sequence split at the 8 KiB sniff boundary.
        for trim in (1, 2, 3):
            if len(sample) > trim:
                try:
                    sample[:-trim].decode("utf-8")
                    # Confirm trimmed tail starts a plausible multibyte sequence (lead byte 0xC2..0xF4).
                    tail = sample[-trim:]
                    if 0xC2 <= tail[0] <= 0xF4 and all(0x80 <= b <= 0xBF for b in tail[1:]):
                        return True
                except UnicodeDecodeError:
                    pass
        return False


def _validate_decoded_text_controls(text: str) -> None:
    if "\x00" in text:
        raise AccessError("Binary content is not supported.", code="unsupported_format")
    if text:
        # Check sample of first 4096 chars for abnormal control density.
        sample = text[:4096]
        bad = sum(1 for ch in sample if ord(ch) < 32 and ch not in "\t\n\r\f\x1b")
        if bad / len(sample) > _CTRL_RATIO_LIMIT:
            raise AccessError("Binary content is not supported.", code="unsupported_format")


def resolve_encoding_for_head(head: bytes, requested_encoding: str = "auto") -> tuple[str, str, int, bool]:
    """Deterministic 5-stage encoding resolver (NO heuristic GB18030 guessing).

    Returns `(codec, encoding_basis, bom_len, is_lossy)` where `codec` is a Python codec name
    (for `"utf-8-replace"`, returns `"utf-8"` with `is_lossy=True`).
    """
    if not isinstance(requested_encoding, str) or not requested_encoding:
        raise AccessError("encoding must be a non-empty string.", code="invalid_encoding")
    norm_req = EXPLICIT_ENCODING_MAP.get(requested_encoding.strip().lower())
    if norm_req is None:
        raise AccessError(
            "Unsupported encoding parameter. Use 'auto' or a supported stdlib encoding "
            "(utf-8, utf-8-sig, utf-16, utf-16-le, utf-16-be, utf-32, gb18030, gbk, big5, shift_jis, "
            "euc-jp, euc-kr, iso-8859-1, cp1252, utf-8-replace).",
            code="invalid_encoding",
        )

    # Stage 0: Always reject known binary container magic headers first.
    magic = detect_binary_magic(head)
    if magic is not None:
        raise AccessError(
            f"Binary or non-text file (detected: {magic}). Use export_file for originals.",
            code="unsupported_format",
        )

    # Explicit non-auto encoding selected by caller.
    if norm_req != "auto":
        bom_codec, bom_len = detect_bom(head)
        if norm_req == "utf-8-replace":
            if b"\x00" in head or bad_control_ratio(head) > _CTRL_RATIO_LIMIT:
                raise AccessError("Binary content is not supported.", code="unsupported_format")
            return "utf-8", "explicit_lossy", (3 if bom_codec == "utf-8-sig" else 0), True
        is_wide = norm_req.startswith(("utf-16", "utf-32"))
        if not is_wide:
            if b"\x00" in head or bad_control_ratio(head) > _CTRL_RATIO_LIMIT:
                raise AccessError("Binary content is not supported.", code="unsupported_format")
        effective_bom = bom_len if (bom_codec is not None and (
            bom_codec == norm_req or (norm_req in ("utf-16", "utf-32") and bom_codec.startswith(norm_req))
        )) else 0
        # For explicit utf-16 / utf-32 with BOM, bind exact endian codec so windowed pread slices work cleanly.
        if norm_req in ("utf-16", "utf-32") and bom_codec and bom_codec.startswith(norm_req):
            return bom_codec, "explicit", effective_bom, False
        return norm_req, "explicit", effective_bom, False

    # Stage 1: Deterministic BOM (checked BEFORE NUL gate because UTF-16/UTF-32 contain 0x00 bytes).
    bom_codec, bom_len = detect_bom(head)
    if bom_codec is not None:
        sample = head[bom_len:]
        if bom_codec.startswith("utf-16"):
            sample = sample[: len(sample) - (len(sample) % 2)]
            if len(sample) >= 2:
                last_cu = int.from_bytes(sample[-2:], "little" if bom_codec.endswith("le") else "big")
                if 0xD800 <= last_cu <= 0xDBFF:
                    sample = sample[:-2]
        elif bom_codec.startswith("utf-32"):
            sample = sample[: len(sample) - (len(sample) % 4)]
        try:
            if bom_codec == "utf-8-sig":
                if b"\x00" in sample or bad_control_ratio(sample) > _CTRL_RATIO_LIMIT:
                    raise AccessError("Binary content is not supported.", code="unsupported_format")
                if not _is_valid_utf8_prefix(sample):
                    raise UnicodeDecodeError("utf-8", sample, 0, 1, "invalid")
            else:
                decoded = sample.decode(bom_codec)
                _validate_decoded_text_controls(decoded)
        except UnicodeDecodeError:
            raise AccessError(
                f"File has a {bom_codec} BOM but invalid encoded bytes.",
                code="unsupported_encoding",
            ) from None
        return bom_codec, "bom", bom_len, False

    # Stage 2: Binary gate (NUL byte or >2% abnormal control bytes).
    if b"\x00" in head or bad_control_ratio(head) > _CTRL_RATIO_LIMIT:
        raise AccessError("Binary content is not supported.", code="unsupported_format")

    # Stage 3: Reliable explicit encoding header in head[:512] (PEP 263 / XML / HTML).
    # Checked BEFORE defaulting pure-ASCII prefixes to UTF-8 so a cp1252/latin-1/gb18030
    # file with >8 KiB of leading ASCII comments still honors its explicit declaration.
    declared = detect_declared_encoding(head)
    if declared is not None:
        if declared == "utf-8":
            if not _is_valid_utf8_prefix(head):
                raise AccessError(
                    "File declares UTF-8 encoding but contains invalid UTF-8 bytes.",
                    code="unsupported_encoding",
                )
            return "utf-8", "declared_header", 0, False
        sample = head
        decoded_decl = None
        for trim in range(0, min(4, len(sample) + 1)):
            cand = sample[:-trim] if trim else sample
            try:
                decoded_decl = cand.decode(declared)
                break
            except UnicodeDecodeError:
                continue
        if decoded_decl is None:
            raise AccessError(
                f"File declares {declared} encoding but contains invalid encoded bytes.",
                code="unsupported_encoding",
            )
        _validate_decoded_text_controls(decoded_decl)
        return declared, "declared_header", 0, False

    # Stage 4: Strict UTF-8 fast path (covers ~99.996% of undeclared text/code files).
    if _is_valid_utf8_prefix(head):
        return "utf-8", "utf-8", 0, False

    # Stage 5: Honest fail — NO heuristic GB18030 / CP1252 guessing.
    raise AccessError(
        "Encoding could not be determined reliably as UTF-8, BOM, or declared header. "
        "Pass an explicit encoding (e.g. gb18030, cp1252, iso-8859-1, or utf-8-replace) if appropriate.",
        code="unsupported_encoding",
    )


# ---------------------------------------------------------------------------
# 2b. Exact Raw-Byte Span Decoding & Alignment for Streaming / Windowed Reads
# ---------------------------------------------------------------------------

def _utf8_replace_spans(data: bytes) -> list[tuple[str, int, int, int]]:
    """Decode `data` under WHATWG utf-8-replace, returning `(text_chunk, raw_start, raw_end, replacements)`."""
    spans: list[tuple[str, int, int, int]] = []
    n = len(data)
    pos = 0
    while pos < n:
        try:
            text = data[pos:].decode("utf-8")
            if text:
                spans.append((text, pos, n, 0))
            break
        except UnicodeDecodeError as exc:
            valid_end = pos + exc.start
            if valid_end > pos:
                spans.append((data[pos:valid_end].decode("utf-8"), pos, valid_end, 0))
            bad_end = pos + exc.end
            # Advance by the maximal valid-prefix subpart (Python's UnicodeDecodeError.end already implements WHATWG).
            spans.append(("\ufffd", valid_end, bad_end, 1))
            pos = bad_end
    return spans


def _decode_prefix_exact(data: bytes, codec: str, limit_chars: int, is_lossy: bool, *, at_eof: bool) -> tuple[str, int, int]:
    """Decode up to `limit_chars` characters from the start of `data`.

    Returns `(text, consumed_raw_bytes, replacement_count)` where `consumed_raw_bytes` is the EXACT
    number of on-disk bytes corresponding to `text` (never drifting under `utf-8-replace`).
    """
    if not data or limit_chars <= 0:
        return "", 0, 0
    if is_lossy:
        work = data
        if not at_eof:
            # Trim incomplete trailing UTF-8 lead sequence if valid prefix exists at end of buffer.
            for trim in (1, 2, 3):
                if len(work) >= trim:
                    tail = work[-trim:]
                    if 0xC2 <= tail[0] <= 0xF4 and all(0x80 <= b <= 0xBF for b in tail[1:]):
                        expected = 2 if tail[0] < 0xE0 else (3 if tail[0] < 0xF0 else 4)
                        if trim < expected:
                            work = work[:-trim]
                            break
        out_parts: list[str] = []
        chars = 0
        consumed = 0
        replacements = 0
        for chunk_txt, raw_start, raw_end, rep in _utf8_replace_spans(work):
            if chars >= limit_chars:
                break
            rem = limit_chars - chars
            if len(chunk_txt) <= rem:
                out_parts.append(chunk_txt)
                chars += len(chunk_txt)
                consumed = raw_end
                replacements += rep
            else:
                sub = chunk_txt[:rem]
                out_parts.append(sub)
                chars += len(sub)
                consumed = raw_start + len(sub.encode("utf-8"))
                break
        return "".join(out_parts), consumed, replacements

    work = data
    if not at_eof:
        if codec in ("utf-8", "utf-8-sig"):
            for trim in (1, 2, 3):
                if len(work) >= trim:
                    tail = work[-trim:]
                    if 0xC2 <= tail[0] <= 0xF4 and all(0x80 <= b <= 0xBF for b in tail[1:]):
                        expected = 2 if tail[0] < 0xE0 else (3 if tail[0] < 0xF0 else 4)
                        if trim < expected:
                            work = work[:-trim]
                            break
        elif codec.startswith("utf-16"):
            work = _align_utf16_window(work, codec)
        elif codec.startswith("utf-32"):
            work = work[: len(work) - (len(work) % 4)]
        else:
            # Trim 0..3 trailing bytes if a multi-byte sequence was split at window boundary.
            for trim in range(0, min(4, len(work) + 1)):
                cand = work[:-trim] if trim else work
                try:
                    cand.decode(codec)
                    work = cand
                    break
                except UnicodeDecodeError:
                    continue
    try:
        full_text = work.decode(codec)
    except UnicodeDecodeError as exc:
        raise AccessError(
            f"[unsupported_encoding] File is not valid {codec} text.",
            code="unsupported_encoding",
        ) from exc
    _validate_decoded_text_controls(full_text)
    if len(full_text) <= limit_chars:
        return full_text, len(work), 0
    sliced = full_text[:limit_chars]
    # Re-encode strictly with the non-BOM codec to obtain exact consumed byte span.
    raw_codec = "utf-8" if codec == "utf-8-sig" else codec
    return sliced, len(sliced.encode(raw_codec)), 0


def _decode_suffix_exact(data: bytes, limit_chars: int, is_lossy: bool) -> tuple[str, int, int]:
    """Decode up to `limit_chars` trailing characters from UTF-8 `data` (used by `mode='tail'`).

    Returns `(text, start_raw_offset_in_data, replacement_count)` with exact raw byte start.
    """
    if not data or limit_chars <= 0:
        return "", len(data), 0
    if is_lossy:
        spans = _utf8_replace_spans(data)
        total_chars = sum(len(s[0]) for s in spans)
        if total_chars <= limit_chars:
            return "".join(s[0] for s in spans), 0, sum(s[3] for s in spans)
        skip = total_chars - limit_chars
        out_parts: list[str] = []
        start_raw = len(data)
        replacements = 0
        for chunk_txt, raw_start, raw_end, rep in spans:
            if skip >= len(chunk_txt):
                skip -= len(chunk_txt)
                continue
            if skip > 0:
                prefix = chunk_txt[:skip]
                sub = chunk_txt[skip:]
                start_raw = raw_start + len(prefix.encode("utf-8"))
                out_parts.append(sub)
                skip = 0
            else:
                if not out_parts:
                    start_raw = raw_start
                out_parts.append(chunk_txt)
                replacements += rep
        return "".join(out_parts), start_raw, replacements

    try:
        full_text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AccessError("[unsupported_encoding] File is not valid utf-8 text.", code="unsupported_encoding") from exc
    _validate_decoded_text_controls(full_text)
    if len(full_text) <= limit_chars:
        return full_text, 0, 0
    drop = len(full_text) - limit_chars
    kept = full_text[drop:]
    start_raw = len(full_text[:drop].encode("utf-8"))
    return kept, start_raw, 0


def _align_utf16_window(buf: bytes, codec: str) -> bytes:
    """Align a UTF-16 slice to 2-byte boundary and back off any trailing unpaired high surrogate."""
    aligned = buf[: len(buf) - (len(buf) % 2)]
    if len(aligned) >= 2:
        endian = "little" if codec.endswith("le") else "big"
        last_cu = int.from_bytes(aligned[-2:], endian)
        if 0xD800 <= last_cu <= 0xDBFF:
            aligned = aligned[:-2]
    return aligned


def _align_utf8_start_at(fd: int, byte_offset: int, buf: bytes, *, pread_fn=os.pread) -> int:
    """Return number of leading continuation bytes (0..3) to skip at `byte_offset` ONLY if splitting a valid sequence."""
    if byte_offset <= 0 or not buf or not (0x80 <= buf[0] <= 0xBF):
        return 0
    peek_start = max(0, byte_offset - 3)
    prev = pread_fn(fd, byte_offset - peek_start, peek_start)
    # Find nearest lead byte within 1..3 bytes before byte_offset.
    for back in range(1, len(prev) + 1):
        lead = prev[-back]
        if 0xC2 <= lead <= 0xF4:
            expected = 2 if lead < 0xE0 else (3 if lead < 0xF0 else 4)
            rem = expected - back
            if rem > 0 and len(buf) >= rem:
                cand = prev[-back:] + buf[:rem]
                try:
                    cand.decode("utf-8")
                    return rem
                except UnicodeDecodeError:
                    return 0
            return 0
        if not (0x80 <= lead <= 0xBF):
            return 0
    return 0


# ---------------------------------------------------------------------------
# 2b-ii. Canonical Universal Newline Semantics (\r\n, \n, \r ONLY — never U+2028/VT/FF)
# ---------------------------------------------------------------------------

_UNIVERSAL_LINE_KEEP_RE = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")
_UNIVERSAL_NL_RE = re.compile(r"\r\n|\r|\n")


def split_universal_lines(text: str, *, keepends: bool = False) -> list[str]:
    """Split `text` strictly on CR-LF, LF, or CR (never U+2028/U+2029/VT/FF/NEL)."""
    if not text:
        return []
    if keepends:
        return _UNIVERSAL_LINE_KEEP_RE.findall(text)
    out: list[str] = []
    for seg in _UNIVERSAL_LINE_KEEP_RE.findall(text):
        if seg.endswith("\r\n"):
            out.append(seg[:-2])
        elif seg.endswith(("\n", "\r")):
            out.append(seg[:-1])
        else:
            out.append(seg)
    return out


def count_universal_newlines(text: str) -> int:
    """Count universal line breaks (`\\r\\n`, `\\n`, or standalone `\\r`) in `text`."""
    if not text:
        return 0
    if "\r" not in text:
        return text.count("\n")
    return len(_UNIVERSAL_NL_RE.findall(text))


def _utf8_len_fast(text: str) -> int:
    return len(text) if text.isascii() else len(text.encode("utf-8"))


# ---------------------------------------------------------------------------
# 2c. Deterministic Objective Outline Extractor (Zero AST Dependencies)
# ---------------------------------------------------------------------------

_OUTLINE_PATTERNS: dict[str, re.Pattern[str]] = {
    "py": re.compile(r"^[ \t]*(?:async[ \t]+def|def|class)[ \t]+\w+"),
    "js": re.compile(
        r"^[ \t]*(?:export[ \t]+(?:default[ \t]+)?)?(?:async[ \t]+function|function|class|"
        r"(?:const|let|var)[ \t]+\w+[ \t]*=[ \t]*(?:async[ \t]+)?(?:\([^)]*\)|\w+)[ \t]*=>|"
        r"(?:interface|type|enum)[ \t]+\w+|"
        r"(?:app|router|server)\.(?:get|post|put|patch|delete|use|route|tool|resource)\()"
    ),
    "go": re.compile(r"^(?:func|type)[ \t]+"),
    "rs": re.compile(r"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?(?:async[ \t]+)?(?:fn|struct|enum|trait|impl|mod)[ \t]+"),
    "md": re.compile(r"^#{1,4}[ \t]+\S"),
    "sql": re.compile(r"^[ \t]*CREATE[ \t]+(?:OR[ \t]+REPLACE[ \t]+)?(?:TABLE|VIEW|INDEX|FUNCTION|TRIGGER|PROCEDURE)\b", re.I),
    "sh": re.compile(r"^[ \t]*(?:function[ \t]+\w+|\w+\(\)[ \t]*\{)"),
    "c": re.compile(r"^(?:struct|enum|union|class|namespace|template|typedef)\b"),
    "generic": re.compile(r"^[ \t]*(?:def|class|func|fn|function|export|interface|type|struct|enum|trait|impl|module|package|#{1,3}[ \t]+)\b"),
}

_EXT_TO_OUTLINE_KIND = {
    ".py": "py", ".pyi": "py", ".pyx": "py",
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js",
    ".go": "go", ".rs": "rs",
    ".md": "md", ".mdx": "md",
    ".sql": "sql",
    ".sh": "sh", ".bash": "sh", ".zsh": "sh",
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c", ".hxx": "c",
    ".java": "generic", ".kt": "generic", ".swift": "generic", ".cs": "generic",
    ".rb": "generic", ".php": "generic", ".lua": "generic",
}


def outline_pattern_for_path(path: str) -> re.Pattern[str]:
    kind = _EXT_TO_OUTLINE_KIND.get(Path(path).suffix.casefold(), "generic")
    return _OUTLINE_PATTERNS[kind]


def extract_outline_from_lines(lines_iter, path: str, max_chars: int) -> tuple[str, int, int, bool]:
    """Extract verbatim declaration/heading lines with 1-based line numbers.

    Returns `(outline_text, matched_count, total_lines, truncated)`.
    """
    pat = outline_pattern_for_path(path)
    out: list[str] = []
    out_chars = 0
    matched = 0
    total_lines = 0
    truncated = False
    for lineno, raw_line in enumerate(lines_iter, 1):
        total_lines = lineno
        line = raw_line.rstrip("\r\n")
        if len(line) > 400:
            # Skip minified single-line blobs in outline mode.
            continue
        if pat.match(line):
            entry = f"L{lineno}: {line[:240]}"
            added = len(entry) + (1 if out else 0)
            if out_chars + added > max_chars:
                truncated = True
                # Keep counting total_lines cleanly? Only if small; break to stay fast.
                continue
            out.append(entry)
            out_chars += added
            matched += 1
    return "\n".join(out), matched, total_lines, truncated


# ---------------------------------------------------------------------------
# 2d. Unified Bounded Streaming / Windowed File Reader (on already-open fd)
# ---------------------------------------------------------------------------

def _windowed_fingerprint(info: os.stat_result, head_8k: bytes, tail_8k: bytes) -> str:
    h_head = hashlib.sha256(head_8k).hexdigest()
    h_tail = hashlib.sha256(tail_8k).hexdigest()
    payload = f"{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}:{h_head}:{h_tail}"
    return "fp:" + hashlib.sha256(payload.encode("ascii")).hexdigest()


def _check_stat_unchanged(before: os.stat_result, after: os.stat_result) -> None:
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
        after.st_size, after.st_mtime_ns, after.st_ctime_ns
    ):
        raise AccessError("File changed during reading. Retry to obtain a consistent version.", code="file_changed")


def read_fd_bounded(
    fd: int,
    rel_path: str,
    *,
    mode: str = "auto",
    offset: int = 0,
    limit: int = 40000,
    start_line: int = 0,
    end_line: int = 0,
    tail_lines: int = 0,
    byte_offset: int = 0,
    encoding: str = "auto",
    expected_sha256: str = "",
    expected_fingerprint: str = "",
    max_raw_bytes_budget: int | None = None,
    raw_bytes_counter: list[int] | None = None,
) -> dict:
    """Read text/outline from an already-opened O_NOFOLLOW regular single-link FD with O(window) RAM.

    - `<= 8 MiB`: streams 64 KiB chunks to compute exact full raw `sha256`, `total_characters`, `total_lines`,
      and extracts the requested slice/outline with ~40x lower peak memory than full buffering.
    - `> 8 MiB` up to `512 MiB`: enters bounded windowed mode (`WINDOW_MAX_BYTES = 256 KiB`), always sniffing
      byte 0 first and verifying `before == after` stat AFTER all `os.pread` calls (including `tail_8k`).
    """
    valid_modes = {"auto", "lines", "head", "tail", "bytes", "outline"}
    if mode not in valid_modes:
        raise AccessError(f"[invalid_mode] mode must be one of {sorted(valid_modes)}.", code="invalid_mode")

    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise AccessError("[linked_or_special_file] Only ordinary files without hard links may be read.",
                          code="linked_or_special_file")
    size = before.st_size
    if size > MAX_STREAM_FILE_BYTES:
        raise AccessError(
            f"[size_limit] File exceeds the {MAX_STREAM_FILE_BYTES // (1024 * 1024)} MiB read limit.",
            code="size_limit",
        )

    # Resolve effective mode when mode == "auto".
    eff_mode = mode
    if eff_mode == "auto":
        if start_line > 0 or end_line > 0:
            eff_mode = "lines"
        elif tail_lines > 0:
            eff_mode = "tail"
        elif byte_offset > 0:
            eff_mode = "bytes"

    if eff_mode == "outline" and size > MAX_OUTLINE_FILE_BYTES:
        raise AccessError(
            f"[size_limit] outline mode supports files up to {MAX_OUTLINE_FILE_BYTES // (1024 * 1024)} MiB; "
            "use head, tail, lines, or search instead.",
            code="size_limit",
        )

    # Validate mutually exclusive locators cleanly.
    if eff_mode == "lines":
        if offset > 0 or byte_offset > 0 or tail_lines > 0:
            raise AccessError("[invalid_arguments] start_line/end_line cannot be combined with offset, byte_offset, or tail_lines.",
                              code="invalid_arguments")
        if start_line < 1:
            start_line = 1
        if end_line > 0 and end_line < start_line:
            raise AccessError("[invalid_arguments] end_line must be >= start_line.", code="invalid_arguments")
    elif eff_mode == "tail":
        if offset > 0 or byte_offset > 0 or start_line > 0 or end_line > 0:
            raise AccessError("[invalid_arguments] tail mode cannot be combined with offset, byte_offset, or start_line/end_line.",
                              code="invalid_arguments")
        if tail_lines <= 0:
            tail_lines = 100
    elif eff_mode == "bytes":
        if offset > 0 or start_line > 0 or end_line > 0 or tail_lines > 0:
            raise AccessError("[invalid_arguments] byte_offset cannot be combined with offset, start_line/end_line, or tail_lines.",
                              code="invalid_arguments")
        if byte_offset > size:
            raise AccessError("[invalid_arguments] byte_offset is beyond the end of the file.", code="invalid_arguments")

    local_io = 0

    def _pread_budgeted(target_fd: int, nbytes: int, off: int) -> bytes:
        nonlocal local_io
        if nbytes <= 0:
            return b""
        if max_raw_bytes_budget is not None and local_io + nbytes > max_raw_bytes_budget:
            raise AccessError(
                "[batch_budget_exhausted] Cumulative batch I/O budget exceeded.",
                code="batch_budget_exhausted",
            )
        chunk = os.pread(target_fd, nbytes, off)
        local_io += len(chunk)
        if raw_bytes_counter is not None:
            raw_bytes_counter[0] += len(chunk)
        return chunk

    # Mandatory byte-0 head sniff (BEFORE any tail/mid-file read!).
    head_8k = _pread_budgeted(fd, min(8192, size), 0) if size > 0 else b""
    codec, encoding_basis, bom_len, is_lossy = resolve_encoding_for_head(head_8k, encoding)
    display_encoding = "utf-8-replace" if is_lossy else codec

    # Branch A: <= 8 MiB (full raw SHA-256 streaming path, 100% backward-compatible).
    if size <= FULL_HASH_MAX_BYTES:
        return _read_full_hash_streaming(
            fd, rel_path, before, head_8k,
            codec=codec, display_encoding=display_encoding,
            encoding_basis=encoding_basis, bom_len=bom_len, is_lossy=is_lossy,
            eff_mode=eff_mode, offset=offset, limit=limit,
            start_line=start_line, end_line=end_line, tail_lines=tail_lines,
            byte_offset=byte_offset, expected_sha256=expected_sha256,
            expected_fingerprint=expected_fingerprint,
            pread_fn=_pread_budgeted,
        )

    # Branch B: > 8 MiB up to 512 MiB (bounded windowed path, O(256 KiB) RAM).
    if expected_sha256:
        raise AccessError(
            "[unsupported_option] Full-file expected_sha256 is only supported for files <= 8 MiB. "
            "Use expected_fingerprint for > 8 MiB windowed reads.",
            code="unsupported_option",
        )
    if offset > 0:
        raise AccessError(
            "[unsupported_option] Character offset pagination is only supported for files <= 8 MiB. "
            "Use mode='head'|'tail'|'bytes'|'lines' with byte_offset or start_line for > 8 MiB files.",
            code="unsupported_option",
        )
    return _read_large_windowed(
        fd, rel_path, before, head_8k,
        codec=codec, display_encoding=display_encoding,
        encoding_basis=encoding_basis, bom_len=bom_len, is_lossy=is_lossy,
        eff_mode=eff_mode if eff_mode != "auto" else "head",
        limit=limit, start_line=start_line, end_line=end_line,
        tail_lines=tail_lines, byte_offset=byte_offset,
        expected_fingerprint=expected_fingerprint,
        pread_fn=_pread_budgeted,
    )


def _read_full_hash_streaming(
    fd: int,
    rel_path: str,
    before: os.stat_result,
    head_8k: bytes,
    *,
    codec: str,
    display_encoding: str,
    encoding_basis: str,
    bom_len: int,
    is_lossy: bool,
    eff_mode: str,
    offset: int,
    limit: int,
    start_line: int,
    end_line: int,
    tail_lines: int,
    byte_offset: int,
    expected_sha256: str,
    expected_fingerprint: str,
    pread_fn=os.pread,
) -> dict:
    """Stream `<= 8 MiB` file in 64 KiB chunks: exact full raw SHA-256 + bounded RAM decoding."""
    size = before.st_size
    hasher = hashlib.sha256()
    raw_codec = "utf-8" if codec == "utf-8-sig" else codec
    is_wide = codec.startswith(("utf-16", "utf-32"))
    is_utf8_exact = (codec in ("utf-8", "utf-8-sig")) and not is_lossy
    inc_decoder = codecs.getincrementaldecoder(raw_codec)(errors="replace" if is_lossy else "strict")

    total_chars = 0
    total_lines_count = 0
    replacement_count = 0

    # State per mode
    collected: list[str] = []
    collected_chars = 0
    first_line = 1
    last_line = 1
    first_emitted_char_offset = 0
    first_emitted_byte_offset: int | None = None
    last_line_truncated = False
    newlines_before_start = 0
    prev_auto_cr = False
    prev_before_cr = False
    prev_total_cr = False

    # For lines / tail / outline modes: bounded universal-newline line assembly
    line_buf = ""
    line_full_len = 0
    line_start_char = 0
    line_start_byte = bom_len
    running_utf8_bytes = bom_len
    pending_cr = False
    current_lineno = 0
    # tail_deque items: (lineno, tail_slice, full_line_len, line_start_char)
    tail_deque: deque[tuple[int, str, int, int]] = deque(maxlen=max(1, tail_lines)) if eff_mode == "tail" else deque()
    outline_pat = outline_pattern_for_path(rel_path) if eff_mode == "outline" else None
    outline_matched = 0
    outline_truncated = False

    # For byte_offset mode on <= 8 MiB
    byte_mode_window = bytearray()
    byte_mode_start = byte_offset

    # Stream using pread_fn (reuse head_8k for the first <=8 KiB to avoid double-reading!)
    pos = 0
    bytes_read = 0
    seen_bom_skip = bom_len
    tail_8k_buf = b""
    bad_ctrl_checked = 0

    def _consume_line(lineno: int, line_piece: str, full_len: int, l_start_char: int, l_start_byte: int) -> None:
        nonlocal collected_chars, first_line, last_line, first_emitted_char_offset, first_emitted_byte_offset
        nonlocal last_line_truncated, outline_matched, outline_truncated
        if eff_mode == "lines":
            if lineno >= start_line and (end_line == 0 or lineno <= end_line):
                rem = limit - collected_chars
                if rem > 0:
                    if collected_chars == 0:
                        first_line = lineno
                        first_emitted_char_offset = l_start_char
                        first_emitted_byte_offset = l_start_byte if is_utf8_exact else None
                    emit = line_piece[:rem]
                    collected.append(emit)
                    collected_chars += len(emit)
                    last_line = lineno
                    last_line_truncated = len(emit) < full_len
        elif eff_mode == "tail":
            kept = line_piece[-limit:] if len(line_piece) > limit else line_piece
            tail_deque.append((lineno, kept, full_len, l_start_char))
        elif eff_mode == "outline":
            stripped = line_piece.rstrip("\r\n")
            if full_len <= 400 and outline_pat.match(stripped):
                entry = f"L{lineno}: {stripped[:240]}"
                added = len(entry) + (1 if collected else 0)
                if collected_chars + added <= limit:
                    collected.append(entry)
                    collected_chars += added
                    outline_matched += 1
                else:
                    outline_truncated = True

    def _append_line_seg(seg: str, *, active_line: bool) -> None:
        nonlocal line_buf, line_full_len, running_utf8_bytes
        if not seg:
            return
        line_full_len += len(seg)
        if is_utf8_exact:
            running_utf8_bytes += _utf8_len_fast(seg)
        if eff_mode == "outline":
            if len(line_buf) <= 410:
                line_buf += seg[: 420 - len(line_buf)]
        elif eff_mode == "tail":
            if len(seg) >= limit:
                line_buf = seg[-limit:]
            else:
                line_buf = (line_buf + seg)[-limit:]
        elif active_line:
            if len(line_buf) < limit:
                line_buf += seg[: limit - len(line_buf)]

    def _emit_current_line(next_start_char: int) -> None:
        nonlocal line_buf, line_full_len, line_start_char, line_start_byte, current_lineno
        current_lineno += 1
        _consume_line(current_lineno, line_buf, line_full_len, line_start_char, line_start_byte)
        line_buf = ""
        line_full_len = 0
        line_start_char = next_start_char
        line_start_byte = running_utf8_bytes

    def _feed_piece(piece: str, *, piece_start_char: int, is_final: bool = False) -> None:
        nonlocal total_lines_count, newlines_before_start, prev_auto_cr, prev_before_cr, prev_total_cr
        nonlocal pending_cr
        if eff_mode in ("auto", "head"):
            if piece:
                req_start = 0 if eff_mode == "head" else offset
                req_end = req_start + limit
                if piece_start_char < req_start:
                    before_end = min(len(piece), req_start - piece_start_char)
                    bseg = piece[:before_end]
                    if prev_before_cr and bseg.startswith("\n"):
                        newlines_before_start += count_universal_newlines(bseg[1:])
                    else:
                        newlines_before_start += count_universal_newlines(bseg)
                    prev_before_cr = bseg.endswith("\r")
                ov_s = max(piece_start_char, req_start)
                ov_e = min(piece_start_char + len(piece), req_end)
                if ov_e > ov_s:
                    seg = piece[ov_s - piece_start_char : ov_e - piece_start_char]
                    collected.append(seg)
                if prev_total_cr and piece.startswith("\n"):
                    total_lines_count += count_universal_newlines(piece[1:])
                else:
                    total_lines_count += count_universal_newlines(piece)
                prev_total_cr = piece.endswith("\r")
            return

        if eff_mode not in ("lines", "tail", "outline"):
            if piece:
                if prev_total_cr and piece.startswith("\n"):
                    total_lines_count += count_universal_newlines(piece[1:])
                else:
                    total_lines_count += count_universal_newlines(piece)
                prev_total_cr = piece.endswith("\r")
            return

        # Universal-newline streaming state machine for lines / tail / outline.
        idx = 0
        plen = len(piece)
        if pending_cr:
            pending_cr = False
            next_lineno = current_lineno + 1
            active = (eff_mode != "lines") or (next_lineno >= start_line and (end_line == 0 or next_lineno <= end_line))
            if plen > 0 and piece[0] == "\n":
                _append_line_seg("\r\n", active_line=active)
                _emit_current_line(piece_start_char + 1)
                idx = 1
            else:
                _append_line_seg("\r", active_line=active)
                _emit_current_line(piece_start_char)

        while idx < plen:
            next_lineno = current_lineno + 1
            active = (eff_mode != "lines") or (next_lineno >= start_line and (end_line == 0 or next_lineno <= end_line))
            m = _UNIVERSAL_NL_RE.search(piece, idx)
            if m is None:
                _append_line_seg(piece[idx:], active_line=active)
                break
            nl_start, nl_end = m.start(), m.end()
            if nl_start > idx:
                _append_line_seg(piece[idx:nl_start], active_line=active)
            br = piece[nl_start:nl_end]
            if br == "\r" and nl_end == plen and not is_final:
                # Hold trailing CR across chunk boundary to check for LF at byte 0 of next chunk.
                pending_cr = True
                break
            _append_line_seg(br, active_line=active)
            _emit_current_line(piece_start_char + nl_end)
            idx = nl_end

        if is_final:
            next_lineno = current_lineno + 1
            active = (eff_mode != "lines") or (next_lineno >= start_line and (end_line == 0 or next_lineno <= end_line))
            if pending_cr:
                pending_cr = False
                _append_line_seg("\r", active_line=active)
                _emit_current_line(piece_start_char + plen)
            elif line_full_len > 0:
                _emit_current_line(piece_start_char + plen)

    last_char = ""
    while pos < size:
        if pos == 0 and head_8k:
            chunk = head_8k
        else:
            chunk = pread_fn(fd, min(65536, size - pos), pos)
        if not chunk:
            break
        chunk_start = pos
        pos += len(chunk)
        bytes_read += len(chunk)
        hasher.update(chunk)
        if pos >= size - 8192:
            tail_8k_buf = (tail_8k_buf + chunk)[-8192:]

        if not is_wide and b"\x00" in chunk:
            raise AccessError("[unsupported_format] Binary content is not supported.", code="unsupported_format")

        if eff_mode == "bytes":
            win_end = byte_mode_start + WINDOW_MAX_BYTES
            ov_s = max(chunk_start, byte_mode_start)
            ov_e = min(pos, win_end)
            if ov_e > ov_s:
                byte_mode_window.extend(chunk[ov_s - chunk_start : ov_e - chunk_start])

        decode_chunk = chunk
        if seen_bom_skip > 0:
            skip_now = min(seen_bom_skip, len(decode_chunk))
            decode_chunk = decode_chunk[skip_now:]
            seen_bom_skip -= skip_now

        try:
            piece = inc_decoder.decode(decode_chunk, final=(pos >= size))
        except UnicodeDecodeError as exc:
            raise AccessError(
                f"[unsupported_encoding] File is not valid {display_encoding} text.",
                code="unsupported_encoding",
            ) from exc

        if not piece:
            continue
        if is_wide and "\x00" in piece:
            raise AccessError("[unsupported_format] Binary content is not supported.", code="unsupported_format")
        if bad_ctrl_checked < 4096:
            sample = piece[: 4096 - bad_ctrl_checked]
            bad_ctrl_checked += len(sample)
            if sample and sum(1 for c in sample if ord(c) < 32 and c not in "\t\n\r\f\x1b") / len(sample) > _CTRL_RATIO_LIMIT:
                raise AccessError("[unsupported_format] Binary content is not supported.", code="unsupported_format")

        if is_lossy:
            replacement_count += piece.count("\ufffd")

        piece_start_char = total_chars
        total_chars += len(piece)
        last_char = piece[-1]
        _feed_piece(piece, piece_start_char=piece_start_char, is_final=False)

    # Flush final decoder state on non-empty file
    if size > 0:
        try:
            tail_piece = inc_decoder.decode(b"", final=True)
        except UnicodeDecodeError as exc:
            raise AccessError(
                f"[unsupported_encoding] File is not valid {display_encoding} text.",
                code="unsupported_encoding",
            ) from exc
        if tail_piece:
            if is_lossy:
                replacement_count += tail_piece.count("\ufffd")
            piece_start_char = total_chars
            total_chars += len(tail_piece)
            last_char = tail_piece[-1]
            _feed_piece(tail_piece, piece_start_char=piece_start_char, is_final=True)
        else:
            _feed_piece("", piece_start_char=total_chars, is_final=True)

    # Line count convention: empty file = 0 lines; non-empty without trailing CR/LF adds 1 line.
    if total_chars == 0:
        total_lines_final = 0
    elif eff_mode in ("lines", "tail", "outline"):
        total_lines_final = current_lineno
    else:
        total_lines_final = total_lines_count + (0 if last_char in ("\n", "\r") else 1)

    after = os.fstat(fd)
    _check_stat_unchanged(before, after)
    if bytes_read != after.st_size:
        raise AccessError("File changed during reading. Retry to obtain a consistent version.", code="file_changed")

    file_sha256 = hasher.hexdigest()
    file_fp = _windowed_fingerprint(after, head_8k, tail_8k_buf if size > 8192 else head_8k)
    if expected_sha256 and expected_sha256 != file_sha256:
        raise AccessError("File version changed. Restart reading at offset 0.", code="file_changed")
    if expected_fingerprint and expected_fingerprint != file_fp:
        raise AccessError("File version changed. Restart reading.", code="file_changed")

    meta = {
        "sha256": file_sha256,
        "hash_scope": "full_file",
        "read_mode": eff_mode,
        "bytes": bytes_read,
        "modified_ns": after.st_mtime_ns,
        "encoding": display_encoding,
        "encoding_basis": encoding_basis,
        "exact_source": not is_lossy and eff_mode != "outline",
        "lossy": is_lossy,
        "total_characters": total_chars,
        "total_lines": total_lines_final,
    }
    if is_lossy:
        meta["replacement_count"] = replacement_count

    if eff_mode in ("auto", "head"):
        req_start = 0 if eff_mode == "head" else offset
        if req_start > total_chars:
            raise AccessError("offset is beyond the end of the file.", code="invalid_arguments")
        text = "".join(collected)
        end_pos = req_start + len(text)
        first_ln = newlines_before_start + 1 if total_chars > 0 else 1
        nl_in_text = count_universal_newlines(text)
        last_ln = first_ln + nl_in_text - (1 if text and text.endswith(("\n", "\r")) else 0)
        return {
            **meta,
            "offset": req_start,
            "first_line": first_ln,
            "last_line": max(first_ln, last_ln) if text else first_ln,
            "text": text,
            "next_offset": end_pos if end_pos < total_chars else None,
        }

    if eff_mode == "lines":
        if total_lines_final > 0 and start_line > total_lines_final:
            return {
                **meta,
                "first_line": start_line,
                "last_line": start_line - 1,
                "text": "",
                "next_start_line": None,
                "next_offset": None,
                "next_byte_offset": None,
                "truncated": False,
                "truncated_line": False,
            }
        text = "".join(collected)
        has_more_lines_after = bool(
            text and last_line < total_lines_final and (end_line == 0 or last_line < end_line)
        )
        end_char_offset = first_emitted_char_offset + len(text) if text else 0
        if last_line_truncated:
            next_ln = None
            next_off = end_char_offset if end_char_offset < total_chars else None
            next_byte_off = (
                (first_emitted_byte_offset + _utf8_len_fast(text))
                if (first_emitted_byte_offset is not None and end_char_offset < total_chars)
                else None
            )
            following_ln = (last_line + 1) if has_more_lines_after else None
        else:
            next_ln = (last_line + 1) if has_more_lines_after else None
            next_off = end_char_offset if (has_more_lines_after and end_char_offset < total_chars) else None
            next_byte_off = (
                (first_emitted_byte_offset + _utf8_len_fast(text))
                if (has_more_lines_after and first_emitted_byte_offset is not None and end_char_offset < total_chars)
                else None
            )
            following_ln = None
        out_lines = {
            **meta,
            "offset": first_emitted_char_offset if text else 0,
            "first_line": first_line if text else start_line,
            "last_line": last_line if text else start_line,
            "text": text,
            "next_start_line": next_ln,
            "next_offset": next_off,
            "next_byte_offset": next_byte_off,
            "truncated": bool(last_line_truncated or has_more_lines_after),
            "truncated_line": bool(last_line_truncated),
        }
        if following_ln is not None:
            out_lines["following_line"] = following_ln
        return out_lines

    if eff_mode == "tail":
        joined_parts: list[str] = []
        used = 0
        chosen_first = total_lines_final + 1
        chosen_last = total_lines_final
        tail_truncated = False
        tail_line_truncated = False
        chosen_start_char = total_chars
        deque_items = list(reversed(tail_deque))
        for idx_t, (ln, ltxt, full_len, l_start_char) in enumerate(deque_items):
            if used >= limit:
                tail_truncated = True
                break
            rem = limit - used
            if len(ltxt) <= rem:
                joined_parts.append(ltxt)
                used += len(ltxt)
                chosen_first = ln
                chosen_start_char = l_start_char + (full_len - len(ltxt))
                if len(ltxt) < full_len:
                    tail_line_truncated = True
                    tail_truncated = True
                    if idx_t + 1 < len(deque_items):
                        break
            else:
                sliced = ltxt[-rem:]
                joined_parts.append(sliced)
                used += rem
                chosen_first = ln
                chosen_start_char = l_start_char + (full_len - rem)
                tail_line_truncated = True
                tail_truncated = True
                break
        joined_parts.reverse()
        text = "".join(joined_parts)
        return {
            **meta,
            "offset": chosen_start_char if text else total_chars,
            "first_line": chosen_first if text else max(1, total_lines_final),
            "last_line": chosen_last if text else total_lines_final,
            "text": text,
            "truncated": tail_truncated,
            "truncated_line": tail_line_truncated,
            "next_offset": None,
        }

    if eff_mode == "outline":
        text = "\n".join(collected)
        return {
            **meta,
            "outline_only": True,
            "complete_source": False,
            "outline_basis": "deterministic_line_regex_unverified_ast",
            "matched_lines": outline_matched,
            "truncated": outline_truncated,
            "first_line": 1,
            "last_line": total_lines_final,
            "text": text,
            "next_offset": None,
        }

    # eff_mode == "bytes" on <= 8 MiB
    raw_slice = bytes(byte_mode_window)
    is_utf8_family = codec in ("utf-8", "utf-8-sig")
    if not is_utf8_family and byte_mode_start > 0:
        raise AccessError(
            f"[unsupported_seek] Mid-file byte_offset seek is only supported for UTF-8 files (detected: {display_encoding}).",
            code="unsupported_seek",
        )
    actual_start = byte_mode_start
    if actual_start == 0 and bom_len > 0:
        raw_slice = raw_slice[bom_len:]
        actual_start = bom_len
    elif is_utf8_family and actual_start > 0:
        skip = _align_utf8_start_at(fd, actual_start, raw_slice, pread_fn=pread_fn)
        raw_slice = raw_slice[skip:]
        actual_start += skip
    at_eof = actual_start + len(raw_slice) >= size
    text, consumed, win_reps = _decode_prefix_exact(raw_slice, raw_codec, limit, is_lossy, at_eof=at_eof)
    end_byte = actual_start + consumed
    return {
        **meta,
        "byte_offset": actual_start,
        "end_byte_offset": end_byte,
        "window_sha256": hashlib.sha256(raw_slice[:consumed]).hexdigest(),
        "text": text,
        "next_byte_offset": end_byte if end_byte < size else None,
        **({"replacement_count": win_reps} if is_lossy else {}),
    }


_BYTES_UNIVERSAL_NL_RE = re.compile(rb"\r\n|\r|\n")


def _read_large_windowed(
    fd: int,
    rel_path: str,
    before: os.stat_result,
    head_8k: bytes,
    *,
    codec: str,
    display_encoding: str,
    encoding_basis: str,
    bom_len: int,
    is_lossy: bool,
    eff_mode: str,
    limit: int,
    start_line: int,
    end_line: int,
    tail_lines: int,
    byte_offset: int,
    expected_fingerprint: str,
    pread_fn=os.pread,
) -> dict:
    """Bounded O(256 KiB) RAM windowed reader for > 8 MiB up to 512 MiB text files."""
    size = before.st_size
    is_utf8 = codec in ("utf-8", "utf-8-sig")
    raw_codec = "utf-8" if codec == "utf-8-sig" else codec

    # Non-self-synchronizing encodings refuse mid-file/tail/lines seeking on >8 MiB files.
    if not is_utf8 and (eff_mode in ("tail", "lines") or (eff_mode == "bytes" and byte_offset > 0)):
        raise AccessError(
            f"[unsupported_seek] Windowed {eff_mode} seek on > 8 MiB files requires UTF-8 (detected: {display_encoding}); "
            "use mode='head' or export_file.",
            code="unsupported_seek",
        )

    truncated = False
    truncated_line = False
    first_line: int | None = None
    last_line: int | None = None
    next_byte_offset: int | None = None
    next_start_line: int | None = None
    actual_start = 0
    end_byte = 0
    raw_consumed = b""
    text = ""
    rep_count = 0
    tail_8k: bytes | None = None

    if eff_mode in ("head", "bytes"):
        req_byte = 0 if eff_mode == "head" else byte_offset
        if req_byte == 0 and bom_len > 0:
            req_byte = bom_len
        raw_win = pread_fn(fd, min(WINDOW_MAX_BYTES, max(0, size - req_byte)), req_byte)
        if not codec.startswith(("utf-16", "utf-32")) and b"\x00" in raw_win:
            raise AccessError("[unsupported_format] Binary content is not supported.", code="unsupported_format")
        actual_start = req_byte
        if is_utf8 and actual_start > 0:
            skip = _align_utf8_start_at(fd, actual_start, raw_win, pread_fn=pread_fn)
            raw_win = raw_win[skip:]
            actual_start += skip
        at_eof = actual_start + len(raw_win) >= size
        text, consumed, rep_count = _decode_prefix_exact(raw_win, raw_codec, limit, is_lossy, at_eof=at_eof)
        raw_consumed = raw_win[:consumed]
        end_byte = actual_start + consumed
        next_byte_offset = end_byte if end_byte < size else None
        truncated = end_byte < size
        if actual_start <= bom_len:
            first_line = 1
            last_line = 1 + count_universal_newlines(text) - (1 if text and text.endswith(("\n", "\r")) else 0)

    elif eff_mode == "tail":
        read_start = max(bom_len, size - WINDOW_MAX_BYTES)
        # Read 1 preceding byte when read_start > bom_len to know whether window starts mid-line.
        probe_start = max(bom_len, read_start - 1) if read_start > bom_len else read_start
        probe_buf = pread_fn(fd, size - probe_start, probe_start)
        prev_byte = probe_buf[:1] if probe_start < read_start else b""
        raw_win = probe_buf[read_start - probe_start :]
        if b"\x00" in raw_win:
            raise AccessError("[unsupported_format] Binary content is not supported.", code="unsupported_format")
        tail_8k = raw_win[-8192:]
        skip = _align_utf8_start_at(fd, read_start, raw_win, pread_fn=pread_fn) if read_start > bom_len else 0
        win_start = read_start + skip
        win_slice = raw_win[skip:]
        prev_is_nl = (prev_byte in (b"\n", b"\r")) if skip == 0 else (raw_win[skip - 1 : skip] in (b"\n", b"\r"))
        # Walk backwards by tail_lines universal newlines (\r\n, \n, \r) on raw bytes BEFORE decoding.
        pos = len(win_slice)
        if pos >= 2 and win_slice[pos - 2 : pos] == b"\r\n":
            pos -= 2
        elif pos >= 1 and win_slice[pos - 1 : pos] in (b"\n", b"\r"):
            pos -= 1
        found = 0
        cut = 0
        while found < tail_lines and pos > 0:
            idx_lf = win_slice.rfind(b"\n", 0, pos)
            idx_cr = win_slice.rfind(b"\r", 0, pos)
            idx = max(idx_lf, idx_cr)
            if idx < 0:
                cut = 0
                break
            found += 1
            if found == tail_lines:
                cut = idx + 1
                break
            # If this was \r\n (idx == idx_lf and win_slice[idx-1] == '\r'), step before \r.
            if idx == idx_lf and idx > 0 and win_slice[idx - 1 : idx] == b"\r":
                pos = idx - 1
            else:
                pos = idx
        line_slice = win_slice[cut:]
        text, rel_start, rep_count = _decode_suffix_exact(line_slice, limit, is_lossy)
        actual_start = win_start + cut + rel_start
        raw_consumed = line_slice[rel_start:]
        end_byte = size
        next_byte_offset = None
        window_cut_mid_line = (cut == 0 and win_start > bom_len and not prev_is_nl)
        limit_cut_mid_line = rel_start > 0
        truncated_line = bool(window_cut_mid_line or limit_cut_mid_line)
        truncated = bool(truncated_line or (found < tail_lines and win_start > bom_len))

    elif eff_mode == "lines":
        # Stream 64 KiB raw chunks counting universal newlines up to MAX_LINE_SCAN_BYTES.
        cur_line = 1
        scan_pos = bom_len
        start_byte: int | None = bom_len if start_line <= 1 else None
        scan_limit = min(size, MAX_LINE_SCAN_BYTES)
        pending_cr_b = False
        while start_byte is None and scan_pos < scan_limit:
            chunk = pread_fn(fd, min(65536, scan_limit - scan_pos), scan_pos)
            if not chunk:
                break
            if b"\x00" in chunk:
                raise AccessError("[unsupported_format] Binary content is not supported.", code="unsupported_format")
            search_off = 0
            if pending_cr_b:
                pending_cr_b = False
                if chunk[:1] == b"\n":
                    cur_line += 1
                    search_off = 1
                else:
                    cur_line += 1
                if cur_line >= start_line:
                    start_byte = scan_pos + search_off
                    break
            idx = search_off
            clen = len(chunk)
            while idx < clen:
                m = _BYTES_UNIVERSAL_NL_RE.search(chunk, idx)
                if m is None:
                    break
                br = m.group(0)
                if br == b"\r" and m.end() == clen and scan_pos + clen < size:
                    pending_cr_b = True
                    break
                cur_line += 1
                if cur_line >= start_line:
                    start_byte = scan_pos + m.end()
                    break
                idx = m.end()
            scan_pos += clen
        if start_byte is None and pending_cr_b:
            cur_line += 1
            if cur_line >= start_line:
                start_byte = scan_pos
        if start_byte is None:
            if scan_limit < size:
                raise AccessError(
                    f"[scan_limit] start_line={start_line} lies beyond the {MAX_LINE_SCAN_BYTES // (1024 * 1024)} MiB "
                    "line-scan cap. Use mode='bytes' (byte_offset) or mode='tail' instead.",
                    code="scan_limit",
                )
            # Beyond EOF
            actual_start = size
            end_byte = size
            first_line = start_line
            last_line = start_line - 1
            raw_consumed = b""
            text = ""
        else:
            raw_win = pread_fn(fd, min(WINDOW_MAX_BYTES, max(0, size - start_byte)), start_byte)
            if b"\x00" in raw_win:
                raise AccessError("[unsupported_format] Binary content is not supported.", code="unsupported_format")
            # Avoid splitting a \r\n pair right at the window boundary.
            if raw_win.endswith(b"\r") and start_byte + len(raw_win) < size:
                peek_lf = pread_fn(fd, 1, start_byte + len(raw_win))
                if peek_lf == b"\n":
                    raw_win = raw_win + b"\n"
            raw_target = raw_win
            reached_end_line = False
            if end_line > 0:
                want_lines = end_line - start_line + 1
                idx = 0
                lines_found = 0
                cut_end = len(raw_win)
                while lines_found < want_lines:
                    m = _BYTES_UNIVERSAL_NL_RE.search(raw_win, idx)
                    if m is None:
                        break
                    lines_found += 1
                    cut_end = m.end()
                    idx = m.end()
                if lines_found == want_lines:
                    raw_target = raw_win[:cut_end]
                    reached_end_line = True
            at_eof = start_byte + len(raw_target) >= size
            text, consumed, rep_count = _decode_prefix_exact(raw_target, raw_codec, limit, is_lossy, at_eof=at_eof)
            actual_start = start_byte
            raw_consumed = raw_target[:consumed]
            end_byte = start_byte + consumed
            first_line = start_line
            nl_in_text = count_universal_newlines(text)
            last_line = start_line + nl_in_text - (1 if text and text.endswith(("\n", "\r")) else 0)
            if text and not text.endswith(("\n", "\r")) and end_byte < size:
                truncated_line = True
            elif text and text.endswith("\r") and end_byte < size:
                # Check if \r was part of \r\n cut at limit
                if consumed < len(raw_target) and raw_target[consumed : consumed + 1] == b"\n":
                    truncated_line = True
            has_more_requested = end_byte < size and (
                truncated_line or (end_line == 0) or (not reached_end_line) or (last_line < end_line)
            )
            truncated = bool(truncated_line or has_more_requested)
            next_byte_offset = end_byte if has_more_requested else None
            if has_more_requested and not truncated_line:
                next_start_line = last_line + 1

    # Read tail_8k strictly BEFORE after = os.fstat(fd) so TOCTOU covers the entire fingerprint!
    if tail_8k is None:
        tail_8k = pread_fn(fd, min(8192, size), max(0, size - 8192))

    after = os.fstat(fd)
    _check_stat_unchanged(before, after)

    file_fp = _windowed_fingerprint(after, head_8k, tail_8k)
    if expected_fingerprint and expected_fingerprint != file_fp:
        raise AccessError("File version changed. Restart reading.", code="file_changed")

    result = {
        "sha256": None,
        "hash_scope": "window_only",
        "window_sha256": hashlib.sha256(raw_consumed).hexdigest(),
        "file_fingerprint": file_fp,
        "read_mode": "windowed",
        "window_mode": eff_mode,
        "bytes": after.st_size,
        "modified_ns": after.st_mtime_ns,
        "encoding": display_encoding,
        "encoding_basis": encoding_basis,
        "exact_source": not is_lossy,
        "lossy": is_lossy,
        "byte_offset": actual_start,
        "end_byte_offset": end_byte,
        "next_byte_offset": next_byte_offset,
        "truncated": truncated,
        "truncated_line": truncated_line,
        "text": text,
    }
    if first_line is not None:
        result["first_line"] = first_line
        result["last_line"] = last_line
    if next_start_line is not None:
        result["next_start_line"] = next_start_line
    if is_lossy:
        result["replacement_count"] = rep_count
    return result


# ---------------------------------------------------------------------------
# 3. Unified Fast Security-Verified O_NOFOLLOW Traversal & Stateless Cursors
# ---------------------------------------------------------------------------

DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def _default_close_fd(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        raise AccessError("Source descriptor cleanup was not confirmed.", code="source_cleanup_pending") from None


class BoundedDirFDCache:
    """LRU cache of at most `max_cached` open O_NOFOLLOW directory FDs (keeps peak walker FDs <= 6)."""

    def __init__(self, root_fd: int, *, max_cached: int = 3, close_fn=_default_close_fd):
        self._root_fd = root_fd
        self._max_cached = max(0, max_cached)
        self._close_fn = close_fn
        self._cache: OrderedDict[tuple[str, ...], int] = OrderedDict()

    def open_dir(self, rel_parts: tuple[str, ...]) -> tuple[int, bool]:
        """Return `(fd, should_close_immediately)` for `rel_parts` beneath `root_fd`."""
        if not rel_parts:
            return self._root_fd, False
        cached = self._cache.get(rel_parts)
        if cached is not None:
            self._cache.move_to_end(rel_parts)
            return cached, False
        # Find deepest cached ancestor prefix to minimize openat hops.
        base_fd = self._root_fd
        start_idx = 0
        for idx in range(len(rel_parts) - 1, 0, -1):
            anc = rel_parts[:idx]
            anc_fd = self._cache.get(anc)
            if anc_fd is not None:
                self._cache.move_to_end(anc)
                base_fd = anc_fd
                start_idx = idx
                break
        cur_fd = base_fd
        close_cur = False
        try:
            for part in rel_parts[start_idx:]:
                nxt = os.open(part, DIRECTORY_FLAGS, dir_fd=cur_fd)
                if close_cur:
                    prev, cur_fd = cur_fd, nxt
                    self._close_fn(prev)
                else:
                    cur_fd = nxt
                close_cur = True
            if self._max_cached > 0:
                if len(self._cache) >= self._max_cached:
                    _, evicted = self._cache.popitem(last=False)
                    self._close_fn(evicted)
                self._cache[rel_parts] = cur_fd
                close_cur = False
                return cur_fd, False
            fd_out = cur_fd
            close_cur = False
            return fd_out, True
        finally:
            if close_cur and cur_fd != self._root_fd:
                self._close_fn(cur_fd)

    def close_all(self) -> None:
        first_error = None
        while self._cache:
            _, fd = self._cache.popitem(last=False)
            try:
                self._close_fn(fd)
            except BaseException as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error


class CompiledRootGuard:
    """Fail-closed per-root compiled security guard eliminating O(entries * depth * protected_paths) scans.

    Enforces root-level checks inside `__init__`, precomputes protected NFC prefixes strictly beneath `root`,
    pinned `(st_dev, st_ino)` / persistent identities for bind-mount/alias safety, and exclude/carveout rules.
    """

    def __init__(
        self,
        root: Path,
        *,
        exclude: tuple[str, ...] = (),
        exclude_root: Path | None = None,
        agent_policy=None,
        private_registry=None,
        private_guard=None,
        extra_protected_paths: tuple[Path, ...] = (),
        extra_protected_aliases: frozenset[tuple[str, ...]] = frozenset(),
        path_excluded_fn=None,
        carveout_children_fn=None,
    ):
        self.root = Path(root)
        self.exclude = tuple(exclude or ())
        self.exclude_root = Path(exclude_root) if exclude_root is not None else self.root
        self._path_excluded = path_excluded_fn
        self._carveout_children = carveout_children_fn
        self.root_key = nfc_path_key(self.root)
        self.root_folded = tuple(fold_component(p) for p in self.root.parts)

        # Compute exclude base prefix (handling external worktrees via positive_only=True).
        if self.root == self.exclude_root:
            self.exclude_base_prefix: tuple[str, ...] = ()
            self.exclude_positive_only = False
        elif self.root.is_relative_to(self.exclude_root):
            self.exclude_base_prefix = self.root.relative_to(self.exclude_root).parts
            self.exclude_positive_only = False
        else:
            self.exclude_base_prefix = ()
            self.exclude_positive_only = True

        # Fail-closed root checks in __init__ (never allow bypassing root-level protection!).
        if is_sensitive_parts(self.root.parts):
            raise AccessError("[sensitive_source] Runtime and credential state is excluded.", code="sensitive_source")
        if self.exclude and not self.exclude_positive_only and self.exclude_base_prefix and self._path_excluded is not None:
            if self._path_excluded(self.exclude_base_prefix, self.exclude):
                raise AccessError("[configured_exclusion] Path excluded by project configuration.",
                                  code="configured_exclusion")
        if agent_policy is not None and agent_policy.excludes(self.root):
            raise AccessError("Agent history sources are protected.", code="private_path")
        if private_guard is not None:
            private_guard.check_path(self.root)
        elif private_registry is not None:
            private_registry.check_path(self.root)

        # Collect all protected absolute path aliases ONCE for this root.
        all_protected_keys: set[tuple[str, ...]] = set(extra_protected_aliases)
        raw_paths: list[Path] = list(extra_protected_paths)
        if agent_policy is not None:
            raw_paths.extend(Path(p) for p in (getattr(agent_policy, "protected_paths", ()) or ()))
            scratch = getattr(agent_policy, "scratch", None)
            if scratch is not None:
                raw_paths.append(Path(scratch))
        if private_guard is not None:
            raw_paths.extend(Path(p) for p in (getattr(private_guard, "_paths", ()) or ()))
            cfg_p = getattr(private_guard, "_config_path", None)
            if cfg_p is not None:
                raw_paths.append(Path(cfg_p))
        elif private_registry is not None:
            local_guard = getattr(getattr(private_registry, "_local", None), "guard", None)
            if local_guard is not None:
                raw_paths.extend(Path(p) for p in (getattr(local_guard, "_paths", ()) or ()))
            else:
                control_dir = getattr(private_registry, "control_dir", None)
                if control_dir is not None:
                    raw_paths.append(Path(control_dir))
                for p in (getattr(private_registry, "allowed_roots", ()) or ()):
                    raw_paths.append(Path(p))
            cfg_p = getattr(private_registry, "config_path", None)
            if cfg_p is not None:
                raw_paths.append(Path(cfg_p))

        for p in raw_paths:
            all_protected_keys.add(nfc_path_key(p))
            try:
                all_protected_keys.add(nfc_path_key(p.resolve()))
            except (OSError, RuntimeError, ValueError):
                raise AccessError("Private protection is unavailable.", code="private_protection_unavailable") from None

        # Check root itself against all extra protected aliases (handles alias-symlink protected paths!).
        rk = self.root_key
        for pk in all_protected_keys:
            if rk[:len(pk)] == pk:
                raise AccessError("Service-owned private state is excluded.", code="private_path")

        # Project ONLY protected paths strictly beneath `root` into relative NFC tuples (empty for 6/7 repos!).
        rk_len = len(rk)
        under = []
        for pk in all_protected_keys:
            if len(pk) > rk_len and pk[:rk_len] == rk:
                under.append(pk[rk_len:])
        self.prot_under_root: tuple[tuple[str, ...], ...] = tuple(sorted(set(under)))
        self.prot_first_seg: frozenset[str] = frozenset(p[0] for p in self.prot_under_root if p)

        # Precompute pinned (st_dev, st_ino) & persistent identities from agent_policy for O(1) dir_fd checks.
        pinned: set[tuple[int, int]] = set()
        persistent_by_ino: dict[int, list[dict]] = {}
        self._fallback_agent_policy = None
        if agent_policy is not None:
            # Verify standard AgentPolicy.excludes; if subclass overrides excludes, keep safe fallback.
            if type(agent_policy).__name__ == "AgentPolicy":
                for ident in (getattr(agent_policy, "identities", None) or {}).values():
                    if ident is not None:
                        pinned.add(tuple(ident))
                s_id = getattr(agent_policy, "scratch_identity", None)
                if s_id is not None:
                    pinned.add(tuple(s_id))
                for ident in (getattr(agent_policy, "persistent_roots", None) or ()):
                    persistent_by_ino.setdefault(ident["file_id"], []).append(ident)
            else:
                self._fallback_agent_policy = agent_policy
        self.pinned_ids: frozenset[tuple[int, int]] = frozenset(pinned)
        self.persistent_by_ino: dict[int, tuple[dict, ...]] = {
            ino: tuple(vals) for ino, vals in persistent_by_ino.items()
        }

    def is_protected_rel(self, rel_parts: tuple[str, ...]) -> bool:
        """O(1) check when no protected path lives under root; exact NFC prefix match otherwise."""
        if not self.prot_under_root or not rel_parts:
            return False
        first = rel_parts[0].lower() if rel_parts[0].isascii() else unicodedata.normalize("NFC", rel_parts[0].casefold())
        if first not in self.prot_first_seg:
            return False
        rel_nfc = tuple(
            p.lower() if p.isascii() else unicodedata.normalize("NFC", p.casefold())
            for p in rel_parts
        )
        return any(rel_nfc[:len(pk)] == pk for pk in self.prot_under_root)

    def check_dir_fd_identity(self, dir_fd: int, info: os.stat_result, abs_path: Path | None = None) -> bool:
        """Return True if open `dir_fd` matches a pinned or persistent protected source identity."""
        if self._fallback_agent_policy is not None and abs_path is not None:
            return bool(self._fallback_agent_policy.excludes(abs_path))
        if self.pinned_ids and (info.st_dev, info.st_ino) in self.pinned_ids:
            return True
        if self.persistent_by_ino and info.st_ino in self.persistent_by_ino:
            from .fs_identity import persistent_identity_fd
            try:
                if persistent_identity_fd(dir_fd) in self.persistent_by_ino[info.st_ino]:
                    return True
            except AccessError as exc:
                if exc.code == "identity_cleanup_pending":
                    raise AccessError(
                        "Source identity descriptor cleanup is unconfirmed.",
                        code="source_cleanup_pending",
                    ) from None
                raise
        return False

    def is_excluded(self, rel_parts: tuple[str, ...]) -> tuple[bool, tuple[str, ...]]:
        """Return `(excluded, carveout_child_names)` for `rel_parts` relative to `self.root`."""
        if not self.exclude or not rel_parts or self._path_excluded is None:
            return False, ()
        full_rel = (*self.exclude_base_prefix, *rel_parts)
        if not self._path_excluded(full_rel, self.exclude, positive_only=self.exclude_positive_only):
            return False, ()
        if self.exclude_positive_only or self._carveout_children is None:
            return True, ()
        return True, self._carveout_children(full_rel, self.exclude)


# ---------------------------------------------------------------------------
# 3b. Order-2 Total-Order Key & Stateless HMAC Cursors
# ---------------------------------------------------------------------------

def order2_file_key(rel_parts: tuple[str, ...]) -> tuple[tuple[int, str], ...]:
    """Total-order key where files in directory D sort strictly BEFORE subdirectories of D."""
    if not rel_parts:
        return ()
    return tuple((1, p) for p in rel_parts[:-1]) + ((0, rel_parts[-1]),)


def order2_dir_key(rel_parts: tuple[str, ...]) -> tuple[tuple[int, str], ...]:
    """Prefix key for directory D; every entry inside D has key > order2_dir_key(D)."""
    return tuple((1, p) for p in rel_parts)


def order2_cursor_key(after_path: str, *, is_dir: bool = False) -> tuple[tuple[int, str], ...]:
    """Build an Order-2 key for either a file path or a directory resume checkpoint."""
    if not after_path:
        return ()
    parts = tuple(after_path.split("/"))
    return order2_dir_key(parts) if is_dir else order2_file_key(parts)


def order2_dir_can_contain_after(dir_parts: tuple[str, ...], cursor_key: tuple[tuple[int, str], ...]) -> bool:
    """Return True iff directory `dir_parts` can possibly contain any entry >= `cursor_key`."""
    if not cursor_key or not dir_parts:
        return True
    dkey = order2_dir_key(dir_parts)
    # Any item strictly inside dir_parts has prefix dkey followed by (0, name) or (1, subdir).
    # - if dkey < cursor_prefix: EVERY item in dir_parts is < cursor -> prune!
    # - if dkey >= cursor_prefix: items in dir_parts (or dir_parts itself) may be >= cursor -> descend!
    return dkey >= cursor_key[: len(dkey)]


def encode_hmac_cursor(mac_key: bytes, namespace: str, payload: dict) -> str:
    """Encode a compact, tamper-evident HMAC-SHA256 cursor (URL-safe JSON + 32-hex MAC)."""
    import base64
    raw = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(mac_key, (namespace + "/" + body).encode("ascii"), hashlib.sha256).hexdigest()[:32]
    return body + "." + sig


def decode_hmac_cursor(mac_key: bytes, namespace: str, cursor: str, *, max_len: int = 2048) -> dict | None:
    """Verify and decode an HMAC cursor; returns None on any tampering or format error."""
    import base64
    if not isinstance(cursor, str) or not cursor or len(cursor) > max_len or "." not in cursor:
        return None
    body, _, sig = cursor.rpartition(".")
    if not body or len(sig) != 32:
        return None
    expected = hmac.new(mac_key, (namespace + "/" + body).encode("ascii"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        pad = "=" * (-len(body) % 4)
        data = json.loads(base64.urlsafe_b64decode(body + pad))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 3c. Unified Fast Order-2 Tree Walker (Shared by Catalog & FileDiscovery)
# ---------------------------------------------------------------------------

def walk_order2(
    root_fd: int,
    guard: CompiledRootGuard,
    *,
    start_parts: tuple[str, ...] = (),
    after_path: str = "",
    after_is_dir: bool = False,
    include_after_path: bool = False,
    max_depth: int = 24,
    include_caches: bool = False,
    skip_names: frozenset[str] = SEARCH_SKIP_NAMES,
    count_cache_in_skipped: bool = True,
    max_entries: int = 10000,
    max_seconds: float = 10.0,
    monotonic=time.monotonic,
    revalidate_fn=None,
    revalidate_interval: float = 1.0,
    close_fn=_default_close_fd,
    max_cached_fds: int = 3,
):
    """Yield `(event, payload)` over a security-verified directory tree in deterministic Order-2 order.

    Events:
    - `('file', (rel_parts, rel_str, parent_fd, name, stat_info))`: caller may read/stat using `parent_fd`
      while valid during the current yield step (before moving to the next directory!).
    - `('done', summary_dict)`: always emitted last with `entries_scanned`, `stopped_reason`, `skipped`,
      `skipped_reasons`, `cache_directories_skipped`, `venv_directories_skipped`, `last_path`,
      `resume_path`, `resume_is_dir`, `resume_inclusive`.
    """
    cursor_key = order2_cursor_key(after_path, is_dir=after_is_dir) if after_path else ()
    start_time = monotonic()
    last_reval = start_time
    entries_scanned = 0
    skipped = 0
    skipped_reasons: dict[str, int] = {}
    cache_dirs_skipped = 0
    venv_dirs_skipped = 0
    stopped: str | None = None
    last_visited_path = after_path
    resume_path = ""
    resume_is_dir = False
    resume_inclusive = False

    def _note_skip(reason: str) -> None:
        nonlocal skipped
        skipped += 1
        skipped_reasons[reason] = skipped_reasons.get(reason, 0) + 1

    def _can_advance_to(r_path: str, r_is_dir: bool, r_inclusive: bool) -> bool:
        if not r_path:
            return False
        if not cursor_key:
            return True
        rkey = order2_cursor_key(r_path, is_dir=r_is_dir)
        if rkey > cursor_key:
            return True
        if rkey == cursor_key and not include_after_path and r_inclusive:
            return True
        return False

    fd_cache = BoundedDirFDCache(root_fd, max_cached=max_cached_fds, close_fn=close_fn)
    # Stack holds `(rel_parts, depth, is_excluded_dir, carveout_children)`
    init_exc, init_carve = guard.is_excluded(start_parts) if start_parts else (False, ())
    stack: list[tuple[tuple[str, ...], int, bool, tuple[str, ...]]] = [
        (start_parts, 0, init_exc, init_carve)
    ]

    try:
        while stack and stopped is None:
            rel_parts, depth, is_exc_dir, carveouts = stack.pop()
            if cursor_key and not order2_dir_can_contain_after(rel_parts, cursor_key):
                continue
            now = monotonic()
            if now - start_time >= max_seconds:
                stopped = "time_limit"
                if rel_parts:
                    resume_path = "/".join(rel_parts)
                    resume_is_dir = True
                    resume_inclusive = True
                break
            if entries_scanned >= max_entries:
                stopped = "entry_limit"
                if rel_parts:
                    resume_path = "/".join(rel_parts)
                    resume_is_dir = True
                    resume_inclusive = True
                break
            if revalidate_fn is not None and now - last_reval >= revalidate_interval:
                revalidate_fn()
                last_reval = monotonic()

            if rel_parts != start_parts:
                entries_scanned += 1

            try:
                dir_fd, close_dir = fd_cache.open_dir(rel_parts)
            except AccessError:
                raise
            except OSError:
                if rel_parts == start_parts:
                    raise AccessError("[source_unavailable] Directory is unavailable.", code="source_unavailable") from None
                _note_skip("unavailable")
                continue

            try:
                if rel_parts:
                    d_info = os.fstat(dir_fd)
                    if guard.check_dir_fd_identity(dir_fd, d_info, guard.root.joinpath(*rel_parts)):
                        continue

                # Enumerate directory names in memory and CLOSE scandir BEFORE opening child FDs
                # or calling lazy per-file stat(), keeping peak FD usage <= 8 and avoiding
                # wasted lstat() syscalls on entries skipped by cursors or past page limits.
                cand_files: list[tuple[str, os.stat_result | None]] = []
                cand_dirs: list[tuple[str, os.stat_result | None]] = []
                if is_exc_dir:
                    # Only probe explicitly carved-out child names; never enumerate excluded directory.
                    if rel_parts != start_parts and _exists_at(dir_fd, ".git"):
                        _note_skip("repository_boundary")
                        continue
                    if is_browser_profile_dir(dir_fd):
                        if rel_parts == start_parts:
                            raise AccessError("[sensitive_source] Browser profile state is excluded.",
                                              code="sensitive_source")
                        continue
                    for cname in sorted(carveouts):
                        if any(ord(c) < 32 or ord(c) == 127 for c in cname) or "/" in cname or "\\" in cname:
                            continue
                        try:
                            st = os.stat(cname, dir_fd=dir_fd, follow_symlinks=False)
                        except OSError:
                            continue
                        is_d = stat.S_ISDIR(st.st_mode)
                        if cursor_key:
                            cparts = (*rel_parts, cname)
                            if is_d:
                                if not order2_dir_can_contain_after(cparts, cursor_key):
                                    continue
                            else:
                                fkey = order2_file_key(cparts)
                                if (fkey < cursor_key) if include_after_path else (fkey <= cursor_key):
                                    continue
                        if is_d:
                            cand_dirs.append((cname, st))
                        else:
                            cand_files.append((cname, st))
                else:
                    names_lower: set[str] = set()
                    try:
                        with os.scandir(dir_fd) as scan:
                            for entry in scan:
                                name = entry.name
                                names_lower.add(name.casefold())
                                try:
                                    is_d = entry.is_dir(follow_symlinks=False)
                                except OSError:
                                    is_d = False
                                if cursor_key:
                                    cparts = (*rel_parts, name)
                                    if is_d:
                                        if not order2_dir_can_contain_after(cparts, cursor_key):
                                            continue
                                    else:
                                        fkey = order2_file_key(cparts)
                                        if (fkey < cursor_key) if include_after_path else (fkey <= cursor_key):
                                            continue
                                if is_d:
                                    cand_dirs.append((name, None))
                                else:
                                    cand_files.append((name, None))
                    except OSError:
                        if rel_parts == start_parts:
                            raise AccessError("[source_unavailable] Directory cannot be enumerated.",
                                              code="source_unavailable") from None
                        _note_skip("unavailable")
                        continue

                    # Zero-syscall structural checks on the in-memory directory listing!
                    if rel_parts != start_parts and ".git" in names_lower:
                        _note_skip("repository_boundary")
                        continue
                    if is_browser_profile_names(names_lower):
                        if rel_parts == start_parts:
                            raise AccessError("[sensitive_source] Browser profile state is excluded.",
                                              code="sensitive_source")
                        continue
                    if not include_caches and rel_parts != start_parts and is_venv_dir_names(names_lower):
                        cache_dirs_skipped += 1
                        venv_dirs_skipped += 1
                        if count_cache_in_skipped:
                            _note_skip("dependency_cache")
                        continue

                cand_files.sort(key=lambda item: item[0])
                cand_dirs.sort(key=lambda item: item[0])
                folded_parent = (*guard.root_folded, *(fold_component(p) for p in rel_parts))

                # Phase 1: Lazily validate, stat, and yield files in this directory BEFORE
                # descending into subdirectories (exact Order-2, including carved-out files!).
                for name, pre_st in cand_files:
                    now = monotonic()
                    if now - start_time >= max_seconds:
                        stopped = "time_limit"
                        resume_path = "/".join((*rel_parts, name))
                        resume_is_dir = False
                        resume_inclusive = True
                        break
                    if entries_scanned >= max_entries:
                        stopped = "entry_limit"
                        resume_path = "/".join((*rel_parts, name))
                        resume_is_dir = False
                        resume_inclusive = True
                        break
                    if revalidate_fn is not None and now - last_reval >= revalidate_interval:
                        revalidate_fn()
                        last_reval = monotonic()

                    if any(ord(c) < 32 or ord(c) == 127 for c in name) or "/" in name or "\\" in name:
                        continue
                    child_parts = (*rel_parts, name)
                    if is_sensitive_step(folded_parent, fold_component(name)):
                        continue
                    if guard.is_protected_rel(child_parts):
                        continue
                    child_exc, _child_carve = guard.is_excluded(child_parts)
                    if child_exc:
                        continue

                    entries_scanned += 1
                    st = pre_st
                    if st is None:
                        try:
                            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                        except OSError:
                            _note_skip("unavailable")
                            continue

                    if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                        rel_str = "/".join(child_parts)
                        last_visited_path = rel_str
                        stop_req = yield ("file", (child_parts, rel_str, dir_fd, name, st))
                        if stop_req:
                            stopped = stop_req
                            break
                    else:
                        _note_skip("special_or_linked")

                # Phase 2: Filter and push subdirectories onto stack in reverse sorted order.
                # Subdirs are counted against `max_entries` when popped so even huge flat subdir
                # fan-outs make strict forward progress across pages via directory resume cursors.
                if stopped is None and cand_dirs:
                    subdirs_in_dir: list[tuple[tuple[str, ...], int, bool, tuple[str, ...]]] = []
                    for name, _pre_st in cand_dirs:
                        if any(ord(c) < 32 or ord(c) == 127 for c in name) or "/" in name or "\\" in name:
                            continue
                        child_parts = (*rel_parts, name)
                        if is_sensitive_step(folded_parent, fold_component(name)):
                            continue
                        if guard.is_protected_rel(child_parts):
                            continue
                        child_exc, child_carve = guard.is_excluded(child_parts)
                        if child_exc and not child_carve:
                            continue
                        if child_exc:
                            if depth < max_depth:
                                subdirs_in_dir.append((child_parts, depth + 1, True, child_carve))
                            else:
                                _note_skip("max_depth")
                            continue
                        if not include_caches and name.casefold() in skip_names:
                            cache_dirs_skipped += 1
                            if count_cache_in_skipped:
                                _note_skip("dependency_cache")
                            continue
                        if depth >= max_depth:
                            _note_skip("max_depth")
                            continue
                        subdirs_in_dir.append((child_parts, depth + 1, False, ()))
                    for sub in reversed(subdirs_in_dir):
                        stack.append(sub)
            finally:
                if close_dir and dir_fd != root_fd:
                    close_fn(dir_fd)
    finally:
        fd_cache.close_all()

    if stopped is not None and not _can_advance_to(resume_path, resume_is_dir, resume_inclusive):
        if _can_advance_to(last_visited_path, False, False):
            resume_path = last_visited_path
            resume_is_dir = False
            resume_inclusive = False
        else:
            resume_path = ""
            resume_is_dir = False
            resume_inclusive = False

    yield ("done", {
        "entries_scanned": entries_scanned,
        "stopped_reason": stopped,
        "skipped": skipped,
        "skipped_reasons": skipped_reasons,
        "cache_directories_skipped": cache_dirs_skipped,
        "venv_directories_skipped": venv_dirs_skipped,
        "last_path": last_visited_path,
        "resume_path": resume_path,
        "resume_is_dir": resume_is_dir,
        "resume_inclusive": resume_inclusive,
    })
