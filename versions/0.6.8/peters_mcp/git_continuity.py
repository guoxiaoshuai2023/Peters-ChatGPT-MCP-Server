"""Objective Git & path continuity for moved worktrees and deleted subdirectories (v0.6.8).

Strictly respects:
- Authorized project scope (revoked projects are never indexed or matched).
- Explicit project `exclude` rules (excluded subtrees are NEVER rescued by continuity).
- Live unrelated repositories (a live directory belonging to another git repo is never matched).
- Strictly local-only, bounded, cooperative Git inspection (never triggers promisor lazy fetch
  or network I/O, never falls back to unbounded sequential subprocess storms, and never conflates
  unavailable/partial Git evidence with definitive commit absence).
"""

from __future__ import annotations

from functools import lru_cache
import ipaddress
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import time
import unicodedata
from urllib.parse import urlsplit

from .catalog import path_excluded


_HEX_SHA = re.compile(r'^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$')
_SCP_GIT = re.compile(r'^(?:[^@\s:/\[\]]+@)?(?:\[([^\[\]\s]+)\]|([^:/\[\]\s]+)):(.+)$')
_VALID_HOST_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$')
_PORT_RE = re.compile(r'^[1-9][0-9]{0,4}$')
_VALID_NETWORK_SCHEMES = frozenset({'http', 'https', 'ssh', 'git'})
_GIT_BOOL_FALSE_VALUES = frozenset({'false', 'no', 'off', '0'})
_GIT_LOCAL_FLAGS = (
    '--no-pager',
    '--no-lazy-fetch',
    '--no-optional-locks',
    '-c', 'core.fsmonitor=false',
    '-c', f'core.hooksPath={os.devnull}',
    '-c', 'maintenance.auto=false',
    '-c', 'gc.auto=0',
)
_GIT_LOCAL_MAX_SECONDS = 1.8
_GIT_POLL_SECONDS = 0.15
_GIT_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_COMMIT_BATCH_CHUNK_SIZE = 64
_POINTER_MAX_BYTES = 4096
_CONFIG_MAX_BYTES = 1024 * 1024
_MAX_CWD_CACHE_ENTRIES = 4096


def _read_bounded_bytes(path: Path, max_bytes: int) -> tuple[bytes | None, bool]:
    """Read at most max_bytes from a regular file handle without loading oversized files.

    Returns (data, False) when len(data) <= max_bytes, (None, True) when the file exceeds
    max_bytes, and (None, False) when the file cannot be read.
    """
    try:
        with path.open('rb') as fh:
            data = fh.read(max_bytes + 1)
    except OSError:
        return None, False
    if len(data) > max_bytes:
        return None, True
    return data, False


class _RemoteUrlSet(frozenset):
    """frozenset of canonical network remote URLs carrying completeness metadata."""

    def __new__(cls, iterable=(), *, complete: bool = True):
        obj = super().__new__(cls, iterable)
        obj.complete = complete
        return obj


def _git_local_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(
        GIT_CONFIG_NOSYSTEM='1',
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_OPTIONAL_LOCKS='0',
        GIT_TERMINAL_PROMPT='0',
        GIT_ATTR_NOSYSTEM='1',
        LC_ALL='C',
    )
    return env


def _run_git_local_iter(
    repo_root: Path,
    args: tuple[str, ...],
    *,
    stdin_bytes: bytes | None = None,
    max_seconds: float = _GIT_LOCAL_MAX_SECONDS,
    poll_seconds: float = _GIT_POLL_SECONDS,
):
    """Run one hardened local-only git subprocess with cooperative heartbeat yields.

    Returns (returncode, stdout_bytes), or (None, None) on timeout, OSError, or oversized output.
    Always cleans up pipes, selector, and child process on exit or generator close.
    """
    deadline = time.monotonic() + max(0.05, float(max_seconds))
    cmd = ['git', *_GIT_LOCAL_FLAGS, '-C', str(repo_root), *args]
    proc = None
    sel = None
    stdin_open = False
    stdout_open = False
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_git_local_env(),
        )
        sel = selectors.DefaultSelector()
        out_buf = bytearray()
        write_view = None
        written = 0

        if proc.stdout is not None:
            os.set_blocking(proc.stdout.fileno(), False)
            sel.register(proc.stdout, selectors.EVENT_READ, data='stdout')
            stdout_open = True

        if stdin_bytes is not None and proc.stdin is not None:
            if not stdin_bytes:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, data='stdin')
                stdin_open = True
                write_view = memoryview(stdin_bytes)

        last_yield = time.monotonic()
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, None
            events = sel.select(timeout=min(poll_seconds, remaining))
            for key, _ in events:
                if key.data == 'stdin' and stdin_open and proc.stdin is not None:
                    try:
                        n = os.write(proc.stdin.fileno(), write_view[written:])
                    except BlockingIOError:
                        continue
                    except (BrokenPipeError, OSError):
                        try:
                            sel.unregister(proc.stdin)
                        except (KeyError, ValueError):
                            pass
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                        stdin_open = False
                        continue
                    written += n
                    if written >= len(stdin_bytes):
                        try:
                            sel.unregister(proc.stdin)
                        except (KeyError, ValueError):
                            pass
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                        stdin_open = False
                elif key.data == 'stdout' and stdout_open and proc.stdout is not None:
                    try:
                        chunk = os.read(proc.stdout.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        try:
                            sel.unregister(proc.stdout)
                        except (KeyError, ValueError):
                            pass
                        try:
                            proc.stdout.close()
                        except OSError:
                            pass
                        stdout_open = False
                        continue
                    if not chunk:
                        try:
                            sel.unregister(proc.stdout)
                        except (KeyError, ValueError):
                            pass
                        try:
                            proc.stdout.close()
                        except OSError:
                            pass
                        stdout_open = False
                    else:
                        out_buf.extend(chunk)
                        if len(out_buf) > _GIT_MAX_OUTPUT_BYTES:
                            return None, None
            now = time.monotonic()
            if sel.get_map() and now - last_yield >= poll_seconds:
                last_yield = now
                yield {'phase': 'scanning'}

        while proc.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, None
            try:
                proc.wait(timeout=min(poll_seconds, remaining))
            except subprocess.TimeoutExpired:
                yield {'phase': 'scanning'}

        return proc.returncode, bytes(out_buf)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None, None
    finally:
        if sel is not None:
            try:
                sel.close()
            except Exception:
                pass
        if proc is not None:
            for pipe in (proc.stdin, proc.stdout):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=0.5)
                except (OSError, subprocess.SubprocessError):
                    pass


def _run_git_local(
    repo_root: Path,
    args: tuple[str, ...],
    *,
    stdin_bytes: bytes | None = None,
    max_seconds: float = _GIT_LOCAL_MAX_SECONDS,
) -> tuple[int | None, bytes | None]:
    gen = _run_git_local_iter(repo_root, args, stdin_bytes=stdin_bytes, max_seconds=max_seconds)
    while True:
        try:
            next(gen)
        except StopIteration as done:
            return done.value


_REMOTE_HELPER_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9+.-]*::')


def _has_disallowed_url_char(text: str) -> bool:
    """Return True if text contains any whitespace or control/format/surrogate codepoint."""
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7f or ch.isspace() or unicodedata.category(ch)[0] == 'C':
            return True
    return False


def _normalize_network_host(host: str, *, bracketed: bool = False) -> str:
    """Validate and canonicalize a network hostname / IPv4 / IPv6 literal (compressed, unscoped)."""
    if not host or '%' in host or any(c in host for c in '[]') or _has_disallowed_url_char(host):
        return ''
    if bracketed or ':' in host:
        try:
            addr = ipaddress.IPv6Address(host)
        except ValueError:
            return ''
        if addr.scope_id is not None:
            return ''
        return addr.compressed.casefold()
    if not _VALID_HOST_RE.fullmatch(host) or '..' in host:
        return ''
    return host.casefold()


@lru_cache(maxsize=2048)
def _normalize_git_url_str(raw: str) -> str:
    if (
        _has_disallowed_url_char(raw)
        or '?' in raw
        or '#' in raw
        or '%' in raw
        or '\\' in raw
        or _REMOTE_HELPER_RE.match(raw)
    ):
        return ''
    if '://' in raw:
        try:
            parts = urlsplit(raw)
        except ValueError:
            return ''
        scheme = (parts.scheme or '').casefold()
        if scheme not in _VALID_NETWORK_SCHEMES:
            return ''
        netloc = parts.netloc
        if not netloc or netloc.count('@') > 1:
            return ''
        hostport = netloc
        if '@' in netloc:
            userinfo, hostport = netloc.split('@', 1)
            if not userinfo or not hostport:
                return ''
        if hostport.startswith('['):
            close = hostport.find(']')
            if close < 0:
                return ''
            raw_host = hostport[1:close]
            rest = hostport[close + 1:]
            if rest:
                if not rest.startswith(':') or not _PORT_RE.fullmatch(rest[1:]):
                    return ''
                if not (1 <= int(rest[1:]) <= 65535):
                    return ''
            host = _normalize_network_host(raw_host, bracketed=True)
        else:
            if '[' in hostport or ']' in hostport:
                return ''
            if ':' in hostport:
                raw_host, port_str = hostport.rsplit(':', 1)
                if ':' in raw_host or not _PORT_RE.fullmatch(port_str):
                    return ''
                if not (1 <= int(port_str) <= 65535):
                    return ''
            else:
                raw_host = hostport
            host = _normalize_network_host(raw_host, bracketed=False)
        raw_path = parts.path or ''
        if not raw_path.startswith('/') or raw_path.startswith('//') or raw_path.endswith('//'):
            return ''
        path = raw_path[1:]
        if path.endswith('/'):
            path = path[:-1]
    else:
        if raw.startswith(('/', './', '../')):
            return ''
        match = _SCP_GIT.fullmatch(raw)
        if not match:
            return ''
        if match.group(1) is not None:
            host = _normalize_network_host(match.group(1), bracketed=True)
        else:
            host = _normalize_network_host(match.group(2) or '', bracketed=False)
        raw_path = match.group(3)
        if raw_path.startswith('//') or raw_path.endswith('//'):
            return ''
        path = raw_path[1:] if raw_path.startswith('/') else raw_path
        if path.endswith('/'):
            path = path[:-1]
    if not host or not path:
        return ''
    if path.endswith('.git'):
        path = path[:-4]
    if not path or any(seg in ('', '.', '..') for seg in path.split('/')):
        return ''
    return f'{host}/{path}'


def normalize_git_url(raw: str | None) -> str:
    """Normalize HTTPS / HTTP / SSH / GIT / SCP network remote URLs to `host/path`.

    Rejects outer/inner whitespace, control/format chars, bare or non-empty `?` query / `#`
    fragment delimiters, `%` anywhere (percent-encoded paths or scoped IPv6), backslashes,
    local `file://` URIs, filesystem paths, Git remote helpers (`<helper>::...`), relative or
    empty path segments, and malformed hosts/ports/brackets without raising so callers fail
    closed (`complete=False`).
    """
    if not isinstance(raw, str) or not raw:
        return ''
    return _normalize_git_url_str(raw)


_REMOTE_V_SUFFIX_RE = re.compile(r' \((?:fetch|push)\)(?: \[[^\]]+\])?$')


def _parse_remote_v_line(line: str) -> str:
    """Extract the complete literal remote URL from an ASCII-LF `git remote -v` record without
    stripping significant characters or splitting on Unicode line separators."""
    clean = line[:-1] if line.endswith('\r') else line
    tab = clean.find('\t')
    if tab <= 0:
        return ''
    rest = clean[tab + 1:]
    match = _REMOTE_V_SUFFIX_RE.search(rest)
    if match is None:
        return ''
    return rest[:match.start()]


def _parse_remote_v_output(repo_root: Path, rc: int | None, raw: bytes | None) -> _RemoteUrlSet:
    if rc != 0 or raw is None:
        return _RemoteUrlSet((), complete=False)
    urls = set()
    complete = True
    # Split strictly on ASCII LF (0x0A) and decode strictly as UTF-8 so non-UTF-8 bytes,
    # control characters, Unicode line separators (U+2028/U+2029/U+0085), local/file://
    # remotes, remote helpers, and malformed URLs mark `complete=False` (fail closed)
    # while retaining valid recognized network entries from the same list.
    for raw_line in raw.split(b'\n'):
        if not raw_line:
            continue
        try:
            line = raw_line.decode('utf-8', errors='strict')
        except UnicodeDecodeError:
            complete = False
            continue
        raw_url = _parse_remote_v_line(line)
        if not raw_url:
            complete = False
            continue
        norm = normalize_git_url(raw_url)
        if norm:
            urls.add(norm)
        else:
            complete = False
    return _RemoteUrlSet(urls, complete=complete)


def _git_remote_urls_iter(repo_root: Path):
    rc, raw = yield from _run_git_local_iter(repo_root, ('remote', '-v'))
    return _parse_remote_v_output(repo_root, rc, raw)


def _git_remote_urls(repo_root: Path) -> _RemoteUrlSet:
    gen = _git_remote_urls_iter(repo_root)
    while True:
        try:
            next(gen)
        except StopIteration as done:
            return done.value


_DEFAULT_GIT_REMOTE_URLS = _git_remote_urls


def _resolve_linked_gitdir(repo_root: Path) -> Path | None:
    """Resolve .git pointer file to its gitdir Path with strictly bounded handle reads."""
    dotgit = repo_root / '.git'
    try:
        if not dotgit.is_file():
            return None
    except OSError:
        return None
    raw, _ = _read_bounded_bytes(dotgit, _POINTER_MAX_BYTES)
    if raw is None or b'\0' in raw:
        return None
    text = raw.decode('utf-8', errors='replace').rstrip('\r\n')
    if not text.startswith('gitdir: ') or '\n' in text:
        return None
    target = Path(text[8:])
    try:
        return (target if target.is_absolute() else (repo_root / target)).resolve()
    except (OSError, RuntimeError):
        return None


def _fast_git_common_dir(path: Path, *, walk_parents: bool = False) -> str:
    """Resolve git common dir directly from .git layout without spawning a subprocess."""
    try:
        if walk_parents:
            cur = path.resolve()
            if '.git' in cur.parts:
                return ''
            root_dev = os.stat(cur).st_dev
            repo_root = None
            for _ in range(64):
                candidate = cur / '.git'
                if candidate.is_symlink():
                    return ''
                if candidate.is_dir() or candidate.is_file():
                    repo_root = cur
                    break
                parent = cur.parent
                if parent == cur:
                    break
                if os.stat(parent).st_dev != root_dev:
                    break
                cur = parent
            if repo_root is None:
                return ''
            dotgit = repo_root / '.git'
        else:
            repo_root = path
            dotgit = path / '.git'
        if dotgit.is_dir():
            gitdir = dotgit.resolve()
        elif dotgit.is_file():
            gitdir = _resolve_linked_gitdir(repo_root)
            if gitdir is None:
                return ''
        else:
            return ''
        commondir_file = gitdir / 'commondir'
        if commondir_file.is_file():
            raw, _ = _read_bounded_bytes(commondir_file, _POINTER_MAX_BYTES)
            if raw is None or b'\0' in raw:
                return ''
            rel = raw.decode('utf-8', errors='replace').strip()
            if rel and '\n' not in rel:
                p = Path(rel)
                cdir = (p if p.is_absolute() else (gitdir / p)).resolve()
            else:
                cdir = gitdir
        else:
            cdir = gitdir
        if walk_parents:
            if (gitdir / 'HEAD').is_file() and (cdir / 'objects').is_dir() and (
                (cdir / 'refs').is_dir() or (cdir / 'reftable').is_dir()
            ):
                return str(cdir)
        elif (cdir / 'HEAD').exists() or (cdir / 'objects').is_dir():
            return str(cdir)
    except (OSError, RuntimeError):
        return ''
    return ''


def _git_common_dir_subprocess_iter(path: Path):
    """Authoritative local-only Git common-dir lookup via real `git rev-parse`."""
    rc, raw = yield from _run_git_local_iter(path, ('rev-parse', '--path-format=absolute', '--git-common-dir'))
    if rc != 0 or raw is None:
        return ''
    out = raw.decode('utf-8', errors='replace').strip()
    if not out:
        return ''
    try:
        return str(Path(out).resolve())
    except (OSError, RuntimeError):
        return ''


def _git_common_dir_subprocess(path: Path) -> str:
    gen = _git_common_dir_subprocess_iter(path)
    while True:
        try:
            next(gen)
        except StopIteration as done:
            return done.value


def _git_common_dir_iter(path: Path):
    fast = _fast_git_common_dir(path)
    if fast:
        return fast
    return (yield from _git_common_dir_subprocess_iter(path))


def _git_common_dir(path: Path) -> str:
    gen = _git_common_dir_iter(path)
    while True:
        try:
            next(gen)
        except StopIteration as done:
            return done.value


_DEFAULT_GIT_COMMON_DIR = _git_common_dir


def _gitdir_for_repo(repo_root: Path) -> str:
    """Resolve the checkout-specific gitdir (`.git` dir or linked `.git` pointer target)."""
    dotgit = repo_root / '.git'
    try:
        if dotgit.is_dir():
            return str(dotgit.resolve())
        if dotgit.is_file():
            gitdir = _resolve_linked_gitdir(repo_root)
            return str(gitdir) if gitdir is not None else ''
    except (OSError, RuntimeError):
        return ''
    return ''


def _all_worktree_gitdirs(common_dir: str) -> tuple[frozenset[str], bool]:
    """Return resolved gitdir paths for the main checkout and every linked worktree under common_dir."""
    try:
        cdir = Path(common_dir).resolve()
        gitdirs: set[str] = {str(cdir)}
        wt_root = cdir / 'worktrees'
        if wt_root.exists() or wt_root.is_symlink():
            if wt_root.is_symlink() or not wt_root.is_dir():
                return frozenset(gitdirs), False
            with os.scandir(wt_root) as it:
                for entry in it:
                    if entry.is_symlink():
                        return frozenset(gitdirs), False
                    if entry.is_dir(follow_symlinks=False):
                        gitdirs.add(str(Path(entry.path).resolve()))
    except (OSError, RuntimeError):
        return frozenset(), False
    return frozenset(gitdirs), True


def _worktree_config_paths(common_dir: str) -> tuple[tuple[Path, ...], bool]:
    """Return all existing `config.worktree` files under common_dir (main + linked worktrees)."""
    gitdirs, ok = _all_worktree_gitdirs(common_dir)
    if not ok:
        return (), False
    found: list[Path] = []
    try:
        for gdir in sorted(gitdirs):
            cfg = Path(gdir) / 'config.worktree'
            if cfg.exists() or cfg.is_symlink():
                if not cfg.is_file():
                    return tuple(found), False
                found.append(cfg)
    except OSError:
        return tuple(found), False
    return tuple(found), True


def _scan_git_config_bytes(raw: bytes) -> tuple[bool, bool, bool, bool]:
    """Lex a bounded Git config file according to `git-config` syntax.

    Returns `(has_partial, has_worktree_config, has_include, syntax_ok)`.
    Comments (`#`, `;`) and variable values (including quoted strings and `\\` line
    continuations) are skipped structurally so literal text such as `[include]` or `promisor`
    inside descriptions, URLs, or comments is NEVER mistaken for directives or keys.
    Any malformed or uncertain syntax fails closed as `(True, True, True, False)`.
    """
    try:
        text = raw.decode('utf-8', errors='strict')
    except UnicodeDecodeError:
        return True, True, True, False
    if text.startswith('\ufeff'):
        text = text[1:]

    has_partial = False
    has_worktree_config = False
    has_include = False
    section: str | None = None
    n = len(text)
    i = 0

    while i < n:
        while i < n and text[i] in ' \t\r\n':
            i += 1
        if i >= n:
            break
        ch = text[i]
        if ch in '#;':
            nl = text.find('\n', i)
            i = n if nl < 0 else nl + 1
            continue
        if ch == '[':
            i += 1
            sec_start = i
            while i < n and (
                ('A' <= text[i] <= 'Z')
                or ('a' <= text[i] <= 'z')
                or ('0' <= text[i] <= '9')
                or text[i] == '-'
            ):
                i += 1
            sec_name = text[sec_start:i].casefold()
            if not sec_name or i >= n:
                return True, True, True, False
            if text[i] == ']':
                i += 1
            elif text[i] == '.':
                # Deprecated `[section.subsection]` form
                i += 1
                sub_start = i
                while i < n and text[i] not in ']\n\r':
                    i += 1
                if i == sub_start or i >= n or text[i] != ']':
                    return True, True, True, False
                i += 1
            elif text[i] in ' \t':
                while i < n and text[i] in ' \t':
                    i += 1
                if i >= n or text[i] != '"':
                    return True, True, True, False
                i += 1
                while True:
                    if i >= n or text[i] == '\n':
                        return True, True, True, False
                    if text[i] == '\\':
                        i += 1
                        if i >= n or text[i] == '\n':
                            return True, True, True, False
                        i += 1
                    elif text[i] == '"':
                        i += 1
                        break
                    else:
                        i += 1
                if i >= n or text[i] != ']':
                    return True, True, True, False
                i += 1
            else:
                return True, True, True, False
            section = sec_name
            if section in ('include', 'includeif'):
                has_include = True
            continue

        if section is None:
            return True, True, True, False
        if not (('A' <= ch <= 'Z') or ('a' <= ch <= 'z')):
            return True, True, True, False
        key_start = i
        i += 1
        while i < n and (
            ('A' <= text[i] <= 'Z')
            or ('a' <= text[i] <= 'z')
            or ('0' <= text[i] <= '9')
            or text[i] == '-'
        ):
            i += 1
        key = text[key_start:i].casefold()
        while i < n and text[i] in ' \t':
            i += 1

        has_value = False
        val = ''
        if i >= n or text[i] in '\r\n#;':
            if i < n and text[i] in '#;':
                nl = text.find('\n', i)
                i = n if nl < 0 else nl + 1
            elif i < n:
                i += 1
        elif text[i] == '=':
            has_value = True
            i += 1
            in_quote = False
            chars: list[str] = []
            while i < n:
                c = text[i]
                if in_quote:
                    if c == '"':
                        in_quote = False
                        i += 1
                    elif c == '\\':
                        i += 1
                        if i >= n:
                            return True, True, True, False
                        esc = text[i]
                        i += 1
                        if esc == '\r' and i < n and text[i] == '\n':
                            i += 1
                        elif esc == '\n':
                            pass
                        elif esc in ('"', '\\'):
                            chars.append(esc)
                        elif esc == 'n':
                            chars.append('\n')
                        elif esc == 't':
                            chars.append('\t')
                        elif esc == 'b':
                            chars.append('\b')
                        else:
                            return True, True, True, False
                    elif c == '\n':
                        return True, True, True, False
                    else:
                        chars.append(c)
                        i += 1
                else:
                    if c == '\n':
                        i += 1
                        break
                    if c == '\r':
                        if i + 1 < n and text[i + 1] == '\n':
                            i += 2
                            break
                        chars.append(c)
                        i += 1
                    elif c in '#;':
                        nl = text.find('\n', i)
                        i = n if nl < 0 else nl + 1
                        break
                    elif c == '"':
                        in_quote = True
                        i += 1
                    elif c == '\\':
                        i += 1
                        if i >= n:
                            return True, True, True, False
                        esc = text[i]
                        i += 1
                        if esc == '\r' and i < n and text[i] == '\n':
                            i += 1
                        elif esc == '\n':
                            pass
                        elif esc in ('"', '\\'):
                            chars.append(esc)
                        elif esc == 'n':
                            chars.append('\n')
                        elif esc == 't':
                            chars.append('\t')
                        elif esc == 'b':
                            chars.append('\b')
                        else:
                            return True, True, True, False
                    else:
                        chars.append(c)
                        i += 1
            if in_quote:
                return True, True, True, False
            val = ''.join(chars).strip(' \t')
        else:
            return True, True, True, False

        is_definitely_false = has_value and val.casefold() in _GIT_BOOL_FALSE_VALUES
        if section == 'extensions' and key == 'worktreeconfig':
            if not is_definitely_false:
                has_worktree_config = True
        elif section == 'extensions' and key == 'partialclone':
            if (not has_value) or bool(val):
                has_partial = True
        elif section == 'remote' and key == 'promisor':
            if not is_definitely_false:
                has_partial = True
        elif section == 'remote' and key == 'partialclonefilter':
            if (not has_value) or bool(val):
                has_partial = True

    return has_partial, has_worktree_config, has_include, True


def _stat_sig(path: Path):
    """Return a cheap stat signature tuple, None if absent, or 'err' on OSError.

    For symlinks, records BOTH the link's lstat AND the resolved target's readlink + stat
    so modifying, repointing, or breaking a symlinked Git config / worktree config target
    immediately invalidates cached metadata.
    """
    try:
        lst = path.lstat()
        lsig = (lst.st_mode, lst.st_ino, lst.st_size, lst.st_mtime_ns, lst.st_ctime_ns)
        if stat.S_ISLNK(lst.st_mode):
            try:
                target_str = os.readlink(path)
                resolved = path.resolve(strict=True)
                st = resolved.stat()
                tsig = (
                    target_str,
                    str(resolved),
                    st.st_mode,
                    st.st_ino,
                    st.st_size,
                    st.st_mtime_ns,
                    st.st_ctime_ns,
                )
            except (OSError, RuntimeError):
                return 'err'
            return ('lnk', lsig, tsig)
        return lsig
    except FileNotFoundError:
        return None
    except (OSError, RuntimeError):
        return 'err'


def _stamp_has_error(obj) -> bool:
    """Return True if any leaf in a nested stamp tuple indicates an untrackable/'err' stat."""
    if obj == 'err':
        return True
    if isinstance(obj, tuple):
        return any(_stamp_has_error(item) for item in obj)
    return False


def _pack_promisor_sig(pack_dir: Path):
    """Return lstat signature of objects/pack plus any *.promisor entries."""
    dsig = _stat_sig(pack_dir)
    if dsig is None or dsig == 'err':
        return dsig
    promisors: list[tuple[str, object]] = []
    try:
        if pack_dir.is_dir():
            with os.scandir(pack_dir) as it:
                for entry in it:
                    if entry.name.endswith('.promisor'):
                        promisors.append((entry.name, _stat_sig(Path(entry.path))))
    except OSError:
        return 'err'
    promisors.sort()
    return (dsig, tuple(promisors))


def _common_dir_config_flags(common_dir: str) -> tuple[bool, bool]:
    """Return `(may_vary_by_worktree, has_include_or_uncertain)` for common_dir.

    With GIT_CONFIG_NOSYSTEM=1 and GIT_CONFIG_GLOBAL=/dev/null, linked worktrees sharing a
    common_dir share identical effective remotes unless `config.worktree` exists,
    `extensions.worktreeConfig` is enabled, `[include]`/`[includeIf]` is present, or reading
    or parsing `<common_dir>/config` / `config.worktree` fails or exceeds _CONFIG_MAX_BYTES.
    """
    wt_cfgs, wt_scan_ok = _worktree_config_paths(common_dir)
    if not wt_scan_ok:
        return True, True
    may_vary = bool(wt_cfgs)
    has_include = False
    cfg_paths: list[Path] = [Path(common_dir) / 'config', *wt_cfgs]
    for idx_pos, cfg in enumerate(cfg_paths):
        try:
            exists = cfg.is_file()
        except OSError:
            return True, True
        if not exists:
            if idx_pos == 0:
                return True, True
            continue
        raw, truncated = _read_bounded_bytes(cfg, _CONFIG_MAX_BYTES)
        if raw is None or truncated:
            return True, True
        _has_partial, has_wt_cfg, cfg_include, syntax_ok = _scan_git_config_bytes(raw)
        if not syntax_ok:
            return True, True
        if has_wt_cfg or cfg_include:
            may_vary = True
        if cfg_include:
            has_include = True
    return may_vary, has_include


def _common_dir_may_vary_by_worktree(common_dir: str) -> bool:
    may_vary, _ = _common_dir_config_flags(common_dir)
    return may_vary


def _inspect_common_dir_completeness(common_dir: str, repo_root: Path | None = None) -> tuple[bool, bool]:
    """Detect partial-clone (promisor) and shallow Git repositories without spawning git.

    Returns (is_partial, is_shallow). Fails closed (is_partial=True) if any config file
    (shared `config` or any main/linked `config.worktree`) contains an active promisor /
    partial-clone key, an `[include]` / `[includeIf]` directive, uncertain syntax, exceeds
    _CONFIG_MAX_BYTES, or cannot be read.
    """
    cdir = Path(common_dir)
    is_partial = False
    is_shallow = False
    try:
        shallow = cdir / 'shallow'
        if shallow.is_file() and shallow.stat().st_size > 0:
            is_shallow = True
    except OSError:
        is_shallow = True

    pack_dir = cdir / 'objects' / 'pack'
    try:
        if pack_dir.is_dir():
            with os.scandir(pack_dir) as it:
                for entry in it:
                    if entry.name.endswith('.promisor'):
                        is_partial = True
                        break
    except OSError:
        is_partial = True

    if not is_partial:
        wt_cfgs, wt_scan_ok = _worktree_config_paths(common_dir)
        if not wt_scan_ok:
            is_partial = True
        cfg_paths: list[Path] = [cdir / 'config', *wt_cfgs]
        if not is_partial and repo_root is not None:
            dotgit = repo_root / '.git'
            try:
                is_dotgit_file = dotgit.is_file()
            except OSError:
                is_partial = True
                is_dotgit_file = False
            if is_dotgit_file:
                gitdir = _resolve_linked_gitdir(repo_root)
                if gitdir is None:
                    is_partial = True
                elif (gitdir / 'config.worktree') not in cfg_paths:
                    cfg_paths.append(gitdir / 'config.worktree')
        if not is_partial:
            for cfg in cfg_paths:
                try:
                    exists = cfg.is_file()
                except OSError:
                    is_partial = True
                    break
                if not exists:
                    continue
                raw, truncated = _read_bounded_bytes(cfg, _CONFIG_MAX_BYTES)
                if raw is None or truncated:
                    is_partial = True
                    break
                has_partial_cfg, _has_wt_cfg, has_include_cfg, syntax_ok = _scan_git_config_bytes(raw)
                if has_partial_cfg or has_include_cfg or not syntax_ok:
                    is_partial = True
                    break
    return is_partial, is_shallow


def _parse_batch_check_line(sha: str, line: str) -> bool | None:
    stripped = line.strip()
    if stripped == 'commit':
        return True
    if stripped == f'{sha}^{{commit}} missing' or stripped.endswith(' missing'):
        return False
    if stripped in {'blob', 'tree', 'tag'}:
        return False
    return None


def _git_has_commits_batch_iter(
    repo_root: Path,
    shas: list[str],
    *,
    max_seconds: float = _GIT_LOCAL_MAX_SECONDS,
):
    """Cooperatively batch-check commit SHAs locally via git --no-lazy-fetch cat-file.

    Returns dict[sha, bool | None]:
      True  -> commit object exists locally
      False -> definitively absent from local object store (rc=0, missing)
      None  -> check failed, timed out, or returned malformed output (evidence unavailable)

    Never triggers network lazy-fetch and NEVER falls back to sequential per-SHA subprocesses.
    """
    valid = [s for s in shas if _HEX_SHA.fullmatch(s)]
    if not valid:
        return {}
    results: dict[str, bool | None] = {}
    for idx in range(0, len(valid), _COMMIT_BATCH_CHUNK_SIZE):
        batch = valid[idx:idx + _COMMIT_BATCH_CHUNK_SIZE]
        payload = ''.join(f'{sha}^{{commit}}\n' for sha in batch).encode('ascii')
        rc, raw = yield from _run_git_local_iter(
            repo_root,
            ('cat-file', '--batch-check=%(objecttype)'),
            stdin_bytes=payload,
            max_seconds=max_seconds,
        )
        lines = raw.decode('utf-8', errors='replace').splitlines() if (rc == 0 and raw is not None) else []
        if rc == 0 and len(lines) == len(batch):
            for sha, line in zip(batch, lines):
                results[sha] = _parse_batch_check_line(sha, line)
            yield {'phase': 'scanning'}
            continue
        # Fail fast for this repo without sequential amplification: mark batch + remaining unknown.
        for sha in valid[idx:]:
            results[sha] = None
        yield {'phase': 'scanning'}
        break
    return results


def _git_has_commits_batch(repo_root: Path, shas: list[str]) -> dict[str, bool | None]:
    """Batch-check multiple commit SHAs locally in bounded git cat-file --batch-check chunks."""
    gen = _git_has_commits_batch_iter(repo_root, shas)
    while True:
        try:
            next(gen)
        except StopIteration as done:
            return done.value


def _git_has_commit(repo_root: Path, sha: str) -> bool | None:
    if not _HEX_SHA.fullmatch(sha):
        return False
    return _git_has_commits_batch(repo_root, [sha]).get(sha)


class ProjectGitIndex:
    """Request-local index of authorized project roots, exclusions, aliases, and Git identities."""

    def __init__(self, catalog, snapshots, path_aliases=()):
        self.catalog = catalog
        self.snapshots = snapshots or {}
        self._projects: dict[str, dict] = {}
        self._commit_cache: dict[tuple[str, str], bool] = {}
        self._failed_stores: set[str] = set()
        self._failed_commits: set[tuple[str, str]] = set()
        self._common_dir_cache: dict[str, str] = {}
        self._cwd_state_cache: dict[str, tuple[bool, bool, str]] = {}
        self._excluded_cwd_cache: dict[str, bool] = {}
        self._repo_cdir_cache: dict[str, str] = {}
        self._repo_completeness: dict[str, tuple[bool, bool]] = {}
        self._url_to_projects: dict[str, set[str]] = {}
        self._cdir_to_projects: dict[str, set[str]] = {}
        self.last_evidence_unavailable: bool = False

        aliases_by_project: dict[str, list[Path]] = {}
        for alias in path_aliases or ():
            pid = alias.get('project_id')
            old_root = alias.get('old_root')
            if isinstance(pid, str) and isinstance(old_root, str) and old_root.startswith('/'):
                aliases_by_project.setdefault(pid, []).append(Path(os.path.normpath(old_root)))

        self._remotes_loaded = False
        self._loaded_projects: set[str] = set()
        self._project_stamps: dict[str, object] = {}
        self._request_gen: int = 0
        self._loaded_gen: int | None = None
        self._pending_revalidation: bool = False
        for pid, project in (catalog.projects or {}).items():
            snap = self.snapshots.get(pid) or {}
            root_unavailable = False
            try:
                root = Path(project.root).resolve()
            except (OSError, RuntimeError):
                root = Path(os.path.normpath(str(project.root)))
                root_unavailable = True
            if not root_unavailable and any(
                wt.get('is_default') and wt.get('state') == 'unavailable'
                for wt in snap.get('worktrees', ())
            ):
                root_unavailable = True
            excludes = tuple(getattr(project, 'exclude', ()) or ())
            git_repos: list[Path] = []
            seen_repo: set[str] = set()

            def _add_repo(candidate: Path):
                try:
                    resolved = candidate.resolve()
                except (OSError, RuntimeError):
                    return
                key = str(resolved)
                if key in seen_repo or not resolved.is_dir():
                    return
                if not (resolved / '.git').exists():
                    return
                seen_repo.add(key)
                git_repos.append(resolved)

            if not root_unavailable:
                for wt in snap.get('worktrees', ()):
                    if wt.get('state') == 'valid' and wt.get('root'):
                        _add_repo(Path(wt['root']))
                _add_repo(root)
                try:
                    for child in root.iterdir():
                        if child.is_dir() and not child.is_symlink():
                            if not path_excluded((child.name,), excludes):
                                _add_repo(child)
                            elif any(p.startswith('!') for p in excludes):
                                for pat in excludes:
                                    if pat.startswith('!'):
                                        rel_parts = tuple(p for p in pat[1:].split('/') if p)
                                        if rel_parts and rel_parts[0].casefold() == child.name.casefold():
                                            target = root.joinpath(*rel_parts)
                                            if target.is_dir() and not path_excluded(rel_parts, excludes):
                                                _add_repo(target)
                except (OSError, RuntimeError):
                    pass

            self._projects[pid] = {
                'root': root,
                'root_unavailable': root_unavailable,
                'excludes': excludes,
                'aliases': tuple(aliases_by_project.get(pid, ())),
                'git_repos': tuple(git_repos),
                'store_repos': (),
                'remotes': frozenset(),
                'common_dirs': frozenset(),
                'has_partial_or_shallow': root_unavailable,
                'metadata_incomplete': root_unavailable,
                'has_include_config': False,
                'repository_id': snap.get('repository_id'),
            }

    def _compute_project_stamp(self, pid: str):
        """Compute a cheap lstat-only stamp of all Git config/worktree/completeness inputs for pid."""
        info = self._projects[pid]
        repo_sigs = []
        seen_cdirs: set[str] = set()
        cdir_sigs = []
        for repo in info['git_repos']:
            rkey = str(repo)
            dotgit_sig = _stat_sig(repo / '.git')
            cdir = _fast_git_common_dir(repo) or self._repo_cdir_cache.get(rkey) or ''
            repo_sigs.append((rkey, dotgit_sig, cdir))
            if cdir and cdir not in seen_cdirs:
                seen_cdirs.add(cdir)
                cpath = Path(cdir)
                gitdirs, ok = _all_worktree_gitdirs(cdir)
                wt_cfg_sigs = tuple(
                    (g, _stat_sig(Path(g) / 'config.worktree'), _stat_sig(Path(g) / 'HEAD'))
                    for g in sorted(gitdirs)
                )
                cdir_sigs.append((
                    cdir,
                    _stat_sig(cpath / 'config'),
                    _stat_sig(cpath / 'shallow'),
                    _pack_promisor_sig(cpath / 'objects' / 'pack'),
                    _stat_sig(cpath / 'worktrees'),
                    'ok' if ok else 'err',
                    wt_cfg_sigs,
                ))
        return (tuple(repo_sigs), tuple(cdir_sigs))

    def _replace_project_remotes(self, pid: str, new_remotes: frozenset[str]):
        """Atomically replace forward `info['remotes']` and reverse `_url_to_projects` for pid."""
        info = self._projects[pid]
        for old_url in info.get('remotes') or ():
            if old_url not in new_remotes:
                pids = self._url_to_projects.get(old_url)
                if pids is not None:
                    pids.discard(pid)
                    if not pids:
                        self._url_to_projects.pop(old_url, None)
        info['remotes'] = new_remotes
        for url in new_remotes:
            self._url_to_projects.setdefault(url, set()).add(pid)

    def _replace_project_common_dirs(self, pid: str, new_common_dirs: frozenset[str]):
        """Atomically replace forward `info['common_dirs']` and reverse `_cdir_to_projects` for pid."""
        info = self._projects[pid]
        for old_cdir in info.get('common_dirs') or ():
            if old_cdir not in new_common_dirs:
                pids = self._cdir_to_projects.get(old_cdir)
                if pids is not None:
                    pids.discard(pid)
                    if not pids:
                        self._cdir_to_projects.pop(old_cdir, None)
        info['common_dirs'] = new_common_dirs
        for cdir in new_common_dirs:
            self._cdir_to_projects.setdefault(cdir, set()).add(pid)

    def _invalidate_project(self, pid: str):
        info = self._projects[pid]
        self._loaded_projects.discard(pid)
        self._project_stamps.pop(pid, None)
        self._replace_project_remotes(pid, frozenset())
        old_cdirs = info.get('common_dirs') or ()
        for repo in info.get('git_repos') or ():
            rkey = str(repo)
            self._repo_cdir_cache.pop(rkey, None)
            self._repo_completeness.pop(rkey, None)
        for cdir in old_cdirs:
            stale_commits = [k for k in self._commit_cache if k[0] == cdir]
            for ck in stale_commits:
                self._commit_cache.pop(ck, None)
        self._replace_project_common_dirs(pid, frozenset())
        info['store_repos'] = ()
        info['has_partial_or_shallow'] = False
        info['metadata_incomplete'] = False
        info['has_include_config'] = False
        self._remotes_loaded = False
        self._loaded_gen = None

    def _invalidate_stale_projects(self, *, include_uncertain_includes: bool = False):
        """Invalidate any loaded project whose Git config/worktree/completeness inputs changed."""
        if not self._loaded_projects:
            return
        for pid in list(self._loaded_projects):
            info = self._projects[pid]
            if include_uncertain_includes and (info.get('metadata_incomplete') or info.get('has_include_config')):
                self._invalidate_project(pid)
                continue
            cur = self._compute_project_stamp(pid)
            if _stamp_has_error(cur) or cur != self._project_stamps.get(pid):
                self._invalidate_project(pid)

    def _flush_pending_revalidation(self):
        """Run the once-per-request stamp/include revalidation lazily on first Git continuity use."""
        if self._pending_revalidation:
            self._pending_revalidation = False
            self._invalidate_stale_projects(include_uncertain_includes=True)

    def reset_transient_failures(self):
        """Begin a new request boundary: clear transient failures and live-cwd caches, and
        schedule one lazy stamp/include revalidation before the next Git continuity check."""
        self._failed_stores.clear()
        self._failed_commits.clear()
        self._common_dir_cache.clear()
        self._cwd_state_cache.clear()
        self.last_evidence_unavailable = False
        self._request_gen += 1
        self._loaded_gen = None
        self._pending_revalidation = True

    def _repo_common_dir(self, repo: Path) -> str:
        rkey = str(repo)
        cdir = self._repo_cdir_cache.get(rkey)
        if cdir is None:
            cdir = _git_common_dir(repo)
            self._repo_cdir_cache[rkey] = cdir
        return cdir

    def _repo_common_dir_iter(self, repo: Path):
        rkey = str(repo)
        cdir = self._repo_cdir_cache.get(rkey)
        if cdir is None:
            if _git_common_dir is _DEFAULT_GIT_COMMON_DIR:
                cdir = yield from _git_common_dir_iter(repo)
            else:
                cdir = _git_common_dir(repo)
            self._repo_cdir_cache[rkey] = cdir
        return cdir

    def _repo_store_key(self, repo: Path) -> str:
        return self._repo_common_dir(repo) or str(repo)

    def _repo_store_key_iter(self, repo: Path):
        cdir = yield from self._repo_common_dir_iter(repo)
        return cdir or str(repo)

    def _store_completeness(self, repo: Path) -> tuple[bool, bool]:
        cdir = self._repo_common_dir(repo)
        if not cdir:
            return False, False
        rkey = str(repo)
        res = self._repo_completeness.get(rkey)
        if res is None:
            res = _inspect_common_dir_completeness(cdir, repo_root=repo)
            self._repo_completeness[rkey] = res
        return res

    def ensure_git_metadata_loaded_iter(self):
        start_gen = self._request_gen
        if self._pending_revalidation:
            self._flush_pending_revalidation()
        else:
            self._invalidate_stale_projects(include_uncertain_includes=False)
        if self._remotes_loaded:
            if self._request_gen == start_gen:
                self._loaded_gen = start_gen
            return
        all_loaded_clean = True
        for pid, info in self._projects.items():
            if pid in self._loaded_projects:
                continue
            if info.get('root_unavailable'):
                self._replace_project_remotes(pid, frozenset())
                self._replace_project_common_dirs(pid, frozenset())
                info['store_repos'] = ()
                info['has_partial_or_shallow'] = True
                info['metadata_incomplete'] = True
                self._project_stamps.pop(pid, None)
                self._loaded_projects.discard(pid)
                all_loaded_clean = False
                continue
            stable = False
            remotes: set[str] = set()
            common_dirs: set[str] = set()
            for _attempt in range(2):
                # Re-resolve common_dirs fresh on every unloaded scan attempt so relocated
                # `--separate-git-dir` metadata directories never linger in `_repo_cdir_cache`.
                resolved_cdirs: dict[str, str] = {}
                for repo in info['git_repos']:
                    rkey = str(repo)
                    self._repo_cdir_cache.pop(rkey, None)
                    self._repo_completeness.pop(rkey, None)
                    resolved_cdirs[rkey] = yield from self._repo_common_dir_iter(repo)
                pre_stamp = self._compute_project_stamp(pid)

                # Use pass-local caches so mid-scan cancellation or overlapping scans can
                # never leak stale remotes/flags into subsequent scans.
                pass_remote_cache: dict[tuple[str, str], _RemoteUrlSet] = {}
                pass_cdir_flags: dict[str, tuple[bool, bool]] = {}
                pass_completeness: dict[str, tuple[bool, bool]] = {}
                remotes = set()
                common_dirs = set()
                covered_gitdirs: set[str] = set()
                has_partial_or_shallow = False
                metadata_incomplete = False
                has_include_config = False

                for repo in info['git_repos']:
                    rkey = str(repo)
                    cdir = resolved_cdirs[rkey]
                    if cdir:
                        common_dirs.add(cdir)
                        comp = _inspect_common_dir_completeness(cdir, repo_root=repo)
                        pass_completeness[rkey] = comp
                        is_partial, is_shallow = comp
                        if is_partial or is_shallow:
                            has_partial_or_shallow = True
                    else:
                        metadata_incomplete = True
                    gdir = _gitdir_for_repo(repo)
                    if gdir:
                        covered_gitdirs.add(gdir)
                    else:
                        metadata_incomplete = True
                    # Deduplicate `git remote -v` by common_dir ONLY when `<common_dir>/config`
                    # cannot vary across worktrees (no `config.worktree`, no `worktreeConfig`,
                    # no `[include]`/`[includeIf]`, and valid syntax within cap). Otherwise
                    # inventory effective remotes per checkout so worktree-specific config is
                    # never hidden.
                    if cdir:
                        flags = pass_cdir_flags.get(cdir)
                        if flags is None:
                            flags = _common_dir_config_flags(cdir)
                            pass_cdir_flags[cdir] = flags
                        varies, inc_flag = flags
                        if inc_flag:
                            has_include_config = True
                        cache_key = ('repo', rkey) if varies else ('common', cdir)
                    else:
                        cache_key = ('repo', rkey)
                    repo_urls = pass_remote_cache.get(cache_key)
                    if repo_urls is None:
                        if _git_remote_urls is _DEFAULT_GIT_REMOTE_URLS:
                            repo_urls = yield from _git_remote_urls_iter(repo)
                        else:
                            repo_urls = _git_remote_urls(repo)
                        pass_remote_cache[cache_key] = repo_urls
                    if not getattr(repo_urls, 'complete', True):
                        metadata_incomplete = True
                    for url in repo_urls:
                        remotes.add(url)
                    yield {'phase': 'scanning'}

                # Whenever a project's common_dir can vary by worktree (`config.worktree`,
                # `extensions.worktreeConfig`, `[include]`/`[includeIf]`, or unreadable/oversized
                # config), EVERY checkout attached to that common_dir (main + all linked worktrees)
                # must have been inventoried above; otherwise fail closed on completeness so an
                # omitted/excluded checkout's conditional remote or config.worktree cannot be missed.
                for cdir in common_dirs:
                    varies, inc_flag = pass_cdir_flags[cdir]
                    if inc_flag:
                        has_include_config = True
                    if varies:
                        expected_gitdirs, ok = _all_worktree_gitdirs(cdir)
                        if not ok or not expected_gitdirs.issubset(covered_gitdirs):
                            metadata_incomplete = True

                post_stamp = self._compute_project_stamp(pid)
                if post_stamp == pre_stamp and not _stamp_has_error(post_stamp):
                    self._repo_completeness.update(pass_completeness)
                    self._replace_project_remotes(pid, frozenset(remotes))
                    self._replace_project_common_dirs(pid, frozenset(common_dirs))
                    store_map: dict[str, tuple[Path, bool]] = {}
                    for repo in info['git_repos']:
                        rkey = str(repo)
                        skey = resolved_cdirs[rkey] or rkey
                        comp = pass_completeness.get(rkey, (False, False))
                        ps = bool(comp[0] or comp[1])
                        prev = store_map.get(skey)
                        if prev is None:
                            store_map[skey] = (repo, ps)
                        elif ps and not prev[1]:
                            store_map[skey] = (prev[0], True)
                    info['store_repos'] = tuple((skey, rpath, ps) for skey, (rpath, ps) in store_map.items())
                    info['has_include_config'] = has_include_config
                    if has_include_config:
                        # External `[include]` / `[includeIf]` targets cannot be bound to one
                        # stable outer `.git` observation; keep the inventory incomplete and
                        # uncached across requests/explicit reloads while still reusing the
                        # request-scoped snapshot within a single candidate scan.
                        info['has_partial_or_shallow'] = True
                        info['metadata_incomplete'] = True
                        self._project_stamps.pop(pid, None)
                        self._loaded_projects.discard(pid)
                        all_loaded_clean = False
                    else:
                        info['has_partial_or_shallow'] = has_partial_or_shallow
                        info['metadata_incomplete'] = metadata_incomplete
                        self._project_stamps[pid] = post_stamp
                        self._loaded_projects.add(pid)
                    stable = True
                    break
                # Config/worktree inputs mutated during scan: drop cdir cache and retry once.
                for repo in info['git_repos']:
                    self._repo_cdir_cache.pop(str(repo), None)

            if not stable:
                # Inputs kept mutating or could not be reliably stamped: clear stale reverse
                # entries, downgrade conservatively, and leave uncached for fresh re-read.
                self._replace_project_remotes(pid, frozenset())
                self._replace_project_common_dirs(pid, frozenset(common_dirs))
                info['store_repos'] = ()
                info['has_partial_or_shallow'] = True
                info['metadata_incomplete'] = True
                info['has_include_config'] = True
                self._project_stamps.pop(pid, None)
                self._loaded_projects.discard(pid)
                all_loaded_clean = False
        self._remotes_loaded = all_loaded_clean and all(p in self._loaded_projects for p in self._projects)
        if self._request_gen == start_gen:
            self._loaded_gen = start_gen

    def ensure_git_metadata_loaded_for_request_iter(self):
        """Ensure metadata is loaded once for the current request generation in O(1) on repeat calls."""
        if self._loaded_gen == self._request_gen and not self._pending_revalidation:
            return
        yield from self.ensure_git_metadata_loaded_iter()

    def _ensure_git_metadata_loaded(self):
        for _ in self.ensure_git_metadata_loaded_iter():
            pass

    def _ensure_git_metadata_loaded_for_request(self):
        if self._loaded_gen == self._request_gen and not self._pending_revalidation:
            return
        self._ensure_git_metadata_loaded()

    def is_explicitly_excluded(self, cwd: str | None) -> bool:
        if not isinstance(cwd, str) or not cwd.startswith('/'):
            return False
        cached = self._excluded_cwd_cache.get(cwd)
        if cached is not None:
            return cached
        norm = Path(os.path.normpath(cwd))
        excluded = False
        for info in self._projects.values():
            excludes = info['excludes']
            if not excludes:
                continue
            for base in (info['root'], *info['aliases']):
                try:
                    rel = norm.relative_to(base)
                except ValueError:
                    continue
                if rel.parts and path_excluded(rel.parts, excludes):
                    excluded = True
                    break
            if excluded:
                break
        if len(self._excluded_cwd_cache) >= _MAX_CWD_CACHE_ENTRIES:
            self._excluded_cwd_cache.clear()
        self._excluded_cwd_cache[cwd] = excluded
        return excluded

    def match_deleted_or_alias_subdir(self, cwd: str | None, *, project_id: str = '') -> dict | None:
        """Match a deleted/moved subdir or alias path lexically inside an authorized project root.

        Always resolves uniqueness across ALL authorized projects first before comparing with project_id.
        """
        if not isinstance(cwd, str) or not cwd.startswith('/'):
            return None
        if self.is_explicitly_excluded(cwd):
            return None
        norm = Path(os.path.normpath(cwd))
        matches = []
        for pid, info in self._projects.items():
            if info.get('root_unavailable'):
                continue
            for is_alias, base in [(False, info['root']), *[(True, a) for a in info['aliases']]]:
                try:
                    rel = norm.relative_to(base)
                except ValueError:
                    continue
                if rel.parts and path_excluded(rel.parts, info['excludes']):
                    continue
                if not is_alias:
                    # Only apply deleted-subdir continuity when the path does NOT currently exist
                    # on disk (never override live symlink escapes or live foreign nested repos!).
                    if norm.exists() or norm.is_symlink():
                        continue
                    # Walk existing ancestors to ensure no symlink escapes outside the authorized root.
                    probe = norm
                    escaped = False
                    while probe != base and probe != probe.parent:
                        if probe.exists() or probe.is_symlink():
                            try:
                                if probe.is_symlink():
                                    escaped = True
                                    break
                                resolved = probe.resolve()
                                resolved.relative_to(base)
                            except (OSError, RuntimeError, ValueError):
                                escaped = True
                            break
                        probe = probe.parent
                    if escaped:
                        continue
                matches.append((len(base.parts), pid, info, is_alias))
        if not matches:
            return None
        # Prefer deepest matching project root across ALL authorized projects.
        matches.sort(key=lambda x: x[0], reverse=True)
        top_depth = matches[0][0]
        top_pids = {m[1] for m in matches if m[0] == top_depth}
        if len(top_pids) != 1:
            return None
        _, pid, info, is_alias = matches[0]
        if project_id and pid != project_id:
            return None
        return {
            'state': 'matched',
            'project_id': pid,
            'worktree_id': 'main',
            'root': str(info['root']),
            'repository_id': info['repository_id'],
            'reason': 'path_alias_continuity' if is_alias else 'project_subdir_continuity',
        }

    def _fast_unrelated_live_common_dir(self, path: Path) -> str | None:
        """Fast negative-only filter for live directories inside unrelated Git repositories.

        Returns a non-empty common_dir ONLY when request metadata is already loaded and
        pure-Python ancestor walking identifies a valid Git repository whose common_dir
        is NOT associated with any authorized project. For ANY potential affirmative hit
        (common_dir present in `_cdir_to_projects`), missing/non-standard `.git` layout,
        or unloaded metadata, returns None so callers fall back to real `git rev-parse`.
        """
        if self._loaded_gen != self._request_gen or self._pending_revalidation:
            return None
        fast = _fast_git_common_dir(path, walk_parents=True)
        if fast and fast not in self._cdir_to_projects:
            return fast
        return None

    def _live_common_dir(self, cwd: str) -> str:
        if cwd not in self._common_dir_cache:
            if len(self._common_dir_cache) >= _MAX_CWD_CACHE_ENTRIES:
                self._common_dir_cache.clear()
            p = Path(cwd)
            if not p.is_dir():
                cdir = ''
            elif _git_common_dir is _DEFAULT_GIT_COMMON_DIR:
                fast_neg = self._fast_unrelated_live_common_dir(p)
                cdir = fast_neg if fast_neg is not None else _git_common_dir_subprocess(p)
            else:
                cdir = _git_common_dir(p)
            self._common_dir_cache[cwd] = cdir
        return self._common_dir_cache[cwd]

    def _cwd_state(self, cwd: str | None) -> tuple[bool, bool, str]:
        """Request-scoped cached (exists_or_symlink, is_symlink, live_common_dir) for cwd."""
        if not isinstance(cwd, str) or not cwd.startswith('/'):
            return False, False, ''
        cached = self._cwd_state_cache.get(cwd)
        if cached is not None:
            return cached
        p = Path(cwd)
        try:
            is_link = p.is_symlink()
            exists = is_link or p.exists()
        except OSError:
            is_link = False
            exists = False
        live_cdir = self._live_common_dir(cwd) if (exists and not is_link) else ''
        state = (exists, is_link, live_cdir)
        if len(self._cwd_state_cache) >= _MAX_CWD_CACHE_ENTRIES:
            self._cwd_state_cache.clear()
        self._cwd_state_cache[cwd] = state
        return state

    def warm_live_common_dir_iter(self, cwd: str):
        if cwd in self._common_dir_cache:
            return self._common_dir_cache[cwd]
        p = Path(cwd)
        try:
            is_link = p.is_symlink()
            exists = is_link or p.exists()
            is_dir = exists and not is_link and p.is_dir()
        except OSError:
            is_link = False
            exists = False
            is_dir = False
        if len(self._common_dir_cache) >= _MAX_CWD_CACHE_ENTRIES:
            self._common_dir_cache.clear()
        if len(self._cwd_state_cache) >= _MAX_CWD_CACHE_ENTRIES:
            self._cwd_state_cache.clear()
        if not is_dir:
            self._common_dir_cache[cwd] = ''
            self._cwd_state_cache[cwd] = (exists, is_link, '')
            return ''
        if _git_common_dir is _DEFAULT_GIT_COMMON_DIR:
            fast_neg = self._fast_unrelated_live_common_dir(p)
            cdir = fast_neg if fast_neg is not None else (yield from _git_common_dir_subprocess_iter(p))
        else:
            cdir = _git_common_dir(p)
        self._common_dir_cache[cwd] = cdir
        self._cwd_state_cache[cwd] = (True, False, cdir)
        return cdir

    def _record_batch_results(self, store_key: str, batch_res: dict[str, bool | None]):
        for sha, present in batch_res.items():
            if present is None:
                self._failed_stores.add(store_key)
                self._failed_commits.add((store_key, sha))
            else:
                self._commit_cache[(store_key, sha)] = bool(present)

    def _lookup_commit_by_store(self, store_key: str, repo: Path, sha: str) -> bool | None:
        ckey = (store_key, sha)
        if ckey in self._commit_cache:
            return self._commit_cache[ckey]
        if store_key in self._failed_stores or ckey in self._failed_commits:
            return None
        res = _git_has_commit(repo, sha)
        if res is None:
            self._failed_stores.add(store_key)
            self._failed_commits.add(ckey)
            return None
        self._commit_cache[ckey] = bool(res)
        return bool(res)

    def _lookup_commit(self, repo: Path, sha: str) -> bool | None:
        return self._lookup_commit_by_store(self._repo_store_key(repo), repo, sha)

    def prefetch_commits_iter(self, shas):
        """Pre-warm commit existence cache via bounded local-only batch checks deduplicated by common_dir."""
        self._flush_pending_revalidation()
        clean = list(dict.fromkeys(
            s.strip() for s in (shas or ()) if isinstance(s, str) and _HEX_SHA.fullmatch(s.strip())
        ))
        if not clean:
            return
        seen_stores: set[str] = set()
        for info in self._projects.values():
            store_entries = info.get('store_repos')
            if store_entries:
                iter_pairs = ((skey, rpath) for skey, rpath, _ in store_entries)
            else:
                iter_pairs = None
            if iter_pairs is not None:
                for store_key, repo in iter_pairs:
                    if store_key in seen_stores or store_key in self._failed_stores:
                        continue
                    seen_stores.add(store_key)
                    missing = [
                        sha for sha in clean
                        if (store_key, sha) not in self._commit_cache
                        and (store_key, sha) not in self._failed_commits
                    ]
                    if not missing:
                        continue
                    batch_res = yield from _git_has_commits_batch_iter(repo, missing)
                    self._record_batch_results(store_key, batch_res)
            else:
                for repo in info['git_repos']:
                    store_key = yield from self._repo_store_key_iter(repo)
                    if store_key in seen_stores or store_key in self._failed_stores:
                        continue
                    seen_stores.add(store_key)
                    missing = [
                        sha for sha in clean
                        if (store_key, sha) not in self._commit_cache
                        and (store_key, sha) not in self._failed_commits
                    ]
                    if not missing:
                        continue
                    batch_res = yield from _git_has_commits_batch_iter(repo, missing)
                    self._record_batch_results(store_key, batch_res)

    def prefetch_commits(self, shas):
        for _ in self.prefetch_commits_iter(shas):
            pass

    def _partial_repo_may_share_history(self, winner_pid: str, other_pid: str) -> bool:
        """Fail closed unless both repositories have complete, non-empty, disjoint network remotes.

        Any partial/shallow repository with local/file:// remotes, remote helpers, malformed
        remotes, or missing remote metadata cannot be proved disjoint without replicating
        Git's local filesystem resolution or fetching, so it strictly fails closed.
        """
        winner = self._projects[winner_pid]
        other = self._projects[other_pid]
        if winner.get('metadata_incomplete') or other.get('metadata_incomplete'):
            return True
        if winner['common_dirs'] & other['common_dirs']:
            return True
        if not winner['remotes'] or not other['remotes']:
            return True
        return bool(winner['remotes'] & other['remotes'])

    def match_by_git_continuity(
        self,
        cwd: str | None,
        git_origin_urls=(),
        git_shas=(),
        *,
        project_id: str = '',
    ) -> dict | None:
        """Match a migrated/pruned worktree thread via objective Git repo identity.

        Always evaluates uniqueness across ALL registered authorized projects first so
        cross-project shared commits, shared remotes, or unavailable/ambiguous partial-clone
        evidence fail closed rather than being narrowed away by an expected project_id.
        Sets self.last_evidence_unavailable=True whenever unavailable or partial/shallow local
        Git evidence prevented proving coverage/uniqueness for the requested scope.
        """
        self.last_evidence_unavailable = False
        if self.is_explicitly_excluded(cwd):
            return None
        self._ensure_git_metadata_loaded_for_request()

        # Guard: if cwd currently exists on disk (or is a symlink), Git continuity ONLY
        # applies when cwd itself belongs to a live checkout sharing common_dirs with the
        # candidate project. Never match a live unrelated git repo, live non-git directory,
        # or live symlink escape via historical Git continuity.
        cwd_exists, _cwd_is_link, live_cdir = self._cwd_state(cwd)
        if cwd_exists:
            matching_cdir_pids = self._cdir_to_projects.get(live_cdir) if live_cdir else None
            if not matching_cdir_pids:
                return None
            allowed_pids = [pid for pid in self._projects if pid in matching_cdir_pids]
            if not allowed_pids:
                return None
            allowed_pid_set: set[str] | None = matching_cdir_pids
        else:
            allowed_pids = list(self._projects)
            if not allowed_pids:
                return None
            allowed_pid_set = None

        norm_urls = list(dict.fromkeys(
            norm for raw in (git_origin_urls or ()) if (norm := normalize_git_url(raw))
        ))

        # Evaluate ALL commit and remote observations across ALL authorized projects before
        # deciding attribution. Any ambiguity, contradiction, or unavailable cross-project
        # verification fails closed irrespective of input order or expected project_id.
        observed_commit_pids: set[str] = set()
        clean_shas = list(dict.fromkeys(
            s.strip() for s in (git_shas or ()) if isinstance(s, str) and _HEX_SHA.fullmatch(s.strip())
        ))
        if len(clean_shas) > 1:
            seen_stores: set[str] = set()
            for pid in allowed_pids:
                info = self._projects[pid]
                store_entries = info.get('store_repos')
                if store_entries:
                    pairs = ((skey, rpath) for skey, rpath, _ in store_entries)
                else:
                    pairs = ((self._repo_store_key(repo), repo) for repo in info['git_repos'])
                for store_key, repo in pairs:
                    if store_key in seen_stores or store_key in self._failed_stores:
                        continue
                    seen_stores.add(store_key)
                    missing = [
                        sha for sha in clean_shas
                        if (store_key, sha) not in self._commit_cache
                        and (store_key, sha) not in self._failed_commits
                    ]
                    if len(missing) > 1:
                        self._record_batch_results(store_key, _git_has_commits_batch(repo, missing))

        any_unknown_during_sha = False
        any_relevant_unavailable = False
        relevant_pids = [project_id] if (project_id and project_id in allowed_pids) else allowed_pids

        for sha in clean_shas:
            matched_pids: list[str] = []
            unknown_pids: list[str] = []
            partial_unmatched_pids: list[str] = []
            for pid in allowed_pids:
                info = self._projects[pid]
                has_true = False
                has_unknown = bool(info.get('root_unavailable'))
                has_partial = False
                store_entries = info.get('store_repos')
                if store_entries:
                    for store_key, repo, store_partial_or_shallow in store_entries:
                        val = self._lookup_commit_by_store(store_key, repo, sha)
                        if val is True:
                            has_true = True
                            break
                        if val is None:
                            has_unknown = True
                        elif store_partial_or_shallow:
                            has_partial = True
                else:
                    if info.get('metadata_incomplete') and info.get('has_include_config'):
                        has_partial = True
                    for repo in info['git_repos']:
                        val = self._lookup_commit(repo, sha)
                        if val is True:
                            has_true = True
                            break
                        if val is None:
                            has_unknown = True
                        else:
                            is_partial, is_shallow = self._store_completeness(repo)
                            if is_partial or is_shallow:
                                has_partial = True
                if has_true:
                    matched_pids.append(pid)
                elif has_unknown:
                    unknown_pids.append(pid)
                elif has_partial:
                    partial_unmatched_pids.append(pid)

            if unknown_pids:
                any_unknown_during_sha = True

            if len(matched_pids) > 1:
                # Commit exists locally in multiple authorized projects -> genuinely ambiguous; fail closed!
                return None
            if len(matched_pids) == 1:
                winner = matched_pids[0]
                if unknown_pids:
                    # Another authorized project failed local Git inspection -> cannot prove uniqueness.
                    if not project_id or project_id == winner or project_id in unknown_pids:
                        self.last_evidence_unavailable = True
                    return None
                for other_pid in partial_unmatched_pids:
                    if self._partial_repo_may_share_history(winner, other_pid):
                        if not project_id or project_id in (winner, other_pid):
                            self.last_evidence_unavailable = True
                        return None
                observed_commit_pids.add(winner)
            else:
                for rpid in relevant_pids:
                    if rpid in unknown_pids:
                        any_relevant_unavailable = True
                    elif rpid in partial_unmatched_pids:
                        rinfo = self._projects[rpid]
                        ruled_out_by_remote = bool(
                            norm_urls
                            and rinfo['remotes']
                            and not rinfo.get('metadata_incomplete')
                            and not (set(norm_urls) & rinfo['remotes'])
                        )
                        if not ruled_out_by_remote:
                            any_relevant_unavailable = True

        if len(observed_commit_pids) > 1:
            return None

        any_metadata_incomplete = any(self._projects[pid].get('metadata_incomplete') for pid in allowed_pids)
        observed_url_pids: set[str] = set()
        for norm in norm_urls:
            raw_cands = self._url_to_projects.get(norm)
            if not raw_cands:
                continue
            candidates = (
                [pid for pid in raw_cands if pid in allowed_pid_set]
                if allowed_pid_set is not None else list(raw_cands)
            )
            if len(candidates) > 1:
                if any_relevant_unavailable:
                    self.last_evidence_unavailable = True
                return None
            if len(candidates) == 1:
                if any_metadata_incomplete:
                    self.last_evidence_unavailable = True
                    return None
                observed_url_pids.add(candidates[0])
        if len(observed_url_pids) > 1:
            return None

        if observed_url_pids and not observed_commit_pids and any_unknown_during_sha:
            # Commit verification failed on an authorized repository -> cannot rule out conflict.
            self.last_evidence_unavailable = True
            return None

        reconciled = observed_commit_pids | observed_url_pids
        if len(reconciled) != 1:
            if any_relevant_unavailable:
                self.last_evidence_unavailable = True
            return None
        pid = next(iter(reconciled))
        if project_id and pid != project_id:
            return None
        info = self._projects[pid]
        return {
            'state': 'matched',
            'project_id': pid,
            'worktree_id': 'migrated-worktree',
            'root': str(info['root']),
            'repository_id': info['repository_id'],
            'reason': 'git_commit_continuity' if observed_commit_pids else 'git_origin_continuity',
        }
