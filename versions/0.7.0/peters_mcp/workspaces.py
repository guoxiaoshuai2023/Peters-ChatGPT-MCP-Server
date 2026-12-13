"""Read-only Git identity and registered working-directory discovery.

Repository authorization is pinned to the common Git directory's canonical path
and persistent filesystem identity. Legacy pins remain exact current-device pins.
Only this module's fixed discovery commands are allowed; no repository scripts,
index refresh, checkout, worktree repair, or arbitrary Git methods are exposed.
"""

from collections import deque
from contextlib import contextmanager, ExitStack
from contextvars import ContextVar
from dataclasses import dataclass
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import subprocess
import threading
import time
import unicodedata
import weakref

from .catalog import (AccessError, BLOCKED_NAMES, DIRECTORY_FLAGS, SEARCH_SKIP_NAMES,
                      _close_source_fd, exclude_carveout_children, path_excluded)
from .fs_identity import persistent_identity, persistent_identity_fd, validate_identity
from .history_location import LocationEvidence, git_metadata_locations, merge_windows, owner_key


GIT = "/usr/bin/git"
MAX_GIT_OUTPUT = 2 * 1024 * 1024
MAX_WORKTREE_REGISTRATIONS = 4096
MAX_CONTAINED_REPO_DEPTH = 32
MAX_CONTAINED_SCAN_DIRS = 4096
MAX_CONTAINED_REPOS = 128
MAX_LINKED_PARENT_HOPS = 512
MAX_REVERSE_CANDIDATE_PATHS = 4096
CONTAINED_SCAN_SKIP_NAMES = frozenset({
    "node_modules", "__pycache__", ".venv", "venv", ".next", ".nuxt",
    ".turbo", ".cache", ".parcel-cache", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".tox", ".nox", ".gradle", ".cargo", "pods",
    "deriveddata", ".npm", ".yarn", ".pnpm-store", ".trash",
    ".spotlight-v100", ".fseventsd",
})
_discovery_deadline = ContextVar("peters_discovery_deadline", default=None)
_validation_observer = ContextVar("peters_history_topology", default=None)
_POLICY_CACHE_LOCK = threading.Lock()
_POLICY_DISCOVERY_CACHES = weakref.WeakKeyDictionary()
_MAX_PROJECT_CACHE_ENTRIES = 128
_MAX_REPO_CACHE_ENTRIES = 512
_CONTAINED_YIELD_INTERVAL = 128
_WITNESS_YIELD_INTERVAL = 256
_MAX_LOCAL_DIR_RECHECKS = 16


def _policy_discovery_cache(scope_policy):
    """Return a shared, process-local live-stamp-verified cache holder for scope_policy."""
    if scope_policy is None:
        return threading.RLock(), {}, {}, {}
    try:
        with _POLICY_CACHE_LOCK:
            holder = _POLICY_DISCOVERY_CACHES.get(scope_policy)
            if holder is None:
                holder = (threading.RLock(), {}, {}, {})
                _POLICY_DISCOVERY_CACHES[scope_policy] = holder
            return holder
    except TypeError:
        return threading.RLock(), {}, {}, {}


def _dir_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_mtime_ns, info.st_ctime_ns)


def _dotgit_kind(dir_fd):
    try:
        dotgit = os.stat(".git", dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return "dir" if stat.S_ISDIR(dotgit.st_mode) else "other"


def _open_relative_dir(root_fd, rel_parts):
    """Open rel_parts beneath an already-verified root_fd without following symlinks."""
    current = root_fd
    close_current = False
    try:
        for part in rel_parts:
            try:
                following = os.open(part, DIRECTORY_FLAGS, dir_fd=current)
            except OSError:
                return None
            previous, current = current, following
            try:
                if close_current:
                    _close_source_fd(previous)
            except BaseException:
                # Ownership of `current` has already transferred; `finally` closes it.
                close_current = True
                raise
            close_current = True
        result, current, close_current = current, None, False
        return result
    finally:
        if close_current and current is not None:
            _close_source_fd(current)


def _scan_filtered_child_dirs(fd, rel_parts, exclude, is_excluded, carveouts):
    """Return `(child_names_tuple_or_None, complete_bool)`.

    Retains all successfully enumerated sibling entries while setting `complete=False`
    whenever any entry metadata lookup or `scandir` raises `OSError`, so transient
    filesystem errors can never be permanently cached as complete witnesses.
    """
    if len(rel_parts) >= MAX_CONTAINED_REPO_DEPTH:
        return (), True
    if is_excluded:
        out = []
        complete = True
        for name in sorted(carveouts):
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                complete = False
                continue
            if stat.S_ISDIR(info.st_mode):
                out.append(name)
        return tuple(out), complete
    names = []
    complete = True
    try:
        with os.scandir(fd) as scan:
            for item in scan:
                try:
                    if item.is_symlink() or not item.is_dir(follow_symlinks=False):
                        continue
                except OSError:
                    complete = False
                    continue
                names.append(item.name)
    except OSError:
        return None, False
    out = []
    for name in sorted(names):
        lower = name.casefold()
        if lower in BLOCKED_NAMES or lower in CONTAINED_SCAN_SKIP_NAMES:
            continue
        child_parts = (*rel_parts, name)
        if path_excluded(child_parts, exclude) and not exclude_carveout_children(child_parts, exclude):
            continue
        out.append(name)
    return tuple(out), complete


def _verify_new_non_git_subtree(root_fd, initial_rels, exclude, guard=None):
    """Confirm a bounded set of newly created subdirectories contains no Git repositories.

    Used only by immutable TopologyReceipt.current() checks so benign create-only directory
    creation (e.g. `open_parent(create=True)`) does not spuriously invalidate a delivery
    receipt, while any new `.git` directory/pointer, symlink replacement, carveout subtree,
    protected root / sibling project root, or >_MAX_LOCAL_DIR_RECHECKS new directories
    still invalidates it for out-of-lock rediscovery without ever enumerating protected roots.
    """
    if guard is None:
        return False
    fast_policy, root_key, prot_under_root, nested_other_keys, pinned_ids, persistent_pairs = guard
    if not fast_policy:
        return False
    from .agent_history_policy import _identity
    persistent_by_ino = dict(persistent_pairs)
    nested_other_set = set(nested_other_keys)
    queue = deque(initial_rels)
    checked = 0
    while queue:
        checked += 1
        if checked > _MAX_LOCAL_DIR_RECHECKS:
            return False
        _time_left(5)
        sub_rel = queue.popleft()
        if len(sub_rel) >= MAX_CONTAINED_REPO_DEPTH:
            return False
        sub_key = (*root_key, *(unicodedata.normalize("NFC", part.casefold()) for part in sub_rel))
        if any(sub_key[:len(pk)] == pk for pk in prot_under_root) or sub_key in nested_other_set:
            return False
        sub_is_exc = path_excluded(sub_rel, exclude)
        sub_carveouts = exclude_carveout_children(sub_rel, exclude) if sub_is_exc else ()
        if sub_is_exc:
            if sub_carveouts:
                return False
            continue
        sub_fd = _open_relative_dir(root_fd, sub_rel)
        if sub_fd is None:
            return False
        try:
            sub_before = os.fstat(sub_fd)
            if _identity(sub_before) in pinned_ids:
                return False
            if sub_before.st_ino in persistent_by_ino:
                try:
                    if persistent_identity_fd(sub_fd) in persistent_by_ino[sub_before.st_ino]:
                        return False
                except AccessError as error:
                    if error.code == "identity_cleanup_pending":
                        raise AccessError(
                            "Repository identity descriptor cleanup is unconfirmed.",
                            code="source_cleanup_pending",
                        ) from None
                    if error.code in {"source_cleanup_pending", "restart_required"}:
                        raise
                    return False
            if _dotgit_kind(sub_fd) is not None:
                return False
            sub_kids, sub_complete = _scan_filtered_child_dirs(sub_fd, sub_rel, exclude, False, ())
            sub_after = os.fstat(sub_fd)
            if not sub_complete or sub_kids is None or _dir_stamp(sub_before) != _dir_stamp(sub_after):
                return False
            for child_name in sub_kids:
                queue.append((*sub_rel, child_name))
        finally:
            _close_source_fd(sub_fd)
    return True


def _verify_changed_dir_witnesses(root, exclude, witnesses, changed, *, allow_new_non_git_dirs=False, guard=None):
    """Recheck only modified witnessed directories via no-follow relative dir_fd.

    Returns refreshed witness list if every changed directory kept its exact inode,
    mode, owner, `.git` kind, and filtered child-directory set without concurrent
    mutation; otherwise returns None (requiring a full rescan or rediscovery).
    When `allow_new_non_git_dirs=True` (for immutable TopologyReceipt checks only),
    a bounded set of newly added non-Git subdirectories is also verified no-follow
    with full protected-root pruning before enumeration.
    """
    try:
        root_fd, _ = _open_path(root, directory=True)
    except (OSError, AccessError) as error:
        if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
            raise
        return None
    refreshed = list(witnesses)
    pending_new_rels = []
    try:
        for idx, item in changed:
            _time_left(5)
            path_str, rel_parts, is_exc, carveouts, before_stamp, dotgit_kind, child_dirs = item
            c_fd = root_fd if not rel_parts else _open_relative_dir(root_fd, rel_parts)
            if c_fd is None:
                return None
            try:
                before = os.fstat(c_fd)
                # Only ordinary mtime/ctime changes on the exact same directory inode
                # qualify for local refresh; any replacement, mode, or ownership change
                # forces a full no-follow rescan with full policy checks.
                if _runtime_identity(before) != before_stamp[:5]:
                    return None
                cur_dotgit = None if is_exc else _dotgit_kind(c_fd)
                if cur_dotgit != dotgit_kind:
                    return None
                if cur_dotgit is None:
                    cur_kids, kids_complete = _scan_filtered_child_dirs(c_fd, rel_parts, exclude, is_exc, carveouts)
                    if not kids_complete or cur_kids is None:
                        return None
                    if cur_kids != child_dirs:
                        if not allow_new_non_git_dirs or is_exc or not set(child_dirs).issubset(cur_kids):
                            return None
                        old_set = set(child_dirs)
                        for added_name in cur_kids:
                            if added_name not in old_set:
                                pending_new_rels.append((*rel_parts, added_name))
                after = os.fstat(c_fd)
                if _dir_stamp(before) != _dir_stamp(after):
                    return None
                refreshed[idx] = (path_str, rel_parts, is_exc, carveouts,
                                  _dir_stamp(before), dotgit_kind, child_dirs)
            finally:
                if rel_parts:
                    _close_source_fd(c_fd)
        if pending_new_rels and not _verify_new_non_git_subtree(root_fd, pending_new_rels, exclude, guard=guard):
            return None
    finally:
        _close_source_fd(root_fd)
    return refreshed


def _read_small_file(path, limit=4096):
    """Read a small regular file no-follow up to `limit` bytes and decode losslessly via fsdecode."""
    fd, _ = _open_path(path, directory=False)
    chunks = []
    total = 0
    try:
        while total <= limit:
            part = os.read(fd, min(4096, limit - total + 1))
            if not part:
                break
            chunks.append(part)
            total += len(part)
    finally:
        _close_source_fd(fd)
    if total > limit:
        return None
    return os.fsdecode(b"".join(chunks))


def _worktree_reftables_stamp(common):
    wt_root = common / "worktrees"
    try:
        fd, _ = _open_path(wt_root, directory=True)
    except FileNotFoundError:
        return ()
    try:
        names = sorted(os.listdir(fd))
    finally:
        _close_source_fd(fd)
    if len(names) > MAX_WORKTREE_REGISTRATIONS:
        return None
    items = []
    for name in names:
        _time_left(5)
        tpath = wt_root / name / "reftable" / "tables.list"
        items.append((tpath, _control_stamp(tpath)))
    return tuple(items)


def _ref_stores_stamp(common):
    packed = _control_stamp(common / "packed-refs")
    reftable = _control_stamp(common / "reftable" / "tables.list")
    wt_tables = () if reftable == ("absent",) else _worktree_reftables_stamp(common)
    return (packed, reftable, wt_tables)


def _verify_head_refs_consistent(common, records, pre_stores, head_refs_map,
                                 controls_map, worktree_gitdirs, valid_roots):
    """Verify HEAD selectors and OIDs parsed from `git worktree list` match live stamps.

    Losslessly checks each valid checkout's complete `<gitdir>/HEAD` selector/OID (supporting
    Unicode and long branch names as well as Git's reftable backend) against sampled control
    and ref-store stamps, with zero extra Git subprocesses.
    """
    if pre_stores is None:
        return False
    pre_packed, pre_reftable, pre_wt_tables = pre_stores
    if pre_wt_tables is None:
        return False
    if _control_stamp(common / "packed-refs") != pre_packed:
        return False
    if _control_stamp(common / "reftable" / "tables.list") != pre_reftable:
        return False
    pre_reftable_map = {common / "reftable" / "tables.list": pre_reftable, **dict(pre_wt_tables)}
    for record in records:
        if record.get("bare"):
            continue
        try:
            wt_path = _clean_path(record["worktree"])
        except (AccessError, TypeError):
            continue
        if wt_path not in valid_roots:
            continue
        gitdir = worktree_gitdirs.get(wt_path)
        if gitdir is None:
            return False
        head_file = gitdir / "HEAD"
        recorded_head_stamp = controls_map.get(head_file)
        if recorded_head_stamp is None:
            return False
        try:
            head_raw_text = _read_small_file(head_file, limit=4096)
        except (OSError, AccessError) as error:
            if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                raise
            return False
        if head_raw_text is None:
            return False
        if _control_stamp(head_file) != recorded_head_stamp:
            return False
        head_text = head_raw_text.rstrip("\r\n")
        if head_text == "ref: refs/heads/.invalid":
            # Git reftable backend stores per-worktree HEAD and shared refs in tables.list.
            if pre_reftable == ("absent",):
                return False
            wt_tables_path = gitdir / "reftable" / "tables.list"
            pre_wt = pre_reftable_map.get(wt_tables_path)
            rec_wt = head_refs_map.get(wt_tables_path)
            if pre_wt is None or rec_wt is None or pre_wt == ("absent",) or rec_wt != pre_wt:
                return False
            if _control_stamp(wt_tables_path) != rec_wt:
                return False
            continue
        branch = record.get("branch")
        head = record.get("HEAD")
        if isinstance(branch, str) and branch:
            if head_text != f"ref: {branch}":
                return False
            if not (branch.startswith("refs/heads/")
                    and ".." not in Path(branch).parts and not any(ord(c) < 32 for c in branch)):
                return False
            if not isinstance(head, str) or not head:
                return False
            ref_path = common / branch
            recorded_stamp = head_refs_map.get(ref_path)
            if recorded_stamp is None:
                return False
            if recorded_stamp == ("absent",):
                if _control_stamp(ref_path) != ("absent",):
                    return False
                continue
            try:
                ref_text = _read_small_file(ref_path, limit=256)
            except (OSError, AccessError) as error:
                if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                    raise
                return False
            if ref_text is None or ref_text.rstrip("\r\n") != head:
                return False
            if _control_stamp(ref_path) != recorded_stamp:
                return False
        else:
            if not isinstance(head, str) or not head or head_text != head:
                return False
    return True


def _drain_iter(iterator):
    while True:
        try:
            next(iterator)
        except StopIteration as finished:
            return finished.value


def _time_left(maximum):
    deadline = _discovery_deadline.get()
    if deadline is None:
        return maximum
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise AccessError("The physical scope deadline expired.", code="restart_required")
    return min(maximum, remaining)


@contextmanager
def discovery_deadline(deadline):
    token = _discovery_deadline.set(deadline)
    try:
        yield
    finally:
        _discovery_deadline.reset(token)


@contextmanager
def observe_validation_topology(observer):
    """Each worker task observes only discoveries made by its own validation generator."""
    token = _validation_observer.set(observer)
    try:
        yield
    finally:
        _validation_observer.reset(token)

def _digest(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                             separators=(",", ":")).encode()).hexdigest()


def _git(root, operation):
    commands = {
        "probe": ["rev-parse", "--path-format=absolute", "--git-common-dir",
                  "--show-toplevel", "--absolute-git-dir"],
        "worktrees": ["worktree", "list", "--porcelain", "-z"],
        # Ask Git for configuration dependencies only. Configuration values for
        # credentials, remotes and other unrelated settings never enter Python.
        "includes": ["config", "--includes", "--show-origin", "--null", "--type=path",
                     "--get-regexp", r"^include(if\..*)?\.path$"],
        "head-ref": ["symbolic-ref", "--quiet", "--no-recurse", "HEAD"],
        "resolved-head-ref": ["symbolic-ref", "--quiet", "HEAD"],
    }
    if operation not in commands:
        raise AccessError("Unsupported repository discovery operation.")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_ATTR_NOSYSTEM="1",
               LC_ALL="C")
    try:
        result = subprocess.run(
            [GIT, "--no-pager", "-c", "core.fsmonitor=false", "-c",
             f"core.hooksPath={os.devnull}", "-c", "maintenance.auto=false", "-c",
             "gc.auto=0", "-C", str(root), *commands[operation]],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=env, timeout=_time_left(5), check=False,
        )
    except OSError:
        # Popen may fail while closing its temporary descriptors. Its public
        # exception cannot distinguish that from setup failure; do not refund
        # the export owner's auxiliary reservation on an unconfirmed outcome.
        raise AccessError('Repository process descriptor cleanup is unconfirmed.',
                          code='source_cleanup_pending') from None
    except subprocess.TimeoutExpired as exc:
        raise AccessError("Repository discovery unavailable or timed out.") from exc
    if operation in {"includes", "head-ref", "resolved-head-ref"} and result.returncode == 1 and not result.stdout:
        return ""  # No include declarations, or HEAD is detached.
    if result.returncode or len(result.stdout) > MAX_GIT_OUTPUT:
        raise AccessError("Repository discovery failed or exceeded its output limit.")
    return os.fsdecode(result.stdout)


def _clean_path(value):
    path = Path(value)
    if not path.is_absolute() or any(ord(char) < 32 for char in str(path)):
        raise AccessError("Repository path is not a supported absolute path.")
    return Path(os.path.normpath(path))


def _directory(path):
    """Reject aliases and replaced symbolic-link ancestors, including root itself."""
    path = _clean_path(path)
    try:
        canonical = path.resolve(strict=True)
    except RuntimeError as exc:
        raise AccessError("Repository path contains a symbolic-link cycle.") from exc
    if canonical != path or not path.is_dir():
        raise AccessError("Repository path unavailable or a symbolic link.")
    return path


def _runtime_identity(info):
    # Permissions and ownership must not change while metadata is being read.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def _metadata_identity(info):
    return (*_runtime_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _linked_gitdir_target(path):
    """If path/.git is a small regular Git pointer file (no symlinks), return its lexical gitdir Path."""
    try:
        dotgit = path / ".git"
        info = dotgit.lstat()
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
        return None
    try:
        fd, _ = _open_path(dotgit, directory=False)
    except (OSError, AccessError):
        return None
    try:
        raw = os.read(fd, 4097)
    except OSError:
        return None
    finally:
        _close_source_fd(fd)
    if len(raw) > 4096 or b"\0" in raw:
        return None
    text = os.fsdecode(raw).rstrip("\n")
    if not text.startswith("gitdir: ") or "\n" in text:
        return None
    target = Path(text[len("gitdir: "):])
    try:
        return _clean_path(target if target.is_absolute() else path / target)
    except AccessError:
        return None


def _open_path(path, *, directory):
    """Walk from / using directory FDs; never follow a symlink component."""
    path = _clean_path(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    current = os.open("/", flags | os.O_DIRECTORY)
    try:
        for index, component in enumerate(path.parts[1:]):
            is_directory = directory or index < len(path.parts) - 2
            following = os.open(component, flags | (os.O_DIRECTORY if is_directory else 0),
                                dir_fd=current)
            previous, current = current, following
            _close_source_fd(previous)
        info = os.fstat(current)
        if (directory and not stat.S_ISDIR(info.st_mode)) or (
                not directory and (not stat.S_ISREG(info.st_mode) or info.st_size > 4096)):
            raise AccessError("Invalid repository metadata object.")
        result, current = current, None
        return result, info
    finally:
        if current is not None:
            _close_source_fd(current)


class _ProbeHandles:
    """Hold directory anchors and preserve checked pointer-file proofs."""

    def __init__(self, stack):
        self.stack = stack
        self.proofs = {}

    def open(self, path, *, directory=True):
        path = _clean_path(path)
        if path in self.proofs:
            fd, before, was_directory, content = self.proofs[path]
            if was_directory != directory:
                raise AccessError("Repository metadata type changed.")
            return fd, before
        fd, info = _open_path(path, directory=directory)
        self.stack.callback(_close_source_fd, fd)
        self.proofs[path] = [fd, info, directory, None]
        return fd, info

    def read(self, path):
        path = _clean_path(path)
        fd, info = _open_path(path, directory=False)
        try:
            content = os.read(fd, 4097)
            if len(content) > 4096 or b"\0" in content:
                raise AccessError("Invalid repository metadata contents.")
            if _metadata_identity(os.fstat(fd)) != _metadata_identity(info):
                raise AccessError("Repository metadata changed while reading.", code="identity_mismatch")
        finally:
            _close_source_fd(fd)
        # Hold directory anchors throughout the probe. Small pointer files are
        # closed after reading, then reopened and checked by full stat metadata
        # and exact bytes. Keeping all of them open exceeds the export FD ticket.
        self.proofs[path] = [None, info, False, content]
        return os.fsdecode(content).rstrip("\n")

    def verify(self):
        for path, (fd, before, directory, content) in self.proofs.items():
            current = os.fstat(fd) if fd is not None else before
            if _runtime_identity(current) != _runtime_identity(before):
                raise AccessError("Repository metadata identity changed.", code="identity_mismatch")
            reopened, observed = _open_path(path, directory=directory)
            try:
                if _runtime_identity(observed) != _runtime_identity(before):
                    raise AccessError("Repository metadata path was replaced.", code="identity_mismatch")
                if content is not None:
                    if (_metadata_identity(observed) != _metadata_identity(before)
                            or os.read(reopened, 4097) != content
                            or _metadata_identity(os.fstat(reopened)) != _metadata_identity(before)):
                        raise AccessError("Repository metadata contents changed.", code="identity_mismatch")
            finally:
                _close_source_fd(reopened)


def repository_pin_v1(common, device, inode):
    """Recompute the original pin; this never validates or authorizes a path."""
    common = _clean_path(common)
    if type(device) is not int or type(inode) is not int or device < 0 or inode <= 0:
        raise AccessError("Invalid legacy repository identity.")
    return "git-" + _digest([str(common), device, inode])


def _pin_v2(common, identity):
    validate_identity(identity)
    return "git-v2-" + _digest(["peters-mcp-repository-pin-v2", str(common), identity])


def _pin_matches(pin, probe):
    if not isinstance(pin, str):
        return False
    if pin.startswith("git-v2-"):
        return pin == probe["repository_id"]
    return pin == probe["legacy_repository_id"]


def _probe(root):
    """Read verified metadata only. The caller still has to check authorization."""
    root = _directory(root)
    with ExitStack() as stack:
        handles = _ProbeHandles(stack)
        handles.open(root)
        fields = _git(root, "probe").rstrip("\n").split("\n")
        if len(fields) != 3:
            raise AccessError("Unsupported repository metadata format.")
        common, top, gitdir = (_directory(value) for value in fields)
        return _metadata_probe(top, gitdir, common, handles)


def _metadata_probe(top, gitdir, common, handles):
    for path in (common, top, gitdir):
        handles.open(path)
    common_fd, info = handles.open(common)
    dotgit = top / ".git"
    if gitdir != common:
        if gitdir.parent != common / "worktrees":
            raise AccessError("Worktree administration directory is not registered.")
        pointer = handles.read(dotgit)
        if not pointer.startswith("gitdir: ") or "\n" in pointer:
            raise AccessError("Invalid worktree Git pointer.")
        target = Path(pointer[len("gitdir: "):])
        target = _clean_path(target if target.is_absolute() else top / target)
        if target != gitdir:
            raise AccessError("Worktree Git pointer does not match.")
        backlink = handles.read(gitdir / "gitdir")
        if _clean_path(backlink) != dotgit:
            raise AccessError("Worktree registration backlink does not match.")
        commondir = Path(handles.read(gitdir / "commondir"))
        commondir = _clean_path(commondir if commondir.is_absolute() else gitdir / commondir)
        if commondir != common:
            raise AccessError("Worktree common directory does not match.")
    elif dotgit != common:
        raise AccessError("Working directory does not match its Git metadata.")
    else:
        handles.open(dotgit)
    try:
        identity = persistent_identity_fd(common_fd)
    except AccessError as error:
        if error.code == "identity_cleanup_pending":
            raise AccessError("Repository identity descriptor cleanup is unconfirmed.",
                              code="source_cleanup_pending") from None
        raise
    validate_identity(identity)
    if identity["file_id"] != info.st_ino:
        raise AccessError("Repository common identity changed.", code="identity_mismatch")
    # The checked pointer, backlink and commondir prove the fixed Git
    # result. Re-running a process while all anchors are open would exceed
    # the exporter ticket, and would not strengthen those FD proofs.
    handles.verify()
    root_fd, root_info = handles.open(top)
    # Birth of the physical checkout and common repository bounds their history.
    # A linked checkout can change its repository through any of these three
    # small pointer files. Their current contents are proved only since their
    # last metadata change. Regular Git commits do not rewrite them.
    physical = persistent_identity_fd(root_fd)
    history_birth = max(identity["birthtime_ns"], physical["birthtime_ns"])
    if gitdir != common:
        history_birth = max(history_birth, *(handles.proofs[name][1].st_ctime_ns for name in
                                            (dotgit, gitdir / "gitdir", gitdir / "commondir")))
    return {"root": top, "common": common, "gitdir": gitdir, "common_identity": identity,
            "history_birth_ns": history_birth,
            "history_root_identity": physical,
            "root_runtime_identity": [root_info.st_dev, root_info.st_ino],
            "common_runtime_identity": [info.st_dev, info.st_ino],
            "repository_id": _pin_v2(common, identity),
            "legacy_repository_id": repository_pin_v1(common, info.st_dev, info.st_ino)}


def revalidate_repository_probe(probe):
    """Recheck a previously discovered root using small, no-follow metadata only."""
    with ExitStack() as stack:
        current = _metadata_probe(probe["root"], probe["gitdir"], probe["common"], _ProbeHandles(stack))
    if current != probe:
        raise AccessError("Verified repository identity changed.", code="scope_changed")


def checkpoint_worktree_records(root, pin, registration_identity):
    """List candidate names once. Each selected member still needs its own Git proof."""
    root = _directory(root)
    anchor = _probe(root)
    if (anchor["root"] != root or not _pin_matches(pin, anchor)
            or anchor["history_root_identity"] != registration_identity):
        raise AccessError("The configured Git checkout identity changed.", code="scope_changed")
    candidates = {}
    for record in _records(_git(root, "worktrees")):
        try:
            path = _clean_path(record["worktree"])
        except (AccessError, TypeError):
            continue
        if not record.get("bare"):
            candidates.setdefault(path, record)
    if root not in candidates:
        raise AccessError("The configured Git checkout is no longer registered.", code="scope_changed")
    del candidates[root]
    return anchor, tuple(candidates[path] for path in sorted(candidates))


def checkpoint_worktree_probe(anchor, pin, record):
    path = _clean_path(record["worktree"])
    probe = _probe(path)
    if (probe["root"] != path or not _pin_matches(pin, probe) or record.get("bare")
            or probe["common"] != anchor["common"] or probe["common_identity"] != anchor["common_identity"]):
        raise AccessError("The selected Git checkout identity changed.", code="scope_changed")
    revalidate_repository_probe(anchor)
    return probe


def registration_stamp(common):
    """Capture Git registration membership and the small administrative witnesses."""
    path = common / "worktrees"
    try:
        fd, info = _open_path(path, directory=True)
    except FileNotFoundError:
        return None
    try:
        names = sorted(os.listdir(fd))
        if len(names) > MAX_WORKTREE_REGISTRATIONS:
            raise AccessError("Git worktree registration exceeds the bounded proof size.", code="scope_changed")
        markers = []
        for name in names:
            _time_left(5)
            details = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(details.st_mode):
                raise AccessError("Git worktree registration entry is not a directory.", code="scope_changed")
            member = os.open(name, DIRECTORY_FLAGS, dir_fd=fd)
            try:
                if _runtime_identity(os.fstat(member)) != _runtime_identity(details):
                    raise AccessError("Git worktree registration changed.", code="scope_changed")
                pointers = []
                for pointer in ("gitdir", "commondir"):
                    try:
                        metadata = os.stat(pointer, dir_fd=member, follow_symlinks=False)
                    except FileNotFoundError:
                        pointers.append(None)
                    else:
                        pointers.append(_metadata_identity(metadata))
                markers.append((name, _runtime_identity(details), tuple(pointers)))
            finally:
                _close_source_fd(member)
        if _metadata_identity(os.fstat(fd)) != _metadata_identity(info):
            raise AccessError("Git worktree registration changed.", code="scope_changed")
        return _metadata_identity(info), tuple(markers)
    finally:
        _close_source_fd(fd)


def repository_probe(root):
    """Read-only checked anchors for the local maintenance tools; no repinning."""
    return _probe(root)


def repository_pin_v2(root):
    """Return a stable pin for a checked real worktree, without granting access."""
    return _probe(root)["repository_id"]


def _records(raw):
    records = []
    for block in raw.split("\0\0"):
        if not block:
            continue
        record = {}
        for field in block.split("\0"):
            if not field:
                continue
            key, separator, value = field.partition(" ")
            if key in {"worktree", "HEAD", "branch", "bare", "prunable"}:
                record[key] = value if separator else True
        if "worktree" not in record:
            raise AccessError("Unsupported worktree discovery record.")
        records.append(record)
    return records


def _path_stamp(path):
    """Metadata only. A directory's ordinary child writes do not change its scope."""
    try:
        info = path.lstat()
        try:
            canonical = path.resolve() == path
        except RuntimeError:
            # A symbolic-link cycle is not a canonical visible worktree.
            canonical = False
    except OSError as error:
        if error.errno in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP}:
            return ("absent",)
        raise AccessError("Cannot verify a workspace path.", code="scope_changed") from None
    stamp = _runtime_identity(info) if stat.S_ISDIR(info.st_mode) else _metadata_identity(info)
    return (canonical, *stamp)


def _control_stamp(path):
    """Check the file Git would actually open, including a symlink's target."""
    try:
        info = path.stat()
        resolved = str(path.resolve(strict=True))
    except OSError as error:
        if error.errno in {errno.ENOENT, errno.ENOTDIR}:
            return ("absent",)
        raise AccessError("Cannot verify repository control metadata.", code="scope_changed") from None
    except RuntimeError:
        raise AccessError("Cannot resolve repository control metadata.", code="scope_changed") from None
    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) or resolved == os.devnull):
        raise AccessError("Unsupported repository control file type.", code="scope_changed")
    if stat.S_ISDIR(info.st_mode):
        return (resolved, *_runtime_identity(info), os.access(path, os.X_OK))
    return (resolved, *_metadata_identity(info), os.access(path, os.R_OK))


def _configuration_inputs(root):
    raw = _git(root, "includes")
    if not raw:
        return set(), False
    fields = raw.split("\0")
    if fields.pop() or len(fields) % 2 or len(fields) > 2 * MAX_WORKTREE_REGISTRATIONS:
        raise AccessError("Unsupported Git configuration dependency list.", code="scope_changed")
    paths, on_branch = set(), False
    for origin, setting in zip(fields[::2], fields[1::2]):
        key, separator, value = setting.partition("\n")
        name = origin.removeprefix("file:")
        if (not name or name == origin or not separator or not value or value.startswith(("~", "%("))
                or any(ord(ch) < 32 for ch in name + value)):
            raise AccessError("Cannot determine a Git configuration dependency.", code="scope_changed")
        source = root / name
        if key.startswith("includeif."):
            condition = key[len("includeif."):-len(".path")].lower()
            if condition.startswith("onbranch:"):
                on_branch = True
            elif not condition.startswith(("gitdir:", "gitdir/i:", "hasconfig:remote.*.url:")):
                raise AccessError("Cannot bound this Git include condition.", code="scope_changed")
        # Retain '..' components: a preceding symlink can change their POSIX meaning.
        paths.update((source, source.parent / value))
    return paths, on_branch


@dataclass(frozen=True)
class TopologyReceipt:
    """Local evidence from the discovery that actually produced a group of fingerprints."""
    generation: str
    fingerprints: tuple
    locations: tuple
    controls: tuple
    registrations: tuple
    complete: bool
    directories: tuple = ()

    def require_complete(self):
        if not self.complete:
            raise AccessError("Physical project scope is unverifiable. Start a fresh request.", code="restart_required")

    def digest_for(self, project_id):
        self.require_complete()
        if project_id is None:
            return _digest(("all", self.fingerprints))
        fingerprints = dict(self.fingerprints)
        if project_id not in fingerprints:
            raise AccessError("Validated project is unavailable.", code="restart_required")
        return _digest(("project", project_id, fingerprints[project_id]))

    def current(self, snapshot, deadline):
        if self.generation != snapshot[1] or not self.complete:
            return False
        with discovery_deadline(deadline):
            for path, before in self.locations:
                _time_left(5)
                if _path_stamp(path) != before:
                    return False
            for path, before in self.controls:
                _time_left(5)
                if _control_stamp(path) != before:
                    return False
            for common, before in self.registrations:
                _time_left(5)
                if registration_stamp(common) != before:
                    return False
            for root, exclude, witnesses, complete, guard in self.directories:
                if not complete:
                    return False
                if not witnesses:
                    continue
                changed = []
                for idx, item in enumerate(witnesses):
                    if idx and idx % 64 == 0:
                        _time_left(5)
                    path_str, _, _, _, before_stamp, _, _ = item
                    try:
                        info = os.lstat(path_str)
                    except OSError:
                        return False
                    if _dir_stamp(info) != before_stamp:
                        changed.append((idx, item))
                        if len(changed) > _MAX_LOCAL_DIR_RECHECKS:
                            return False
                if changed:
                    if _verify_changed_dir_witnesses(
                        root, exclude, witnesses, changed, allow_new_non_git_dirs=True, guard=guard,
                    ) is None:
                        return False
        return True


def _ancestor_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)


def _collect_reverse_witnesses_lossless(root, max_dirs, known_git_markers):
    """Lossless non-symlink directory walk beneath `root` (no exclude skip, no `.git` stop).

    Aborts and returns None if directory count exceeds `max_dirs`, if any subdirectory
    cannot be opened cleanly, or if any subdirectory contains a `.git` entry not already
    witnessed in `known_git_markers`.
    """
    from .file_security import BoundedDirFDCache

    witnesses = []
    try:
        root_fd, root_before = _open_path(root, directory=True)
    except (OSError, AccessError):
        return None
    try:
        root_str = str(root)
        witnesses.append((root_str, _dir_stamp(root_before)))
        stack = [((), root_str)]
        fd_cache = BoundedDirFDCache(root_fd, max_cached=3, close_fn=_close_source_fd)
        try:
            while stack:
                if len(witnesses) > max_dirs:
                    return None
                rel_parts, cur_str = stack.pop()
                try:
                    d_fd, must_close = fd_cache.open_dir(rel_parts)
                except OSError:
                    return None
                try:
                    if rel_parts:
                        witnesses.append((cur_str, _dir_stamp(os.fstat(d_fd))))
                        if len(witnesses) > max_dirs:
                            return None
                    with os.scandir(d_fd) as scan:
                        for entry in scan:
                            name = entry.name
                            if name == ".git":
                                marker = f"{cur_str}/.git"
                                if marker not in known_git_markers:
                                    return None
                            try:
                                if entry.is_symlink():
                                    continue
                                if entry.is_dir(follow_symlinks=False):
                                    stack.append(((*rel_parts, name), f"{cur_str}/{name}"))
                            except OSError:
                                return None
                finally:
                    if must_close and d_fd != root_fd:
                        _close_source_fd(d_fd)
        finally:
            fd_cache.close_all()
        if _dir_stamp(os.fstat(root_fd)) != _dir_stamp(root_before):
            return None
        return tuple(witnesses)
    finally:
        _close_source_fd(root_fd)


def _verify_dir_witness_group(directories):
    """Verify one or more `(root, exclude, witnesses, complete, guard)` directory groups."""
    for root, exclude, witnesses, complete, guard in directories:
        if not complete:
            return False
        if not witnesses:
            continue
        changed = []
        for idx, item in enumerate(witnesses):
            if idx and idx % 64 == 0:
                _time_left(5)
            path_str, _, _, _, before_stamp, _, _ = item
            try:
                info = os.lstat(path_str)
            except OSError:
                return False
            if _dir_stamp(info) != before_stamp:
                changed.append((idx, item))
                if len(changed) > _MAX_LOCAL_DIR_RECHECKS:
                    return False
        if changed:
            if _verify_changed_dir_witnesses(
                root, exclude, witnesses, changed, allow_new_non_git_dirs=True, guard=guard,
            ) is None:
                return False
    return True


@dataclass(frozen=True)
class ScopedTopologyReceipt:
    """Lossless, single-project-accelerated proof duck-typing TopologyReceipt.

    Verifies ALL policy locations, controls, registrations, target project's head_refs and
    own directory witnesses, plus an asymmetric min(lossless_reverse_own, forward_other)
    proof over other directory-mode projects using deduplicated canonical ancestor checks.
    """

    generation: str
    fingerprints: tuple
    complete: bool
    project_id: str
    strategy: str
    ancestors: tuple
    fast_locs: tuple
    slow_locs: tuple
    fast_ctrls: tuple
    slow_ctrls: tuple
    absent_regs: tuple
    present_regs: tuple
    anc_dotgits: tuple
    own_directories: tuple
    other_directories: tuple
    reverse_witnesses: tuple

    def require_complete(self):
        if not self.complete:
            raise AccessError("Physical project scope is unverifiable. Start a fresh request.", code="restart_required")

    def digest_for(self, project_id):
        self.require_complete()
        if project_id is None:
            return _digest(("all", self.fingerprints))
        fingerprints = dict(self.fingerprints)
        if project_id not in fingerprints:
            raise AccessError("Validated project is unavailable.", code="restart_required")
        return _digest(("project", project_id, fingerprints[project_id]))

    def current(self, snapshot, deadline):
        if self.generation != snapshot[1] or not self.complete:
            return False
        with discovery_deadline(deadline):
            for idx, (a_str, before_id) in enumerate(self.ancestors):
                if idx and idx % 64 == 0:
                    _time_left(5)
                try:
                    info = os.lstat(a_str)
                except OSError:
                    return False
                if not stat.S_ISDIR(info.st_mode) or _ancestor_identity(info) != before_id:
                    return False

            for idx, (p_str, kind, before_id) in enumerate(self.fast_locs):
                if idx and idx % 64 == 0:
                    _time_left(5)
                try:
                    info = os.lstat(p_str)
                except OSError as error:
                    if kind == "absent" and error.errno in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP}:
                        continue
                    return False
                if kind == "absent" or stat.S_ISLNK(info.st_mode):
                    return False
                if kind == "dir":
                    if not stat.S_ISDIR(info.st_mode) or _runtime_identity(info) != before_id:
                        return False
                else:
                    if stat.S_ISDIR(info.st_mode) or _metadata_identity(info) != before_id:
                        return False

            for path, before in self.slow_locs:
                _time_left(5)
                if _path_stamp(path) != before:
                    return False

            for idx, (p_str, kind, before_id) in enumerate(self.fast_ctrls):
                if idx and idx % 64 == 0:
                    _time_left(5)
                try:
                    info = os.lstat(p_str)
                except OSError as error:
                    if kind == "absent" and error.errno in {errno.ENOENT, errno.ENOTDIR}:
                        continue
                    return False
                if kind == "absent" or stat.S_ISLNK(info.st_mode):
                    return False
                if kind == "dir":
                    if not stat.S_ISDIR(info.st_mode) or _ancestor_identity(info) != before_id:
                        return False
                else:
                    if not stat.S_ISREG(info.st_mode) or _metadata_identity(info) != before_id:
                        return False

            for path, before in self.slow_ctrls:
                _time_left(5)
                if _control_stamp(path) != before:
                    return False

            for wt_dir_str in self.absent_regs:
                try:
                    os.lstat(wt_dir_str)
                    return False
                except FileNotFoundError:
                    continue
                except OSError:
                    return False

            for common, before in self.present_regs:
                _time_left(5)
                if registration_stamp(common) != before:
                    return False

            for dg_str in self.anc_dotgits:
                try:
                    os.lstat(dg_str)
                    return False
                except FileNotFoundError:
                    continue
                except OSError:
                    return False

            if self.own_directories and not _verify_dir_witness_group(self.own_directories):
                return False

            if self.strategy == "reverse_own":
                for idx, (p_str, before_stamp) in enumerate(self.reverse_witnesses):
                    if idx and idx % 64 == 0:
                        _time_left(5)
                    try:
                        info = os.lstat(p_str)
                    except OSError:
                        return False
                    if _dir_stamp(info) != before_stamp:
                        return False
            elif self.other_directories:
                if not _verify_dir_witness_group(self.other_directories):
                    return False
        return True


def _build_scoped_receipt(registry, project_id, full_snapshots, head_refs=()):
    """Compile a lossless ScopedTopologyReceipt from a completed discover_all() result.

    Returns None whenever a precondition cannot be guaranteed, letting callers safely
    keep the full TopologyReceipt.
    """
    topo = full_snapshots.topology
    if not topo.complete:
        return None
    project = registry.projects.get(project_id)
    snap = full_snapshots.get(project_id)
    if project is None or snap is None:
        return None

    ancestors_needed = set()
    absent_ancestors = set()

    def _add_ancestors(path):
        cur = Path(path).parent
        while cur != cur.parent:
            ancestors_needed.add(str(cur))
            cur = cur.parent

    def _add_ancestors_for_absent(path):
        cur = Path(path).parent
        while cur != cur.parent:
            c_str = str(cur)
            if c_str in ancestors_needed or c_str in absent_ancestors:
                break
            try:
                info = os.lstat(c_str)
            except FileNotFoundError:
                absent_ancestors.add(c_str)
                cur = cur.parent
                continue
            except OSError:
                return False
            if not stat.S_ISDIR(info.st_mode):
                return False
            ancestors_needed.add(c_str)
            _add_ancestors(cur)
            return True
        return True

    fast_locs = []
    slow_locs = []
    known_git_markers = set()
    for p, before in topo.locations:
        p = Path(p)
        p_str = str(p)
        if p.name == ".git" and before != ("absent",):
            known_git_markers.add(p_str)
        if before == ("absent",):
            fast_locs.append((p_str, "absent", None))
            if not _add_ancestors_for_absent(p):
                slow_locs.append((p, before))
                fast_locs.pop()
        elif not before[0]:
            # Non-canonical / symlink location — retain exact _path_stamp verification.
            slow_locs.append((p, before))
        else:
            try:
                lst = os.lstat(p_str)
                if stat.S_ISLNK(lst.st_mode):
                    slow_locs.append((p, before))
                    continue
            except OSError:
                slow_locs.append((p, before))
                continue
            if len(before) == 3 and stat.S_ISDIR(lst.st_mode):
                fast_locs.append((p_str, "dir", before[1:]))
                _add_ancestors(p)
            elif len(before) > 3 and not stat.S_ISDIR(lst.st_mode):
                fast_locs.append((p_str, "file", before[1:]))
                _add_ancestors(p)
            else:
                slow_locs.append((p, before))

    # Merge topo.controls + target project's head_refs (deduplicated by path).
    ctrl_map = {}
    for p, before in topo.controls:
        ctrl_map[Path(p)] = before
    for p, before in head_refs:
        p = Path(p)
        if p in ctrl_map and ctrl_map[p] != before:
            return None
        ctrl_map[p] = before

    fast_ctrls = []
    slow_ctrls = []
    for p, before in ctrl_map.items():
        p_str = str(p)
        if before == ("absent",):
            if _add_ancestors_for_absent(p):
                fast_ctrls.append((p_str, "absent", None))
            else:
                slow_ctrls.append((p, before))
        elif before[0] != p_str or p_str == os.devnull or not before[-1]:
            # Symlink, resolved alias, /dev/null, or unreadable control -> full _control_stamp.
            slow_ctrls.append((p, before))
        else:
            try:
                lst = os.lstat(p_str)
                if stat.S_ISLNK(lst.st_mode):
                    slow_ctrls.append((p, before))
                    continue
            except OSError:
                slow_ctrls.append((p, before))
                continue
            if stat.S_ISDIR(lst.st_mode) and len(before) == 4:
                fast_ctrls.append((p_str, "dir", _ancestor_identity(lst)))
                _add_ancestors(p)
            elif stat.S_ISREG(lst.st_mode) and len(before) > 4:
                fast_ctrls.append((p_str, "file", before[1:-1]))
                _add_ancestors(p)
            else:
                slow_ctrls.append((p, before))

    absent_regs = []
    present_regs = []
    for common, before in topo.registrations:
        common = Path(common)
        if before is None:
            wt_dir = common / "worktrees"
            absent_regs.append(str(wt_dir))
            # Watch `common` itself AND every ancestor up to `/`!
            ancestors_needed.add(str(common))
            _add_ancestors(common)
        else:
            present_regs.append((common, before))

    # Any absent intermediate ancestor is checked alongside absent_regs (must stay FileNotFoundError).
    if absent_ancestors:
        absent_regs.extend(sorted(absent_ancestors))

    # Partition topo.directories into target project's own vs other projects'.
    own_root = _clean_path(project.root)
    own_directories = []
    other_directories = []
    other_dir_count = 0
    for item in topo.directories:
        d_root, _, wits, comp, _ = item
        if not comp:
            return None
        if d_root == own_root:
            own_directories.append(item)
        else:
            other_directories.append(item)
            other_dir_count += len(wits)

    # Choose min(lossless_reverse_own, forward_other) for other directory-mode projects.
    strategy = "forward_other"
    reverse_witnesses = ()
    anc_dotgits = ()
    if other_dir_count > 0:
        # Target project extents (configured root + valid/unavailable worktrees).
        extent_paths = [own_root]
        seen_ext = {own_root}
        for row in snap["worktrees"]:
            if row["state"] in {"valid", "unavailable"}:
                r = _clean_path(row["root"])
                if r not in seen_ext:
                    seen_ext.add(r)
                    extent_paths.append(r)

        # Verify every strict ancestor of every extent has NO `.git` entry.
        anc_dg_set = set()
        anc_ok = True
        for ext in extent_paths:
            cur = ext.parent
            while cur != cur.parent:
                dg = cur / ".git"
                dg_str = str(dg)
                if dg_str not in anc_dg_set:
                    try:
                        os.lstat(dg_str)
                        # Pre-existing ancestor `.git` -> conservatively stay on forward_other.
                        anc_ok = False
                        break
                    except FileNotFoundError:
                        anc_dg_set.add(dg_str)
                        ancestors_needed.add(str(cur))
                    except OSError:
                        anc_ok = False
                        break
                cur = cur.parent
            if not anc_ok:
                break

        if anc_ok:
            # Skip redundant inner extents already covered by an outer extent (using Path.is_relative_to).
            minimal_extents = []
            for ext in sorted(extent_paths, key=lambda item: len(item.parts)):
                if not any(ext.is_relative_to(prev) for prev in minimal_extents):
                    minimal_extents.append(ext)
            collected = []
            budget = other_dir_count - 1
            rev_ok = budget >= 1
            for ext in minimal_extents:
                if not rev_ok:
                    break
                wits = _collect_reverse_witnesses_lossless(ext, budget, known_git_markers)
                if wits is None:
                    rev_ok = False
                    break
                collected.extend(wits)
                budget -= len(wits)
            if rev_ok and len(collected) < other_dir_count:
                strategy = "reverse_own"
                reverse_witnesses = tuple(collected)
                anc_dotgits = tuple(sorted(anc_dg_set))

    # Snapshot canonical non-symlink ancestor identities (fail back if any ancestor is a symlink).
    ancestor_items = []
    for a_str in sorted(ancestors_needed):
        try:
            info = os.lstat(a_str)
        except OSError:
            return None
        if not stat.S_ISDIR(info.st_mode):
            return None
        ancestor_items.append((a_str, _ancestor_identity(info)))

    return ScopedTopologyReceipt(
        generation=topo.generation,
        fingerprints=((project_id, snap["fingerprint"]),) if strategy == "reverse_own" else topo.fingerprints,
        complete=True,
        project_id=project_id,
        strategy=strategy,
        ancestors=tuple(ancestor_items),
        fast_locs=tuple(fast_locs),
        slow_locs=tuple(slow_locs),
        fast_ctrls=tuple(fast_ctrls),
        slow_ctrls=tuple(slow_ctrls),
        absent_regs=tuple(absent_regs),
        present_regs=tuple(present_regs),
        anc_dotgits=anc_dotgits,
        own_directories=tuple(own_directories),
        other_directories=() if strategy == "reverse_own" else tuple(other_directories),
        reverse_witnesses=reverse_witnesses,
    )


class _TopologyFacts:
    def __init__(self):
        self.locations = {}
        self.controls = {}
        self.git_contexts = set()
        self.registrations = {}
        self.directories = {}
        self.complete = True

    def location(self, path):
        stamp = _path_stamp(path)
        if self.locations.setdefault(path, stamp) != stamp:
            raise AccessError("Workspace changed during discovery.", code="scope_changed")
        return stamp

    def watch_root(self, root, *, git):
        self.location(root)
        if git:
            self.location(root / ".git")

    def probe(self, probe):
        for key in ("root", "gitdir", "common"):
            self.location(probe[key])
        if probe["gitdir"] != probe["common"]:
            self.location(probe["gitdir"] / "gitdir")
        root, common, gitdir = probe["root"], probe["common"], probe["gitdir"]
        if root in self.git_contexts:
            return
        # These affect repository and worktree recognition. Ordinary objects,
        # refs and worktree file writes do not change their directory identity.
        for path in (common / "config", common / "config.worktree", gitdir / "config.worktree",
                     gitdir / "commondir", gitdir / "HEAD", common / "HEAD",
                     common / "objects", common / "refs", common / "reftable"):
            self.control(path)
        dependencies, on_branch = _configuration_inputs(root)
        if on_branch:
            # Ref storage may change the effective branch with an unchanged HEAD.
            # Do not grant from an indirect ref chain whose dependencies are unknown.
            for refdir in {common, gitdir}:
                self.control(refdir / "reftable" / "tables.list")
            direct = _git(root, "head-ref").rstrip("\n")
            ultimate = _git(root, "resolved-head-ref").rstrip("\n")
            if direct != ultimate or (direct and (not direct.startswith("refs/heads/")
                    or ".." in Path(direct).parts or any(ord(c) < 32 for c in direct))):
                raise AccessError("Cannot bound the current branch's Git references.", code="scope_changed")
            if direct:
                self.control(common / direct)
                self.control(common / "packed-refs")
        for path in dependencies:
            self.control(path)
        # An included file could have changed before it first became known.
        # Confirm the dependency closure and Git's actual decision with its
        # inputs now observed. The final metadata check also catches changes
        # while Git or another worktree in this same discovery is being read.
        if dependencies and _configuration_inputs(root) != (dependencies, on_branch):
            raise AccessError("Git configuration changed during discovery.", code="restart_required")
        if on_branch and (_git(root, "head-ref").rstrip("\n") != direct
                          or _git(root, "resolved-head-ref").rstrip("\n") != direct):
            raise AccessError("Git branch changed during discovery.", code="restart_required")
        decision = _git(root, "probe").rstrip("\n").split("\n")
        if decision != list(map(str, (common, root, gitdir))):
            raise AccessError("Git repository changed during discovery.", code="restart_required")
        self.git_contexts.add(root)

    def control(self, path):
        value = _control_stamp(path)
        if self.controls.setdefault(path, value) != value:
            raise AccessError("Git control metadata changed during discovery.", code="restart_required")

    def observe_registration(self, common):
        stamp = registration_stamp(common)
        if self.registrations.setdefault(common, stamp) != stamp:
            raise AccessError("Git registration changed during discovery.", code="scope_changed")

    def finish(self, snapshots, generation):
        for path in self.controls:
            _time_left(5)
            self.control(path)
        fingerprints = tuple(sorted((pid, info["fingerprint"]) for pid, info in snapshots.items()))
        return TopologyReceipt(generation, fingerprints, tuple(self.locations.items()),
                               tuple(self.controls.items()), tuple(self.registrations.items()),
                               self.complete, tuple(self.directories.values()))


class DiscoveredWorkspaces(dict):
    """Regular public mapping. Private evidence is excluded from JSON serialization."""
    def __init__(self, values, topology):
        super().__init__(values)
        self.topology = topology


class RepositoryRegistry:
    def __init__(self, projects, *, scope_policy=None):
        self.projects = projects
        self.scope_policy = scope_policy
        self.generation = None
        self.history_windows = None
        self.history_store = None
        lock, project_cache, repo_cache, scoped_cache = _policy_discovery_cache(scope_policy)
        self._cache_lock = lock
        self._project_discovery_cache = project_cache
        self._repo_discovery_cache = repo_cache
        self._scoped_proof_cache = scoped_cache

    @staticmethod
    def identity(root):
        """Return a pin for a real worktree; never authorizes that pin implicitly."""
        try:
            return _probe(Path(root))["repository_id"]
        except OSError as exc:
            raise AccessError("Repository identity is unavailable.") from exc

    def _project(self, project_id):
        if not isinstance(project_id, str) or project_id not in self.projects:
            raise AccessError("Unknown project. Call list_projects first.")
        return self.projects[project_id]

    @staticmethod
    def _entry(root, default, pin, record=None, forced_state=None, reason=None, *,
               facts=None, preprobed=None, gitdirs_out=None):
        record = record or {}
        root = _clean_path(root)
        branch = record.get("branch")
        entry = {"id": "main" if default else "wt-" + sha256(os.fsencode(root)).hexdigest()[:20],
                 "root": str(root), "branch": branch.removeprefix("refs/heads/") if branch else None,
                 "head": record.get("HEAD"), "state": "valid", "reason": "registered_worktree",
                 "is_default": default, "repository_id": pin}
        if forced_state:
            entry.update(state=forced_state, reason=reason)
            return entry
        try:
            if not root.exists():
                entry.update(state="missing", reason="working_directory_missing")
            elif root.is_symlink() or root.resolve(strict=True) != root:
                entry.update(state="identity_mismatch", reason="symbolic_link_directory")
            elif not root.is_dir():
                entry.update(state="identity_mismatch", reason="working_directory_not_directory")
            else:
                try:
                    os.lstat(root / ".git")
                except FileNotFoundError:
                    entry.update(state="identity_mismatch", reason="working_directory_missing_git_marker")
                else:
                    probe = preprobed if preprobed is not None else _probe(root)
                    if not _pin_matches(pin, probe) or probe["root"] != root or record.get("bare"):
                        entry.update(state="identity_mismatch", reason="repository_or_registration_changed")
                    else:
                        if facts is not None:
                            try:
                                facts.probe(probe)
                            except (OSError, AccessError):
                                facts.complete = False
                                raise
                        if gitdirs_out is not None:
                            gitdirs_out[root] = probe["gitdir"]
                        entry["root_identity"] = probe["root_runtime_identity"]
        except (OSError, RuntimeError, AccessError) as error:
            if isinstance(error, AccessError) and error.code in {'source_cleanup_pending', 'restart_required'}:
                raise
            entry.update(state="unavailable", reason="working_directory_or_git_metadata_unavailable")
        return entry

    @staticmethod
    def _snapshot(project, pin, mode, entries):
        scope = []
        for entry in entries:
            inode = None
            if entry["state"] == "valid":
                try:
                    fd, info = _open_path(entry["root"], directory=True)
                    try:
                        inode = [info.st_dev, info.st_ino]
                        if entry.get("root_identity", inode) != inode:
                            raise AccessError("Working directory changed after repository verification.")
                        entry["root_identity"] = inode
                    finally:
                        _close_source_fd(fd)
                except (OSError, AccessError) as error:
                    if isinstance(error, AccessError) and error.code == "source_cleanup_pending":
                        raise
                    inode = None
                    entry.pop("root_identity", None)
                    entry.update(state="unavailable", reason="working_directory_changed")
            scope.append([entry["id"], entry["root"], entry["state"],
                          entry["repository_id"], inode])
        return {"project_id": project.id, "repository_id": pin, "mode": mode,
                "fingerprint": _digest([project.id, pin, mode, sorted(scope)]), "worktrees": entries}

    def _dir_guard_rules(self, project_id, root):
        """Build immutable protected-root and sibling-project pruning rules for a directory root."""
        from .agent_history_policy import AgentPolicy, _key

        root_key = _key(root)
        other_keys = tuple(
            _key(other.root) for other_id, other in self.projects.items() if other_id != project_id
        )
        nested_other_keys = tuple(sorted(
            ok for ok in other_keys if len(ok) > len(root_key) and ok[:len(root_key)] == root_key
        ))
        fast_policy = (
            self.scope_policy is None
            or (
                isinstance(self.scope_policy, AgentPolicy)
                and type(self.scope_policy).excludes is AgentPolicy.excludes
            )
        )
        prot_under_root = ()
        pinned_ids = set()
        persistent_by_ino = {}
        if fast_policy and self.scope_policy is not None:
            raw_protected = []
            for p in self.scope_policy.protected_paths or ():
                raw_protected.append(p)
                try:
                    raw_protected.append(Path(p).resolve())
                except (OSError, RuntimeError):
                    pass
            if getattr(self.scope_policy, "scratch", None) is not None:
                raw_protected.append(self.scope_policy.scratch)
                try:
                    raw_protected.append(Path(self.scope_policy.scratch).resolve())
                except (OSError, RuntimeError):
                    pass
            prot_under_root = tuple(dict.fromkeys(
                pk for pk in map(_key, raw_protected)
                if len(pk) > len(root_key) and pk[:len(root_key)] == root_key
            ))
            for ident in self.scope_policy.identities.values():
                if ident is not None:
                    pinned_ids.add(ident)
            if self.scope_policy.scratch_identity is not None:
                pinned_ids.add(self.scope_policy.scratch_identity)
            for ident in self.scope_policy.persistent_roots:
                persistent_by_ino.setdefault(ident["file_id"], []).append(ident)
        persistent_pairs = tuple((ino, tuple(idents)) for ino, idents in persistent_by_ino.items())
        return (fast_policy, root_key, prot_under_root, nested_other_keys,
                frozenset(pinned_ids), persistent_pairs)

    def _contained_primary_repos_iter(self, project, root):
        """Bounded, no-symlink cooperative discovery of primary '.git' directories inside a directory project.

        Only a real '.git' directory qualifies as an owned primary repository.
        Linked '.git' pointer files and symlinks are ignored so a foreign worktree
        or forged pointer can never pull an external repository into this project.

        Uses parent-grouped relative dir_fd opens (at most 4 open FDs on the ordinary
        path, or 5 during persistent-identity verification on an inode collision — well
        within the 10-FD auxiliary budget), pre-filters policy and sibling-project overlap
        rules once per root, yields cooperatively every bounded chunk of directories, and
        returns `(repos, witnesses, witnesses_complete)` for zero-TTL live verification.
        """
        from .agent_history_policy import _identity, _key

        if self.scope_policy is not None and self.scope_policy.excludes(root):
            return [], (), True

        (fast_policy, root_key, prot_under_root, nested_other_tuple,
         pinned_ids, persistent_pairs) = self._dir_guard_rules(project.id, root)
        other_keys = tuple(
            _key(other.root) for other_id, other in self.projects.items() if other_id != project.id
        )
        root_inside_other = any(root_key[:len(ok)] == ok for ok in other_keys)
        nested_other_keys = frozenset(nested_other_tuple)
        persistent_by_ino = dict(persistent_pairs)
        need_path_key = bool(prot_under_root or nested_other_keys)
        exclude = getattr(project, "exclude", ())

        try:
            root_fd, root_before = _open_path(root, directory=True)
        except (OSError, AccessError) as error:
            if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                raise
            return [], (), False

        repos = []
        witnesses = []
        witnesses_complete = True
        try:
            visited = 1
            dotgit_kind = _dotgit_kind(root_fd)
            if dotgit_kind is not None:
                if dotgit_kind == "dir":
                    repos.append(root)
                root_after = os.fstat(root_fd)
                if _dir_stamp(root_before) != _dir_stamp(root_after):
                    witnesses_complete = False
                else:
                    witnesses.append((str(root), (), False, (), _dir_stamp(root_before), dotgit_kind, ()))
                return repos, tuple(witnesses), witnesses_complete
            if root_inside_other:
                root_after = os.fstat(root_fd)
                if _dir_stamp(root_before) != _dir_stamp(root_after):
                    witnesses_complete = False
                else:
                    witnesses.append((str(root), (), False, (), _dir_stamp(root_before), None, ()))
                return repos, tuple(witnesses), witnesses_complete

            root_kids, root_kids_complete = _scan_filtered_child_dirs(root_fd, (), exclude, False, ())
            root_after = os.fstat(root_fd)
            if not root_kids_complete or root_kids is None or _dir_stamp(root_before) != _dir_stamp(root_after):
                witnesses_complete = False
            else:
                witnesses.append((str(root), (), False, (), _dir_stamp(root_before), None, root_kids))

            queue = deque()
            if root_kids:
                for start in range(0, len(root_kids), _CONTAINED_YIELD_INTERVAL):
                    queue.append((root, (), root_key, root_kids[start:start + _CONTAINED_YIELD_INTERVAL]))

            since_yield = 1
            while queue and visited < MAX_CONTAINED_SCAN_DIRS and len(repos) < MAX_CONTAINED_REPOS:
                if since_yield >= _CONTAINED_YIELD_INTERVAL:
                    since_yield = 0
                    _time_left(5)
                    yield {"phase": "authorization_check"}
                p_path, p_rel, p_key, names = queue.popleft()
                p_fd = root_fd if not p_rel else _open_relative_dir(root_fd, p_rel)
                if p_fd is None:
                    witnesses_complete = False
                    continue
                try:
                    for name in names:
                        if visited >= MAX_CONTAINED_SCAN_DIRS or len(repos) >= MAX_CONTAINED_REPOS:
                            break
                        visited += 1
                        since_yield += 1
                        c_path = p_path / name
                        c_rel = (*p_rel, name)
                        c_key = (*p_key, unicodedata.normalize("NFC", name.casefold())) if need_path_key else None
                        if not fast_policy:
                            if self.scope_policy.excludes(c_path):
                                continue
                        elif c_key is not None and any(c_key[:len(pk)] == pk for pk in prot_under_root):
                            continue
                        if c_key is not None and c_key in nested_other_keys:
                            continue
                        is_excluded = path_excluded(c_rel, exclude)
                        carveouts = exclude_carveout_children(c_rel, exclude) if is_excluded else ()
                        if is_excluded and not carveouts:
                            continue
                        try:
                            c_fd = os.open(name, DIRECTORY_FLAGS, dir_fd=p_fd)
                        except OSError:
                            witnesses_complete = False
                            continue
                        try:
                            before = os.fstat(c_fd)
                            if fast_policy and (pinned_ids or persistent_by_ino):
                                if _identity(before) in pinned_ids:
                                    after = os.fstat(c_fd)
                                    if _dir_stamp(before) != _dir_stamp(after):
                                        witnesses_complete = False
                                    else:
                                        witnesses.append((str(c_path), c_rel, is_excluded, carveouts,
                                                          _dir_stamp(before), "protected", ()))
                                    continue
                                if before.st_ino in persistent_by_ino:
                                    try:
                                        if persistent_identity_fd(c_fd) in persistent_by_ino[before.st_ino]:
                                            after = os.fstat(c_fd)
                                            if _dir_stamp(before) != _dir_stamp(after):
                                                witnesses_complete = False
                                            else:
                                                witnesses.append((str(c_path), c_rel, is_excluded, carveouts,
                                                                  _dir_stamp(before), "protected", ()))
                                            continue
                                    except AccessError as error:
                                        if error.code == "identity_cleanup_pending":
                                            raise AccessError(
                                                "Repository identity descriptor cleanup is unconfirmed.",
                                                code="source_cleanup_pending",
                                            ) from None
                                        if error.code in {"source_cleanup_pending", "restart_required"}:
                                            raise
                                        witnesses_complete = False
                                        continue
                            if not is_excluded:
                                c_dotgit = _dotgit_kind(c_fd)
                                if c_dotgit is not None:
                                    if c_dotgit == "dir":
                                        repos.append(c_path)
                                    after = os.fstat(c_fd)
                                    if _dir_stamp(before) != _dir_stamp(after):
                                        witnesses_complete = False
                                    else:
                                        witnesses.append((str(c_path), c_rel, False, (),
                                                          _dir_stamp(before), c_dotgit, ()))
                                    # Stop upfront BFS at any Git boundary; deep/nested repos
                                    # inside existing repos are also verified bottom-up on demand.
                                    continue
                            kids, kids_complete = _scan_filtered_child_dirs(c_fd, c_rel, exclude, is_excluded, carveouts)
                            after = os.fstat(c_fd)
                            if not kids_complete or kids is None or _dir_stamp(before) != _dir_stamp(after):
                                witnesses_complete = False
                            else:
                                witnesses.append((str(c_path), c_rel, is_excluded, carveouts,
                                                  _dir_stamp(before), None, kids))
                            if kids:
                                for start in range(0, len(kids), _CONTAINED_YIELD_INTERVAL):
                                    queue.append((c_path, c_rel, c_key,
                                                  kids[start:start + _CONTAINED_YIELD_INTERVAL]))
                        finally:
                            _close_source_fd(c_fd)
                finally:
                    if p_rel:
                        _close_source_fd(p_fd)
        finally:
            _close_source_fd(root_fd)
        return repos, tuple(witnesses), witnesses_complete

    def _contained_primary_repos(self, project, root):
        repos, _, _ = _drain_iter(self._contained_primary_repos_iter(project, root))
        return repos

    def _verify_contained_scan_iter(self, project, root, cached):
        """Verify cached directory-mode contained repos using live lstat witnesses.

        Returns `(still_current, updated_witnesses, updated_complete, precomputed_contained)`.
        When a small number of directories have updated mtime/ctime (e.g. ordinary file writes)
        without changing `.git` presence or child directory membership, only those directories
        are locally rechecked and their stamps refreshed without triggering a full BFS rescan.
        """
        from .agent_history_policy import AgentPolicy

        fast_policy = (
            self.scope_policy is None
            or (
                isinstance(self.scope_policy, AgentPolicy)
                and type(self.scope_policy).excludes is AgentPolicy.excludes
            )
        )
        witnesses = cached.get("scan_witnesses")
        if fast_policy and cached.get("scan_witnesses_complete") and witnesses:
            changed = []
            needs_rescan = False
            for idx, item in enumerate(witnesses):
                if idx and idx % _WITNESS_YIELD_INTERVAL == 0:
                    _time_left(5)
                    yield {"phase": "authorization_check"}
                path_str, _, _, _, before_stamp, _, _ = item
                try:
                    info = os.lstat(path_str)
                except OSError:
                    needs_rescan = True
                    break
                if _dir_stamp(info) != before_stamp:
                    changed.append((idx, item))
                    if len(changed) > _MAX_LOCAL_DIR_RECHECKS:
                        needs_rescan = True
                        break
            if not needs_rescan and not changed:
                return True, witnesses, True, None
            if not needs_rescan and changed:
                exclude = tuple(getattr(project, "exclude", ()))
                refreshed = _verify_changed_dir_witnesses(root, exclude, witnesses, changed)
                if refreshed is not None:
                    return True, tuple(refreshed), True, None

        repos, fresh_witnesses, fresh_complete = yield from self._contained_primary_repos_iter(project, root)
        if repos == cached["contained_repos"]:
            return True, fresh_witnesses, fresh_complete, None
        return False, fresh_witnesses, fresh_complete, (repos, fresh_witnesses, fresh_complete)

    @staticmethod
    def _stamps_match_iter(locations, controls, registrations, head_refs):
        checked = 0
        for path, before in locations:
            checked += 1
            if checked % 64 == 0:
                _time_left(5)
                yield {"phase": "authorization_check"}
            if _path_stamp(path) != before:
                return False
        for path, before in controls:
            checked += 1
            if checked % 64 == 0:
                _time_left(5)
                yield {"phase": "authorization_check"}
            if _control_stamp(path) != before:
                return False
        for common, before in registrations:
            checked += 1
            if checked % 64 == 0:
                _time_left(5)
                yield {"phase": "authorization_check"}
            if registration_stamp(common) != before:
                return False
        for path, before in head_refs:
            checked += 1
            if checked % 64 == 0:
                _time_left(5)
                yield {"phase": "authorization_check"}
            if _control_stamp(path) != before:
                return False
        return True

    def _discover_iter(self, project_id, facts=None, *, contained_out=None, head_refs_out=None,
                       precomputed_contained=None, scan_meta_out=None):
        project = self._project(project_id)
        root = _clean_path(project.root)
        pin = getattr(project, "repository_id", None)
        if facts is not None:
            facts.watch_root(root, git=True)

        def _watch_head_ref(target_set, common, record, *, is_reftable=False):
            if target_set is None:
                return
            target_set.add(common / "packed-refs")
            target_set.add(common / "reftable" / "tables.list")
            if is_reftable:
                return
            branch = record.get("branch")
            if (isinstance(branch, str) and branch.startswith("refs/heads/")
                    and ".." not in Path(branch).parts and not any(ord(c) < 32 for c in branch)):
                target_set.add(common / branch)

        if pin is None:
            main_entry = self._entry(root, True, None, forced_state="valid", reason="configured_directory")
            try:
                _directory(root)
                expected = getattr(project, "directory_identity", None)
                if expected is not None:
                    descriptor, _ = _open_path(root, directory=True)
                    try:
                        if persistent_identity_fd(descriptor) != expected:
                            main_entry.update(state="identity_mismatch", reason="configured_directory_pin_changed")
                    finally:
                        _close_source_fd(descriptor)
            except FileNotFoundError:
                main_entry.update(state="missing", reason="working_directory_missing")
            except (OSError, AccessError) as error:
                if isinstance(error, AccessError) and error.code == "identity_cleanup_pending":
                    raise AccessError(
                        "Repository identity descriptor cleanup is unconfirmed.",
                        code="source_cleanup_pending",
                    ) from None
                if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                    raise
                main_entry.update(state="unavailable", reason="working_directory_unavailable")
            if main_entry["state"] != "valid":
                return self._snapshot(project, None, "directory", [main_entry])
            entries = [main_entry]
            seen_roots = {root}
            if precomputed_contained is not None:
                contained_repos, scan_witnesses, scan_complete = precomputed_contained
            else:
                contained_repos, scan_witnesses, scan_complete = yield from self._contained_primary_repos_iter(project, root)
            if contained_out is not None:
                contained_out.extend(contained_repos)
            if scan_meta_out is not None:
                scan_meta_out["scan_witnesses"] = scan_witnesses
                scan_meta_out["scan_witnesses_complete"] = scan_complete
                scan_meta_out["head_refs_consistent"] = True
            sampled_head_refs = {} if scan_meta_out is not None else None
            exclude = tuple(getattr(project, "exclude", ()))
            use_repo_cache = self.scope_policy is not None and self.generation is not None and facts is not None
            for repo_idx, repo_root in enumerate(contained_repos):
                if repo_idx:
                    _time_left(5)
                    yield {"phase": "authorization_check"}
                rkey = None
                if use_repo_cache:
                    rkey = (self.generation, project_id, str(repo_root), exclude, id(_probe), id(_git))
                    with self._cache_lock:
                        cached_repo = self._repo_discovery_cache.get(rkey)
                    if cached_repo is not None:
                        reusable = not any(Path(row["root"]) in seen_roots for row in cached_repo["entries"])
                        if reusable:
                            try:
                                reusable = yield from self._stamps_match_iter(
                                    cached_repo["locations"], cached_repo["controls"],
                                    cached_repo["registrations"], cached_repo["head_refs"],
                                )
                            except (OSError, AccessError) as error:
                                if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                                    raise
                                reusable = False
                        if reusable:
                            self._merge_facts(
                                facts, cached_repo["locations"], cached_repo["controls"],
                                cached_repo["registrations"], True,
                            )
                            if head_refs_out is not None:
                                head_refs_out.update(path for path, _ in cached_repo["head_refs"])
                            if sampled_head_refs is not None:
                                sampled_head_refs.update(cached_repo["head_refs"])
                            if cached_repo["main_meta"] is not None:
                                main_entry["branch"], main_entry["head"] = cached_repo["main_meta"]
                            for row in cached_repo["entries"]:
                                seen_roots.add(Path(row["root"]))
                                entries.append(dict(row))
                            continue
                rfacts = _TopologyFacts() if facts is not None else None
                r_head_refs = set() if (use_repo_cache or head_refs_out is not None or scan_meta_out is not None) else None
                r_entries = []
                r_gitdirs = {}
                r_main_meta = None
                had_collision = False
                try:
                    origin = _probe(repo_root)
                    if (origin["root"] != repo_root
                            or origin["common"] != repo_root / ".git"
                            or not origin["common"].is_relative_to(root)):
                        continue
                    if self.scope_policy is not None and self.scope_policy.excludes(origin["common"]):
                        continue
                    if rfacts is not None:
                        node = repo_root
                        while node != root and node.is_relative_to(root):
                            rfacts.location(node)
                            node = node.parent
                        rfacts.watch_root(repo_root, git=True)
                        rfacts.probe(origin)
                        rfacts.observe_registration(origin["common"])
                    repo_pin = origin["repository_id"]
                    repo_common = origin["common"]
                    pre_stores = _ref_stores_stamp(repo_common) if (use_repo_cache or scan_meta_out is not None) else None
                    is_reftable = bool(pre_stores is not None and pre_stores[1] != ("absent",))
                    records = _records(_git(repo_root, "worktrees"))
                    linked_idx = 0
                    for record in records:
                        try:
                            wt_path = _clean_path(record["worktree"])
                        except (AccessError, TypeError):
                            continue
                        if record.get("bare"):
                            continue
                        _watch_head_ref(r_head_refs, repo_common, record, is_reftable=is_reftable)
                        if wt_path == root:
                            branch = record.get("branch")
                            r_main_meta = (branch.removeprefix("refs/heads/") if branch else None, record.get("HEAD"))
                            main_entry["branch"], main_entry["head"] = r_main_meta
                            r_gitdirs[root] = origin["gitdir"]
                            continue
                        if wt_path in seen_roots:
                            had_collision = True
                            continue
                        if self.scope_policy is not None and self.scope_policy.excludes(wt_path):
                            continue
                        if (wt_path.is_relative_to(root)
                                and path_excluded(wt_path.relative_to(root).parts, exclude)):
                            continue
                        seen_roots.add(wt_path)
                        if wt_path != repo_root:
                            if linked_idx:
                                _time_left(5)
                                yield {"phase": "authorization_check"}
                            linked_idx += 1
                        if rfacts is not None:
                            rfacts.watch_root(wt_path, git=True)
                        entry = self._entry(
                            wt_path, False, repo_pin, record, facts=rfacts,
                            preprobed=origin if wt_path == repo_root else None,
                            gitdirs_out=r_gitdirs,
                        )
                        r_entries.append(entry)
                        entries.append(entry)
                    if rfacts is not None:
                        rfacts.observe_registration(repo_common)
                        locs = tuple(rfacts.locations.items())
                        ctrls = tuple(rfacts.controls.items())
                        regs = tuple(rfacts.registrations.items())
                        self._merge_facts(facts, locs, ctrls, regs, rfacts.complete)
                        if r_head_refs is not None:
                            for gd in r_gitdirs.values():
                                r_head_refs.add(gd / "reftable" / "tables.list")
                        if head_refs_out is not None and r_head_refs:
                            head_refs_out.update(r_head_refs)
                        if ((use_repo_cache or scan_meta_out is not None) and rfacts.complete
                                and all(row["state"] != "unavailable" for row in r_entries)):
                            try:
                                head_refs = tuple((path, _control_stamp(path)) for path in sorted(r_head_refs or ()))
                                r_valid_roots = {Path(row["root"]) for row in r_entries if row["state"] == "valid"}
                                if r_main_meta is not None:
                                    r_valid_roots.add(root)
                                refs_consistent = _verify_head_refs_consistent(
                                    repo_common, records, pre_stores, dict(head_refs),
                                    dict(ctrls), r_gitdirs, r_valid_roots,
                                )
                                if not refs_consistent and scan_meta_out is not None:
                                    scan_meta_out["head_refs_consistent"] = False
                                if refs_consistent and sampled_head_refs is not None:
                                    sampled_head_refs.update(head_refs)
                                if (use_repo_cache and not had_collision and refs_consistent
                                        and all(_control_stamp(path) == before for path, before in ctrls)):
                                    repo_record = {
                                        "locations": locs,
                                        "controls": ctrls,
                                        "registrations": regs,
                                        "head_refs": head_refs,
                                        "main_meta": r_main_meta,
                                        "entries": tuple(dict(row) for row in r_entries),
                                    }
                                    with self._cache_lock:
                                        if len(self._repo_discovery_cache) >= _MAX_REPO_CACHE_ENTRIES:
                                            self._repo_discovery_cache.pop(next(iter(self._repo_discovery_cache)))
                                        self._repo_discovery_cache[rkey] = repo_record
                            except (OSError, AccessError) as error:
                                if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                                    raise
                                if scan_meta_out is not None:
                                    scan_meta_out["head_refs_consistent"] = False
                    elif head_refs_out is not None and r_head_refs:
                        head_refs_out.update(r_head_refs)
                except (OSError, AccessError) as error:
                    if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                        raise
                    if facts is not None:
                        facts.complete = False
                    if repo_root != root and repo_root not in seen_roots:
                        seen_roots.add(repo_root)
                        entries.append(self._entry(repo_root, False, None, forced_state="unavailable",
                                                   reason="repository_discovery_unavailable"))
            if scan_meta_out is not None:
                scan_meta_out["sampled_head_refs"] = tuple(sorted(sampled_head_refs.items()))
            entries.sort(key=lambda item: (not item["is_default"], item["root"]))
            return self._snapshot(project, None, "directory", entries)
        try:
            origin = _probe(root)
            if facts is not None:
                facts.probe(origin)
            initial_identity = getattr(project, "registration_identity", None)
            matches_identity = True
            if initial_identity is not None:
                fd, _ = _open_path(root, directory=True)
                try:
                    matches_identity = persistent_identity_fd(fd) == initial_identity
                finally:
                    _close_source_fd(fd)
            if not _pin_matches(pin, origin) or origin["root"] != root or not matches_identity:
                entry = self._entry(root, True, pin, forced_state="identity_mismatch",
                                    reason="configured_repository_pin_changed")
                return self._snapshot(project, pin, "repository", [entry])
            common = origin["common"]
            if facts is not None:
                facts.observe_registration(common)
            pre_stores = _ref_stores_stamp(common) if scan_meta_out is not None else None
            is_reftable = bool(pre_stores is not None and pre_stores[1] != ("absent",))
            records = _records(_git(root, "worktrees"))
        except FileNotFoundError:
            if facts is not None and facts.locations[root] != ("absent",) and facts.locations[root / ".git"] != ("absent",):
                facts.complete = False
            entry = self._entry(root, True, pin, forced_state="missing", reason="configured_directory_missing")
            return self._snapshot(project, pin, "repository", [entry])
        except (OSError, AccessError) as error:
            if isinstance(error, AccessError) and error.code == "identity_cleanup_pending":
                raise AccessError(
                    "Repository identity descriptor cleanup is unconfirmed.",
                    code="source_cleanup_pending",
                ) from None
            if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                raise
            if facts is not None and facts.locations[root] != ("absent",) and facts.locations[root / ".git"] != ("absent",):
                # An ambiguous failure cannot prove the absence of external Git registrations.
                facts.complete = False
            entry = self._entry(root, True, pin, forced_state="unavailable", reason="repository_discovery_unavailable")
            return self._snapshot(project, pin, "repository", [entry])
        entries, roots = [], set()
        repo_gitdirs = {}
        linked_idx = 0
        for record in records:
            try:
                path = _clean_path(record["worktree"])
            except (AccessError, TypeError):
                continue
            if path in roots:
                continue
            roots.add(path)
            _watch_head_ref(head_refs_out, common, record, is_reftable=is_reftable)
            if path != root:
                if linked_idx:
                    _time_left(5)
                    yield {"phase": "authorization_check"}
                linked_idx += 1
            if facts is not None:
                facts.watch_root(path, git=True)
            entries.append(self._entry(
                path, path == root, pin, record, facts=facts,
                preprobed=origin if path == root else None,
                gitdirs_out=repo_gitdirs,
            ))
        if root not in roots:
            entries.append(self._entry(root, True, pin, forced_state="identity_mismatch",
                                       reason="configured_directory_not_registered"))
            # A forged/default pointer cannot be used as a gateway to other roots.
            entries = [entry for entry in entries if entry["is_default"]]
        entries.sort(key=lambda entry: (not entry["is_default"], entry["root"]))
        if facts is not None:
            facts.observe_registration(common)
        if scan_meta_out is not None:
            if head_refs_out is not None and facts is not None:
                try:
                    for gd in repo_gitdirs.values():
                        head_refs_out.add(gd / "reftable" / "tables.list")
                    sampled = {path: _control_stamp(path) for path in sorted(head_refs_out)}
                    valid_roots = {Path(row["root"]) for row in entries if row["state"] == "valid"}
                    scan_meta_out["head_refs_consistent"] = _verify_head_refs_consistent(
                        common, records, pre_stores, sampled,
                        facts.controls, repo_gitdirs, valid_roots,
                    )
                    scan_meta_out["sampled_head_refs"] = tuple(sorted(sampled.items()))
                except (OSError, AccessError) as error:
                    if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                        raise
                    scan_meta_out["head_refs_consistent"] = False
            else:
                scan_meta_out["head_refs_consistent"] = False
        return self._snapshot(project, pin, "repository", entries)

    def _discover(self, project_id, facts=None, *, contained_out=None, head_refs_out=None):
        return _drain_iter(self._discover_iter(
            project_id, facts, contained_out=contained_out, head_refs_out=head_refs_out,
        ))

    @staticmethod
    def _merge_facts(target, locations, controls, registrations, complete=True):
        for path, stamp in locations:
            if target.locations.setdefault(path, stamp) != stamp:
                raise AccessError("Workspace changed during discovery.", code="scope_changed")
        for path, stamp in controls:
            if target.controls.setdefault(path, stamp) != stamp:
                raise AccessError("Git control metadata changed during discovery.", code="restart_required")
        for common, stamp in registrations:
            if target.registrations.setdefault(common, stamp) != stamp:
                raise AccessError("Git registration changed during discovery.", code="scope_changed")
        if not complete:
            target.complete = False

    def _project_cache_key(self, project_id):
        project = self._project(project_id)
        dir_id = getattr(project, "directory_identity", None)
        reg_id = getattr(project, "registration_identity", None)
        return (
            self.generation,
            project_id,
            str(project.root),
            getattr(project, "repository_id", None),
            tuple(getattr(project, "exclude", ())),
            json.dumps(dir_id, sort_keys=True) if dir_id is not None else None,
            json.dumps(reg_id, sort_keys=True) if reg_id is not None else None,
            id(_probe),
            id(_git),
        )

    def _discover_project_verified_iter(self, project_id, facts):
        """Return project discovery cooperatively, reusing prior Git proofs only when every live stamp matches."""
        if self.scope_policy is None or self.generation is None or facts is None:
            return (yield from self._discover_iter(project_id, facts))
        project = self._project(project_id)
        key = self._project_cache_key(project_id)
        with self._cache_lock:
            cached = self._project_discovery_cache.get(key)
        precomputed_contained = None
        if cached is not None:
            still_current = True
            updated_witnesses = None
            updated_complete = None
            try:
                if cached["mode"] == "directory":
                    (still_current, updated_witnesses, updated_complete,
                     precomputed_contained) = yield from self._verify_contained_scan_iter(
                        project, _clean_path(project.root), cached,
                    )
                if still_current:
                    still_current = yield from self._stamps_match_iter(
                        cached["locations"], cached["controls"],
                        cached["registrations"], cached["head_refs"],
                    )
            except (OSError, AccessError) as error:
                if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                    raise
                still_current = False
            if still_current:
                active_witnesses = cached.get("scan_witnesses", ())
                active_complete = bool(cached.get("scan_witnesses_complete", False))
                if (updated_witnesses is not None
                        and (updated_witnesses is not cached.get("scan_witnesses")
                             or updated_complete != cached.get("scan_witnesses_complete"))):
                    active_witnesses = updated_witnesses
                    active_complete = bool(updated_complete)
                    refreshed_record = {
                        **cached,
                        "scan_witnesses": active_witnesses,
                        "scan_witnesses_complete": active_complete,
                    }
                    with self._cache_lock:
                        if self._project_discovery_cache.get(key) is cached:
                            self._project_discovery_cache[key] = refreshed_record
                self._merge_facts(facts, cached["locations"], cached["controls"], cached["registrations"], True)
                snap = cached["snapshot"]
                if (snap["mode"] == "directory"
                        and any(row["is_default"] and row["state"] == "valid" for row in snap["worktrees"])):
                    clean_root = _clean_path(project.root)
                    facts.directories[project_id] = (
                        clean_root, tuple(getattr(project, "exclude", ())),
                        active_witnesses, active_complete,
                        self._dir_guard_rules(project_id, clean_root),
                    )
                return {**snap, "worktrees": [dict(row) for row in snap["worktrees"]]}
        pfacts = _TopologyFacts()
        contained_out = []
        head_ref_paths = set()
        scan_meta = {}
        snap = yield from self._discover_iter(
            project_id, pfacts, contained_out=contained_out, head_refs_out=head_ref_paths,
            precomputed_contained=precomputed_contained, scan_meta_out=scan_meta,
        )
        locs = tuple(pfacts.locations.items())
        ctrls = tuple(pfacts.controls.items())
        regs = tuple(pfacts.registrations.items())
        self._merge_facts(facts, locs, ctrls, regs, pfacts.complete)
        if (snap["mode"] == "directory"
                and any(row["is_default"] and row["state"] == "valid" for row in snap["worktrees"])):
            clean_root = _clean_path(project.root)
            facts.directories[project_id] = (
                clean_root, tuple(getattr(project, "exclude", ())),
                scan_meta.get("scan_witnesses", ()), bool(scan_meta.get("scan_witnesses_complete", False)),
                self._dir_guard_rules(project_id, clean_root),
            )
        if (pfacts.complete and scan_meta.get("head_refs_consistent", False)
                and all(row["state"] != "unavailable" for row in snap["worktrees"])):
            try:
                head_refs = scan_meta.get("sampled_head_refs")
                if head_refs is None:
                    head_refs = tuple((path, _control_stamp(path)) for path in sorted(head_ref_paths))
                # Confirm controls stayed stable across discovery before caching.
                if all(_control_stamp(path) == before for path, before in ctrls):
                    record = {
                        "mode": snap["mode"],
                        "contained_repos": list(contained_out),
                        "scan_witnesses": scan_meta.get("scan_witnesses", ()),
                        "scan_witnesses_complete": bool(scan_meta.get("scan_witnesses_complete", False)),
                        "locations": locs,
                        "controls": ctrls,
                        "registrations": regs,
                        "head_refs": head_refs,
                        "snapshot": {**snap, "worktrees": [dict(row) for row in snap["worktrees"]]},
                    }
                    with self._cache_lock:
                        if len(self._project_discovery_cache) >= _MAX_PROJECT_CACHE_ENTRIES:
                            self._project_discovery_cache.pop(next(iter(self._project_discovery_cache)))
                        self._project_discovery_cache[key] = record
            except (OSError, AccessError) as error:
                if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                    raise
        return snap

    def _discover_project_verified(self, project_id, facts):
        return _drain_iter(self._discover_project_verified_iter(project_id, facts))

    def discover(self, project_id):
        self._project(project_id)
        if self.scope_policy is None:
            return self._discover(project_id)
        snapshots = self.discover_all()
        snapshots.topology.require_complete()
        return snapshots[project_id]

    def discover_for_project(self, project_id, *, observe=True):
        """Fast single-project discovery backed by lossless ScopedTopologyReceipt.

        On warm cache hits, verifies all live stamps + min(reverse_own, forward_other)
        directory witnesses in a single fast pass; on any miss or mutation, transparently
        rebuilds via full discover_all(). If the active request scope already holds a
        topology receipt for a different/whole-policy scope, falls back to discover_all()
        so multi-project in-process scopes never drop sibling fingerprints.
        """
        self._project(project_id)
        if self.scope_policy is None or self.generation is None:
            return self._discover(project_id)
        if observe:
            from .project_guard import _request as _pg_request
            req = _pg_request.get()
            if req is not None and req.policy is self.scope_policy:
                with req.lock:
                    prev_topo = req.topology
                if prev_topo is not None and getattr(prev_topo, "project_id", None) != project_id:
                    snapshots = self.discover_all(observe=True)
                    snapshots.topology.require_complete()
                    return snapshots[project_id]
        proj_key = self._project_cache_key(project_id)
        scoped_key = (self.generation, project_id, id(_probe), id(_git))
        with self._cache_lock:
            cached_scoped = self._scoped_proof_cache.get(scoped_key)
            has_proj_cache = proj_key in self._project_discovery_cache
        if cached_scoped is not None and has_proj_cache:
            receipt, cached_snap = cached_scoped
            deadline = _discovery_deadline.get() or (time.monotonic() + 5.0)
            try:
                still_ok = receipt.current((None, self.generation), deadline)
            except (OSError, AccessError) as error:
                if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                    raise
                still_ok = False
            if still_ok:
                if observe:
                    from .project_guard import note_discovery
                    note_discovery(self.scope_policy, receipt)
                    observer = _validation_observer.get()
                    if observer is not None:
                        receipt.require_complete()
                        observer(receipt)
                snap_copy = {**cached_snap, "worktrees": [dict(row) for row in cached_snap["worktrees"]]}
                return DiscoveredWorkspaces(snap_copy, receipt)

        full = self.discover_all(observe=False)
        if not full.topology.complete:
            if observe:
                from .project_guard import note_discovery
                note_discovery(self.scope_policy, full.topology)
            full.topology.require_complete()
        snap = full[project_id]
        with self._cache_lock:
            proj_rec = self._project_discovery_cache.get(proj_key)
        head_refs = proj_rec.get("head_refs", ()) if proj_rec is not None else ()
        scoped_receipt = None
        if proj_rec is not None:
            try:
                scoped_receipt = _build_scoped_receipt(self, project_id, full, head_refs=head_refs)
            except (OSError, AccessError) as error:
                if isinstance(error, AccessError) and error.code in {"source_cleanup_pending", "restart_required"}:
                    raise
                scoped_receipt = None
        active_receipt = scoped_receipt if scoped_receipt is not None else full.topology
        if scoped_receipt is not None:
            stored_snap = {**snap, "worktrees": [dict(row) for row in snap["worktrees"]]}
            with self._cache_lock:
                if len(self._scoped_proof_cache) >= _MAX_PROJECT_CACHE_ENTRIES:
                    self._scoped_proof_cache.pop(next(iter(self._scoped_proof_cache)))
                self._scoped_proof_cache[scoped_key] = (scoped_receipt, stored_snap)
        if observe:
            from .project_guard import note_discovery
            note_discovery(self.scope_policy, active_receipt)
            observer = _validation_observer.get()
            if observer is not None:
                active_receipt.require_complete()
                observer(active_receipt)
        return DiscoveredWorkspaces(snap, active_receipt)

    def discover_all_iter(self, *, observe=True):
        if self.scope_policy is None:
            snapshots = {}
            for idx, project_id in enumerate(self.projects):
                if idx:
                    yield {"phase": "authorization_check"}
                snapshots[project_id] = yield from self._discover_iter(project_id)
            return snapshots
        from .agent_history_policy import _overlap
        facts = _TopologyFacts()
        snapshots = {}
        for idx, project_id in enumerate(self.projects):
            if idx:
                yield {"phase": "authorization_check"}
            snapshots[project_id] = yield from self._discover_project_verified_iter(project_id, facts)
        # An existing registered path whose Git probe failed is still a
        # possible overlap. A transient subprocess failure has no filesystem
        # marker that could safely witness its continued unavailability.
        extents = {
            project_id: {str(self.projects[project_id].root), *(row["root"] for row in discovery["worktrees"]
                                                               if row["state"] in {"valid", "unavailable"})}
            for project_id, discovery in snapshots.items()
        }
        for project_id, discovery in snapshots.items():
            entries = []
            for row in discovery["worktrees"]:
                if row["state"] == "valid" and any(
                        _overlap(row["root"], path)
                        for other, paths in extents.items() if other != project_id for path in paths):
                    row = {**row, "state": "conflict", "reason": "overlapping_project_scope"}
                    row.pop("root_identity", None)
                entries.append(row)
            project = self.projects[project_id]
            snapshots[project_id] = self._snapshot(project, project.repository_id, discovery["mode"], entries)
        receipt = facts.finish(snapshots, self.generation)
        if observe:
            from .project_guard import note_discovery
            note_discovery(self.scope_policy, receipt)
            observer = _validation_observer.get()
            if observer is not None:
                receipt.require_complete()
                observer(receipt)
        return DiscoveredWorkspaces(
            {pid: DiscoveredWorkspaces(info, receipt) for pid, info in snapshots.items()}, receipt)

    def discover_all(self, *, observe=True):
        gen = self.discover_all_iter(observe=observe)
        while True:
            try:
                next(gen)
            except StopIteration as finished:
                return finished.value

    def resolve(self, project_id, worktree_id=""):
        if not isinstance(worktree_id, str):
            raise AccessError("Invalid worktree identifier.")
        worktree_id = worktree_id or "main"
        snapshot = self.discover(project_id)
        entry = next((entry for entry in snapshot["worktrees"] if entry["id"] == worktree_id), None)
        if entry is None:
            raise AccessError("Worktree not discovered in the authorized repository.")
        if entry["state"] != "valid":
            raise AccessError(f"Worktree {entry['state']}: {entry['reason']}.")
        return entry

    def _other_project_extents(self, snapshots):
        extents = {}
        for project_id, discovery in snapshots.items():
            paths = {str(self.projects[project_id].root)}
            for row in discovery["worktrees"]:
                if row["state"] in {"valid", "unavailable"}:
                    paths.add(row["root"])
            extents[project_id] = paths
        return extents

    def _is_owned_submodule(self, project, git_node, snapshots):
        """Return True iff git_node/.git is a verified submodule whose admin dir lives inside project.root."""
        from .agent_history_policy import _overlap

        target = _linked_gitdir_target(git_node)
        if target is None:
            return False
        try:
            target = _directory(target)
        except (OSError, AccessError):
            return False
        if not target.is_relative_to(project.root):
            return False
        rel = target.relative_to(project.root).parts
        git_idx = None
        for idx in range(len(rel) - 2):
            if rel[idx] == ".git" and rel[idx + 1] == "modules":
                git_idx = idx
                break
        if git_idx is None:
            return False
        parent_repo = project.root.joinpath(*rel[:git_idx]) if git_idx > 0 else project.root
        if git_node == parent_repo or not git_node.is_relative_to(parent_repo):
            return False
        proj_exclude = getattr(project, "exclude", ())
        if (parent_repo != project.root
                and path_excluded(parent_repo.relative_to(project.root).parts, proj_exclude)):
            return False
        if self.scope_policy is not None and (
                self.scope_policy.excludes(target) or self.scope_policy.excludes(parent_repo / ".git")):
            return False
        extents = self._other_project_extents(snapshots)
        for other_id, other_paths in extents.items():
            if other_id == project.id:
                continue
            if any(_overlap(parent_repo, p) or _overlap(git_node, p) for p in other_paths):
                return False
        try:
            parent_probe = _probe(parent_repo)
            if parent_probe["root"] != parent_repo or parent_probe["common"] != parent_repo / ".git":
                return False
            fd, _ = _open_path(target, directory=True)
            try:
                head_info = os.stat("HEAD", dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISREG(head_info.st_mode):
                    return False
            finally:
                _close_source_fd(fd)
        except (OSError, AccessError) as error:
            if isinstance(error, AccessError) and error.code == "source_cleanup_pending":
                raise
            return False
        return True

    def _probe_submodule_superproject(self, path):
        """If path lies inside a real Git submodule, return its verified enclosing superproject probe."""
        git_node = None
        node = path
        for _ in range(MAX_LINKED_PARENT_HOPS):
            try:
                info = (node / ".git").lstat()
            except FileNotFoundError:
                parent = node.parent
                if parent == node:
                    break
                node = parent
                continue
            except OSError:
                return None
            if stat.S_ISREG(info.st_mode):
                git_node = node
            break
        if git_node is None:
            return None
        target = _linked_gitdir_target(git_node)
        if target is None or "modules" not in target.parts:
            return None
        try:
            target = _directory(target)
        except (OSError, AccessError):
            return None
        if self.scope_policy is not None and self.scope_policy.excludes(target):
            return None
        try:
            fd, _ = _open_path(target, directory=True)
            try:
                head_info = os.stat("HEAD", dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISREG(head_info.st_mode):
                    return None
            finally:
                _close_source_fd(fd)
        except (OSError, AccessError) as error:
            if isinstance(error, AccessError) and error.code == "source_cleanup_pending":
                raise
            return None
        super_node = git_node.parent
        for _ in range(MAX_LINKED_PARENT_HOPS):
            if super_node == git_node:
                break
            try:
                (super_node / ".git").lstat()
            except FileNotFoundError:
                parent = super_node.parent
                if parent == super_node:
                    break
                super_node = parent
                continue
            except OSError:
                return None
            try:
                super_probe = _probe(super_node)
            except (OSError, AccessError) as error:
                if isinstance(error, AccessError) and error.code == "source_cleanup_pending":
                    raise
                parent = super_node.parent
                if parent == super_node:
                    break
                super_node = parent
                continue
            if (git_node != super_probe["root"]
                    and git_node.is_relative_to(super_probe["root"])
                    and target.is_relative_to(super_probe["gitdir"] / "modules")):
                return super_probe
            return None
        return None

    def _verify_owned_directory_git(self, project, snapshot, probe, path, snapshots):
        """Bottom-up strict verification that a probed Git checkout is owned by directory project.

        Covers contained primary repositories at any depth, repos behind arbitrarily
        many sibling directories, nested repos inside outer repos, bare-repo
        worktrees owned inside project.root, and external linked worktrees on any
        branch — while keeping foreign pointers, excluded paths, and cross-project
        overlaps strictly fail-closed.
        """
        from .agent_history_policy import _overlap

        default = next((item for item in snapshot["worktrees"] if item["is_default"]), None)
        if default is None or default["state"] != "valid":
            return None
        common = probe["common"]
        if not common.is_relative_to(project.root):
            return None
        if self.scope_policy is not None and self.scope_policy.excludes(common):
            return None
        proj_exclude = getattr(project, "exclude", ())
        extents = self._other_project_extents(snapshots)
        if common.name == ".git":
            anchor_root = common.parent
            if (anchor_root != project.root
                    and path_excluded(anchor_root.relative_to(project.root).parts, proj_exclude)):
                return None
            if any(_overlap(anchor_root, p)
                   for oid, paths in extents.items() if oid != project.id for p in paths):
                return None
        else:
            # Bare repository owned strictly inside project.root with a linked worktree.
            if probe["gitdir"] == common or common == project.root:
                return None
            if path_excluded(common.relative_to(project.root).parts, proj_exclude):
                return None
            if any(_overlap(common, p)
                   for oid, paths in extents.items() if oid != project.id for p in paths):
                return None
            anchor_root = None
        try:
            _directory(project.root)
            expected_dir_id = getattr(project, "directory_identity", None)
            if expected_dir_id is not None:
                fd, _ = _open_path(project.root, directory=True)
                try:
                    if persistent_identity_fd(fd) != expected_dir_id:
                        return None
                finally:
                    _close_source_fd(fd)
            if anchor_root is not None:
                configured = _probe(anchor_root)
                if (configured["root"] != anchor_root
                        or configured["common"] != common
                        or configured["common_identity"] != probe["common_identity"]):
                    return None
            else:
                fd, info = _open_path(common, directory=True)
                try:
                    if [info.st_dev, info.st_ino] != probe["common_runtime_identity"]:
                        return None
                finally:
                    _close_source_fd(fd)
        except (OSError, AccessError) as error:
            if isinstance(error, AccessError) and error.code == "source_cleanup_pending":
                raise
            return None
        existing = next((item for item in snapshot["worktrees"] if item["root"] == str(probe["root"])), None)
        if existing is not None:
            if existing["state"] != "valid":
                return "invalid_existing"
            if existing["repository_id"] is not None and not _pin_matches(existing["repository_id"], probe):
                return None
            entry = existing
        else:
            if any(_overlap(probe["root"], p)
                   for oid, paths in extents.items() if oid != project.id for p in paths):
                return "invalid_existing"
            entry = {
                "id": "wt-" + sha256(os.fsencode(probe["root"])).hexdigest()[:20],
                "root": str(probe["root"]),
                "branch": None,
                "head": None,
                "state": "valid",
                "reason": "registered_worktree",
                "is_default": False,
                "repository_id": probe["repository_id"],
                "root_identity": probe["root_runtime_identity"],
            }
        try:
            path.relative_to(entry["root"])
        except ValueError:
            return None
        if path != project.root and path.is_relative_to(project.root):
            if path_excluded(path.relative_to(project.root).parts, proj_exclude):
                return "excluded"
        elif path != Path(entry["root"]):
            if path_excluded(path.relative_to(entry["root"]).parts, proj_exclude, positive_only=True):
                return "excluded"
        return entry

    def linked_worktree_roots_for_paths_detailed(self, project_id, candidate_paths, snapshots=None):
        """Discover additional verified external linked worktree roots for a directory project.

        Returns `(roots, incomplete)` where `incomplete` is True whenever candidate
        enumeration or upward parent walking hit a safety budget cap so callers can
        honestly report `coverage_complete=False` / `resource_exhausted`.

        Memoization (`checked_nodes`) is committed ONLY after a walk reaches a
        definite terminal (`.git` entry, filesystem root `/`, `OSError`, or an
        already-resolved ancestor), so a hop-truncated deep walk can NEVER poison
        or suppress shallower sibling paths sharing the same parent directories.
        """
        project = self._project(project_id)
        snapshots = self.discover_all() if snapshots is None else snapshots
        snap = snapshots.get(project_id)
        if snap is None or snap["mode"] != "directory":
            return (), False
        default = next((item for item in snap["worktrees"] if item["is_default"]), None)
        if default is None or default["state"] != "valid":
            return (), False
        known_roots = {Path(item["root"]) for item in snap["worktrees"] if item["state"] == "valid"}
        extra_roots = set()
        checked_nodes = {}
        seen_paths = 0
        incomplete = False
        for raw in candidate_paths:
            if not isinstance(raw, (str, Path)) or not str(raw):
                continue
            try:
                clean = _clean_path(raw)
            except AccessError:
                continue
            if seen_paths >= MAX_REVERSE_CANDIDATE_PATHS:
                incomplete = True
                break
            seen_paths += 1
            if any(clean.is_relative_to(root) for root in known_roots):
                continue
            node = clean
            visited = []
            resolved = False
            terminal_root = None
            for _ in range(MAX_LINKED_PARENT_HOPS):
                if node in checked_nodes:
                    resolved = True
                    terminal_root = checked_nodes[node]
                    if terminal_root is not None:
                        extra_roots.add(str(terminal_root))
                        known_roots.add(terminal_root)
                    break
                try:
                    info = (node / ".git").lstat()
                except FileNotFoundError:
                    visited.append(node)
                    parent = node.parent
                    if parent == node:
                        resolved = True
                        break
                    node = parent
                    continue
                except OSError:
                    visited.append(node)
                    resolved = True
                    break
                visited.append(node)
                resolved = True
                if stat.S_ISREG(info.st_mode):
                    target = _linked_gitdir_target(node)
                    if target is not None and target.is_relative_to(project.root):
                        assoc = self.associate(str(node), snapshots)
                        if (assoc["state"] == "matched"
                                and assoc["project_id"] == project_id
                                and assoc["root"]):
                            terminal_root = Path(assoc["root"])
                            extra_roots.add(str(terminal_root))
                            known_roots.add(terminal_root)
                break
            if resolved:
                for seen_node in visited:
                    checked_nodes[seen_node] = terminal_root
            else:
                incomplete = True
        return tuple(sorted(extra_roots)), incomplete

    def linked_worktree_roots_for_paths(self, project_id, candidate_paths, snapshots=None):
        """Backwards-compatible wrapper returning only the verified external worktree root tuple."""
        roots, _ = self.linked_worktree_roots_for_paths_detailed(project_id, candidate_paths, snapshots)
        return roots

    def associate(self, cwd, snapshots=None):
        def result(state, reason, project_id=None, entry=None, history_birth=None, identity=None, git=None):
            value = {"state": state, "project_id": project_id,
                    "worktree_id": entry["id"] if entry else None,
                    "root": entry["root"] if entry else None,
                    "repository_id": entry["repository_id"] if entry else None, "reason": reason}
            if state == "matched" and self.history_store is not None:
                ctx_tag = str(path) if not entry["is_default"] else None
                key = owner_key(entry["root"], identity, entry["repository_id"])
                floor = max(history_birth, self.history_store.path_floor_ns(entry["root"], identity, entry["repository_id"]))
                current = self.history_store.locations.observe(entry["root"], floor, identity)
                windows = merge_windows((*self.history_windows.get(key, ()), *current))
                evidence = [LocationEvidence(key, floor, windows, self.history_store, context_path=ctx_tag)]
                if git is not None:
                    for directory, physical, owner, within in git_metadata_locations(git, entry["repository_id"]):
                        meta_key = owner_key(directory, physical, owner)
                        birth = physical["birthtime_ns"]
                        fresh = self.history_store.locations.observe(directory, birth, physical, within=within)
                        known = merge_windows((*self.history_windows.get(meta_key, ()), *fresh))
                        evidence.append(LocationEvidence(meta_key, birth, known, self.history_store,
                                                         context_path=ctx_tag))
                if path != Path(entry["root"]):
                    # A historical cwd beneath a continuing project may itself
                    # have been a link to a different project at that time.
                    child = persistent_identity(path)
                    birth = child["birthtime_ns"]
                    span = self.history_store.locations.observe(path, birth, child, within=entry["root"])
                    child_key = owner_key(path, child, ["cwd", key])
                    evidence.append(LocationEvidence(child_key, birth, span, self.history_store, context_path=str(path)))
                value["history_windows"] = tuple(evidence)
            return value

        if not isinstance(cwd, (str, Path)) or not str(cwd):
            return result("pending", "working_directory_missing_from_metadata")
        snapshots = self.discover_all() if snapshots is None else snapshots
        if isinstance(snapshots, DiscoveredWorkspaces):
            snapshots.topology.require_complete()
        try:
            clean_cwd = _clean_path(cwd)
        except AccessError:
            return result("pending", "working_directory_missing_or_unverifiable")
        if self.scope_policy is not None and self.scope_policy.excludes(clean_cwd):
            return result("outside", "protected_path")
        lexical_projects = [
            project for project in self.projects.values()
            if clean_cwd != project.root and clean_cwd.is_relative_to(project.root)
        ]
        if lexical_projects:
            owner_project = max(lexical_projects, key=lambda item: len(item.root.parts))
            if path_excluded(clean_cwd.relative_to(owner_project.root).parts, getattr(owner_project, "exclude", ())):
                return result("outside", "path_excluded_by_project_policy")
        try:
            path = _directory(cwd)
        except (OSError, AccessError):
            return result("pending", "working_directory_missing_or_unverifiable")
        if self.scope_policy is not None and self.scope_policy.excludes(path):
            return result("outside", "protected_path")
        # Directory projects authorize their physical subtree and any owned
        # Git repositories + verified linked worktrees discovered inside or
        # pointing back into it. The most specific member owns a nested path;
        # an unavailable child grant cannot fall back to its parent.
        claims = [(project_id, snapshot, entry)
                  for project_id, snapshot in snapshots.items()
                  for entry in snapshot["worktrees"]
                  if path.is_relative_to(entry["root"])]
        nested_git_inside_directory = False
        if claims:
            depth = max(len(Path(entry["root"]).parts) for _, _, entry in claims)
            nearest = [(pid, snap, entry) for pid, snap, entry in claims
                       if len(Path(entry["root"]).parts) == depth]
            if any(entry["repository_id"] is None for _, _, entry in nearest):
                if len(nearest) != 1:
                    return result("ambiguous", "directory_is_configured_as_multiple_projects")
                project_id, _, entry = nearest[0]
                if entry["state"] != "valid":
                    return result("pending", "configured_directory_unavailable")
                project = self._project(project_id)
                proj_exclude = getattr(project, "exclude", ())
                git_node = None
                if path != project.root and path.is_relative_to(project.root):
                    if path_excluded(path.relative_to(project.root).parts, proj_exclude):
                        return result("outside", "path_excluded_by_project_policy")
                    node = path
                    while node != project.root and node.is_relative_to(project.root):
                        try:
                            (node / ".git").lstat()
                        except FileNotFoundError:
                            node = node.parent
                            continue
                        except OSError:
                            return result("pending", "working_directory_unavailable_or_changed")
                        git_node = node
                        break
                if git_node is not None and not self._is_owned_submodule(project, git_node, snapshots):
                    # Verify bottom-up via strict Git probe below: owned primary
                    # repos / linked worktrees inside project.root pass; foreign
                    # pointers fail closed as foreign_repository_boundary.
                    nested_git_inside_directory = True
                else:
                    try:
                        with ExitStack() as stack:
                            handles = _ProbeHandles(stack)
                            _, anchor = handles.open(entry["root"])
                            if [anchor.st_dev, anchor.st_ino] != entry.get("root_identity"):
                                return result("pending", "configured_directory_identity_changed")
                            handles.open(path)
                            handles.verify()
                    except (OSError, AccessError) as error:
                        if isinstance(error, AccessError) and error.code == "source_cleanup_pending":
                            raise
                        return result("pending", "working_directory_unavailable_or_changed")
                    registration = getattr(project, "registration_identity", None)
                    return result("matched", "verified_configured_directory_subtree", project_id, entry,
                                  registration["birthtime_ns"] if registration else None, registration)
        from_submodule = False
        try:
            probe = _probe(path)
        except (OSError, AccessError) as error:
            if isinstance(error, AccessError) and error.code == "source_cleanup_pending":
                raise
            probe = self._probe_submodule_superproject(path)
            if probe is None:
                if nested_git_inside_directory:
                    return result("outside", "foreign_repository_boundary")
                return result("pending", "working_directory_missing_or_repository_unverifiable")
            from_submodule = True
        matches = []
        authorized_repository = False
        for project_id, snapshot in snapshots.items():
            project = self._project(project_id)
            if snapshot["mode"] == "repository":
                if from_submodule:
                    continue
                if not _pin_matches(snapshot["repository_id"], probe):
                    continue
                # Pins of different versions can authorize the same common object.
                # Recheck the configured anchor, rather than grouping pin strings or
                # trusting a cached snapshot after its configured root was replaced.
                try:
                    configured = _probe(project.root)
                except (OSError, AccessError) as error:
                    if isinstance(error, AccessError) and error.code == "source_cleanup_pending":
                        raise
                    continue
                if (not _pin_matches(snapshot["repository_id"], configured)
                        or configured["common"] != probe["common"]
                        or configured["common_identity"] != probe["common_identity"]):
                    continue
                authorized_repository = True
                for entry in snapshot["worktrees"]:
                    if entry["state"] == "valid" and str(probe["root"]) == entry["root"]:
                        try:
                            path.relative_to(entry["root"])
                        except ValueError:
                            continue
                        matches.append((project_id, entry))
            elif snapshot["mode"] == "directory":
                verified = self._verify_owned_directory_git(project, snapshot, probe, path, snapshots)
                if verified == "excluded":
                    return result("outside", "path_excluded_by_project_policy")
                if verified == "invalid_existing":
                    authorized_repository = True
                    continue
                if verified is not None:
                    authorized_repository = True
                    matches.append((project_id, verified))
        if len(matches) > 1:
            return result("ambiguous", "repository_is_configured_as_multiple_projects")
        if matches:
            project_id, entry = matches[0]
            return result("matched", "git_identity_and_registered_worktree", project_id, entry,
                          probe["history_birth_ns"], probe["history_root_identity"], probe)
        if authorized_repository:
            return result("pending", "working_directory_not_in_valid_authorized_registration")
        if nested_git_inside_directory:
            return result("outside", "foreign_repository_boundary")
        return result("outside", "repository_is_not_authorized")
