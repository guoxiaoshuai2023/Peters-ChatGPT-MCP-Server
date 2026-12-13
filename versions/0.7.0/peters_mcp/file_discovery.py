"""Current authorized source metadata and bounded, process-local discovery.

Only synchronous owners enter the private protection guard. The shared manager
lock protects cache ownership/accounting, never filesystem or policy callbacks.
"""
from contextlib import contextmanager
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
import hashlib
import hmac
import json
import mimetypes
import os
from pathlib import Path
import secrets
import stat
import sys
import threading
import time

from .catalog import (AccessError, AUTH_PATHS, BLOCKED_NAMES, BLOCKED_PATTERNS,
                      Catalog, MAX_FILE_BYTES, MAX_STREAM_FILE_BYTES, SEARCH_SKIP_NAMES,
                      exclude_carveout_children, path_excluded)
from .file_context import ExportActor
from .file_security import (CODEX_FIXED, CompiledRootGuard, DB_SIDECARS as _DB_SIDECARS,
                            DISCOVERY_SKIP_NAMES as _SKIP, decode_hmac_cursor,
                            encode_hmac_cursor, is_browser_profile_dir, is_sensitive_parts,
                            walk_order2)
from .file_targets import FileRootsProof
from .private_roots import _directory, _key
from .project_guard import commit_project, note_worktree, project_token

_POLICY = 'original-export-sources-v2'
_CODEX = CODEX_FIXED
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_CACHE_OVERHEAD = 2048  # Record, cursor id, scope/actor hashes and coverage envelope.


def _error(code, message='The authorized source is unavailable.'):
    return AccessError(message, code=code)


def _fixed_path(path):
    """A selected root cannot strip a fixed sensitive ancestor from policy."""
    if is_sensitive_parts(Path(path).parts):
        raise _error('sensitive_source', 'Runtime and credential state is excluded.')


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(',', ':')).encode()).hexdigest()


def _version(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_nlink)


def _close_owned(fd):
    # close errors can leave descriptor state uncertain. Never retry that integer:
    # it may already have been closed/reused. The caller's auxiliary owner keeps
    # its reservation and closes new admission until actual process recovery.
    try:
        os.close(fd)
    except OSError:
        raise _error('source_cleanup_pending', 'Source handle cleanup could not be confirmed.') from None


@dataclass(frozen=True)
class SourceRef:
    project_id: str
    worktree_id: str
    path: str
    root_identity: tuple
    repository_id: str | None
    policy_version: str
    scope_key: str
    size: int
    version: tuple
    mime_type: str
    mime_basis: str = 'filename_guess'
    project_grant: str | None = None

    def public(self):
        return {'project_id': self.project_id, 'worktree_id': self.worktree_id,
                'path': self.path, 'type': 'file', 'bytes': self.size,
                'version': self.version, 'modified_ns': self.version[3],
                'mime_type': self.mime_type, 'mime_basis': self.mime_basis,
                'text_read_supported': self.size <= MAX_STREAM_FILE_BYTES and Catalog.is_text(self.path)}


class FileSources:
    def __init__(self, catalog, *, protected_paths=(), policy_check=None,
                 wall_clock=time.time, monotonic=time.monotonic):
        self.catalog, self.policy_check = catalog, policy_check
        self.wall_clock, self.monotonic = wall_clock, monotonic
        self.protected_paths = tuple(Path(p) for p in protected_paths)
        self._retained_aliases = self._aliases(self.protected_paths)

    @staticmethod
    def _aliases(paths):
        try:
            aliases = set()
            for path in paths:
                path = Path(path)
                if not path.is_absolute() or '..' in path.parts:
                    raise _error('private_protection_unavailable')
                aliases.update((_key(path), _key(path.resolve())))
            return frozenset(aliases)
        except (OSError, RuntimeError, ValueError):
            raise _error('private_protection_unavailable') from None

    def _actor(self, actor):
        if not isinstance(actor, ExportActor):
            raise _error('authentication_required')
        actor.check(wall_clock=self.wall_clock, monotonic=self.monotonic)

    def _protected(self, path):
        self.catalog._check_agent_history_path(path)
        paths = self.protected_paths
        if self.catalog._config_path is not None:
            paths += (self.catalog._config_path,)
        protected = self._retained_aliases | self._aliases(paths)
        try:
            aliases = (_key(Path(path)), _key(Path(path).resolve()))
            if any(key[:len(root)] == root for key in aliases for root in protected):
                raise _error('private_path', 'Service-owned state is excluded.')
        except AccessError:
            raise
        except (OSError, RuntimeError, ValueError):
            raise _error('private_protection_unavailable') from None

    def _snapshot(self, actor, project_id, worktree_id, guard):
        self._actor(actor)
        if not isinstance(project_id, str) or not project_id or not isinstance(worktree_id, str) or not worktree_id:
            raise _error('access_denied', 'Select an explicit project and worktree.')
        grant = project_token(self.catalog, project_id)
        health = guard.revalidate()
        if self.policy_check is None:
            external = _POLICY
        else:
            try:
                external = self.policy_check()
            except AccessError:
                raise
            except Exception:
                raise _error('private_protection_unavailable') from None
            if not isinstance(external, str) or not 1 <= len(external) <= 256:
                raise _error('private_protection_unavailable')
        with self.catalog._refresh_lock:
            try:
                self.catalog.refresh()
                project = self.catalog.projects.get(project_id)
                if project is None:
                    raise _error('access_denied')
                discovered = self.catalog.repositories.discover_for_project(project_id)
                member = next((w for w in discovered['worktrees'] if w['id'] == worktree_id), None)
                if member is None or member['state'] != 'valid':
                    raise _error('scope_changed')
                root = Path(member['root'])
                _fixed_path(root)
                identity = tuple(member['root_identity'])
                read_project = replace(
                    project, root=root, root_identity=identity,
                    directory_identity=project.directory_identity if root == project.root else None,
                    registration_identity=project.registration_identity if root == project.root else None,
                    exclude_root=project.root,
                )
                self.catalog.parts(read_project, '', allow_root=True)
                self._protected(root)
                policy = _digest([_POLICY, external, self.catalog._config_digest if grant is None else grant,
                                  project.exclude, project.allow_hidden,
                                  sorted(self._retained_aliases | self._aliases(self.protected_paths))])
                scope = _digest([project_id, worktree_id, str(root), identity,
                                 member['repository_id'], discovered['fingerprint'], policy, health])
                return read_project, member['repository_id'], policy, scope, grant, project, getattr(discovered, 'topology', None), member
            except AccessError:
                raise
            except (OSError, RuntimeError, ValueError, KeyError, TypeError):
                raise _error('scope_changed') from None

    @contextmanager
    def scope(self, actor, project_id, worktree_id):
        self._actor(actor)
        registry = self.catalog._private_registry
        if registry is None:
            raise _error('private_protection_unavailable')
        with registry.read_guard() as guard:
            data = self._snapshot(actor, project_id, worktree_id, guard)
            note_worktree(self.catalog, project_id, data[-1])
            view = SourceScope(self, actor, project_id, worktree_id, guard, data)
            try:
                yield view
                view.revalidate()
            finally:
                view._closed = True


class SourceScope:
    """A view borrowed only for the lifetime/thread of its source guard."""
    def __init__(self, sources, actor, project_id, worktree_id, guard, data):
        self.sources, self.actor, self.guard = sources, actor, guard
        self.project_id, self.worktree_id = project_id, worktree_id
        (self.project, self.repository_id, self.policy_version, self.scope_key,
         self.project_grant, self.configured_project, self.topology, _) = data
        self.root, self.root_identity = self.project.root, self.project.root_identity
        self._thread = threading.get_ident()
        self._closed = False

    def _owner(self):
        if self._closed or threading.get_ident() != self._thread:
            raise _error('private_protection_unavailable')
        self.sources._actor(self.actor)
        self.guard.check_path(self.root)

    def revalidate(self):
        self._owner()
        current = self.sources._snapshot(self.actor, self.project_id, self.worktree_id, self.guard)
        if current[3] != self.scope_key:
            raise _error('scope_changed')
        return self.scope_key

    def handoff_proof(self):
        self._owner()
        if self.project_grant is None:
            return None
        try:
            return FileRootsProof.capture(self.configured_project, self.root, self.root_identity, self.topology,
                                          member_repository_id=self.repository_id)
        except (OSError, ValueError, TypeError):
            raise _error('scope_changed') from None

    def _parts(self, relative, allow_root=False, *, allow_carveout_parent=False):
        self._owner()
        parts = self.sources.catalog.parts(
            self.project, relative, allow_root=allow_root, allow_carveout_parent=allow_carveout_parent
        )
        _fixed_path(self.root.joinpath(*parts))
        for index, part in enumerate(parts):
            if any(ord(c) == 127 for c in part):
                raise _error('access_denied')
            self.sources._protected(self.root.joinpath(*parts[:index + 1]))
        return parts

    @contextmanager
    def _open(self, relative, directory, *, allow_carveout_parent=False):
        parts = self._parts(relative, allow_root=directory, allow_carveout_parent=allow_carveout_parent)
        fd = None
        opened = False
        try:
            fd = _directory(self.root)
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != self.root_identity:
                raise _error('scope_changed')
            if is_browser_profile_dir(fd):
                raise _error('sensitive_source', 'Browser profile state is excluded.')
            for index, part in enumerate(parts):
                self._owner()
                target = self.root.joinpath(*parts[:index + 1])
                self.guard.check_path(target)
                self.sources._protected(target)
                is_directory = directory or index < len(parts) - 1
                child = os.open(part, _DIR_FLAGS if is_directory else _FILE_FLAGS, dir_fd=fd)
                previous = fd
                fd = child
                _close_owned(previous)
                if is_directory:
                    try:
                        os.stat('.git', dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise _error('nested_member_required', 'Select the nested worktree explicitly.')
                    if is_browser_profile_dir(fd):
                        raise _error('sensitive_source', 'Browser profile state is excluded.')
            if not directory:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise _error('unsupported_source_type')
            opened = True
            yield fd
        except OSError:
            # A caller's snapshot write/fsync/read is outside source opening.
            # Preserve its errno (especially ENOSPC) for the owning operation.
            if opened:
                raise
            raise _error('source_unavailable') from None
        finally:
            if fd is not None:
                owned, fd = fd, None
                _close_owned(owned)

    def open_directory(self, relative='', *, allow_carveout_parent=False):
        return self._open(relative, True, allow_carveout_parent=allow_carveout_parent)

    def open_file(self, relative):
        return self._open(relative, False)

    def inspect(self, relative):
        parts = self._parts(relative)
        with self.open_directory('/'.join(parts[:-1])) as parent:
            try:
                info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            except OSError:
                raise _error('source_unavailable') from None
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise _error('unsupported_source_type')
        return SourceRef(self.project_id, self.worktree_id, '/'.join(parts), self.root_identity,
                         self.repository_id, self.policy_version, self.scope_key, info.st_size,
                         _version(info), mimetypes.types_map.get(Path(relative).suffix.lower(),
                                                               'application/octet-stream'),
                         project_grant=self.project_grant)


_MAX_REVOKED_ACTORS = 128
_MAX_REVOKED_PER_ACTOR = 256


class FileDiscovery:
    """Stateless, live-verified Order-2 file discovery with signed HMAC cursors."""

    def __init__(self, sources, *, lock, instance_id, monotonic=time.monotonic,
                 capabilities=None, max_seconds=10, max_entries=10000,
                 max_caches=4, max_actor_caches=2, cache_ttl=120,
                 max_cache_bytes=2 * 1024 * 1024, max_total_bytes=8 * 1024 * 1024):
        limits = (max_seconds, max_entries, max_caches, max_actor_caches,
                  cache_ttl, max_cache_bytes, max_total_bytes)
        if any(type(n) not in (int, float) or not 0 < n < float('inf') for n in limits):
            raise ValueError('Discovery limits must be finite and positive.')
        if any(type(n) is not int for n in (max_entries, max_caches, max_actor_caches,
                                          max_cache_bytes, max_total_bytes)):
            raise ValueError('Discovery count/byte limits must be integers.')
        self.sources, self.lock, self.instance_id = sources, lock, instance_id
        self.monotonic, self.capabilities = monotonic, capabilities
        self.max_seconds, self.max_entries = max_seconds, max_entries
        self.max_caches, self.max_actor_caches = max_caches, max_actor_caches
        self.cache_ttl, self.max_cache_bytes, self.max_total_bytes = cache_ttl, max_cache_bytes, max_total_bytes
        self._mac_key = secrets.token_bytes(32)
        self._closed = False
        self._active_owners = 0
        self._next_seq = 0
        self._global_min_seq = 0
        self._min_valid_seq = {}
        self._revoked_sessions = {}

    @staticmethod
    def _query(project, worktree, directory, pattern, extensions, limit):
        if (not isinstance(directory, str) or len(directory) > 4096
                or not isinstance(pattern, str) or not 1 <= len(pattern) <= 128
                or any(c in pattern for c in '/\\') or any(ord(c) < 32 or ord(c) == 127 for c in pattern)
                or type(limit) is not int or not 1 <= limit <= 200):
            raise _error('access_denied', 'Invalid bounded discovery query.')
        if extensions is None:
            suffixes = ()
        else:
            if not isinstance(extensions, (list, tuple)) or len(extensions) > 32:
                raise _error('access_denied', 'Invalid extension filters.')
            if any(not isinstance(e, str) or not 2 <= len(e) <= 32 or not e.startswith('.')
                   or any(c in e for c in '/\\') or any(ord(c) < 32 or ord(c) == 127 for c in e)
                   for e in extensions):
                raise _error('access_denied', 'Invalid extension filters.')
            suffixes = tuple(sorted({e.casefold() for e in extensions}))
        return project, worktree, '' if directory == '.' else directory, pattern, suffixes, limit

    def _namespace(self):
        return f'find-v2/{self.instance_id}'

    def _reap_locked(self, now):
        dropped = 0
        for actor_key in list(self._revoked_sessions):
            entries = self._revoked_sessions[actor_key]
            for seq, exp in list(entries.items()):
                if exp <= now:
                    del entries[seq]
                    dropped += 1
            if not entries:
                del self._revoked_sessions[actor_key]
        return dropped

    def _is_revoked_locked(self, actor_key, seq):
        if seq <= self._global_min_seq or seq <= self._min_valid_seq.get(actor_key, 0):
            return True
        return seq in self._revoked_sessions.get(actor_key, ())

    def _revoke_session_locked(self, actor_key, seq, exp_mono):
        if seq <= 0 or exp_mono <= self.monotonic():
            return
        self._reap_locked(self.monotonic())
        if actor_key not in self._revoked_sessions and len(self._revoked_sessions) >= _MAX_REVOKED_ACTORS:
            oldest_actor = next(iter(self._revoked_sessions))
            old_entries = self._revoked_sessions.pop(oldest_actor)
            if old_entries:
                self._global_min_seq = max(self._global_min_seq, max(old_entries))
        entries = self._revoked_sessions.setdefault(actor_key, {})
        entries[seq] = exp_mono
        if len(entries) > _MAX_REVOKED_PER_ACTOR:
            # Advance only this actor's floor so cross-actor cursors remain unaffected.
            cutoff = sorted(entries)[len(entries) - _MAX_REVOKED_PER_ACTOR]
            self._min_valid_seq[actor_key] = max(self._min_valid_seq.get(actor_key, 0), cutoff)
            for s in list(entries):
                if s <= self._min_valid_seq[actor_key]:
                    del entries[s]

    def _encode_cursor(self, actor_key, query_hash, scope_key, seq, exp_mono, after_path, prev_skipped,
                       *, after_is_dir=False, include_after=False):
        payload = {
            'a': actor_key,
            'q': query_hash,
            'k': scope_key,
            's': seq,
            'e': exp_mono,
            'ap': after_path,
            'sk': int(bool(prev_skipped)),
        }
        if after_is_dir:
            payload['ad'] = 1
        if include_after:
            payload['ai'] = 1
        return encode_hmac_cursor(self._mac_key, self._namespace(), payload)

    def _decode_cursor(self, actor, query_hash, cursor):
        data = decode_hmac_cursor(self._mac_key, self._namespace(), cursor, max_len=2048)
        if data is None:
            raise _error('discovery_cursor_unavailable')
        actor_key = data.get('a')
        seq = data.get('s')
        exp_mono = data.get('e')
        after_path = data.get('ap')
        scope_key = data.get('k')
        after_is_dir = data.get('ad', 0)
        include_after = data.get('ai', 0)
        if (actor_key != actor.key
                or data.get('q') != query_hash
                or type(seq) is not int or seq <= 0
                or type(exp_mono) not in (int, float)
                or not isinstance(after_path, str) or not after_path
                or not isinstance(scope_key, str) or not scope_key
                or after_is_dir not in (0, 1)
                or include_after not in (0, 1)):
            raise _error('discovery_cursor_unavailable')
        with self.lock:
            now = self.monotonic()
            self._reap_locked(now)
            if self._closed or exp_mono <= now or self._is_revoked_locked(actor.key, seq):
                raise _error('discovery_cursor_unavailable')
        return seq, exp_mono, scope_key, after_path, bool(data.get('sk', 0)), bool(after_is_dir), bool(include_after)

    def _make_guard(self, view):
        extra_paths = self.sources.protected_paths
        if self.sources.catalog._config_path is not None:
            extra_paths += (self.sources.catalog._config_path,)
        return CompiledRootGuard(
            view.root,
            exclude=view.project.exclude,
            exclude_root=view.project.exclude_root,
            agent_policy=self.sources.catalog._agent_history_policy,
            private_guard=view.guard,
            extra_protected_paths=extra_paths,
            extra_protected_aliases=self.sources._retained_aliases,
            path_excluded_fn=path_excluded,
            carveout_children_fn=exclude_carveout_children,
        )

    def find(self, actor, project_id, worktree_id, directory='', name_pattern='*', extensions=None,
             limit=50, cursor=''):
        if not isinstance(actor, ExportActor):
            raise _error('authentication_required')
        if not isinstance(cursor, str):
            raise _error('discovery_cursor_unavailable')
        query = self._query(project_id, worktree_id, directory, name_pattern, extensions, limit)
        query_hash = _digest(query)[:24]
        _, _, norm_dir, pattern, suffixes, page_limit = query

        seq = 0
        exp_mono = 0.0
        expected_scope_key = None
        after_path = ''
        after_is_dir = False
        include_after = False
        prev_skipped = False
        owner_acquired = False

        try:
            if cursor:
                (seq, exp_mono, expected_scope_key, after_path,
                 prev_skipped, after_is_dir, include_after) = self._decode_cursor(
                    actor, query_hash, cursor
                )
            with self.lock:
                if self._closed:
                    raise _error('discovery_cursor_unavailable')
                if not cursor:
                    self._next_seq += 1
                    seq = self._next_seq
                    exp_mono = self.monotonic() + self.cache_ttl
                self._active_owners += 1
                owner_acquired = True

            with self.sources.scope(actor, project_id, worktree_id) as view:
                if expected_scope_key is not None and view.scope_key != expected_scope_key:
                    raise _error('scope_changed')
                start_parts = view._parts(norm_dir, allow_root=True, allow_carveout_parent=True)
                # Validate requested directory & intermediate boundaries before walking.
                with view.open_directory(norm_dir, allow_carveout_parent=True):
                    pass
                guard = self._make_guard(view)

                files = []
                page_has_more = False
                walk_summary = {}
                with view.open_directory('') as root_fd:
                    gen = walk_order2(
                        root_fd,
                        guard,
                        start_parts=start_parts,
                        after_path=after_path,
                        after_is_dir=after_is_dir,
                        include_after_path=include_after,
                        max_depth=64,
                        include_caches=False,
                        skip_names=_SKIP,
                        count_cache_in_skipped=True,
                        max_entries=self.max_entries,
                        max_seconds=self.max_seconds,
                        monotonic=self.monotonic,
                        revalidate_fn=view.revalidate,
                        revalidate_interval=1.0,
                        close_fn=_close_owned,
                        max_cached_fds=3,
                    )
                    try:
                        send_val = None
                        while True:
                            event, payload = gen.send(send_val)
                            send_val = None
                            if event == 'done':
                                walk_summary = payload
                                break
                            if event != 'file':
                                continue
                            _cparts, rel_str, _parent_fd, name, st = payload
                            if not fnmatchcase(name, pattern):
                                continue
                            if suffixes and Path(name).suffix.casefold() not in suffixes:
                                continue
                            if len(files) >= page_limit:
                                # 1-item lookahead confirms more matching entries exist without emitting them.
                                page_has_more = True
                                send_val = 'page_limit'
                                continue
                            ref = SourceRef(
                                view.project_id,
                                view.worktree_id,
                                rel_str,
                                view.root_identity,
                                view.repository_id,
                                view.policy_version,
                                view.scope_key,
                                st.st_size,
                                _version(st),
                                mimetypes.types_map.get(Path(name).suffix.lower(), 'application/octet-stream'),
                                project_grant=view.project_grant,
                            )
                            row = ref.public()
                            if self.capabilities is not None:
                                extra = self.capabilities(ref)
                                if not isinstance(extra, dict) or len(json.dumps(extra).encode()) > 4096:
                                    raise _error('private_protection_unavailable')
                                row.update(extra)
                            files.append(row)
                    finally:
                        gen.close()

                view.revalidate()
                scope_key = view.scope_key

            with self.lock:
                if self._closed or exp_mono <= self.monotonic() or self._is_revoked_locked(actor.key, seq):
                    raise _error('discovery_cursor_unavailable')

            raw_stopped = walk_summary.get('stopped_reason')
            stopped = None if raw_stopped == 'page_limit' else raw_stopped
            skipped = walk_summary.get('skipped', 0)
            reasons = walk_summary.get('skipped_reasons', {})
            scanned = walk_summary.get('entries_scanned', 0)
            any_skipped = prev_skipped or skipped > 0

            next_cursor = None
            has_more = False
            if page_has_more and files:
                has_more = True
                next_cursor = self._encode_cursor(
                    actor.key, query_hash, scope_key, seq, exp_mono, files[-1]['path'], any_skipped
                )
            elif stopped is not None:
                res_p = walk_summary.get('resume_path', '')
                res_d = bool(walk_summary.get('resume_is_dir', False))
                res_i = bool(walk_summary.get('resume_inclusive', False))
                if res_p:
                    has_more = True
                    next_cursor = self._encode_cursor(
                        actor.key, query_hash, scope_key, seq, exp_mono, res_p, any_skipped,
                        after_is_dir=res_d, include_after=res_i,
                    )

            traversal_complete = stopped is None and not has_more
            scan_complete = traversal_complete and not any_skipped
            return {
                'files': files,
                'scan_complete': scan_complete,
                'traversal_complete': traversal_complete,
                'stopped_reason': stopped,
                'skipped': skipped,
                'skipped_reasons': reasons,
                'entries_scanned': scanned,
                'has_more': has_more,
                'next_cursor': next_cursor,
                'metadata_basis': 'live_stat',
                'note': 'A partial scan does not prove absence. Cursors resume live Order-2 traversal and expire after 120 seconds; source bytes remain live.',
            }
        except Exception:
            if seq > 0:
                with self.lock:
                    self._revoke_session_locked(actor.key, seq, exp_mono)
            raise
        finally:
            if owner_acquired:
                with self.lock:
                    self._active_owners -= 1

    def reap(self):
        with self.lock:
            return self._reap_locked(self.monotonic())

    def close(self):
        with self.lock:
            self._closed = True
            self._revoked_sessions.clear()
            return self.diagnostics()

    def diagnostics(self):
        with self.lock:
            return {
                'cache_count': 0,
                'cache_bytes': 0,
                'cache_owners': self._active_owners,
                'revoked_sessions': sum(len(v) for v in self._revoked_sessions.values()),
                'closed': int(self._closed),
            }
