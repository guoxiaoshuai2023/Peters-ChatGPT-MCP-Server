"""Minimalist, resilient reader for Antigravity Desktop local conversations (v0.6.0).

Design principles:
- Discover top-level conversations from conversation_summaries.db using dynamic column
  probing (no hardcoded PRAGMA user_version or narrow client version regex).
- Match workspaces against authorized project roots, registered worktrees, and configured
  path_aliases while strictly respecting denied_threads and project exclusions.
- Extract ONLY public user messages (USER_INPUT / USER_EXPLICIT) and public assistant
  responses (PLANNER_RESPONSE / MODEL), NEVER thinking/private reasoning, internal
  SYSTEM_MESSAGE, tool outputs, or credentials.
- Prefer brain/<id>/.system_generated/logs/transcript_full.jsonl, fall back to
  transcript.jsonl, and fall back to conversations/<id>.db (schema-tolerant protobuf).
- Never block an active or growing conversation on index step-count lag, live appends,
  replayed internal steps, unknown protobuf fields, or execution lifecycle changes.
"""

from collections import Counter
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import sqlite3
import time
from datetime import datetime, timezone
from urllib.parse import unquote_to_bytes, urlsplit

from .agent_history_source import Message, Projection, SourceRoot, Thread, _identity
from .catalog import AccessError


INDEX = 'conversation_summaries.db'
ID_PATTERN = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', re.ASCII)
MAX_THREADS = 4096
MAX_ANCESTORS = 32
MAX_INDEX_FIELD_CHARS = 32768
MAX_TRANSCRIPT_BYTES = 256 * 1024 * 1024
MAX_RECORD_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 150_000
MAX_VISIBLE_CHARS = 32 * 1024 * 1024
_MIME_TYPE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}\Z', re.ASCII)
_SQLITE_RETRY_DELAYS = (0.05, 0.12, 0.25)
_ARTIFACT_COMMENTS_PREFIX_RE = re.compile(r'^Comments on artifact URI: [\s\S]*?\n(?=<USER_REQUEST>\n)')
_TRAILING_META_TAG_RE = re.compile(r'\n</USER_REQUEST>\n(?:<([A-Z][A-Z0-9_]*)>[\s\S]*?</\1>\s*)+\Z')


def _unsupported(message):
    return AccessError(message, code='unsupported_format')


def _budget(message):
    return AccessError(message, code='resource_exhausted')


def _native_id(value):
    return isinstance(value, str) and ID_PATTERN.fullmatch(value) is not None


def _timestamp(value):
    if not isinstance(value, str) or not 11 <= len(value) <= 64:
        return ''
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            return ''
        return parsed.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return ''


def _local_workspace(uri):
    if not isinstance(uri, str) or len(uri) > 4096 or not uri.startswith('file:///'):
        return None
    if any(ord(char) <= 0x20 or ord(char) == 0x7f for char in uri):
        return None
    try:
        parts = urlsplit(uri)
        if parts.netloc or parts.query or parts.fragment or re.search(r'%(?![0-9a-fA-F]{2})', parts.path):
            return None
        path = unquote_to_bytes(parts.path).decode('utf-8')
        if not path.startswith('/') or path.startswith('//') or '\\' in path:
            return None
        if any(ord(char) < 0x20 or ord(char) == 0x7f for char in path):
            return None
        canonical = PurePosixPath(path)
        if len(canonical.parts) < 2 or '..' in canonical.parts:
            return None
        return str(canonical)
    except (ValueError, UnicodeError):
        return None


def _workspace_paths_checked(raw):
    """Parse workspace_uris JSON list and report (valid_local_paths, list_valid, all_entries_local).

    - list_valid=False means raw JSON was malformed/oversized/non-list (partition integrity unverified).
    - all_entries_local=False means at least one element could not be mapped to a safe local file:/// path.
    """
    if not isinstance(raw, str) or len(raw) > MAX_INDEX_FIELD_CHARS:
        return (), False, False
    try:
        uris = json.loads(raw)
    except (ValueError, RecursionError):
        return (), False, False
    if not isinstance(uris, list) or len(uris) > 64:
        return (), False, False
    valid_paths = []
    all_local = True
    for uri in uris:
        path = _local_workspace(uri)
        if path is None:
            all_local = False
        else:
            valid_paths.append(path)
    return tuple(dict.fromkeys(valid_paths)), True, all_local


def _workspace_paths(raw):
    paths, _, _ = _workspace_paths_checked(raw)
    return paths


def _unwrap_user_request(text: str) -> str:
    """Strip Antigravity client transport wrapper (<USER_REQUEST> / <ADDITIONAL_METADATA>)
    while preserving verbatim user prose (including any user-typed XML tags)."""
    if not isinstance(text, str) or '<USER_REQUEST>' not in text:
        return text
    work = text
    comment_match = _ARTIFACT_COMMENTS_PREFIX_RE.match(work)
    if comment_match:
        work = work[comment_match.end():]
    if not work.startswith('<USER_REQUEST>\n'):
        return text
    inner = work[len('<USER_REQUEST>\n'):]
    marker = '\n</USER_REQUEST>\n<ADDITIONAL_METADATA>'
    idx = inner.rfind(marker)
    if idx >= 0 and '</ADDITIONAL_METADATA>' in inner[idx + len(marker):]:
        return inner[:idx]
    match = _TRAILING_META_TAG_RE.search(inner)
    if match:
        return inner[:match.start()]
    stripped_right = inner.rstrip()
    if stripped_right.endswith('\n</USER_REQUEST>'):
        return stripped_right[:-len('\n</USER_REQUEST>')]
    if stripped_right == '</USER_REQUEST>':
        return ''
    return text


def _media_entries(record):
    raw = record.get('media')
    if not isinstance(raw, list):
        return ()
    entries = []
    for item in raw[:64]:
        if not isinstance(item, dict):
            continue
        mime = item.get('mime_type')
        uri = item.get('uri')
        if isinstance(mime, str) and _MIME_TYPE_RE.fullmatch(mime):
            entries.append((mime, uri if isinstance(uri, str) else ''))
    return tuple(entries)


def _attachment_placeholder(media_pairs):
    counts = Counter(mime for mime, _ in media_pairs)
    summary = ', '.join(f'{mime} x{cnt}' if cnt > 1 else mime for mime, cnt in sorted(counts.items()))
    return f'[Attachment-only user message: {len(media_pairs)} attachment(s); {summary}]'


def _drain(gen):
    try:
        while True:
            next(gen)
    except StopIteration as done:
        return done.value


def _read_jsonl_transcript_iter(root: SourceRoot, relative: str, *, legacy_static_cut: bool = False):
    """Stream public user & assistant messages from one Antigravity JSONL transcript.

    Only newline-terminated complete records covered by the committed SHA-256 digest
    are projected, guaranteeing 1-to-1 alignment between hashed revision and output.
    When legacy_static_cut=True (explicitly pinned v2 legacy exceptions), strictly limits
    delivered messages to v0.5.x's approved static cut (status == 'DONE', non-empty text,
    no synthesized attachment placeholders).
    """
    with root.open(relative) as stream:
        before = os.fstat(stream.fileno())
        if before.st_size > MAX_TRANSCRIPT_BYTES:
            raise _budget('Antigravity transcript exceeds the reader byte limit.')
        identity = ':'.join(str(part) for part in _identity(before))
        digest = hashlib.sha256()
        consumed = 0
        committed = 0
        warnings: set[str] = set()
        # Map step_index -> (role, text, timestamp) to deduplicate replays cleanly.
        by_step: dict[int, tuple[str, str, str]] = {}
        line_no = 0
        saw_any_valid = False

        while consumed < before.st_size:
            remaining = before.st_size - consumed
            raw = stream.readline(min(MAX_RECORD_BYTES + 1, remaining))
            if not raw:
                break
            consumed += len(raw)
            if line_no >= MAX_RECORDS:
                warnings.add('record_limit_reached')
                break
            if line_no % 8 == 0:
                yield {'phase': 'scanning'}
            line_no += 1
            if len(raw) > MAX_RECORD_BYTES:
                warnings.add('partial_records_skipped')
                # Drain remainder of oversized line
                while raw and not raw.endswith(b'\n') and consumed < before.st_size:
                    extra = stream.readline(min(65536, before.st_size - consumed))
                    if not extra:
                        break
                    consumed += len(extra)
                    raw = extra
                continue
            if not raw.endswith(b'\n'):
                # Uncommitted trailing write (not included in committed revision digest):
                # omit cleanly so projected messages always match hashed committed bytes.
                warnings.add('incomplete_tail_omitted')
                break
            digest.update(raw)
            committed = consumed
            if not raw.strip():
                continue
            try:
                record = json.loads(raw.decode('utf-8'))
            except Exception:
                warnings.add('partial_records_skipped')
                continue
            if not isinstance(record, dict):
                warnings.add('partial_records_skipped')
                continue
            saw_any_valid = True
            step_index = record.get('step_index')
            kind = record.get('type')
            source = record.get('source')
            status = record.get('status')
            if type(step_index) is not int or step_index < 0:
                continue

            role = None
            if kind == 'USER_INPUT' and source == 'USER_EXPLICIT':
                role = 'user'
            elif kind == 'PLANNER_RESPONSE' and source == 'MODEL':
                role = 'assistant'
            else:
                continue

            if legacy_static_cut:
                if status != 'DONE':
                    continue
                truncated_fields = record.get('truncated_fields')
                if isinstance(truncated_fields, list) and 'content' in truncated_fields:
                    warnings.add('truncated_content_omitted')
                    continue

            # Accept DONE, CLEARED (compacted), or unset status; skip RUNNING/PENDING only if empty.
            content = record.get('content')
            if not isinstance(content, str):
                alt = record.get('response') if role == 'assistant' else None
                content = alt if isinstance(alt, str) else ''
            # Sanitize surrogates if any.
            if any(0xD800 <= ord(c) <= 0xDFFF for c in content):
                content = content.encode('utf-8', errors='replace').decode('utf-8')
            raw_content = content
            if role == 'user':
                content = _unwrap_user_request(raw_content)

            if not content.strip():
                if legacy_static_cut:
                    # v0.5.x static transcript cuts omit empty-content / attachment-only turns.
                    continue
                if role == 'user':
                    if raw_content.startswith('Comments on artifact URI: ') and '\n<USER_REQUEST>\n' in raw_content:
                        pre = raw_content.split('\n<USER_REQUEST>\n', 1)[0]
                        if 'The user has approved this document.' in pre:
                            content = '[User approved artifact]'
                        else:
                            pre_lines = [ln.strip() for ln in pre.splitlines()[1:] if ln.strip()]
                            if pre_lines:
                                content = '[Artifact comment submitted]'
                            else:
                                continue
                    else:
                        media = _media_entries(record)
                        if media:
                            content = _attachment_placeholder(media)
                        else:
                            continue
                else:
                    continue
            elif status not in ('DONE', 'CLEARED', None, ''):
                # Even an in-progress/error step with real visible text is kept if finalized; skip partial RUNNING.
                if status in ('RUNNING', 'PENDING', 'QUEUED'):
                    warnings.add('unfinished_messages_omitted')
                    continue

            ts = _timestamp(record.get('created_at'))
            by_step[step_index] = (role, content, ts)

    messages: list[Message] = []
    visible_chars = 0
    current_turn = ''
    latest_turn = ''
    for idx in sorted(by_step):
        role, content, ts = by_step[idx]
        visible_chars += len(content)
        if visible_chars > MAX_VISIBLE_CHARS:
            raise _budget('Antigravity transcript exceeds the visible text limit.')
        if role == 'user':
            current_turn = f'turn:{idx}'
            latest_turn = current_turn
        turn_id = current_turn or f'turn:{idx}'
        if not latest_turn:
            latest_turn = turn_id
        messages.append(Message(role, content, f'step:{idx}', ts, turn_id))

    revision = digest.hexdigest()
    prefix = (relative, committed, revision) if committed > 0 else None
    return (
        tuple(messages),
        warnings,
        revision,
        identity,
        prefix,
        latest_turn,
        saw_any_valid,
    )


class Adapter:
    supports_inheritance = True
    project_partition_complete = True

    def __init__(self, root: SourceRoot, version: str):
        if version is not None and (not isinstance(version, str) or not version.strip()):
            raise _unsupported('Antigravity App version is invalid.')
        self.root = root
        self.version = version or 'local'
        self.warnings = ()
        self.project_partition_complete = True
        self._cols: set[str] = set()
        self._has_parents_table = False

    def _open_index_sqlite(self):
        last_error = None
        for attempt in range(len(_SQLITE_RETRY_DELAYS) + 1):
            try:
                return self.root.sqlite(INDEX)
            except AccessError as exc:
                if exc.code == 'waiting_source_stable' and attempt < len(_SQLITE_RETRY_DELAYS):
                    last_error = exc
                    time.sleep(_SQLITE_RETRY_DELAYS[attempt])
                    continue
                raise
        raise last_error

    def _inspect_schema(self, connection):
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'conversation_summaries' not in tables:
            raise _unsupported('Antigravity conversation_summaries table is missing.')
        cols = {row[1] for row in connection.execute('PRAGMA table_info(conversation_summaries)')}
        if not {'conversation_id', 'workspace_uris'} <= cols:
            raise _unsupported('Antigravity conversation_summaries schema is missing required columns.')
        self._cols = cols
        self._has_parents_table = 'conversation_parents' in tables

    def _select_sql(self) -> str:
        title_col = 'substr(s.title, 1, 501)' if 'title' in self._cols else "''"
        mtime_col = 'substr(s.last_modified_time, 1, 65)' if 'last_modified_time' in self._cols else "''"
        ws_col = 'substr(s.workspace_uris, 1, ?)'
        parent_col = 'substr(s.parent_conversation_id, 1, 37)' if 'parent_conversation_id' in self._cols else "''"
        depth_col = 'COALESCE(s.nesting_depth, 0)' if 'nesting_depth' in self._cols else '0'
        proj_col = 'substr(s.project_id, 1, 37)' if 'project_id' in self._cols else "''"
        if self._has_parents_table:
            p_join = ' LEFT JOIN conversation_parents p ON p.conversation_id = s.conversation_id'
            p_col = 'substr(p.parent_id, 1, 37)'
        else:
            p_join = ''
            p_col = "''"
        return (
            f'SELECT s.conversation_id, {title_col}, {mtime_col}, {ws_col}, '
            f'{parent_col}, {p_col}, {depth_col}, {proj_col} '
            f'FROM conversation_summaries s{p_join}'
        )

    def _row(self, connection, native_id):
        return connection.execute(
            self._select_sql() + ' WHERE s.conversation_id = ?',
            (MAX_INDEX_FIELD_CHARS + 1, native_id),
        ).fetchone()

    def _materialize(self, connection, row, *, denied_ids=()):
        native_id, title, updated, workspaces, primary_parent, indexed_parent, depth, native_project = row
        if not _native_id(native_id):
            return None
        if isinstance(depth, int) and depth != 0:
            return None
        parent = primary_parent or indexed_parent or ''
        if parent and _native_id(parent):
            # Subagent conversation; top-level listing excludes child subagents.
            return None
        contexts, list_valid, all_local = _workspace_paths_checked(workspaces)
        proj_id = native_project if _native_id(native_project) else ''
        return Thread(
            native_id=native_id,
            title=title if isinstance(title, str) else '',
            updated_at=_timestamp(updated),
            contexts=contexts,
            ancestors=(),
            context_complete=bool(contexts) and list_valid and all_local,
            agent='antigravity',
            surface='desktop',
            native_project_id=proj_id,
            ancestor_projects=(),
        )

    def discover(self):
        """Enumerate all top-level conversations (used in v1 mode)."""
        self.project_partition_complete = True
        self.warnings = ()
        warnings_set: set[str] = set()
        try:
            with self._open_index_sqlite() as connection:
                self._inspect_schema(connection)
                depth_clause = 'COALESCE(s.nesting_depth, 0) = 0 AND ' if 'nesting_depth' in self._cols else ''
                order_clause = (
                    'ORDER BY s.last_modified_time DESC, s.conversation_id ASC'
                    if 'last_modified_time' in self._cols
                    else 'ORDER BY s.conversation_id ASC'
                )
                query = self._select_sql() + f' WHERE {depth_clause}length(s.conversation_id) = 36 {order_clause}'
                emitted = 0
                for row in connection.execute(query, (MAX_INDEX_FIELD_CHARS + 1,)):
                    if emitted >= MAX_THREADS:
                        warnings_set.add('thread_limit_reached')
                        break
                    _, list_valid, _ = _workspace_paths_checked(row[3])
                    if not list_valid:
                        self.project_partition_complete = False
                        warnings_set.add('coverage_unverified')
                    thread = self._materialize(connection, row)
                    if thread is not None:
                        emitted += 1
                        yield thread
                self.warnings = tuple(sorted(warnings_set))
        except sqlite3.Error:
            raise _unsupported('Antigravity conversation index schema is not supported.') from None

    def discover_project(self, roots, *, explicit_ids=(), excluded_roots=(), denied_ids=(), extra_roots_for_paths=None):
        """Enumerate top-level conversations whose workspaces match the project roots/aliases."""
        excluded = [
            PurePosixPath(path)
            for path in excluded_roots
            if isinstance(path, str) and path.startswith('/') and '..' not in PurePosixPath(path).parts
        ]
        for thread in self.list(
            project_roots=roots,
            explicit_ids=explicit_ids,
            denied_ids=denied_ids,
            extra_roots_for_paths=extra_roots_for_paths,
        ):
            if excluded and thread.native_id not in set(explicit_ids):
                # Skip conversations whose workspaces live strictly inside an excluded child project root.
                if thread.contexts and all(
                    any(PurePosixPath(ctx) == ex or PurePosixPath(ctx).is_relative_to(ex) for ex in excluded)
                    for ctx in thread.contexts
                ):
                    continue
            yield thread

    def list(self, *, project_roots=(), explicit_ids=(), denied_ids=(), extra_roots_for_paths=None):
        roots = [
            PurePosixPath(path)
            for path in project_roots
            if isinstance(path, str) and path.startswith('/') and '..' not in PurePosixPath(path).parts
        ]
        explicit = tuple(sorted({item for item in explicit_ids if _native_id(item)}))
        denied = frozenset(item for item in denied_ids if _native_id(item))

        saw_invalid_workspace_list = False

        def candidate(nid, raw):
            nonlocal saw_invalid_workspace_list
            if nid in denied:
                return 0
            paths, list_valid, _ = _workspace_paths_checked(raw)
            if not list_valid:
                saw_invalid_workspace_list = True
                return 0
            for path in paths:
                candidate_path = PurePosixPath(path)
                if any(candidate_path == root or candidate_path.is_relative_to(root) for root in roots):
                    return 1
            return 0

        self.project_partition_complete = True
        self.warnings = ()
        warnings_set: set[str] = set()
        try:
            with self._open_index_sqlite() as connection:
                self._inspect_schema(connection)
                if extra_roots_for_paths is not None:
                    observed_paths = set()
                    for (raw_ws,) in connection.execute(
                        'SELECT substr(workspace_uris, 1, ?) FROM conversation_summaries WHERE length(conversation_id) = 36',
                        (MAX_INDEX_FIELD_CHARS + 1,),
                    ):
                        observed_paths.update(_workspace_paths(raw_ws))
                    if observed_paths:
                        seen_roots = {str(r) for r in roots}
                        for extra in extra_roots_for_paths(observed_paths):
                            if (isinstance(extra, str) and extra.startswith('/')
                                    and '..' not in PurePosixPath(extra).parts and extra not in seen_roots):
                                seen_roots.add(extra)
                                roots.append(PurePosixPath(extra))
                connection.create_function('mcp_workspace_candidate', 2, candidate, deterministic=True)
                selected = 'mcp_workspace_candidate(s.conversation_id, substr(s.workspace_uris, 1, ?))'
                arguments = [MAX_INDEX_FIELD_CHARS + 1, MAX_INDEX_FIELD_CHARS + 1]
                if explicit:
                    selected += ' OR s.conversation_id IN (' + ','.join('?' for _ in explicit) + ')'
                    arguments.extend(explicit)
                if denied:
                    connection.create_function('mcp_thread_denied', 1, lambda nid: int(nid in denied), deterministic=True)
                    selected = '(' + selected + ') AND NOT mcp_thread_denied(s.conversation_id)'
                depth_clause = 'COALESCE(s.nesting_depth, 0) = 0 AND ' if 'nesting_depth' in self._cols else ''
                order_clause = (
                    'ORDER BY s.last_modified_time DESC, s.conversation_id ASC'
                    if 'last_modified_time' in self._cols
                    else 'ORDER BY s.conversation_id ASC'
                )
                query = (
                    self._select_sql()
                    + f' WHERE {depth_clause}length(s.conversation_id) = 36 AND ({selected}) {order_clause}'
                )
                emitted = 0
                for row in connection.execute(query, arguments):
                    if emitted >= MAX_THREADS:
                        warnings_set.add('thread_limit_reached')
                        break
                    thread = self._materialize(connection, row, denied_ids=denied)
                    if thread is not None and thread.native_id not in denied:
                        emitted += 1
                        yield thread
                if saw_invalid_workspace_list:
                    self.project_partition_complete = False
                    warnings_set.add('coverage_unverified')
                self.warnings = tuple(sorted(warnings_set))
        except sqlite3.Error:
            raise _unsupported('Antigravity conversation index schema is not supported.') from None

    def describe(self, native_id):
        if not _native_id(native_id):
            return None
        try:
            with self._open_index_sqlite() as connection:
                self._inspect_schema(connection)
                row = self._row(connection, native_id)
                return self._materialize(connection, row) if row is not None else None
        except sqlite3.Error:
            raise _unsupported('Antigravity conversation index schema is not supported.') from None

    def describe_project(self, native_id):
        return self.describe(native_id)

    def snapshot(self, thread, *, legacy_static_cut: bool = False):
        return _drain(self.snapshot_iter(thread, legacy_static_cut=legacy_static_cut))

    def snapshot_iter(self, thread, *, legacy_static_cut: bool = False):
        if not _native_id(thread.native_id):
            raise AccessError('Antigravity conversation is unavailable.', code='source_unavailable')

        # Priority 1: brain/<id>/.system_generated/logs/transcript_full.jsonl
        # Priority 2: brain/<id>/.system_generated/logs/transcript.jsonl
        # Priority 3: conversations/<id>.db (tolerant protobuf fallback; disabled for legacy static cuts)
        candidates = (
            f'brain/{thread.native_id}/.system_generated/logs/transcript_full.jsonl',
            f'brain/{thread.native_id}/.system_generated/logs/transcript.jsonl',
        )
        fallback_result = None
        for rel in candidates:
            try:
                messages, warnings, revision, identity, prefix, latest_turn, saw_any = yield from _read_jsonl_transcript_iter(
                    self.root, rel, legacy_static_cut=legacy_static_cut
                )
            except AccessError as exc:
                if exc.code in {'source_unavailable', 'waiting_source_stable'}:
                    continue
                raise
            if messages:
                return Projection(
                    messages=messages,
                    revision=revision,
                    identity=identity,
                    contexts=thread.contexts,
                    ancestors=thread.ancestors,
                    context_complete=thread.context_complete,
                    warnings=tuple(sorted(warnings)),
                    title=thread.title,
                    prefix=prefix,
                    latest_turn_id=latest_turn,
                )
            if saw_any and fallback_result is None:
                fallback_result = Projection(
                    messages=(),
                    revision=revision,
                    identity=identity,
                    contexts=thread.contexts,
                    ancestors=thread.ancestors,
                    context_complete=thread.context_complete,
                    warnings=tuple(sorted(warnings)),
                    title=thread.title,
                    prefix=prefix,
                    latest_turn_id=latest_turn,
                )

        if legacy_static_cut:
            if fallback_result is not None:
                return fallback_result
            raise AccessError('Antigravity pinned transcript source is unavailable.', code='source_unavailable')

        # Fallback to native SQLite trajectory DB when transcripts are missing or have 0 visible messages.
        from .agent_history_antigravity_native import EvidenceIssue, extract_db_messages_iter
        try:
            _, db_proj = yield from extract_db_messages_iter(
                self.root,
                thread.native_id,
                thread.contexts,
                thread.ancestors,
                title=thread.title,
                context_complete=thread.context_complete,
            )
            if db_proj.messages or fallback_result is None:
                return db_proj
        except (AccessError, EvidenceIssue):
            if fallback_result is not None:
                return fallback_result
            raise AccessError('Antigravity conversation source is unavailable.', code='source_unavailable') from None
        return fallback_result

    def snapshot_for_inheritance_iter(self, thread, *, excluded_related=()):
        excluded = frozenset(excluded_related or ())
        if thread.native_id in excluded or any(anc in excluded for anc in thread.ancestors):
            raise AccessError('Antigravity conversation is excluded.', code='unauthorized')
        return (yield from self.snapshot_iter(thread))

    def snapshot_for_inheritance(self, thread, *, excluded_related=()):
        return _drain(self.snapshot_for_inheritance_iter(thread, excluded_related=excluded_related))

    def paired_exception_pin(self, thread, *, full_identity: str = '', full_revision: str = ''):
        """Compute legacy v0.5.x paired (compact + full) identity & revision for explicitly pinned v2 exceptions."""
        if not _native_id(thread.native_id):
            return None
        compact_rel = f'brain/{thread.native_id}/.system_generated/logs/transcript.jsonl'
        full_rel = f'brain/{thread.native_id}/.system_generated/logs/transcript_full.jsonl'

        def _file_pin(relative: str):
            with self.root.open(relative) as stream:
                before = os.fstat(stream.fileno())
                if before.st_size > MAX_TRANSCRIPT_BYTES:
                    raise _budget('Antigravity transcript exceeds the reader byte limit.')
                ident = ':'.join(str(part) for part in _identity(before))
                dig = hashlib.sha256()
                consumed = 0
                line_no = 0
                while consumed < before.st_size:
                    raw = stream.readline(min(MAX_RECORD_BYTES + 1, before.st_size - consumed))
                    if not raw:
                        break
                    consumed += len(raw)
                    if line_no >= MAX_RECORDS or len(raw) > MAX_RECORD_BYTES:
                        raise _budget('Antigravity transcript exceeds the reader record limit.')
                    line_no += 1
                    if not raw.endswith(b'\n'):
                        break
                    dig.update(raw)
                return ident, dig.hexdigest()

        try:
            c_id, c_rev = _file_pin(compact_rel)
            f_id, f_rev = _file_pin(full_rel)
        except AccessError:
            return None
        if full_identity and f_id != full_identity:
            return None
        if full_revision and f_rev != full_revision:
            return None
        paired_id = f'paired:{c_id}:{f_id}'
        paired_rev = hashlib.sha256(f'{c_rev}:{f_rev}'.encode('ascii')).hexdigest()
        return paired_id, paired_rev

    def inspect_native(self, thread):
        """Local operator diagnostic."""
        from .agent_history_antigravity_native import Assessment, EvidenceIssue, capture
        try:
            observation, _ = capture(self, thread)
            return observation
        except EvidenceIssue as issue:
            return Assessment('unverified', issue.reason, detail=issue.detail)
        except AccessError as error:
            return Assessment('unverified', error.code)
