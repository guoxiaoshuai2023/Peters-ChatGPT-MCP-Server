"""Minimalist, schema-tolerant SQLite protobuf extractor for Antigravity Desktop trajectories.

Design principles (v0.6.0):
- Extract ONLY public user messages (USER_INPUT, USER_EXPLICIT) and public assistant
  responses (PLANNER_RESPONSE.response / modified_response).
- NEVER read or emit thinking / private reasoning, tool outputs, internal SYSTEM_MESSAGE,
  or credentials.
- Ignore unknown protobuf field numbers, unknown enum values, unknown step types,
  prompt/template overrides, execution branch ordering, and active index lag so client
  upgrades and normal session activity never break history reading.
- Localize parse defects: a malformed step is skipped with a localized warning rather
  than failing the entire conversation.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re
from urllib.parse import unquote_to_bytes, urlsplit

from .agent_history_source import Message, Projection


MAX_STEPS = 100_000
MAX_STEP_BYTES = 16 * 1024 * 1024
_MIME_TYPE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}\Z')
_SLASH_CMD_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z', re.ASCII)


class EvidenceIssue(Exception):
    """Diagnostic code safe for the local operator."""

    def __init__(self, reason='native_format_unverified', detail=''):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class Assessment:
    state: str
    reason: str
    steps: int = 0
    executions: int = 0
    invocations: int = 0
    revision: str = ''
    detail: str = ''


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    end = len(data)
    for shift in range(0, 70, 7):
        if offset >= end:
            raise ValueError('truncated varint')
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
    raise ValueError('malformed varint')


def _parse_fields(data: bytes, wanted: set[int] | frozenset[int]) -> dict[int, list]:
    """Tolerant protobuf wire parser: keeps only requested fields and skips all others."""
    out: dict[int, list] = {}
    offset = 0
    end = len(data)
    while offset < end:
        tag, offset = _read_varint(data, offset)
        field_no = tag >> 3
        wire = tag & 0x07
        if field_no == 0:
            raise ValueError('invalid field 0')
        if wire == 0:
            val, offset = _read_varint(data, offset)
        elif wire == 1:
            if offset + 8 > end:
                raise ValueError('truncated 64-bit')
            val = data[offset:offset + 8]
            offset += 8
        elif wire == 2:
            length, offset = _read_varint(data, offset)
            if offset + length > end:
                raise ValueError('truncated length-delimited')
            val = data[offset:offset + length]
            offset += length
        elif wire == 5:
            if offset + 4 > end:
                raise ValueError('truncated 32-bit')
            val = data[offset:offset + 4]
            offset += 4
        else:
            raise ValueError(f'unsupported wire type {wire}')
        if field_no in wanted:
            out.setdefault(field_no, []).append(val)
    return out


def _first_bytes(fields: dict[int, list], key: int) -> bytes:
    vals = fields.get(key)
    if not vals:
        return b''
    val = vals[-1]
    return val if isinstance(val, (bytes, bytearray)) else b''


def _first_int(fields: dict[int, list], key: int, default: int = 0) -> int:
    vals = fields.get(key)
    if not vals:
        return default
    val = vals[-1]
    return val if isinstance(val, int) else default


def _timestamp_from_meta(meta_bytes: bytes) -> tuple[str, int]:
    """Return (iso_utc, source_enum) from step metadata bytes."""
    if not meta_bytes:
        return '', 0
    try:
        meta = _parse_fields(meta_bytes, {1, 3})
    except ValueError:
        return '', 0
    source = _first_int(meta, 3, 0)
    ts_raw = _first_bytes(meta, 1)
    if not ts_raw:
        return '', source
    try:
        ts = _parse_fields(ts_raw, {1, 2})
        secs = _first_int(ts, 1, 0)
        nanos = _first_int(ts, 2, 0)
        if secs <= 0:
            return '', source
        dt = datetime.fromtimestamp(secs + max(0, min(nanos, 999_999_999)) / 1e9, tz=timezone.utc)
        return dt.isoformat(timespec='microseconds'), source
    except (ValueError, OverflowError, OSError):
        return '', source


def _decode_utf8_checked(raw: bytes) -> tuple[str, bool]:
    """Decode UTF-8 strictly; fall back to replacement characters while reporting incomplete=False."""
    try:
        return raw.decode('utf-8', errors='strict'), True
    except UnicodeDecodeError:
        return raw.decode('utf-8', errors='replace'), False


def _decode_file_uri_path(raw_uri: bytes) -> str:
    try:
        uri = raw_uri.decode('utf-8')
        if not uri.startswith('file:///') or len(uri) > 4096:
            return ''
        parts = urlsplit(uri)
        if parts.netloc or parts.query or parts.fragment:
            return ''
        path = unquote_to_bytes(parts.path).decode('utf-8')
        if not path.startswith('/') or path.startswith('//') or '\\' in path:
            return ''
        return path
    except (ValueError, UnicodeError):
        return ''


def _render_scope_item(scope_bytes: bytes) -> tuple[str, bool]:
    """Render known ContextScopeItem oneof fields (1: file, 2: dir, 27: slash command, 29: link).

    Returns (rendered_text, complete). When an unknown/unparseable scope item yields no text
    or contains invalid UTF-8 bytes, returns complete=False so callers report partial coverage.
    """
    try:
        sf = _parse_fields(scope_bytes, {1, 2, 27, 29})
    except ValueError:
        return '', False
    # 27: SlashCommandScopeItem -> field 1 (SlashCommandInfo) -> field 1 (name)
    cmd_raw = _first_bytes(sf, 27)
    if cmd_raw:
        try:
            cmd = _parse_fields(cmd_raw, {1})
            info_raw = _first_bytes(cmd, 1)
            if info_raw:
                info = _parse_fields(info_raw, {1})
                name_raw = _first_bytes(info, 1)
                name = name_raw.decode('ascii', errors='strict').strip()
                if name and _SLASH_CMD_RE.fullmatch(name):
                    return '/' + name, True
        except (ValueError, UnicodeDecodeError):
            pass
        return '', False
    # 29: LinkScopeItem -> field 2 (title), field 4 (display_label)
    link_raw = _first_bytes(sf, 29)
    if link_raw:
        try:
            lf = _parse_fields(link_raw, {2, 4})
            title, ok_t = _decode_utf8_checked(_first_bytes(lf, 2))
            label, ok_l = _decode_utf8_checked(_first_bytes(lf, 4))
            title, label = title.strip(), label.strip()
            if label and title:
                return f'@[{label}:{title}]', ok_t and ok_l
            if title or label:
                return f'@[{title or label}]', ok_t and ok_l
        except ValueError:
            pass
        return '', False
    # 1 (file) / 2 (directory): PathScopeItem -> field 5 (file URI), field 1 (abs path), field 6/2 (rel map)
    for fno in (1, 2):
        path_raw = _first_bytes(sf, fno)
        if path_raw:
            try:
                pf = _parse_fields(path_raw, {1, 2, 5, 6})
                for map_f in (6, 2):
                    for ent_raw in pf.get(map_f, ()):
                        if isinstance(ent_raw, (bytes, bytearray)):
                            ef = _parse_fields(bytes(ent_raw), {2})
                            rel, ok_r = _decode_utf8_checked(_first_bytes(ef, 2))
                            rel = rel.strip()
                            if rel:
                                return f'@[{rel}]', ok_r
                uri_raw = _first_bytes(pf, 5)
                if uri_raw:
                    decoded = _decode_file_uri_path(uri_raw)
                    if decoded:
                        return f'@[{decoded}]', True
                abs_raw = _first_bytes(pf, 1)
                if abs_raw:
                    abs_str, ok_a = _decode_utf8_checked(abs_raw)
                    abs_str = abs_str.strip()
                    if abs_str:
                        return f'@[{abs_str}]', ok_a
            except ValueError:
                pass
            return '', False
    return '', False


def _extract_item_text(item_bytes: bytes) -> tuple[str, bool]:
    """Reconstruct public text from one structured TextOrScopeItem (returns (text, complete))."""
    try:
        fields = _parse_fields(item_bytes, {1, 2})
    except ValueError:
        return '', False
    # Field 1 is plain text string on standard TextOrScopeItem.
    plain = _first_bytes(fields, 1)
    if plain:
        return _decode_utf8_checked(plain)
    scope = _first_bytes(fields, 2)
    if scope:
        return _render_scope_item(scope)
    return '', False


def _extract_artifact_comments(raw_comments: list) -> tuple[str, bool]:
    """Extract public approval/comment summary from USER_INPUT field 7 (ArtifactComment).

    Returns (text, complete). Empty/unverifiable comment subrecords with neither readable
    comment text nor status==1 approval return ('', False) instead of fabricating a placeholder.
    """
    comments = []
    approved = False
    complete = True
    for raw in raw_comments:
        if not isinstance(raw, (bytes, bytearray)):
            complete = False
            continue
        try:
            cf = _parse_fields(bytes(raw), {4, 7})
        except ValueError:
            complete = False
            continue
        c_bytes = _first_bytes(cf, 4)
        has_content = False
        if c_bytes:
            c_text, ok_c = _decode_utf8_checked(c_bytes)
            if not ok_c:
                complete = False
            c_text = c_text.strip()
            if c_text:
                comments.append(c_text)
                has_content = True
        if _first_int(cf, 7, 0) == 1:
            approved = True
            has_content = True
        if not has_content:
            complete = False
    if comments:
        joined = '\n'.join(comments)
        return (f'[User approved artifact]\n{joined}' if approved else joined), complete
    if approved:
        return '[User approved artifact]', complete
    return '', False


def _extract_user_input(slot_bytes: bytes) -> tuple[str, tuple[str, ...], bool]:
    """Return (public_text, media_mime_types, complete) from USER_INPUT slot (field 19).

    Native protobuf schema (verified against Antigravity Desktop trajectories):
    - field 2: plain UTF-8 user_response body
    - field 3: repeated structured TextOrScopeItem (field 1=text, field 2=ContextScopeItem)
    - field 7: repeated ArtifactComment (field 4=comment, field 7=status 1=approved)
    - field 9: repeated Media (field 1=mime_type, field 5=uri; uri is never emitted)
    """
    fields = _parse_fields(slot_bytes, {2, 3, 7, 9})
    complete = True
    raw_body = _first_bytes(fields, 2)
    text, ok_body = _decode_utf8_checked(raw_body) if raw_body else ('', True)
    if not ok_body:
        complete = False
    if not text and fields.get(3):
        pieces = []
        for raw in fields[3]:
            if not isinstance(raw, (bytes, bytearray)):
                complete = False
                continue
            piece, ok = _extract_item_text(bytes(raw))
            if piece:
                pieces.append(piece)
            if not ok:
                complete = False
        text = ''.join(pieces)
    if not text.strip() and fields.get(7):
        c_text, ok_c = _extract_artifact_comments(fields[7])
        if c_text:
            text = c_text
        if not ok_c:
            complete = False
    mimes = []
    for raw in fields.get(9, ()):
        if not isinstance(raw, (bytes, bytearray)):
            complete = False
            continue
        try:
            mf = _parse_fields(bytes(raw), {1})
            mime = _first_bytes(mf, 1).decode('ascii', errors='strict').strip()
            if mime and _MIME_TYPE_RE.fullmatch(mime):
                mimes.append(mime)
            else:
                complete = False
        except (ValueError, UnicodeDecodeError):
            complete = False
            continue
    return text, tuple(mimes), complete


def _extract_planner_response(slot_bytes: bytes) -> tuple[str, bool]:
    """Return (public_assistant_text, complete) from PLANNER_RESPONSE slot (field 20).

    Explicitly reads ONLY field 8 (modified_response) and field 1 (response).
    NEVER reads field 3 (thinking) or field 9 (thinking_signature).
    """
    fields = _parse_fields(slot_bytes, {1, 8})
    raw = _first_bytes(fields, 8) or _first_bytes(fields, 1)
    if not raw:
        return '', True
    return _decode_utf8_checked(raw)


def _attachment_placeholder(mimes: tuple[str, ...]) -> str:
    counts = Counter(mimes)
    summary = ', '.join(f'{mime} x{cnt}' if cnt > 1 else mime for mime, cnt in sorted(counts.items()))
    return f'[Attachment-only user message: {len(mimes)} attachment(s); {summary}]'


def extract_db_messages_iter(
    root,
    native_id: str,
    contexts: tuple[str, ...],
    ancestors: tuple[str, ...],
    title: str = '',
    *,
    context_complete: bool = True,
):
    """Extract public messages directly from conversations/<native_id>.db as a fallback."""
    relative = f'conversations/{native_id}.db'
    messages: list[Message] = []
    warnings: set[str] = set()
    digest = hashlib.sha256()
    current_turn = ''
    latest_turn = ''
    step_count = 0

    with root.sqlite(relative) as conn:
        cols = {row[1] for row in conn.execute('PRAGMA table_info(steps)').fetchall()}
        if not {'idx', 'step_type', 'step_payload'} <= cols:
            raise EvidenceIssue('native_format_unverified', 'steps table missing required columns')
        has_meta = 'metadata' in cols
        has_status = 'status' in cols
        if not has_status:
            warnings.add('status_column_missing')
        sql = (
            f"SELECT idx, step_type, {'status' if has_status else 'NULL'}, "
            f"{'metadata' if has_meta else 'NULL'}, step_payload "
            f"FROM steps ORDER BY idx ASC"
        )
        for row_no, (idx, step_type, status, raw_meta, raw_payload) in enumerate(conn.execute(sql)):
            if row_no and row_no % 256 == 0:
                yield {'phase': 'scanning'}
            if row_no >= MAX_STEPS:
                warnings.add('step_limit_reached')
                break
            step_count += 1
            if step_type not in (14, 15):
                continue
            if not isinstance(raw_payload, (bytes, bytearray)) or len(raw_payload) > MAX_STEP_BYTES:
                warnings.add('partial_records_skipped')
                continue
            try:
                payload = _parse_fields(bytes(raw_payload), {4, 5, 19, 20})
                meta_bytes = bytes(raw_meta) if isinstance(raw_meta, (bytes, bytearray)) else _first_bytes(payload, 5)
                ts, source = _timestamp_from_meta(meta_bytes)
                eff_status = status if (has_status and type(status) is int) else _first_int(payload, 4, 0)
                if step_type == 14:
                    # Require explicit USER_EXPLICIT (4); never promote missing/unverified source (0).
                    if source != 4:
                        if source == 0 and _first_bytes(payload, 19):
                            warnings.add('unverified_source_omitted')
                        continue
                    if eff_status not in (3, 5):
                        if eff_status in (1, 2):
                            warnings.add('unfinished_messages_omitted')
                        else:
                            warnings.add('partial_records_skipped')
                        continue
                    slot = _first_bytes(payload, 19)
                    if not slot:
                        # Finalized explicit user step whose entire slot 19 was pruned/cleared
                        # during compaction: honestly report partial coverage.
                        warnings.add('partial_records_skipped')
                        continue
                    text, mimes, item_complete = _extract_user_input(slot)
                    if not item_complete:
                        warnings.add('partial_records_skipped')
                    if not text.strip():
                        if mimes:
                            text = _attachment_placeholder(mimes)
                        else:
                            # Finalized explicit user turn whose DB payload was pruned/empty
                            # (e.g. compacted artifact approval without remaining DB fields):
                            # honestly flag partial rather than claiming complete verified coverage.
                            warnings.add('partial_records_skipped')
                            continue
                    current_turn = f'turn:{idx}'
                    latest_turn = current_turn
                    messages.append(Message('user', text, f'step:{idx}', ts, current_turn))
                    digest.update(f'u:{idx}:{len(text)}:'.encode('ascii') + text.encode('utf-8', errors='replace'))
                elif step_type == 15:
                    slot = _first_bytes(payload, 20)
                    if not slot:
                        continue
                    # Require explicit MODEL (2); never promote missing/unverified source (0).
                    if source != 2:
                        if source == 0:
                            warnings.add('unverified_source_omitted')
                        continue
                    text, ok_resp = _extract_planner_response(slot)
                    if not ok_resp:
                        warnings.add('partial_records_skipped')
                    if not text.strip():
                        continue
                    if eff_status not in (3, 5):
                        if eff_status in (1, 2):
                            warnings.add('unfinished_messages_omitted')
                        else:
                            warnings.add('partial_records_skipped')
                        continue
                    turn_id = current_turn or f'turn:{idx}'
                    if not latest_turn:
                        latest_turn = turn_id
                    messages.append(Message('assistant', text, f'step:{idx}', ts, turn_id))
                    digest.update(f'a:{idx}:{len(text)}:'.encode('ascii') + text.encode('utf-8', errors='replace'))
            except Exception:
                warnings.add('partial_records_skipped')
                continue

    identity = root.identity_for(relative)
    revision = digest.hexdigest()
    sorted_warnings = tuple(sorted(warnings))
    projection = Projection(
        messages=tuple(messages),
        revision=revision,
        identity=f'native-db:{identity}',
        contexts=contexts,
        ancestors=ancestors,
        context_complete=bool(context_complete),
        warnings=sorted_warnings,
        title=title,
        latest_turn_id=latest_turn,
    )
    if sorted_warnings:
        assessment = Assessment('partial', ','.join(sorted_warnings), steps=step_count, revision=revision)
    else:
        assessment = Assessment('verified', '', steps=step_count, revision=revision)
    return assessment, projection


def capture_iter(adapter, thread, *, excluded_related=()):
    """Direct, resilient capture delegating to the minimalist adapter snapshot."""
    projection = yield from adapter.snapshot_for_inheritance_iter(thread, excluded_related=excluded_related)
    if projection.warnings:
        assessment = Assessment(
            'partial', ','.join(projection.warnings),
            steps=len(projection.messages), revision=projection.revision,
        )
    else:
        assessment = Assessment('verified', '', steps=len(projection.messages), revision=projection.revision)
    return assessment, projection


def capture(adapter, thread, *, excluded_related=()):
    gen = capture_iter(adapter, thread, excluded_related=excluded_related)
    try:
        while True:
            next(gen)
    except StopIteration as done:
        return done.value
