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

from .agent_history_source import Message, Projection


MAX_STEPS = 100_000
MAX_STEP_BYTES = 16 * 1024 * 1024
_MIME_TYPE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}\Z')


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


def _extract_item_text(item_bytes: bytes) -> str:
    """Best-effort plain text reconstruction from a structured USER_INPUT item."""
    try:
        fields = _parse_fields(item_bytes, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10})
    except ValueError:
        return ''
    # Field 1 is plain text string on standard TextOrScopeItem.
    plain = _first_bytes(fields, 1)
    if plain:
        return plain.decode('utf-8', errors='replace')
    # Structured scope item (file/dir/link/slash/skill/artifact): extract any readable UTF-8 text leaf.
    parts = []
    for k in sorted(fields):
        for raw in fields[k]:
            if not isinstance(raw, (bytes, bytearray)):
                continue
            try:
                sub = _parse_fields(bytes(raw), {1, 2, 3, 4, 5})
            except ValueError:
                text = bytes(raw).decode('utf-8', errors='ignore').strip()
                if text and all(ord(c) >= 0x20 or c in '\n\r\t' for c in text):
                    parts.append(text)
                continue
            for sk in (1, 2, 3):
                sraw = _first_bytes(sub, sk)
                if sraw:
                    stext = sraw.decode('utf-8', errors='ignore').strip()
                    if stext and all(ord(c) >= 0x20 or c in '\n\r\t' for c in stext):
                        parts.append(stext)
                        break
    return ' '.join(parts)


def _extract_user_input(slot_bytes: bytes) -> tuple[str, tuple[str, ...]]:
    """Return (public_text, media_mime_types) from USER_INPUT slot (field 19).

    Native protobuf schema (verified against Antigravity Desktop trajectories):
    - field 2: plain UTF-8 user_response body
    - field 3: repeated structured TextOrScopeItem
    - field 9: repeated Media (field 1 = mime_type, field 5 = uri; uri is never emitted)
    """
    fields = _parse_fields(slot_bytes, {2, 3, 9})
    text = _first_bytes(fields, 2).decode('utf-8', errors='replace')
    if not text and fields.get(3):
        pieces = [_extract_item_text(bytes(raw)) for raw in fields[3] if isinstance(raw, (bytes, bytearray))]
        text = ''.join(p for p in pieces if p)
    mimes = []
    for raw in fields.get(9, ()):
        if not isinstance(raw, (bytes, bytearray)):
            continue
        try:
            mf = _parse_fields(bytes(raw), {1})
            mime = _first_bytes(mf, 1).decode('ascii', errors='ignore').strip()
            if mime and _MIME_TYPE_RE.fullmatch(mime):
                mimes.append(mime)
        except ValueError:
            continue
    return text, tuple(mimes)


def _extract_planner_response(slot_bytes: bytes) -> str:
    """Return public assistant response text from PLANNER_RESPONSE slot (field 20).

    Explicitly reads ONLY field 8 (modified_response) and field 1 (response).
    NEVER reads field 3 (thinking) or field 9 (thinking_signature).
    """
    fields = _parse_fields(slot_bytes, {1, 8})
    raw = _first_bytes(fields, 8) or _first_bytes(fields, 1)
    return raw.decode('utf-8', errors='replace') if raw else ''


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
        sql = (
            f"SELECT idx, step_type, {'status' if has_status else '3'}, "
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
                payload = _parse_fields(bytes(raw_payload), {5, 19, 20})
                meta_bytes = bytes(raw_meta) if isinstance(raw_meta, (bytes, bytearray)) else _first_bytes(payload, 5)
                ts, source = _timestamp_from_meta(meta_bytes)
                if step_type == 14:
                    slot = _first_bytes(payload, 19)
                    if not slot:
                        continue
                    # Require explicit USER_EXPLICIT (4); never promote missing/unverified source (0).
                    if source != 4:
                        if source == 0:
                            warnings.add('unverified_source_omitted')
                        continue
                    text, mimes = _extract_user_input(slot)
                    if not text.strip():
                        if mimes:
                            text = _attachment_placeholder(mimes)
                        else:
                            continue
                    if has_status and status not in (3, 5):
                        if status in (1, 2):
                            warnings.add('unfinished_messages_omitted')
                        else:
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
                    text = _extract_planner_response(slot)
                    if not text.strip():
                        continue
                    if has_status and status not in (3, 5):
                        if status in (1, 2):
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
