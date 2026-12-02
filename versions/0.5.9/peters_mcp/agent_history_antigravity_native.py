"""Invariant-driven verifier for Antigravity Desktop native SQLite-v1 trajectories.

Security boundary enforced (fail-closed):
1. Three-way identity & workspace agreement: conversation_summaries.db ==
   trajectory_meta == trajectory_metadata_blob (cascade_id, project_id, all
   workspace URIs + git roots; zero parent_references, zero battle_mode_infos,
   top-level nesting_depth == 0, killed == 0, local desktop source == 1).
2. Zero dynamic workspace overrides, prompt overrides, or non-desktop agent
   specs across USER_INPUT.{12,13,18}, executor_metadata.{10,16,17}, and
   gen_metadata.3 (planner).
3. Dual-track visible message integrity: every public message (USER_INPUT /
   PLANNER_RESPONSE) matches 1-to-1 between native SQLite steps and the paired
   transcript(s), including Checkpoint-cleared (status=5) steps via USER_INPUT.3
   items and PLANNER_RESPONSE text; non-public steps never emit visible text.
4. Full child-subagent containment: every referenced or linked child subagent
   must belong to the same parent, project and workspaces, must not be denied,
   must accept no external USER_INPUT, and must carry no workspace overrides.
5. TOCTOU stability: index, trajectory DB stamps, and transcripts are rechecked
   before binding the final projection.
"""

from collections import Counter, OrderedDict
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import struct
import unicodedata
from urllib.parse import unquote_to_bytes, urlsplit

from .agent_history_source import _stamp
from .catalog import AccessError


MAX_STEPS = 50_000
MAX_BLOB = 8 * 1024 * 1024
MAX_GEN_BLOB = 32 * 1024 * 1024
_MAX_CAPTURE_CACHE = 32
_MAX_CAPTURE_CACHE_BYTES = 16 * 1024 * 1024
_CAPTURE_CACHE = OrderedDict()
_CAPTURE_CACHE_BYTES = 0
SOURCE_NAMES = {2: 'MODEL', 4: 'USER_EXPLICIT', 5: 'SYSTEM'}
STEP_NAMES = {14: 'USER_INPUT', 15: 'PLANNER_RESPONSE', 17: 'ERROR_MESSAGE',
              23: 'CHECKPOINT', 101: 'SYSTEM_MESSAGE', 132: 'GENERIC'}
STEP_SLOTS = {14: 19, 15: 20, 17: 24, 101: 114, 132: 140}
STEP_SOURCES = {14: 4, 15: 2, 17: 5, 101: 5, 132: 2}
MCP_NAME = re.compile(rb'[A-Za-z0-9_-]{1,128}')
_SLASH_CMD_NAME = re.compile(rb'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')
_MIME_TYPE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}\Z')
_USER_REQUEST_WRAP = re.compile(rb'\A<USER_REQUEST>\n(.*?)\n</USER_REQUEST>', re.DOTALL)
_RESPONSE_LANG_FORBIDDEN = frozenset('/\\:<>\x00')
NORMAL_TERMINATION_REASON = 4
# Legitimate Antigravity 2.33-2.36 non-normal ExecutorTerminationReason values:
# 1=ERROR, 2=USER_CANCELED, 3=MAX_INVOCATIONS, 6=MAX_FORCED_INVOCATIONS,
# 7=EARLY_CONTINUE, 8=TERMINAL_STEP_TYPE, 11=MAX_TOKEN_BUDGET_EXCEEDED.
# 0=UNSPECIFIED, 9=TERMINAL_CUSTOM_HOOK, 10=INJECTED_RESPONSE, 12=CHAINED
# and any unknown enum value remain strictly fail-closed.
NON_NORMAL_TERMINATION_REASONS = frozenset({1, 2, 3, 6, 7, 8, 11})
RESOLUTION_POLICY_VALUES = frozenset({0, 1, 2})
# .exa.cortex_pb.CustomizationInheritanceMode (2.36+): allow only UNSPECIFIED (0)
# and NONE (2); ALL (1) and REPO_AND_ORG (3) remain fail-closed until org-level
# inheritance provenance is independently verified.
CUSTOMIZATION_INHERITANCE_MODES = frozenset({0, 2})
# .exa.cortex_pb.SensitivityLevel (ExecutorMetadata.19): allow UNSPECIFIED (0) and
# STANDARD (1); REDACTED (2), RESTRICTED (3), and any unknown values remain
# strictly fail-closed so elevated-sensitivity turns are never delivered externally.
SAFE_SENSITIVITY_LEVELS = frozenset({0, 1})
NON_ZERO_INVOCATION_TERMINATIONS = frozenset({3, 6, 7, 8, 11})


def _gen_blob_limit():
    return max(MAX_BLOB, MAX_GEN_BLOB) if MAX_BLOB >= 8 * 1024 * 1024 else MAX_BLOB


class EvidenceIssue(Exception):
    """A fixed diagnostic code, safe for the local operator."""

    def __init__(self, reason='native_format_unverified', detail=''):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def require(condition, reason='native_format_unverified', detail=''):
    if not condition:
        raise EvidenceIssue(reason, detail)


@dataclass(frozen=True)
class Assessment:
    state: str
    reason: str
    steps: int = 0
    executions: int = 0
    invocations: int = 0
    revision: str = ''
    detail: str = ''


def _varint(data, offset):
    value = 0
    for shift in range(0, 70, 7):
        require(offset < len(data))
        part = data[offset]
        offset += 1
        require(shift != 63 or part <= 1)
        value |= (part & 127) << shift
        if part < 128:
            require(shift == 0 or part != 0)
            return value, offset
    raise EvidenceIssue('native_format_unverified')


class Fields:
    """Keep only requested protobuf fields. Never decode prompt or reasoning blobs."""

    def __init__(self, data, wanted, *, allowed=None, max_bytes=None, path=''):
        require(isinstance(data, (bytes, memoryview)))
        limit = MAX_BLOB if max_bytes is None else max_bytes
        if len(data) > limit:
            raise AccessError('The native trajectory exceeds the field limit.', code='resource_exhausted')
        data = memoryview(data)
        self.selected = {}
        offset = 0
        count = 0
        while offset < len(data):
            count += 1
            require(count <= MAX_STEPS)
            key, offset = _varint(data, offset)
            number, wire = key >> 3, key & 7
            require(0 < number < 2**29)
            if allowed is not None:
                require(
                    number in allowed,
                    'native_lineage_or_workspace_override',
                    f'{path}.{number}' if path else f'field.{number}',
                )
            if wire == 0:
                value, offset = _varint(data, offset)
            else:
                require(wire in (1, 2, 5))
                if wire == 2:
                    length, offset = _varint(data, offset)
                else:
                    length = 8 if wire == 1 else 4
                end = offset + length
                require(end <= len(data))
                value = data[offset:end]
                offset = end
            if number in wanted:
                self.selected.setdefault(number, []).append((wire, value))

    def many(self, number, wire=2, *, reason='native_format_unverified', detail=''):
        items = self.selected.get(number, ())
        require(all(kind == wire for kind, _ in items), reason, detail)
        return tuple(value for _, value in items)

    def one(self, number, wire=2, default=None, *, reason='native_format_unverified', detail=''):
        items = self.many(number, wire, reason=reason, detail=detail)
        require(len(items) <= 1, reason, detail)
        return items[0] if items else default


def _uuid(raw):
    from .agent_history_antigravity import _native_id
    require(isinstance(raw, memoryview) and len(raw) == 36)
    value = bytes(raw).decode('ascii', errors='replace')
    require(_native_id(value))
    return value


def _try_uuid(raw):
    from .agent_history_antigravity import _native_id
    if not isinstance(raw, (bytes, memoryview)) or len(raw) != 36:
        return None
    try:
        value = bytes(raw).decode('ascii')
    except UnicodeError:
        return None
    return value if _native_id(value) else None


def _path(raw):
    from .agent_history_antigravity import _local_workspace
    require(isinstance(raw, (str, memoryview)), 'native_workspace_invalid')
    if isinstance(raw, memoryview):
        require(len(raw) <= 4096, 'native_workspace_invalid')
        try:
            raw = bytes(raw).decode('utf-8')
        except UnicodeError:
            raise EvidenceIssue('native_workspace_invalid') from None
    path = _local_workspace(raw)
    require(path is not None, 'native_workspace_invalid')
    return path


def _digest(digest, *values):
    for value in values:
        digest.update(struct.pack('>Q', len(value)))
        digest.update(value)


def _database_stamps(root, relative):
    files = []
    for path in root._sqlite_files(relative):
        with root.open(path) as stream:
            files.append((path, _stamp(os.fstat(stream.fileno()))))
    return tuple(files)


def _schema(db, tables):
    values = db.execute('SELECT name, type FROM sqlite_schema WHERE name IN ('
                        + ','.join('?' for _ in tables) + ')', tuple(tables))
    require(dict(values) == dict.fromkeys(tables, 'table'))


def _index_claim(db, thread):
    from .agent_history_antigravity import INDEX_VERSION, MAX_INDEX_FIELD_CHARS, _timestamp
    require(db.execute('PRAGMA user_version').fetchone() == (INDEX_VERSION,))
    _schema(db, ('conversation_summaries', 'conversation_parents'))
    rows = db.execute('SELECT substr(workspace_uris,1,?), substr(project_id,1,37), '
                      'parent_conversation_id, nesting_depth, step_count, not_fully_idle, killed, status, '
                      'substr(title,1,500), substr(last_modified_time,1,65) '
                      'FROM conversation_summaries WHERE conversation_id=? LIMIT 2',
                      (MAX_INDEX_FIELD_CHARS + 1, thread.native_id)).fetchall()
    require(len(rows) == 1, 'native_index_mismatch')
    raw, project, parent, depth, count, busy, killed, status, title, updated = rows[0]
    require((title if isinstance(title, str) else '') == thread.title and _timestamp(updated) == thread.updated_at,
            'native_capture_changed')
    require(not parent and depth == 0 and not thread.ancestors and not db.execute(
        'SELECT 1 FROM conversation_parents WHERE conversation_id=? LIMIT 1', (thread.native_id,)).fetchone(),
        'native_parent_history_unverified')
    if type(count) is int and count > MAX_STEPS:
        raise AccessError('The native trajectory exceeds the step limit.', code='resource_exhausted')
    require(type(count) is int and 0 < count and type(busy) is int and busy in (0, 1) and killed == 0
            and status in ('CASCADE_RUN_STATUS_IDLE', 'CASCADE_RUN_STATUS_RUNNING'),
            'native_snapshot_not_committed')
    require(project == thread.native_project_id and isinstance(raw, str) and len(raw) <= MAX_INDEX_FIELD_CHARS,
            'native_index_mismatch')
    try:
        uris = json.loads(raw)
    except (ValueError, RecursionError):
        raise EvidenceIssue('native_workspace_invalid') from None
    require(isinstance(uris, list) and 0 < len(uris) <= 64, 'native_workspace_invalid')
    paths = tuple(_path(uri) for uri in uris)
    require(len(set(paths)) == len(paths) and set(paths) == set(thread.contexts), 'native_index_mismatch')
    return set(paths), count, busy, status == 'CASCADE_RUN_STATUS_RUNNING'


def _trajectory(db, thread, workspaces, digest):
    require(db.execute('PRAGMA user_version').fetchone() == (1,))
    _schema(db, ('trajectory_meta', 'trajectory_metadata_blob', 'parent_references', 'battle_mode_infos',
                 'steps', 'executor_metadata', 'gen_metadata'))
    require(not db.execute('SELECT 1 FROM parent_references LIMIT 1').fetchone()
            and not db.execute('SELECT 1 FROM battle_mode_infos LIMIT 1').fetchone(),
            'native_parent_history_unverified')
    rows = db.execute('SELECT substr(trajectory_id,1,37),substr(cascade_id,1,37),trajectory_type,source '
                      'FROM trajectory_meta LIMIT 2').fetchall()
    from .agent_history_antigravity import _native_id
    require(len(rows) == 1 and _native_id(rows[0][0])
            and rows[0][1:] == (thread.native_id, 4, 1), 'native_source_identity_mismatch')
    trajectory = rows[0][0]
    rows = db.execute('SELECT id,substr(data,1,?) FROM trajectory_metadata_blob LIMIT 2', (MAX_BLOB + 1,)).fetchall()
    require(len(rows) == 1 and rows[0][0] == 'main')
    raw = rows[0][1]
    metadata = Fields(raw, {1, 2, 3, 6, 7, 18})
    _uuid(metadata.one(3))  # Native initialization_state_id.
    birth = _epoch(metadata.one(2))
    require(_uuid(metadata.one(6)) == thread.native_id and _uuid(metadata.one(18)) == thread.native_project_id,
            'native_source_identity_mismatch')
    folders = []
    git_roots = set()
    entries = metadata.many(1)
    uris = metadata.many(7)
    require(0 < len(entries) <= 64 and len(entries) == len(uris), 'native_workspace_invalid')
    for entry in entries:
        workspace = Fields(entry, {1, 2})
        folders.append(_path(workspace.one(1)))
        git_root = workspace.one(2)
        if git_root is not None:
            git_roots.add(_path(git_root))
    require(len(workspaces) == len(entries) and workspaces == set(folders) == {_path(uri) for uri in uris},
            'native_workspace_conflict')
    _digest(digest, trajectory.encode(), thread.native_id.encode(), raw)
    return trajectory, tuple(sorted(workspaces | git_roots)), birth


def _epoch(raw):
    stamp = Fields(raw, {1, 2})
    seconds = stamp.one(1, 0)
    nanos = stamp.one(2, 0, 0)
    require(type(seconds) is int and 0 < seconds < 253402300800 and nanos < 10**9)
    return seconds, nanos


def _step_completion(meta, kind, status, created):
    """Use recorded execution and terminal times, including work after step creation."""
    phases = [created]
    for field in (6, 7, 8):
        value = meta.one(field)
        if value is not None:
            phases.append(_epoch(value))
    require(phases == sorted(phases), 'native_step_time_mismatch')
    raw_transitions = meta.one(26)
    transitions = Fields(raw_transitions, {1}).many(1) if raw_transitions is not None else ()
    if status == 3 and kind in STEP_SLOTS:
        require(len(transitions) >= 1, 'native_step_time_mismatch')
        previous = created
        last_state = None
        for raw in transitions:
            step = Fields(raw, {1, 2})
            observed = _epoch(step.one(2))
            require(observed >= previous, 'native_step_time_mismatch')
            previous = observed
            last_state = step.one(1, 0)
        require(last_state == 3 and previous >= phases[-1], 'native_step_time_mismatch')
        return previous
    latest = phases[-1]
    for raw in transitions:
        step = Fields(raw, {1, 2})
        ts_raw = step.one(2)
        if ts_raw is not None:
            ts = _epoch(ts_raw)
            if ts > latest:
                latest = ts
    return latest


def _check_bool_field(fields, number, path):
    value = fields.one(number, 0, reason='native_lineage_or_workspace_override', detail=f'{path}.{number}')
    if value is not None:
        require(value in (0, 1), 'native_lineage_or_workspace_override', f'{path}.{number}={value}')


def _check_int32_field(fields, number, path, *, maximum=2**31 - 1):
    value = fields.one(number, 0, reason='native_lineage_or_workspace_override', detail=f'{path}.{number}')
    if value is not None:
        require(0 <= value <= maximum, 'native_lineage_or_workspace_override', f'{path}.{number}={value}')


def _check_enum_field(fields, number, valid_values, path):
    value = fields.one(number, 0, reason='native_lineage_or_workspace_override', detail=f'{path}.{number}')
    if value is not None:
        require(value in valid_values, 'native_lineage_or_workspace_override', f'{path}.{number}={value}')


def _check_response_language(raw, path):
    if raw is None:
        return
    require(isinstance(raw, memoryview) and len(raw) <= 64,
            'native_lineage_or_workspace_override', path)
    try:
        text = bytes(raw).decode('utf-8')
    except UnicodeError:
        raise EvidenceIssue('native_lineage_or_workspace_override', path) from None
    require(
        all(
            unicodedata.category(ch)[0] != 'C'
            and unicodedata.category(ch) not in ('Zl', 'Zp')
            and ch not in _RESPONSE_LANG_FORBIDDEN
            for ch in text
        ),
        'native_lineage_or_workspace_override',
        path,
    )


def _check_media_compression(raw, path):
    if raw is None:
        return
    cfg = Fields(raw, {1, 2, 3, 4}, allowed={1, 2, 3, 4}, path=path)
    for number in (1, 2, 3, 4):
        _check_int32_field(cfg, number, path)


def _check_model_or_alias(raw, path):
    if raw is None:
        return
    cfg = Fields(raw, {1, 2}, allowed={1, 2}, path=path)
    require(not (1 in cfg.selected and 2 in cfg.selected),
            'native_lineage_or_workspace_override', f'{path}.oneof')
    for number in (1, 2):
        _check_int32_field(cfg, number, path)


def _check_plan_execute(raw, path):
    if raw is None:
        return
    cfg = Fields(raw, {1}, allowed={1}, path=path)
    _check_int32_field(cfg, 1, path)


def _check_component_resolution_policy(raw, path):
    if raw is None:
        return
    # Closed ComponentResolutionPolicy: {1: unknown_component_policy, 2: empty_component_policy}
    # each strictly in ResolutionPolicy {0: UNSPECIFIED, 1: IGNORE, 2: ERROR}.
    policy = Fields(raw, {1, 2}, allowed={1, 2}, path=path)
    _check_enum_field(policy, 1, RESOLUTION_POLICY_VALUES, path)
    _check_enum_field(policy, 2, RESOLUTION_POLICY_VALUES, path)


def _check_declarative_mixin(raw, path):
    if raw is None:
        return
    # Redline fields 1 (providers) and 12 (resolved_customizations) remain strictly fail-closed.
    mixin = Fields(raw, {9, 10}, allowed={2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, path=path)
    _check_component_resolution_policy(
        mixin.one(9, reason='native_lineage_or_workspace_override', detail=f'{path}.9'),
        f'{path}.9',
    )
    _check_bool_field(mixin, 10, path)


def _check_customization_discovery(raw, path):
    if raw is None:
        return
    # Redline fields 3..11 (mcp, plugins, profiles, override_workspace_path, rules,
    # agent_path, hooks, plugin_name, workflows) remain strictly fail-closed.
    disc = Fields(raw, {14}, allowed={1, 2, 12, 14}, path=path)
    _check_enum_field(disc, 14, CUSTOMIZATION_INHERITANCE_MODES, path)


def _check_tool_config(raw, path):
    if raw is None:
        return
    # Redline fields such as 22 (description_override_map), 37 (workspace_api),
    # and 47 (skill_search) remain strictly fail-closed.
    tool = Fields(
        raw,
        {29, 43, 46, 49, 50, 51},
        allowed={2, 4, 5, 8, 10, 11, 13, 16, 19, 23, 25, 29, 31, 32,
                 33, 36, 39, 41, 42, 43, 46, 48, 49, 50, 51, 54, 56, 57},
        path=path,
    )
    for number in (29, 46, 49, 50, 51):
        _check_bool_field(tool, number, path)
    _check_int32_field(tool, 43, path)


def _planner(raw, *, child=False, path='planner'):
    if raw is None:
        return
    if child:
        # Built-in subagents (browser, research, self) have distinct non-security
        # tool/model configs. Strictly forbid prompt overrides, workspace path
        # overrides (42.11), and discovery root overrides (57.6).
        value = Fields(raw, {41, 42, 57})
        require(value.one(41) is None, 'native_prompt_override_unverified', f'{path}.41')
        override = value.one(42)
        if override is not None:
            override_fields = Fields(override, {11})
            require(not override_fields.many(11), 'native_dynamic_workspace_history_unverified', f'{path}.42.11')
        discovery = value.one(57)
        if discovery is not None:
            disc_fields = Fields(discovery, {6})
            require(not disc_fields.many(6), 'native_dynamic_workspace_history_unverified', f'{path}.57.6')
        return
    # Parent desktop trajectories preserve strict fail-closed checks on every redline
    # field (2/26/36/44 alternate planners, 27 custom_model_info_override, 39/40 custom_agent,
    # 41 prompt overrides, 42 customization_config, 54 loop_error_model_message,
    # 56 completion_config_override) while validating audited harmless 2.33-2.36 fields.
    value = Fields(
        raw,
        {13, 14, 15, 25, 41, 42, 46, 48, 55, 57, 60, 61},
        allowed={
            1, 6, 7, 13, 14, 15, 21, 25, 28, 30, 32, 33, 35, 37,
            41, 42, 43, 46, 47, 48, 51, 53, 55, 57, 58, 59, 60, 61,
        },
        path=path,
    )
    require(value.one(41) is None, 'native_prompt_override_unverified', f'{path}.41')
    require(value.one(42) is None, 'native_dynamic_workspace_history_unverified', f'{path}.42')
    _check_int32_field(value, 14, path)
    _check_model_or_alias(
        value.one(15, reason='native_lineage_or_workspace_override', detail=f'{path}.15'),
        f'{path}.15',
    )
    for number in (25, 48, 55):
        _check_bool_field(value, number, path)
    _check_plan_execute(
        value.one(60, reason='native_lineage_or_workspace_override', detail=f'{path}.60'),
        f'{path}.60',
    )
    _check_response_language(
        value.one(61, reason='native_lineage_or_workspace_override', detail=f'{path}.61'),
        f'{path}.61',
    )
    _check_customization_discovery(
        value.one(57, reason='native_lineage_or_workspace_override', detail=f'{path}.57'),
        f'{path}.57',
    )
    _check_declarative_mixin(
        value.one(46, reason='native_lineage_or_workspace_override', detail=f'{path}.46'),
        f'{path}.46',
    )
    _check_tool_config(
        value.one(13, reason='native_lineage_or_workspace_override', detail=f'{path}.13'),
        f'{path}.13',
    )


def _no_dynamic(config, *, child=False, path='cascade_config'):
    if config is not None:
        if child:
            value = Fields(config, {1, 12})
        else:
            value = Fields(
                config,
                {1, 6, 8, 10, 12, 14},
                allowed={1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
                path=path,
            )
            for number in (6, 8, 10):
                _check_bool_field(value, number, path)
            _check_media_compression(
                value.one(14, reason='native_lineage_or_workspace_override', detail=f'{path}.14'),
                f'{path}.14',
            )
        require(not value.many(12), 'native_dynamic_workspace_history_unverified', f'{path}.12')
        _planner(value.one(1), child=child, path=f'{path}.1')


def _desktop_spec(raw):
    # CustomAgentSpec supports explicit workspace_paths, active-workspace
    # selection and nested config/prompt overrides. Accept only the desktop
    # interactive default agent, positively identified on both sides of a run.
    only_builtin = Fields(raw, {3}, allowed={3})
    builtin = Fields(only_builtin.one(3), {1}, allowed={1})
    default = Fields(builtin.one(1), {1, 3, 5}, allowed={1, 3, 5})
    require(default.one(1, 0, 0) in (0, 1) and default.one(3, 0) == 1 and default.one(5, 0) == 3,
            'native_desktop_agent_unverified')
    return hashlib.sha256(raw).digest()


def _validate_artifact_comments(raw_comments, text):
    """Validate repeated exa.codeium_common_pb.ArtifactComment entries against transcript text."""
    comments = []
    approved = False
    for item_raw in raw_comments:
        comment_f = Fields(item_raw, {1, 4, 5, 6, 7, 8})
        uri_mv = comment_f.one(1)
        require(uri_mv is not None and len(uri_mv) > 0, 'native_visible_message_mismatch')
        uri = bytes(uri_mv)
        try:
            uri_str = uri.decode('utf-8')
        except UnicodeError:
            raise EvidenceIssue('native_visible_message_mismatch') from None
        require(uri_str.startswith('file:///'), 'native_visible_message_mismatch')
        require(uri in text, 'native_visible_message_mismatch')
        comment_mv = comment_f.one(4)
        if comment_mv is not None and len(comment_mv) > 0:
            comment_bytes = bytes(comment_mv)
            try:
                comment_str = comment_bytes.decode('utf-8')
            except UnicodeError:
                raise EvidenceIssue('native_visible_message_mismatch') from None
            require(comment_bytes in text, 'native_visible_message_mismatch')
            comments.append(comment_str)
        status_val = comment_f.one(7, 0)
        if status_val is not None:
            require(type(status_val) is int and 0 <= status_val <= 4, 'native_visible_message_mismatch')
            if status_val == 1:
                approved = True
    return comments, approved


def _artifact_comment_public_text(comments, approved):
    if comments:
        joined = '\n'.join(comments)
        return f'[User approved artifact]\n{joined}' if approved else joined
    return '[User approved artifact]' if approved else '[Artifact comment submitted]'


def _decode_utf8_no_ctrl(raw, *, allow_newlines=False, reason='native_visible_message_mismatch', detail=''):
    require(raw is not None and len(raw) > 0, reason, detail)
    try:
        text = bytes(raw).decode('utf-8')
    except UnicodeError:
        raise EvidenceIssue(reason, detail) from None
    for ch in text:
        code = ord(ch)
        if code == 0x7f or (code < 0x20 and not (allow_newlines and ch in '\n\r\t')):
            raise EvidenceIssue(reason, detail)
    return text


def _decode_local_file_uri_bytes(raw_uri, *, detail=''):
    uri_str = _decode_utf8_no_ctrl(raw_uri, reason='native_unsupported_scope_item', detail=detail)
    require(len(uri_str) <= 4096 and uri_str.startswith('file:///'), 'native_unsupported_scope_item', detail)
    try:
        parts = urlsplit(uri_str)
        if parts.netloc or parts.query or parts.fragment or re.search(r'%(?![0-9a-fA-F]{2})', parts.path):
            raise EvidenceIssue('native_unsupported_scope_item', detail)
        decoded = unquote_to_bytes(parts.path).decode('utf-8')
    except (ValueError, UnicodeError):
        raise EvidenceIssue('native_unsupported_scope_item', detail) from None
    if not decoded.startswith('/') or decoded.startswith('//') or '\\' in decoded:
        raise EvidenceIssue('native_unsupported_scope_item', detail)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in decoded):
        raise EvidenceIssue('native_unsupported_scope_item', detail)
    if '..' in PurePosixPath(decoded).parts:
        raise EvidenceIssue('native_unsupported_scope_item', detail)
    return decoded.encode('utf-8')


_MAX_USER_ITEMS = 256
_MAX_SCOPE_TOKENS_PER_ITEM = 16
_MAX_ITEM_MATCH_STATES = 4096


def _render_slash_command_scope_item(raw, *, builtin_skills_root=None):
    # ContextScopeItem.27 -> SlashCommandScopeItem: strictly allow only field 1 (info);
    # reject unaudited field 2 (argument_values) or any unknown field.
    try:
        cmd = Fields(raw, {1}, allowed={1}, path='scope_item.27')
        info_raw = cmd.one(1)
        require(info_raw is not None, 'native_unsupported_scope_item', 'scope_item.27.1')
        # Peek SlashCommandInfo.3 (SlashCommandType):
        # - 1 (SYSTEM, e.g. /compact, /plan): strictly allow {1, 3, 4} (forbid model_facing_text & 5..8).
        # - 2 (SKILL, e.g. /generative_ui): strictly allow {1, 2, 3, 4, 5}, requiring:
        #   (a) definition_path strictly under <antigravity_root>/builtin/skills/<folder>/SKILL.md
        #       with folder matching the declared command name (zero disk reads), AND
        #   (b) mandatory exact built-in <SKILL> pointer template in model_facing_text.
        probe = Fields(info_raw, {3}, allowed={1, 2, 3, 4, 5}, path='scope_item.27.1')
        cmd_type = probe.one(3, 0)
        if cmd_type == 1:
            info = Fields(info_raw, {1, 3, 4}, allowed={1, 3, 4}, path='scope_item.27.1')
        elif cmd_type == 2:
            info = Fields(info_raw, {1, 2, 3, 4, 5}, allowed={1, 2, 3, 4, 5}, path='scope_item.27.1')
        else:
            raise EvidenceIssue('native_unsupported_scope_item', 'scope_item.27.1.3')
    except EvidenceIssue as exc:
        if exc.reason == 'native_lineage_or_workspace_override':
            raise EvidenceIssue('native_unsupported_scope_item', exc.detail) from None
        raise
    name_mv = info.one(1)
    require(name_mv is not None and _SLASH_CMD_NAME.fullmatch(bytes(name_mv)) is not None,
            'native_unsupported_scope_item', 'scope_item.27.1.1')
    name_str = bytes(name_mv).decode('ascii')
    icon_mv = info.one(4)
    if icon_mv is not None and len(icon_mv) > 0:
        _decode_utf8_no_ctrl(icon_mv, reason='native_unsupported_scope_item', detail='scope_item.27.1.4')
    if cmd_type == 2:
        def_mv = info.one(5)
        def_path = _decode_utf8_no_ctrl(def_mv, reason='native_unsupported_scope_item', detail='scope_item.27.1.5')
        def_posix = PurePosixPath(def_path)
        require(
            def_path.startswith('/') and not def_path.startswith('//') and '\\' not in def_path
            and '..' not in def_posix.parts and def_posix.name == 'SKILL.md' and len(def_posix.parts) >= 5,
            'native_unsupported_scope_item', 'scope_item.27.1.5',
        )
        folder = def_posix.parent.name
        require(
            bool(folder) and folder.replace('_', '-') == name_str.replace('_', '-'),
            'native_unsupported_scope_item', 'scope_item.27.1.5',
        )
        if builtin_skills_root is not None:
            require(
                def_posix.parent.parent == PurePosixPath(str(builtin_skills_root)),
                'native_unsupported_scope_item', 'scope_item.27.1.5',
            )
        else:
            require(
                def_posix.parts[-4:-2] == ('builtin', 'skills'),
                'native_unsupported_scope_item', 'scope_item.27.1.5',
            )
        mft_mv = info.one(2)
        require(mft_mv is not None and len(mft_mv) > 0, 'native_unsupported_scope_item', 'scope_item.27.1.2')
        mft_str = _decode_utf8_no_ctrl(
            mft_mv, allow_newlines=True,
            reason='native_unsupported_scope_item', detail='scope_item.27.1.2',
        )
        expected_mft = (
            f'<SKILL>The user requested you read and use the "{name_str}" skill. '
            f'The path to the skill file is:\n{def_path}</SKILL>'
        )
        require(mft_str == expected_mft, 'native_unsupported_scope_item', 'scope_item.27.1.2')
    return (b'/' + bytes(name_mv),)


def _render_link_scope_item(raw):
    # ContextScopeItem.29 -> LinkScopeItem: closed read-only metadata {1: url, 2: title, 3: description, 4: display_label, 5: provider}.
    try:
        link = Fields(raw, {1, 2, 3, 4, 5}, allowed={1, 2, 3, 4, 5}, path='scope_item.29')
    except EvidenceIssue as exc:
        if exc.reason == 'native_lineage_or_workspace_override':
            raise EvidenceIssue('native_unsupported_scope_item', exc.detail) from None
        raise
    title_str = _decode_utf8_no_ctrl(link.one(2), reason='native_unsupported_scope_item', detail='scope_item.29.2')
    label_str = _decode_utf8_no_ctrl(link.one(4), reason='native_unsupported_scope_item', detail='scope_item.29.4')
    for fn in (1, 3, 5):
        mv = link.one(fn)
        if mv is not None and len(mv) > 0:
            _decode_utf8_no_ctrl(mv, allow_newlines=(fn == 3),
                                 reason='native_unsupported_scope_item', detail=f'scope_item.29.{fn}')
    return (b'@[' + label_str.encode('utf-8') + b':' + title_str.encode('utf-8') + b']',)


def _render_path_scope_item(raw, *, field_no):
    # ContextScopeItem.{1: file, 2: directory} -> PathScopeItem: closed path-reference metadata {1..6}, zero file content.
    # Require every present representation (URI, absolute path, and workspace-relative maps) to resolve
    # to the exact same canonical POSIX target path (fail closed on contradictory spellings).
    path = f'scope_item.{field_no}'
    try:
        item = Fields(raw, {1, 2, 3, 4, 5, 6}, allowed={1, 2, 3, 4, 5, 6}, path=path)
    except EvidenceIssue as exc:
        if exc.reason == 'native_lineage_or_workspace_override':
            raise EvidenceIssue('native_unsupported_scope_item', exc.detail) from None
        raise
    for num_field in (3, 4):
        val = item.one(num_field, 0)
        if val is not None:
            require(type(val) is int and 0 <= val < 2**63, 'native_unsupported_scope_item', f'{path}.{num_field}')
    tokens = []
    canonical_target = None
    uri_mv = item.one(5)
    if uri_mv is not None:
        decoded_path = _decode_local_file_uri_bytes(uri_mv, detail=f'{path}.5')
        canonical_target = PurePosixPath(decoded_path.decode('utf-8'))
        tokens.append(b'@[' + decoded_path + b']')
    abs_mv = item.one(1)
    if abs_mv is not None:
        abs_str = _decode_utf8_no_ctrl(abs_mv, reason='native_unsupported_scope_item', detail=f'{path}.1')
        abs_target = PurePosixPath(abs_str)
        require(abs_str.startswith('/') and not abs_str.startswith('//') and '\\' not in abs_str
                and '..' not in abs_target.parts,
                'native_unsupported_scope_item', f'{path}.1')
        if canonical_target is not None:
            require(abs_target == canonical_target, 'native_unsupported_scope_item', f'{path}.1')
        else:
            canonical_target = abs_target
        tokens.append(b'@[' + abs_str.encode('utf-8') + b']')
    for map_field in (6, 2):
        entries = item.many(map_field)
        if len(entries) > _MAX_SCOPE_TOKENS_PER_ITEM:
            raise AccessError('Antigravity path reference exceeds verification token limit.', code='resource_exhausted')
        for entry_raw in entries:
            try:
                ent = Fields(entry_raw, {1, 2}, allowed={1, 2}, path=f'{path}.{map_field}')
            except EvidenceIssue as exc:
                if exc.reason == 'native_lineage_or_workspace_override':
                    raise EvidenceIssue('native_unsupported_scope_item', exc.detail) from None
                raise
            k_mv = ent.one(1)
            v_mv = ent.one(2)
            require(k_mv is not None and len(k_mv) > 0, 'native_unsupported_scope_item', f'{path}.{map_field}.1')
            require(v_mv is not None and len(v_mv) > 0, 'native_unsupported_scope_item', f'{path}.{map_field}.2')
            if map_field == 6:
                ws_bytes = _decode_local_file_uri_bytes(k_mv, detail=f'{path}.6.1')
                ws_target = PurePosixPath(ws_bytes.decode('utf-8'))
            else:
                ws_str = _decode_utf8_no_ctrl(k_mv, reason='native_unsupported_scope_item', detail=f'{path}.2.1')
                ws_target = PurePosixPath(ws_str)
                require(ws_str.startswith('/') and not ws_str.startswith('//') and '\\' not in ws_str
                        and '..' not in ws_target.parts,
                        'native_unsupported_scope_item', f'{path}.2.1')
            rel_str = _decode_utf8_no_ctrl(v_mv, reason='native_unsupported_scope_item', detail=f'{path}.{map_field}.2')
            rel_posix = PurePosixPath(rel_str)
            require(not rel_str.startswith('/') and '\\' not in rel_str and '..' not in rel_posix.parts
                    and rel_str != '.',
                    'native_unsupported_scope_item', f'{path}.{map_field}.2')
            resolved_target = PurePosixPath(ws_target / rel_posix)
            if canonical_target is not None:
                require(resolved_target == canonical_target, 'native_unsupported_scope_item', f'{path}.{map_field}')
            else:
                canonical_target = resolved_target
            tokens.append(b'@[' + rel_str.encode('utf-8') + b']')
    unique_tokens = tuple(dict.fromkeys(tokens))
    if len(unique_tokens) > _MAX_SCOPE_TOKENS_PER_ITEM:
        raise AccessError('Antigravity path reference exceeds verification token limit.', code='resource_exhausted')
    require(bool(unique_tokens), 'native_unsupported_scope_item', path)
    return unique_tokens


# Registry of audited ContextScopeItem oneof handlers (extensible, fail-closed on unknown chips).
_SCOPE_ITEM_RENDERERS = {
    1: lambda raw, **_: _render_path_scope_item(raw, field_no=1),
    2: lambda raw, **_: _render_path_scope_item(raw, field_no=2),
    27: _render_slash_command_scope_item,
    29: lambda raw, **_: _render_link_scope_item(raw),
}


def _parse_user_items(raw_items, *, builtin_skills_root=None):
    """Parse CortexStepUserInput.3 (`TextOrScopeItem`) into ordered token choices (fail-closed, bounded)."""
    if len(raw_items) > _MAX_USER_ITEMS:
        raise AccessError('Antigravity structured user input exceeds verification item limit.', code='resource_exhausted')
    parsed = []
    for raw_item in raw_items:
        try:
            item_f = Fields(raw_item, {1, 2}, allowed={1, 2}, path='user_input.items')
        except EvidenceIssue as exc:
            if exc.reason == 'native_lineage_or_workspace_override':
                raise EvidenceIssue('native_unsupported_scope_item', exc.detail) from None
            raise
        text_mv = item_f.one(1)
        scope_mv = item_f.one(2)
        if text_mv is not None and scope_mv is None:
            parsed.append((False, (bytes(text_mv),)))
        elif scope_mv is not None and text_mv is None:
            try:
                scope_f = Fields(
                    scope_mv,
                    set(_SCOPE_ITEM_RENDERERS),
                    allowed=set(_SCOPE_ITEM_RENDERERS),
                    path='scope_item',
                )
            except EvidenceIssue as exc:
                if exc.reason == 'native_lineage_or_workspace_override':
                    raise EvidenceIssue('native_unsupported_scope_item', exc.detail) from None
                raise
            present = sorted(scope_f.selected.keys())
            require(len(present) == 1, 'native_unsupported_scope_item', 'scope_item.oneof')
            field_no = present[0]
            val_mv = scope_f.one(field_no)
            require(val_mv is not None, 'native_unsupported_scope_item', f'scope_item.{field_no}')
            tokens = _SCOPE_ITEM_RENDERERS[field_no](val_mv, builtin_skills_root=builtin_skills_root)
            parsed.append((True, tokens))
        else:
            raise EvidenceIssue('native_unsupported_scope_item', 'user_input.items.empty_or_both')
    return parsed


def _items_match_body(parsed_items, body):
    """Verify ordered byte-for-byte equivalence iteratively with strict state/work bounds (zero recursion)."""
    if not parsed_items:
        return False
    if len(parsed_items) > _MAX_USER_ITEMS:
        raise AccessError('Antigravity structured user input exceeds verification item limit.', code='resource_exhausted')
    has_scope = any(is_scope for is_scope, _ in parsed_items)
    if not has_scope:
        plain = [tokens[0] for _, tokens in parsed_items]
        if len(plain) == 1:
            return body == plain[0]
        return body in plain or body == b''.join(plain)

    target_len = len(body)
    positions = {0}
    work = 0
    for _, tokens in parsed_items:
        next_positions = set()
        for pos in positions:
            for tok in tokens:
                work += 1
                if work > _MAX_ITEM_MATCH_STATES:
                    raise AccessError('Antigravity structured user input exceeds verification budget.',
                                      code='resource_exhausted')
                if body.startswith(tok, pos):
                    next_pos = pos + len(tok)
                    if next_pos <= target_len:
                        next_positions.add(next_pos)
                        if len(next_positions) > _MAX_ITEM_MATCH_STATES:
                            raise AccessError('Antigravity structured user input exceeds verification budget.',
                                              code='resource_exhausted')
        if not next_positions:
            return False
        positions = next_positions
    return target_len in positions


def _extract_native_media(raw_media_list):
    """Validate SQLite CortexStepUserInput.9 (`Media`) entries and return `((mime_type, uri), ...)`."""
    pairs = []
    for raw_media in raw_media_list:
        media_f = Fields(raw_media, {1, 5})
        mime_str = _decode_utf8_no_ctrl(media_f.one(1), reason='native_visible_message_mismatch', detail='media.1')
        require(_MIME_TYPE_RE.fullmatch(mime_str) is not None, 'native_visible_message_mismatch', 'media.1')
        uri_str = _decode_utf8_no_ctrl(media_f.one(5), reason='native_visible_message_mismatch', detail='media.5')
        require(len(uri_str) <= 4096, 'native_visible_message_mismatch', 'media.5')
        pairs.append((mime_str, uri_str))
    return tuple(pairs)


def _attachment_only_public_text(media_pairs):
    """Deterministic, path-free placeholder for native SQLite-verified attachment-only user turns."""
    counts = Counter(mime for mime, _ in media_pairs)
    summary = ', '.join(f'{mime} x{cnt}' if cnt > 1 else mime for mime, cnt in sorted(counts.items()))
    return f'[Attachment-only user message (native-verified): {len(media_pairs)} attachment(s); {summary}]'


def _user_body(raw, text, *, status=3, transcript_media=(), builtin_skills_root=None):
    # Tolerate benign artifact comments (field 7) and attachment metadata (field 9)
    # while enforcing all workspace-override (12, 13) and desktop-spec (18) invariants.
    user = Fields(raw, {2, 3, 7, 9, 12, 13, 18})
    for number in (12, 13):
        _no_dynamic(user.one(number), path=f'user_input.{number}')
    # Validate wire integrity of attachment entries without opening local paths.
    raw_media = user.many(9)
    for attachment in raw_media:
        Fields(attachment, set())
    artifact_comments = user.many(7)
    raw_items = user.many(3)
    body_mv = user.one(2)
    spec_raw = user.one(18)

    if status == 5:
        # Checkpoint-compacted USER_INPUT: Antigravity clears field 2/12/13/18
        # while retaining field 3 items. Cross-check against transcript_full.
        spec = _desktop_spec(spec_raw) if spec_raw is not None else None
        parsed_items = _parse_user_items(raw_items, builtin_skills_root=builtin_skills_root) if raw_items else []
        has_scope = any(is_scope for is_scope, _ in parsed_items)
        if body_mv is not None and len(body_mv) > 0:
            body = bytes(body_mv)
            if parsed_items:
                require(_items_match_body(parsed_items, body), 'native_visible_message_mismatch')
            if body == text:
                try:
                    return False, body.decode('utf-8'), spec, True
                except UnicodeError:
                    raise EvidenceIssue('native_visible_message_mismatch') from None
            wrapped_match = _USER_REQUEST_WRAP.match(text)
            if wrapped_match:
                inner = wrapped_match.group(1)
                if inner == body:
                    try:
                        return True, body.decode('utf-8'), spec, True
                    except UnicodeError:
                        raise EvidenceIssue('native_visible_message_mismatch') from None
                # Restrict legacy slash-prefix suffix compatibility strictly to plain-text-only items;
                # structured scope items must match the complete public request byte-for-byte.
                if not has_scope and inner.startswith(b'/') and inner.endswith(body):
                    try:
                        return True, inner.decode('utf-8'), spec, True
                    except UnicodeError:
                        raise EvidenceIssue('native_visible_message_mismatch') from None
            if (text.startswith(b'Comments on artifact URI: ')
                    and (b'\n<USER_REQUEST>\n' + body + b'\n</USER_REQUEST>') in text):
                if artifact_comments:
                    _validate_artifact_comments(artifact_comments, text)
                try:
                    return True, body.decode('utf-8'), spec, True
                except UnicodeError:
                    raise EvidenceIssue('native_visible_message_mismatch') from None
            raise EvidenceIssue('native_visible_message_mismatch')

        if parsed_items:
            # Verify compacted items (plain text and/or audited scope chips) directly against transcript text.
            wrapped_match = _USER_REQUEST_WRAP.match(text)
            if wrapped_match:
                inner = wrapped_match.group(1)
                if _items_match_body(parsed_items, inner):
                    try:
                        return True, inner.decode('utf-8'), spec, True
                    except UnicodeError:
                        raise EvidenceIssue('native_visible_message_mismatch') from None
                # Also tolerate legacy compacted plain-text suffix after a slash-command prefix inside <USER_REQUEST>.
                if not has_scope:
                    joined = b''.join(toks[0] for _, toks in parsed_items)
                    if joined and inner.startswith(b'/') and inner.endswith(joined):
                        try:
                            return True, inner.decode('utf-8'), spec, True
                        except UnicodeError:
                            raise EvidenceIssue('native_visible_message_mismatch') from None
            elif _items_match_body(parsed_items, text):
                try:
                    return False, text.decode('utf-8'), spec, True
                except UnicodeError:
                    raise EvidenceIssue('native_visible_message_mismatch') from None
            elif text.startswith(b'Comments on artifact URI: ') and b'\n<USER_REQUEST>\n' in text and b'\n</USER_REQUEST>' in text:
                inner = text.split(b'\n<USER_REQUEST>\n', 1)[1].split(b'\n</USER_REQUEST>', 1)[0]
                if _items_match_body(parsed_items, inner):
                    if artifact_comments:
                        _validate_artifact_comments(artifact_comments, text)
                    try:
                        return True, inner.decode('utf-8'), spec, True
                    except UnicodeError:
                        raise EvidenceIssue('native_visible_message_mismatch') from None
            raise EvidenceIssue('native_visible_message_mismatch')

        # Hypothetical full-prune or artifact-approval compacted fallback (fail-closed on empty text + zero native media).
        require(bool(text), 'native_visible_message_mismatch')
        if text.startswith(b'Comments on artifact URI: ') and b'\n<USER_REQUEST>\n' in text and b'\n</USER_REQUEST>' in text:
            if artifact_comments:
                comments, approved = _validate_artifact_comments(artifact_comments, text)
                return True, _artifact_comment_public_text(comments, approved), spec, True
            inner = text.split(b'\n<USER_REQUEST>\n', 1)[1].split(b'\n</USER_REQUEST>', 1)[0]
            if inner:
                try:
                    return True, inner.decode('utf-8'), spec, True
                except UnicodeError:
                    raise EvidenceIssue('native_visible_message_mismatch') from None
            approved = b'The user has approved this document.' in text
            return True, _artifact_comment_public_text([], approved), spec, True
        wrapped_match = _USER_REQUEST_WRAP.match(text)
        extracted = wrapped_match.group(1) if wrapped_match else text
        require(bool(extracted), 'native_visible_message_mismatch')
        try:
            public = extracted.decode('utf-8')
        except UnicodeError:
            raise EvidenceIssue('native_visible_message_mismatch') from None
        return bool(wrapped_match), public, spec, True

    # Normal committed USER_INPUT (status == 3)
    spec = _desktop_spec(spec_raw)
    if body_mv is None or len(body_mv) == 0:
        if artifact_comments:
            # Artifact approval ("Proceed") or artifact-only comment without extra prompt text.
            require(not raw_items, 'native_visible_message_mismatch')
            comments, approved = _validate_artifact_comments(artifact_comments, text)
            require(text.startswith(b'Comments on artifact URI: ')
                    and b'\n<USER_REQUEST>\n\n</USER_REQUEST>' in text,
                    'native_visible_message_mismatch')
            return True, _artifact_comment_public_text(comments, approved), spec, False
        if raw_media:
            # Committed pure-attachment user turn: require independent 1-to-1 SQLite <-> paired transcript media proof
            # and strictly empty user request text (never hiding unverified text or fabricating original user prose).
            require(not raw_items, 'native_visible_message_mismatch')
            native_media = _extract_native_media(raw_media)
            require(bool(native_media) and tuple(transcript_media) == native_media,
                    'native_visible_message_mismatch')
            is_wrapped_empty = text.startswith(b'<USER_REQUEST>\n\n</USER_REQUEST>')
            require(text == b'' or is_wrapped_empty, 'native_visible_message_mismatch')
            return is_wrapped_empty, _attachment_only_public_text(native_media), spec, False
        raise EvidenceIssue('native_visible_message_mismatch')

    body = bytes(body_mv)
    if raw_items:
        parsed_items = _parse_user_items(raw_items, builtin_skills_root=builtin_skills_root)
        require(_items_match_body(parsed_items, body), 'native_visible_message_mismatch')
    try:
        public = body.decode('utf-8')
    except UnicodeError:
        raise EvidenceIssue('native_visible_message_mismatch') from None
    if body == text:
        return False, public, spec, False
    if text.startswith(b'<USER_REQUEST>\n' + body + b'\n</USER_REQUEST>'):
        return True, public, spec, False
    if artifact_comments:
        _validate_artifact_comments(artifact_comments, text)
        require(text.startswith(b'Comments on artifact URI: ')
                and (b'\n<USER_REQUEST>\n' + body + b'\n</USER_REQUEST>') in text,
                'native_visible_message_mismatch')
        return True, public, spec, False
    raise EvidenceIssue('native_visible_message_mismatch')


def _extract_invoke_child(raw):
    """Extract spawned child conversation UUID from an invoke_subagent step payload."""
    try:
        generic = Fields(raw, {2})
        result_raw = generic.one(2)
        if result_raw is None:
            return None
        result = Fields(result_raw, {6})
        any_raw = result.one(6)
        if any_raw is None:
            return None
        any_f = Fields(any_raw, {2})
        payload = any_f.one(2)
        if payload is None:
            return None
        invoke = Fields(payload, {2})
        resp = invoke.one(2)
        if resp is None:
            return None
        return _try_uuid(Fields(resp, {1}).one(1))
    except (EvidenceIssue, AccessError):
        return None


def _extract_system_child(raw, native_id):
    """Extract referenced child/sender conversation UUID from a SYSTEM_MESSAGE payload."""
    try:
        item = Fields(raw, {3, 4})
        agent_raw = item.one(4)
        if agent_raw is None:
            return None
        agent = Fields(agent_raw, {3, 12})
        sender_uuid = _try_uuid(agent.one(3))
        if sender_uuid and sender_uuid != native_id:
            return sender_uuid
        meta_raw = agent.one(12)
        if meta_raw is not None:
            src_raw = Fields(meta_raw, {1}).one(1)
            if src_raw is not None:
                orig_uuid = _try_uuid(Fields(src_raw, {1}).one(1))
                if orig_uuid and orig_uuid != native_id:
                    return orig_uuid
    except (EvidenceIssue, AccessError):
        return None
    return None


def _tool(meta, raw, *, status=3, events=None, index=None, artifact_roots=()):
    """Strict built-in descriptor helper retained for unit-level event verification."""
    from .agent_history_antigravity_events import BUILTINS, builtin
    call = Fields(meta.one(4), {2, 9})
    name = call.one(2)
    require(name is not None and len(name) <= 255 and call.one(9, default=name) == name,
            'native_tool_lifecycle_unverified')
    source = meta.one(38, 0)
    if source == 1 and name in (b'read_file', b'run_command'):
        return None
    if source == 1 and bytes(name) in BUILTINS:
        builtin(bytes(name), meta.one(4), raw, status, events, index, artifact_roots=artifact_roots)
        return None
    require(source == 3 and bytes(name).startswith(b'mcp_') and MCP_NAME.fullmatch(name),
            'native_tool_lifecycle_unverified')
    generic = Fields(raw, {2}, allowed={1, 2})
    Fields(generic.one(2), set(), allowed={1, 3, 7})
    return bytes(name)


def _tool_check(meta, raw, *, status=3, related_children=None):
    """Validate tool-call security boundaries without brittle built-in whitelisting."""
    call_raw = meta.one(4)
    if call_raw is None:
        return None
    call = Fields(call_raw, {2, 9})
    name = call.one(2)
    require(name is not None and len(name) <= 255 and call.one(9, default=name) == name,
            'native_tool_lifecycle_unverified')
    source = meta.one(38, 0)
    if source == 1:
        # Built-in Antigravity IDE tool: never allow spoofing an mcp_* tool as built-in.
        require(not bytes(name).startswith(b'mcp_'), 'native_tool_lifecycle_unverified')
        if name == b'invoke_subagent' and status == 3 and raw is not None:
            child = _extract_invoke_child(raw)
            if child and related_children is not None:
                related_children.add(child)
        return None
    if source == 3:
        require(bytes(name).startswith(b'mcp_') and MCP_NAME.fullmatch(name),
                'native_tool_lifecycle_unverified')
        # Keep strict MCP opaque-result validation (never follow full_output_uri).
        if raw is not None and status == 3:
            generic = Fields(raw, {2}, allowed={1, 2})
            if generic.one(2) is not None:
                Fields(generic.one(2), set(), allowed={1, 3, 7})
        return bytes(name)
    # In compacted status=5 steps tool metadata may be cleared (source == 0)
    if status == 5 and source in (0, None):
        return None
    raise EvidenceIssue('native_tool_lifecycle_unverified')


def _drain(gen):
    try:
        while True:
            next(gen)
    except StopIteration as done:
        return done.value


def _is_builtin_compact_input(slot_raw, pub_text):
    """Return True iff USER_INPUT is a pure built-in `/compact` system slash command."""
    if not isinstance(pub_text, str) or pub_text.strip() != '/compact':
        return False
    user = Fields(slot_raw, {3})
    raw_items = user.many(3)
    if not raw_items:
        return False
    saw_compact = False
    for raw_item in raw_items:
        item_f = Fields(raw_item, {1, 2})
        scope_mv = item_f.one(2)
        if scope_mv is None:
            continue
        if saw_compact:
            return False
        scope_f = Fields(scope_mv, {27})
        s27 = scope_f.one(27)
        if s27 is None:
            return False
        info_raw = Fields(s27, {1}).one(1)
        if info_raw is None:
            return False
        info = Fields(info_raw, {1, 3})
        if info.one(1) != b'compact' or info.one(3, 0) != 1:
            return False
        saw_compact = True
    return saw_compact


def _steps_iter(db, trajectory, native_id, count, messages, digest, birth, *,
                is_running=False, manifest_indices=None, media_by_step=None,
                placeholder_only_steps=None, builtin_skills_root=None):
    last_commit = birth
    last_created = birth
    require(0 < count <= MAX_STEPS, 'native_transcript_incomplete')
    rows = db.execute('SELECT idx,step_type,status,has_subtrajectory,substr(metadata,1,?),'
                      'substr(step_payload,1,?),step_format FROM steps ORDER BY idx LIMIT ?',
                      (MAX_BLOB + 1, MAX_BLOB + 1, count + 1))
    executions = []
    exec_step_records = {}
    compact_command_steps = set()
    generated = {}
    wrapped = {}
    public = {}
    specs = {}
    tools = {}
    errors = {}
    error_steps_by_exec = {}
    step_completions = {}
    pending_tools = []
    call_records = []
    related_children = set()
    verified_message_positions = set()
    compacted_public = False
    active_tail = False
    last_checkpoint = -1
    seen = 0

    for expected, (idx, kind, status, nested, raw_meta, raw_step, fmt) in enumerate(rows):
        if seen and seen % 256 == 0:
            yield {'phase': 'scanning'}
        if expected == count:
            # Trajectory DB already has rows beyond conversation_summaries.step_count
            # (active-write index flush lag): fail closed as retryable waiting_source_stable.
            raise EvidenceIssue('native_index_lagging', f'steps.count>index.step_count(index={count})')
        require(type(idx) is int and idx == expected and idx < count,
                'native_step_sequence_mismatch', f'steps[{expected}].idx={idx}')
        require(nested == 0 and fmt == 0, 'native_step_shape_unverified')
        meta = Fields(raw_meta, {1, 3, 4, 6, 7, 8, 12, 20, 26, 32, 33, 38})
        source = meta.one(3, 0)
        if kind in STEP_SOURCES:
            require(source == STEP_SOURCES[kind], 'native_step_source_mismatch')
        else:
            # Unknown future non-public step types may never claim USER_EXPLICIT provenance.
            require(source != 4, 'native_step_source_mismatch')
        created_at = _epoch(meta.one(1))
        origin = Fields(meta.one(20), {1, 2, 3, 4})
        require(_uuid(origin.one(1)) == trajectory and origin.one(2, 0, 0) == idx
                and _uuid(origin.one(4)) == native_id, 'native_step_origin_mismatch')
        raw_exec = meta.one(12)
        if raw_exec is None and kind in (17, 23):
            execution = None
        else:
            execution = _uuid(raw_exec)
        prev_exec = next((e for e in reversed(executions) if e is not None), None)
        first_in_run = execution is not None and execution != prev_exec
        started_raw = meta.one(32)
        completed_raw = meta.one(8)
        # Mid-execution interrupting or queued-next-execution USER_INPUT:
        # Antigravity records the original submit time in created_at (1)
        # alongside explicit dequeue/commit times in started_at (32) and
        # completed_at (8).
        is_mid_run_user = (
            kind == 14
            and execution is not None
            and not first_in_run
            and execution == prev_exec
            and started_raw is not None
            and completed_raw is not None
        )
        is_queued_user = (
            kind == 14
            and execution is not None
            and first_in_run
            and created_at < last_created
            and started_raw is not None
            and completed_raw is not None
        )
        if is_mid_run_user or is_queued_user:
            interrupting = meta.one(33, 0)
            if interrupting is not None:
                require(interrupting in (0, 1), 'native_format_unverified', f'steps[{idx}].33={interrupting}')
            started_at = _epoch(started_raw)
            completed_at = _epoch(completed_raw)
            require(
                birth <= created_at <= started_at <= completed_at,
                'native_step_time_mismatch',
                f'steps[{idx}].mid_run_user_time',
            )
            step_completed = _step_completion(meta, kind, status, created_at)
            require(
                step_completed >= last_created and step_completed >= last_commit,
                'native_step_time_mismatch',
                f'steps[{idx}].mid_run_user_commit<prior',
            )
            last_created = max(last_created, created_at)
        else:
            require(
                created_at >= last_created,
                'native_step_time_mismatch',
                f'steps[{idx}].created<last_created',
            )
            last_created = created_at
            step_completed = _step_completion(meta, kind, status, last_created)
        step_completions[idx] = step_completed
        last_commit = max(last_commit, step_completed)

        if kind == 14:
            require(
                execution is not None and (first_in_run or is_mid_run_user),
                'native_execution_mismatch',
                f'steps[{idx}].user_input_exec',
            )
        elif first_in_run and prev_exec is not None:
            if execution not in specs and prev_exec in specs:
                specs[execution] = specs[prev_exec]
        executions.append(execution)
        if execution is not None:
            exec_step_records.setdefault(execution, []).append((idx, kind, status))
        if source == 2:
            generated[idx] = origin.one(3, 0, 0)
        if kind == 23:
            last_checkpoint = idx

        payload_wanted = {1, 4, 5}
        slot = STEP_SLOTS.get(kind)
        if slot is not None:
            payload_wanted.add(slot)
        payload = Fields(raw_step, payload_wanted)
        require(payload.one(1, 0) == kind and payload.one(4, 0) == status and payload.one(5) == raw_meta,
                'native_step_origin_mismatch')

        pos = 'step:' + str(idx)
        message = messages.get(pos)
        text = message.text.encode('utf-8') if message else b''

        if kind == 14:
            if status in (3, 5):
                require(manifest_indices is None or idx in manifest_indices, 'native_transcript_incomplete')
                require(message is not None, 'native_transcript_incomplete')
                require(message.role == 'user', 'native_visible_message_mismatch')
                slot_raw = payload.one(19)
                require(slot_raw is not None, 'native_visible_message_mismatch')
                raw_text = b'' if (placeholder_only_steps and idx in placeholder_only_steps) else text
                step_media = media_by_step.get(idx, ()) if media_by_step else ()
                try:
                    paired_prompt, pub_text, spec, was_compacted = _user_body(
                        slot_raw, raw_text, status=status, transcript_media=step_media,
                        builtin_skills_root=builtin_skills_root,
                    )
                except EvidenceIssue as exc:
                    if not exc.detail:
                        raise EvidenceIssue(exc.reason, f'steps[{idx}].user_input') from None
                    if not exc.detail.startswith(f'steps[{idx}]'):
                        raise EvidenceIssue(exc.reason, f'steps[{idx}].{exc.detail}') from None
                    raise
                public[idx] = pub_text
                if _is_builtin_compact_input(slot_raw, pub_text):
                    compact_command_steps.add(idx)
                if spec is not None:
                    if is_mid_run_user and execution in specs:
                        require(spec == specs[execution], 'native_desktop_agent_unverified', f'steps[{idx}].mid_run_spec_mismatch')
                    specs[execution] = spec
                if paired_prompt and not was_compacted:
                    wrapped[idx] = hashlib.sha256(raw_text).digest()
                if was_compacted:
                    compacted_public = True
                verified_message_positions.add(pos)
            else:
                require(message is None, 'native_visible_message_mismatch')
                active_tail = True
        elif kind == 15:
            call_records.append((idx, kind, meta, payload))
            if status in (3, 5):
                require(manifest_indices is None or idx in manifest_indices, 'native_transcript_incomplete')
                slot_raw = payload.one(20)
                require(slot_raw is not None, 'native_step_shape_unverified')
                response = Fields(slot_raw, {1, 8})
                final = response.one(8)
                if final is None:
                    final = response.one(1, default=b'')
                final_bytes = bytes(final)
                if final_bytes and message is None:
                    raise EvidenceIssue('native_transcript_incomplete')
                require((message is None or message.role == 'assistant') and final_bytes == text,
                        'native_visible_message_mismatch')
                if message is not None:
                    verified_message_positions.add(pos)
                    if status == 5:
                        compacted_public = True
            else:
                require(message is None, 'native_visible_message_mismatch')
                active_tail = True
        else:
            # Non-public steps MUST NEVER emit visible messages.
            require(message is None, 'native_visible_message_mismatch')
            if kind == 132:
                call_records.append((idx, kind, meta, payload))
                name = _tool_check(meta, payload.one(140), status=status, related_children=related_children)
                if name is not None:
                    tools.setdefault(execution, set()).add(name)
                if status == 1:
                    if is_running and idx == count - 1:
                        active_tail = True
                    else:
                        pending_tools.append(idx)
                elif status in (2, 6) and idx == count - 1:
                    active_tail = True
            elif kind == 101:
                child = _extract_system_child(payload.one(114), native_id)
                if child:
                    related_children.add(child)
            elif kind == 17:
                errors[idx] = origin.one(3, 0, 0)
                if execution is not None:
                    error_steps_by_exec.setdefault(execution, []).append(idx)
        _digest(digest, raw_meta, raw_step)
        seen += 1

    require(seen == count, 'native_step_sequence_mismatch')
    # Every visible message from the transcript must be backed by a verified DB public step.
    require(verified_message_positions == set(messages.keys()), 'native_visible_message_mismatch')
    compact_executions = frozenset(
        exec_id
        for exec_id, recs in exec_step_records.items()
        if (len(recs) == 2
            and recs[0][1] == 14 and recs[0][2] in (3, 5) and recs[0][0] in compact_command_steps
            and recs[1][1] == 23 and recs[1][2] == 3 and recs[1][0] == recs[0][0] + 1)
    )
    return (executions, generated, wrapped, public, specs, tools, last_commit,
            related_children, compacted_public, active_tail, errors, last_checkpoint,
            pending_tools, step_completions, error_steps_by_exec, call_records, compact_executions)


def _steps(db, trajectory, native_id, count, messages, digest, birth, *,
           is_running=False, manifest_indices=None, media_by_step=None,
           placeholder_only_steps=None, builtin_skills_root=None):
    return _drain(_steps_iter(
        db, trajectory, native_id, count, messages, digest, birth,
        is_running=is_running, manifest_indices=manifest_indices,
        media_by_step=media_by_step, placeholder_only_steps=placeholder_only_steps,
        builtin_skills_root=builtin_skills_root,
    ))


def _registered_tools(raw, names):
    loaded = Fields(raw, {1}, allowed={1})
    servers = set()
    for item in loaded.many(1):
        customization = Fields(item, {1, 2, 5})
        if customization.one(1, 0) == 7 and customization.one(5, 0) == 1:
            server = customization.one(2)
            if server is not None and MCP_NAME.fullmatch(server):
                servers.add(b'mcp_' + bytes(server) + b'_')
    for name in names:
        require(sum(name.startswith(prefix) and len(name) > len(prefix) for prefix in servers) == 1,
                'native_tool_lifecycle_unverified')


def _executors(db, steps, specs, tools, digest, *, is_running=False, compact_executions=frozenset()):
    ends = {}
    order = []
    for i, key in enumerate(steps):
        if key is None:
            continue
        if not order or key != order[-1]:
            require(key not in ends, 'native_execution_discontinuous')
            order.append(key)
        ends[key] = i
    invocations = {}
    exec_statuses = {}
    rows = db.execute('SELECT idx,substr(data,1,?) FROM executor_metadata ORDER BY idx LIMIT ?',
                      (MAX_BLOB + 1, len(ends) + 1))
    for index, (idx, raw) in enumerate(rows):
        require(type(idx) is int and idx == index and index < len(ends),
                'native_execution_mismatch', f'executor[{index}].idx={idx}')
        # Allow audited scalar/enum telemetry fields (4, 5, 13, 19) and execution_error (12)
        # while strictly forbidding redline fields (8 gen_svc_request, 14/15 snapshots) and
        # enforcing workspace overrides (10, 17), desktop agent spec (16), and MCP tools (18).
        exec_path = f'executor[{idx}]'
        value = Fields(
            raw,
            {1, 2, 3, 4, 5, 9, 10, 12, 13, 16, 17, 18, 19},
            allowed={1, 2, 3, 4, 5, 9, 10, 11, 12, 13, 16, 17, 18, 19},
            path=exec_path,
        )
        for number in (4, 13):
            _check_bool_field(value, number, exec_path)
        _check_int32_field(value, 5, exec_path, maximum=len(steps))
        _check_enum_field(value, 19, SAFE_SENSITIVITY_LEVELS, exec_path)
        key = _uuid(value.one(9))
        count = value.one(2, 0, 0)
        end_pos = value.one(3, 0, 0)
        exec_status = value.one(1, 0)
        has_error_msg = value.one(12) is not None
        is_compact_checkpoint = (
            exec_status == 9 and key in compact_executions and count == 0 and not has_error_msg
        )
        valid_status = (
            exec_status == NORMAL_TERMINATION_REASON
            or exec_status in NON_NORMAL_TERMINATION_REASONS
            or is_compact_checkpoint
        )
        require(
            key not in invocations and key in ends and end_pos == ends[key]
            and valid_status and 0 <= count <= len(steps),
            'native_execution_mismatch',
            f'{exec_path}.termination_reason={exec_status},end={end_pos},count={count}',
        )
        _no_dynamic(value.one(10), path=f'{exec_path}.10')
        _no_dynamic(value.one(17), path=f'{exec_path}.17')
        resolution = Fields(value.one(16), {1, 3}, allowed={1, 3}, path=f'{exec_path}.16')
        resolved_spec = _desktop_spec(resolution.one(1))
        require(not resolution.one(3, default=b''), 'native_desktop_agent_unverified', f'{exec_path}.16.3')
        if key in specs:
            require(resolved_spec == specs[key], 'native_desktop_agent_unverified', f'{exec_path}.16.spec_mismatch')
        if key in tools:
            _registered_tools(value.one(18), tools[key])
        invocations[key] = (count, has_error_msg, exec_status)
        exec_statuses[key] = exec_status
        _digest(digest, raw)
    if is_running:
        # An in-flight final execution may not have written its terminal executor_metadata row yet.
        required_keys = set(order[:-1]) if order else set()
        require(required_keys <= invocations.keys(), 'native_execution_mismatch', 'executor.missing_closed_run')
    else:
        require(invocations.keys() == ends.keys(), 'native_execution_mismatch', 'executor.missing_run')
    return invocations, ends, exec_statuses


def _unpack_expected_executor(raw_exp):
    if isinstance(raw_exp, tuple):
        if len(raw_exp) >= 3:
            return raw_exp[0], bool(raw_exp[1]), raw_exp[2]
        if len(raw_exp) == 2:
            return raw_exp[0], bool(raw_exp[1]), NORMAL_TERMINATION_REASON
    return raw_exp, False, NORMAL_TERMINATION_REASON


def _generations_iter(db, steps, generated, wrapped, expected, tools, digest, *,
                      errors=None, compacted_public=False, is_running=False, last_checkpoint=-1):
    errors = errors or {}
    counts = Counter()
    err_counts = Counter()
    seen, matched_prompts = set(), set()
    starts = {}
    gen_limit = _gen_blob_limit()
    rows = db.execute('SELECT idx,substr(data,1,?) FROM gen_metadata ORDER BY idx LIMIT ?',
                      (gen_limit + 1, len(steps) + 1))
    need_model_bytes = bool(wrapped) or any(tools.values())
    wanted = {1, 2, 3, 4, 5} if need_model_bytes else {2, 3, 4, 5}
    all_executions = {k for k in steps if k is not None}
    for index, (idx, raw) in enumerate(rows):
        if index and index % 64 == 0:
            yield {'phase': 'scanning'}
        require(type(idx) is int and idx == index and idx < len(steps), 'native_invocations_mismatch')
        value = Fields(raw, wanted, max_bytes=gen_limit)
        _planner(value.one(3), path=f'gen_metadata[{idx}].3')
        execution = _uuid(value.one(4))
        require(execution in all_executions, 'native_invocations_mismatch')
        if not is_running:
            require(execution in expected, 'native_invocations_mismatch')
        error = value.one(5)
        if error is None:
            counts[execution] += 1
        else:
            require(bool(error), 'native_invocations_mismatch')
            err_counts[execution] += 1
        positions = value.one(2)
        error_position = None
        if positions is not None and len(positions) > 0:
            offset, previous = 0, -1
            while offset < len(positions):
                i, offset = _varint(positions, offset)
                require(previous < i < len(steps) and i not in seen and steps[i] == execution,
                        'native_invocations_mismatch')
                starts.setdefault(idx, i)
                if i in errors:
                    if not compacted_public:
                        require(errors[i] == idx and error is not None and offset == len(positions),
                                'native_invocations_mismatch')
                    error_position = i
                elif not compacted_public and i in generated:
                    require(generated.get(i) == idx, 'native_invocations_mismatch')
                previous = i
                seen.add(i)
            if not compacted_public and not is_running:
                exp_val = expected.get(execution)
                _, had_exec_err, exec_status = _unpack_expected_executor(exp_val) if exp_val is not None else (0, False, NORMAL_TERMINATION_REASON)
                if error_position is not None:
                    require(error is not None, 'native_invocations_mismatch', f'gen_metadata[{idx}].error_without_flag')
                elif not had_exec_err and exec_status == NORMAL_TERMINATION_REASON:
                    require(error is None, 'native_invocations_mismatch', f'gen_metadata[{idx}].error_without_step')
        if need_model_bytes and (wrapped or tools.get(execution)):
            model = Fields(value.one(1, default=b''), {1, 2, 8}, max_bytes=gen_limit)
            for raw_tool in model.many(8) if tools.get(execution) else ():
                definition = Fields(raw_tool, {1}, max_bytes=gen_limit)
                name = definition.one(1)
                if name is not None and len(name) <= 255:
                    tools[execution].discard(bytes(name))
            for raw_prompt in model.many(2):
                prompt = Fields(raw_prompt, {2, 3, 18}, max_bytes=gen_limit)
                i = prompt.one(18, 0, 0)
                if i in wrapped:
                    role = prompt.one(2, 0)
                    text = prompt.one(3)
                    if (18 not in prompt.selected and role == 5 and text and model.one(1) == text
                            and text[:14] != b'<USER_REQUEST>'):
                        continue
                    require((idx not in starts or i < starts[idx]) and role == 1 and text is not None
                            and hashlib.sha256(text).digest() == wrapped[i], 'native_visible_message_mismatch')
                    matched_prompts.add(i)
        _digest(digest, raw)
    if not compacted_public and not is_running:
        # Strict invocation count accounting for clean non-compacted idle trajectories.
        # Every invocation on a non-normal terminal status without execution_error (field 12)
        # must still be strictly accounted for by gen_metadata (ok + err); zero unverified skipping.
        for key, raw_exp in expected.items():
            exp_count, had_exec_err, exec_status = _unpack_expected_executor(raw_exp)
            if had_exec_err:
                require(
                    counts[key] <= exp_count <= counts[key] + err_counts[key] + 1,
                    'native_invocations_mismatch',
                    f'executor.invocations(status={exec_status},exp={exp_count},ok={counts[key]},err={err_counts[key]})',
                )
            elif exec_status == 1:
                require(
                    err_counts[key] >= 1 and counts[key] <= exp_count <= counts[key] + err_counts[key],
                    'native_invocations_mismatch',
                    f'executor.invocations(status=1,exp={exp_count},ok={counts[key]},err={err_counts[key]})',
                )
            elif exec_status in NON_NORMAL_TERMINATION_REASONS:
                min_invocations = 1 if exec_status in NON_ZERO_INVOCATION_TERMINATIONS else 0
                require(
                    exp_count >= min_invocations and counts[key] <= exp_count <= counts[key] + err_counts[key],
                    'native_invocations_mismatch',
                    f'executor.invocations(status={exec_status},exp={exp_count},ok={counts[key]},err={err_counts[key]})',
                )
            else:
                require(
                    counts[key] == exp_count,
                    'native_invocations_mismatch',
                    f'executor.invocations(status={exec_status},exp={exp_count},ok={counts[key]},err={err_counts[key]})',
                )
        for i in sorted(errors.keys() - seen, reverse=True):
            idx = errors[i]
            if i + 1 < len(steps) and steps[i] is not None and steps[i] == steps[i + 1]:
                require(starts.get(idx) == i + 1, 'native_invocations_mismatch')
                starts[idx] = i
    required_wrapped = {i for i in wrapped if i > last_checkpoint}
    require(required_wrapped <= matched_prompts, 'native_visible_message_mismatch')
    require(not any(tools.values()), 'native_tool_lifecycle_unverified')


def _generations(db, steps, generated, wrapped, expected, tools, digest, *,
                 errors=None, compacted_public=False, is_running=False, last_checkpoint=-1):
    return _drain(_generations_iter(
        db, steps, generated, wrapped, expected, tools, digest,
        errors=errors, compacted_public=compacted_public, is_running=is_running,
        last_checkpoint=last_checkpoint,
    ))


def _optional_file_stamp(root, relative):
    try:
        with root.open(relative) as stream:
            return _stamp(os.fstat(stream.fileno()))
    except AccessError:
        return None


def _capture_stamps(root, index_rel, native_id, transcript_rel, child_ids=()):
    index_stamps = _database_stamps(root, index_rel)
    native_stamps = _database_stamps(root, f'conversations/{native_id}.db')
    compact_rel = transcript_rel or f'brain/{native_id}/.system_generated/logs/transcript.jsonl'
    full_rel = compact_rel.removesuffix('transcript.jsonl') + 'transcript_full.jsonl'
    transcript_stamps = (
        _optional_file_stamp(root, compact_rel),
        _optional_file_stamp(root, full_rel),
    )
    child_stamps = tuple(
        (cid, _database_stamps(root, f'conversations/{cid}.db'))
        for cid in child_ids
    )
    return index_stamps, native_stamps, transcript_stamps, child_stamps


def capture_iter(adapter, thread, *, excluded_related=()):
    """Cooperative generator variant of capture() yielding bounded scanning checkpoints."""
    global _CAPTURE_CACHE_BYTES
    from .agent_history_antigravity import INDEX, _native_id, _supports_native_sqlite
    require(_supports_native_sqlite(adapter.version) and _native_id(thread.native_id), 'native_profile_unverified')
    native = f'conversations/{thread.native_id}.db'
    root = adapter.root
    patched = '_snapshot' in adapter.__dict__ or 'snapshot' in adapter.__dict__
    excl_key = tuple(sorted(excluded_related))
    base_key = (
        root.identity,
        adapter.version,
        thread.native_id,
        thread.location,
        thread.title,
        thread.updated_at,
        thread.native_project_id,
        thread.contexts,
        thread.ancestors,
        excl_key,
        MAX_STEPS,
        MAX_BLOB,
        MAX_GEN_BLOB,
    )
    if not patched:
        cached = _CAPTURE_CACHE.get(base_key)
        if cached is not None:
            c_weight, c_stamps, c_obs, c_proj = cached
            try:
                live_stamps = _capture_stamps(root, INDEX, thread.native_id, thread.location, c_proj.related_threads)
            except AccessError:
                live_stamps = None
            if live_stamps == c_stamps:
                _CAPTURE_CACHE.move_to_end(base_key)
                return c_obs, c_proj
            # Live stamp drifted: evict stale entry and run a full fresh verification.
            _CAPTURE_CACHE.pop(base_key, None)
            _CAPTURE_CACHE_BYTES -= c_weight
    index_identity = root.identity_for(INDEX)
    try:
        before_index_stamps, before, before_transcript_stamps, _ = _capture_stamps(
            root, INDEX, thread.native_id, thread.location, ()
        )
    except AccessError:
        before_index_stamps = before_transcript_stamps = None
        before = _database_stamps(root, native)
    yield {'phase': 'scanning'}
    manifest = []
    media_by_step = {}
    placeholder_only_steps = set()
    builtin_skills_root = PurePosixPath(str(root.path)) / 'builtin' / 'skills'
    if patched or not hasattr(adapter, '_snapshot_iter'):
        projection = adapter._snapshot(thread, manifest)
    else:
        projection = yield from adapter._snapshot_iter(
            thread, manifest,
            media_by_step=media_by_step,
            placeholder_only_steps=placeholder_only_steps,
            include_attachment_placeholders=True,
        )
    # Reject corrupted or truncated transcripts; allow missing_steps (non-public
    # steps omitted by Antigravity) and unfinished_messages_omitted on active threads.
    fatal_warnings = set(projection.warnings) - {'missing_steps', 'unfinished_messages_omitted'}
    require(not fatal_warnings, 'native_transcript_incomplete')
    digest = hashlib.sha256()
    messages = {message.position: message for message in projection.messages}
    yield {'phase': 'scanning'}
    with root.sqlite(INDEX) as db:
        claim = _index_claim(db, thread)
        indexed_children = {
            row[0] for row in db.execute(
                'SELECT conversation_id FROM conversation_summaries WHERE parent_conversation_id = ?',
                (thread.native_id,),
            ) if _native_id(row[0])
        }
    workspaces, count, busy, is_running = claim
    manifest_indices = {row[0] for row in manifest}
    paired = projection.identity.startswith('paired:')
    from .agent_history_antigravity_commit import (
        check_call_position,
        verify_closed_executors,
        verify_discarded_proposals,
    )
    yield {'phase': 'scanning'}
    with root.sqlite(native) as db:
        yield {'phase': 'scanning'}
        trajectory, contexts, birth = _trajectory(db, thread, workspaces, digest)
        (steps, generated, wrapped, public, specs, tools, last,
         related_children, compacted_public, active_tail, errors, last_checkpoint,
         pending_tools, step_completions, error_steps_by_exec, call_records,
         compact_executions) = yield from _steps_iter(
            db, trajectory, thread.native_id, count, messages, digest, birth,
            is_running=is_running, manifest_indices=manifest_indices,
            media_by_step=media_by_step, placeholder_only_steps=placeholder_only_steps,
            builtin_skills_root=builtin_skills_root,
        )
        yield {'phase': 'scanning'}
        discarded = verify_discarded_proposals(
            db, pending_tools, paired=paired, manifest_indices=manifest_indices
        )
        if discarded:
            for c_idx, c_kind, c_meta, c_payload in call_records:
                check_call_position(discarded, c_idx, c_kind, c_meta, c_payload)
        yield {'phase': 'scanning'}
        executors, exec_ends, exec_statuses = _executors(
            db, steps, specs, tools, digest,
            is_running=is_running, compact_executions=compact_executions,
        )
        verify_closed_executors(
            db, exec_ends, exec_statuses, step_completions, error_steps_by_exec,
            require_explicit_stop=bool(discarded),
        )
        yield {'phase': 'scanning'}
        yield from _generations_iter(db, steps, generated, wrapped, executors, tools, digest,
                                     errors=errors, compacted_public=compacted_public, is_running=is_running,
                                     last_checkpoint=last_checkpoint)

    all_children = sorted(related_children | indexed_children)
    senders = b''
    if all_children:
        from . import agent_history_antigravity_relations as _rel
        require(not any(cid in excluded_related for cid in all_children), 'native_parent_history_unverified')
        try:
            before_child_stamps = tuple(
                (cid, _database_stamps(root, f'conversations/{cid}.db'))
                for cid in all_children
            )
        except AccessError:
            before_child_stamps = None
        yield {'phase': 'scanning'}
        if getattr(_rel.verify_senders, '_is_default', False):
            senders = yield from _rel.verify_senders_iter(
                root, thread, contexts, all_children, birth, last, excluded_related=excluded_related
            )
        else:
            senders = _rel.verify_senders(
                root, thread, contexts, all_children, birth, last, excluded_related=excluded_related
            )
        require(isinstance(senders, bytes) and len(senders) == 32, 'native_parent_history_unverified')
        _digest(digest, senders)
    else:
        before_child_stamps = ()

    # TOCTOU re-verification: confirm transcripts, children, index & trajectory DB did not drift.
    yield {'phase': 'scanning'}
    recheck_media = {}
    recheck_placeholders = set()
    if (projection.identity.startswith('paired:') or projection.warnings or media_by_step
            or any(row[3] == 'RUNNING' for row in manifest)):
        if patched or not hasattr(adapter, '_snapshot_iter'):
            current_projection = adapter._snapshot(thread, [])
            recheck_media = media_by_step
            recheck_placeholders = placeholder_only_steps
        else:
            current_projection = yield from adapter._snapshot_iter(
                thread, [],
                media_by_step=recheck_media,
                placeholder_only_steps=recheck_placeholders,
                include_attachment_placeholders=True,
            )
    else:
        if patched or not hasattr(adapter, 'snapshot_iter'):
            current_projection = adapter.snapshot(thread)
        else:
            current_projection = yield from adapter.snapshot_iter(thread)
    require(
        projection == current_projection
        and media_by_step == recheck_media
        and placeholder_only_steps == recheck_placeholders,
        'native_capture_changed',
    )
    if all_children:
        from . import agent_history_antigravity_relations as _rel
        yield {'phase': 'scanning'}
        if getattr(_rel.verify_senders, '_is_default', False):
            rechecked_senders = yield from _rel.verify_senders_iter(
                root, thread, contexts, all_children, birth, last, excluded_related=excluded_related
            )
        else:
            rechecked_senders = _rel.verify_senders(
                root, thread, contexts, all_children, birth, last, excluded_related=excluded_related
            )
        require(senders == rechecked_senders, 'native_capture_changed')
    yield {'phase': 'scanning'}
    with root.sqlite(INDEX) as db:
        current_claim = _index_claim(db, thread)
    if (current_claim != claim or root.identity_for(INDEX) != index_identity
            or _database_stamps(root, native) != before):
        raise AccessError('The native history snapshot changed during capture.', code='waiting_source_stable')

    _digest(digest, projection.revision.encode('ascii'))
    identity = hashlib.sha256(repr((root.identity, index_identity, before[0][1][:3], projection.identity)).encode()).hexdigest()
    revision = digest.hexdigest()
    observation = Assessment('workspace_verified', 'desktop_default_agent_trajectory',
                             len(steps), len(executors), sum(c[0] for c in executors.values()), revision)
    safe_messages = tuple(
        replace(item, text=public[int(item.position.removeprefix('step:'))]) if item.role == 'user' else item
        for item in projection.messages
    )
    out_warnings = set(projection.warnings)
    if compacted_public:
        out_warnings.add('compacted_steps_from_transcript')
    if is_running or active_tail or (busy and not discarded):
        out_warnings.add('thread_in_progress')
    out_projection = replace(
        projection,
        messages=safe_messages,
        contexts=contexts,
        context_complete=True,
        warnings=tuple(sorted(out_warnings)),
        identity=identity,
        revision=revision,
        prefix=None,
        related_threads=tuple(all_children),
        origin_ns=birth[0] * 1_000_000_000 + birth[1],
        last_ns=last[0] * 1_000_000_000 + last[1],
    )
    expected_stamps = (
        (before_index_stamps, before, before_transcript_stamps, before_child_stamps)
        if (before_index_stamps is not None and before_child_stamps is not None)
        else None
    )
    if not patched and not is_running and expected_stamps is not None:
        try:
            final_stamps = _capture_stamps(root, INDEX, thread.native_id, thread.location, out_projection.related_threads)
        except AccessError:
            final_stamps = None
        if final_stamps == expected_stamps:
            weight = sum(4 * len(m.text) + 256 for m in out_projection.messages) + 4096
            if weight <= _MAX_CAPTURE_CACHE_BYTES // 2:
                old = _CAPTURE_CACHE.pop(base_key, None)
                if old is not None:
                    _CAPTURE_CACHE_BYTES -= old[0]
                while _CAPTURE_CACHE and (
                    len(_CAPTURE_CACHE) >= _MAX_CAPTURE_CACHE
                    or _CAPTURE_CACHE_BYTES + weight > _MAX_CAPTURE_CACHE_BYTES
                ):
                    _, (ev_weight, _, _, _) = _CAPTURE_CACHE.popitem(last=False)
                    _CAPTURE_CACHE_BYTES -= ev_weight
                _CAPTURE_CACHE[base_key] = (weight, final_stamps, observation, out_projection)
                _CAPTURE_CACHE_BYTES += weight
    return observation, out_projection


def capture(adapter, thread, *, excluded_related=()):
    """Return a bound public projection for the positively identified desktop trajectory."""
    return _drain(capture_iter(adapter, thread, excluded_related=excluded_related))
