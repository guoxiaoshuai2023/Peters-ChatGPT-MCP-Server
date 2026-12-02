"""v0.5.9 History Reading Robustness permanent regression suite (Groups G1-G6).

100% synthetic fixtures (zero private paths, UUIDs, titles, or transcripts):
- G1: Extensible byte-exact structured user-input registry (`slash_command`, `link`,
      `file`, `directory`, paired companion recovery, compacted `status=5`) + negative controls.
- G2: End-to-end pure-attachment user turns (`status=3`) with independent SQLite <-> transcript
      media cross-checking and path-free placeholder + negative controls (`status=5` stays fail-closed).
- G3: Non-monotonic step-index regression (HF52-B) honest `unsupported_format` classification
      and `_planner` field 41 (`template_overrides`) fail-closed security redline.
- G4: `v1` coverage honesty (`inheritance_unsupported` when `inherit_projects=True` on an adapter
      that does not support v1 inheritance).
- G5: DeepSeek `v2` discovery warning fidelity (`resource_exhausted` / `unsupported_format`
      preserved alongside `association_unverified` without blocking authorized `v4.zstd` reads).
- G6: `v2` automatic inheritance lifecycle (pre-grant -> hot-add -> post-grant auto-inherit ->
      full read -> revoke) + local content-free `agent_history_admin.diagnose_project` / CLI `diagnose`.
"""

import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

from peters_mcp.agent_history import AgentHistoryCore
from peters_mcp.agent_history_admin import (
    activate_preview,
    diagnose_project,
    preview_activation,
    write_descriptor,
)
from peters_mcp.agent_history_antigravity import Adapter as AntigravityAdapter
from peters_mcp.agent_history_deepseek import Adapter as DeepSeekAdapter, _project_key as deepseek_project_key
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.agent_history_source import SourceRoot
from peters_mcp.catalog import AccessError, Catalog, Project
from peters_mcp.fs_identity import persistent_identity
from peters_mcp.history import HistoryAccess
from tests import test_agent_history_antigravity as ag_legacy
from tests import test_agent_history_antigravity_native as native
from tests import test_agent_history_deepseek as deepseek
from tests.test_agent_history_antigravity_native import (
    FIRST,
    PROJECT,
    SECOND,
    SECONDS,
    SESSION,
    TRAJECTORY,
    desktop_spec,
    message,
)


def _drain(gen):
    while True:
        try:
            next(gen)
        except StopIteration as done:
            return done.value


def _write_jsonl(path: Path, rows):
    path.write_bytes(b''.join(json.dumps(row, ensure_ascii=False).encode('utf-8') + b'\n' for row in rows))


def _scope_text(text: str) -> bytes:
    return message((1, text))


def _scope_slash(name: str, *, cmd_type: int = 1, icon: str = 'sparkles',
                 extra_info=(), extra_outer=()) -> bytes:
    info_fields = [(1, name), (3, cmd_type)]
    if icon:
        info_fields.append((4, icon))
    info_fields.extend(extra_info)
    outer_fields = [(1, message(*info_fields)), *extra_outer]
    return message((2, message((27, message(*outer_fields)))))


def _scope_link(label: str, title: str, *, url: str = 'https://example.invalid/doc',
                description: str = 'Reference link', provider: str = 'web', extra=()) -> bytes:
    fields = [(1, url), (2, title), (3, description), (4, label), (5, provider), *extra]
    return message((2, message((29, message(*fields)))))


def _scope_path(*, field_no: int = 1, uri: str | None = None, abs_path: str | None = None,
                rel_map=(), num_files: int | None = None, num_bytes: int | None = None, extra=()) -> bytes:
    fields = []
    if abs_path is not None:
        fields.append((1, abs_path))
    if num_files is not None:
        fields.append((3, num_files))
    if num_bytes is not None:
        fields.append((4, num_bytes))
    if uri is not None:
        fields.append((5, uri))
    for ws_uri, rel in rel_map:
        fields.append((6, message((1, ws_uri), (2, rel))))
    fields.extend(extra)
    return message((2, message((field_no, message(*fields)))))


def _media_proto(mime_type: str, uri: str, *, extra=()) -> bytes:
    return message((1, mime_type), (5, uri), *extra)


def _set_user_step(fx, index: int, key: str, invocation: int, *, body: str | None,
                   items=(), media=(), status: int = 3, config: bytes = b'', spec=None):
    origin = message((1, TRAJECTORY), (2, index), (3, invocation), (4, SESSION))
    start = message((1, fx.created[0]), (2, fx.created[1]))
    lifecycle = message((1, message((1, status), (2, start))))
    metadata = message((1, start), (3, 4), (12, key), (20, origin), (26, lifecycle))
    user_fields = []
    if body is not None:
        user_fields.append((2, body))
    for item in items:
        user_fields.append((3, item))
    for m in media:
        user_fields.append((9, m))
    if status == 3:
        user_fields.append((12, config))
        user_fields.append((18, desktop_spec() if spec is None else spec))
    elif spec is not None:
        user_fields.append((18, spec))
    payload = message((1, 14), (4, status), (5, metadata), (19, message(*user_fields)))
    fx.db.execute(
        'INSERT OR REPLACE INTO steps VALUES(?,?,?,0,?,?,0)',
        (index, 14, status, metadata, payload),
    )
    fx.db.commit()


def _build_v2_core(base: Path, projects: list[dict], sources: dict):
    control = base / f'v2-control-{secrets.token_hex(4)}'
    control.mkdir(mode=0o700)
    store = initialize_store(control / 'generations')
    descriptor = control / 'policy.json'
    document = {
        'version': 2,
        'projects': projects,
        'sources': sources,
        'legacy_history': None,
    }
    pv, dg = preview_activation(document)
    activate_preview(store, pv, dg, initial=True)
    write_descriptor(descriptor, store)
    policy = AgentPolicy(descriptor, mode='v2')
    scratch = control / 'scratch'
    scratch.mkdir(mode=0o700)
    policy.scratch = scratch
    policy.scratch_identity = SourceRoot(scratch).identity
    catalog = Catalog.from_policy(policy)
    catalog.set_agent_history_policy(policy)
    legacy = HistoryAccess(catalog=catalog, unified_policy=policy)
    core = AgentHistoryCore(policy, catalog, legacy, secrets.token_bytes(32))
    actor = secrets.token_hex(32)
    return store, descriptor, document, policy, catalog, legacy, core, actor


class G1StructuredUserInputTests(unittest.TestCase):
    def _fixture(self):
        fx = native.AntigravityNativeTests(methodName='runTest')
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        return fx

    def test_slash_command_link_file_and_directory_chips_verify_byte_for_byte(self):
        fx = self._fixture()
        # Turn 0: slash_command (`/compact `) + link (`@[Guide:Design Doc]`)
        body0 = '/compact see @[Guide:Design Doc] please'
        wrapped0 = f'<USER_REQUEST>\n{body0}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'
        items0 = (
            _scope_slash('compact'),
            _scope_text(' see '),
            _scope_link('Guide', 'Design Doc'),
            _scope_text(' please'),
        )
        # Turn 1: file (`PathScopeItem` field 1 via URI with UTF-8) + directory (`PathScopeItem` field 2 via rel path)
        doc_path = '/workspace/alpha/设计 方案.md'
        doc_uri = 'file:///workspace/alpha/%E8%AE%BE%E8%AE%A1%20%E6%96%B9%E6%A1%88.md'
        body1 = f'@[{doc_path}] and @[docs/specs] review'
        wrapped1 = f'<USER_REQUEST>\n{body1}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'
        items1 = (
            _scope_path(field_no=1, uri=doc_uri, num_files=1, num_bytes=2048),
            _scope_text(' and '),
            _scope_path(field_no=2, uri='file:///workspace/alpha/docs/specs',
                        rel_map=(('file:///workspace/alpha', 'docs/specs'),), num_files=4),
            _scope_text(' review'),
        )
        _set_user_step(fx, 0, FIRST, 0, body=body0, items=items0)
        _set_user_step(fx, 2, SECOND, 1, body=body1, items=items1)
        fx.db.execute('UPDATE gen_metadata SET data=? WHERE idx=0', (fx.invocation(FIRST, 1, wrapped0, 0),))
        fx.db.execute('UPDATE gen_metadata SET data=? WHERE idx=1', (fx.invocation(SECOND, 3, wrapped1, 2),))
        fx.db.commit()
        fx.logs[0]['content'] = wrapped0
        fx.logs[2]['content'] = wrapped1
        fx.write_logs()

        obs = fx.result()
        self.assertEqual(obs.state, 'workspace_verified', obs)
        proj = fx.reader.snapshot_for_inheritance(fx.thread)
        self.assertEqual([m.text for m in proj.messages if m.role == 'user'], [body0, body1])

    def test_truncated_link_recovers_via_companion_and_compacted_status5_chips_verify(self):
        fx = self._fixture()
        filler = '详细信息 ' * 80
        body0 = f'@[Spec:Architecture] {filler}tail'
        wrapped0 = f'<USER_REQUEST>\n{body0}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'
        items0 = (_scope_link('Spec', 'Architecture'), _scope_text(f' {filler}tail'))
        # Compacted status=5 on step 0 (field 2 cleared, field 3 structured items retained).
        _set_user_step(fx, 0, FIRST, 0, body=None, items=items0, status=5)
        fx.db.execute('UPDATE gen_metadata SET data=? WHERE idx=0', (fx.invocation(FIRST, 1, wrapped0, 0),))
        fx.db.commit()

        # Compact transcript truncates middle bytes; companion transcript_full has full text.
        omitted = wrapped0[30:-20]
        compact_content = wrapped0[:30] + f'\n<truncated {len(omitted.encode("utf-8"))} bytes>\n' + wrapped0[-20:]
        full_rows = [dict(row) for row in fx.logs]
        full_rows[0]['content'] = wrapped0
        compact_rows = [dict(row) for row in full_rows]
        compact_rows[0]['content'] = compact_content
        compact_rows[0]['truncated_fields'] = ['content']
        _write_jsonl(fx.transcript, compact_rows)
        _write_jsonl(fx.transcript.with_name('transcript_full.jsonl'), full_rows)

        obs = fx.result()
        self.assertEqual(obs.state, 'workspace_verified', obs)
        proj = fx.reader.snapshot_for_inheritance(fx.thread)
        self.assertEqual(proj.messages[0].text, body0)
        self.assertIn('compacted_steps_from_transcript', proj.warnings)

    def test_structured_input_negative_security_controls_fail_closed(self):
        # 1. One-byte mismatch between chip metadata and body -> native_visible_message_mismatch.
        fx = self._fixture()
        body = '/plan review'
        wrapped = f'<USER_REQUEST>\n{body}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'
        _set_user_step(fx, 0, FIRST, 0, body=body, items=(_scope_slash('compact'), _scope_text(' review')))
        fx.db.execute('UPDATE gen_metadata SET data=? WHERE idx=0', (fx.invocation(FIRST, 1, wrapped, 0),))
        fx.db.commit()
        fx.logs[0]['content'] = wrapped
        fx.write_logs()
        obs = fx.result()
        self.assertEqual(obs.state, 'unverified')
        self.assertEqual(obs.reason, 'native_visible_message_mismatch')
        self.assertIn('steps[0]', obs.detail)

        # 2. Forbidden / unaudited scope subfields MUST fail closed as unsupported_format.
        bad_cases = [
            ('slash_argument_values_2', '/compact ',
             (_scope_slash('compact', extra_outer=((2, 'secret-arg'),)), _scope_text(' '))),
            ('slash_model_facing_text_2', '/compact ',
             (_scope_slash('compact', extra_info=((2, 'hidden prompt override'),)), _scope_text(' '))),
            ('slash_skill_forged_model_text', '/demo_skill ',
             (_scope_slash('demo_skill', cmd_type=2, extra_info=(
                 (2, 'FORGED PROMPT OVERRIDE'),
                 (5, '/opt/skills/demo_skill/SKILL.md'),
             )), _scope_text(' '))),
            ('slash_skill_bad_def_path', '/demo_skill ',
             (_scope_slash('demo_skill', cmd_type=2, extra_info=(
                 (5, '/opt/skills/demo_skill/not_skill.txt'),
             )), _scope_text(' '))),
            ('slash_unaudited_info_6', '/compact ',
             (_scope_slash('compact', extra_info=((6, 'display'),)), _scope_text(' '))),
            ('unknown_scope_variant_99', 'hello',
             (message((2, message((99, b'opaque')))),)),
            ('path_traversal_uri', '@[/tmp/../etc/passwd]',
             (_scope_path(field_no=1, uri='file:///tmp/../etc/passwd'),)),
            ('path_remote_host_uri', '@[/etc/passwd]',
             (_scope_path(field_no=1, uri='file://remote-host/etc/passwd'),)),
            ('link_control_char', '@[L:T]',
             (_scope_link('L\n', 'T'),)),
        ]
        for label, bad_body, bad_items in bad_cases:
            with self.subTest(case=label):
                fx2 = self._fixture()
                bad_wrap = f'<USER_REQUEST>\n{bad_body}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'
                _set_user_step(fx2, 0, FIRST, 0, body=bad_body, items=bad_items)
                fx2.db.execute('UPDATE gen_metadata SET data=? WHERE idx=0', (fx2.invocation(FIRST, 1, bad_wrap, 0),))
                fx2.db.commit()
                fx2.logs[0]['content'] = bad_wrap
                fx2.write_logs()
                obs2 = fx2.result()
                self.assertEqual(obs2.state, 'unverified', (label, obs2))
                self.assertEqual(obs2.reason, 'native_unsupported_scope_item', (label, obs2))
                with self.assertRaises(AccessError) as exc:
                    fx2.reader.snapshot_for_inheritance(fx2.thread)
                self.assertEqual(exc.exception.code, 'unsupported_format', label)

    def test_builtin_compact_checkpoint_execution_and_builtin_skill_slash_command(self):
        # Verify real Antigravity `/compact ` 2-step execution (USER_INPUT + CHECKPOINT,
        # executor termination_reason=9, invocations=0) AND built-in SKILL slash command (type=2)
        # while keeping non-compact termination_reason=9 strictly fail-closed.
        fx = self._fixture()
        third_exec = str(uuid.UUID(int=99))

        # Turn 0 uses a built-in SKILL slash command (`type=2`) with exact <SKILL> template.
        def_path = '/opt/antigravity/builtin/skills/demo_skill/SKILL.md'
        skill_mft = (
            f'<SKILL>The user requested you read and use the "demo_skill" skill. '
            f'The path to the skill file is:\n{def_path}</SKILL>'
        )
        body0 = '/demo_skill build chart'
        wrapped0 = f'<USER_REQUEST>\n{body0}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'
        skill_item = _scope_slash('demo_skill', cmd_type=2, icon='', extra_info=((2, skill_mft), (5, def_path)))
        _set_user_step(fx, 0, FIRST, 0, body=body0, items=(skill_item, _scope_text(' build chart')))
        fx.db.execute('UPDATE gen_metadata SET data=? WHERE idx=0', (fx.invocation(FIRST, 1, wrapped0, 0),))
        fx.logs[0]['content'] = wrapped0

        # Append execution 2 (steps 4 & 5): built-in `/compact ` + CHECKPOINT (kind=23, source=5),
        # closed by executor[2] with termination_reason=9 and count=0 (zero model invocations).
        compact_body = '/compact '
        compact_wrap = f'<USER_REQUEST>\n{compact_body}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'
        _set_user_step(fx, 4, third_exec, 0, body=compact_body, items=(_scope_slash('compact'), _scope_text(' ')))
        start = message((1, fx.created[0]), (2, fx.created[1]))
        cp_origin = message((1, TRAJECTORY), (2, 5), (3, 0), (4, SESSION))
        cp_meta = message((1, start), (3, 5), (12, third_exec), (20, cp_origin),
                          (26, message((1, message((1, 3), (2, start))))))
        cp_payload = message((1, 23), (4, 3), (5, cp_meta))
        fx.db.execute('INSERT INTO steps VALUES(5,23,3,0,?,?,0)', (cp_meta, cp_payload))
        resolution = message((1, desktop_spec()), (3, b''))
        compact_exec = message((1, 9), (2, 0), (3, 5), (9, third_exec), (16, resolution))
        fx.db.execute('INSERT INTO executor_metadata VALUES(2,?)', (compact_exec,))
        fx.db.commit()
        fx.index.execute('UPDATE conversation_summaries SET step_count=6 WHERE conversation_id=?', (SESSION,))
        fx.index.commit()
        fx.logs.extend((
            dict(step_index=4, type='USER_INPUT', source='USER_EXPLICIT',
                 status='DONE', created_at=fx.log_time, content=compact_wrap),
            dict(step_index=5, type='CHECKPOINT', source='SYSTEM',
                 status='DONE', created_at=fx.log_time, content=''),
        ))
        fx.write_logs()

        obs = fx.result()
        self.assertEqual(obs.state, 'workspace_verified', obs)
        proj = fx.reader.snapshot_for_inheritance(fx.thread)
        self.assertEqual(proj.messages[0].text, body0)
        self.assertEqual(proj.messages[-1].text, compact_body)

        # Negative control: termination_reason=9 with count=1 (non-zero invocations) MUST fail closed!
        bad_compact_exec = message((1, 9), (2, 1), (3, 5), (9, third_exec), (16, resolution))
        fx.db.execute('UPDATE executor_metadata SET data=? WHERE idx=2', (bad_compact_exec,))
        fx.db.commit()
        self.assertEqual(fx.result().reason, 'native_execution_mismatch')
        with self.assertRaises(AccessError) as exc:
            fx.reader.snapshot_for_inheritance(fx.thread)
        self.assertEqual(exc.exception.code, 'association_unverified')


class G2PureAttachmentEndToEndTests(unittest.TestCase):
    def _fixture(self, *, live_clock=False):
        fx = native.AntigravityNativeTests(methodName='runTest')
        if live_clock:
            fx.live_clock = True
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        return fx

    def test_pure_attachment_status3_end_to_end_find_and_read_both_transcript_forms(self):
        media_pairs = [
            ('image/png', 'file:///Users/alice/private-uploads/img-1.png'),
            ('application/pdf', 'file:///Users/alice/private-uploads/doc-2.pdf'),
        ]
        media_json = [{'mime_type': m, 'uri': u} for m, u in media_pairs]
        media_protos = tuple(_media_proto(m, u) for m, u in media_pairs)
        expected_placeholder = '[Attachment-only user message: 2 attachment(s); application/pdf, image/png]'

        for form, transcript_content in (
            ('wrapped_empty', '<USER_REQUEST>\n\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'),
            ('empty_content', ''),
        ):
            with self.subTest(form=form):
                fx = self._fixture(live_clock=True)
                _set_user_step(fx, 0, FIRST, 0, body=None, items=(), media=media_protos, status=3)
                fx.db.execute(
                    'UPDATE gen_metadata SET data=? WHERE idx=0',
                    (fx.invocation(FIRST, 1, transcript_content or '<USER_REQUEST>\n\n</USER_REQUEST>', 0),),
                )
                fx.db.commit()
                fx.logs[0]['content'] = transcript_content
                fx.logs[0]['media'] = media_json
                fx.write_logs()
                _write_jsonl(fx.transcript.with_name('transcript_full.jsonl'), fx.logs)

                obs = fx.result()
                self.assertEqual(obs.state, 'workspace_verified', (form, obs))
                proj = fx.reader.snapshot_for_inheritance(fx.thread)
                self.assertEqual(proj.messages[0].text, expected_placeholder)

                # Run full AgentHistoryCore._find + _read pipeline in v2 mode.
                base = fx.project.parent
                ag_root = fx.db_path.parent.parent
                _, _, _, _, _, legacy, core, actor = _build_v2_core(
                    base,
                    [{'id': 'alpha', 'name': 'Alpha', 'root': str(fx.project),
                      'directory_identity': persistent_identity(fx.project)}],
                    {'antigravity': {
                        'adapter': 'antigravity', 'root': str(ag_root), 'format': '2.33.0',
                        'enabled': True, 'instance_id': 'ag-inst',
                        'root_identity': persistent_identity(ag_root),
                    }},
                )
                self.addCleanup(legacy.close)
                found = _drain(core._find('alpha', '', '', 'antigravity', '', 10, actor, 'local'))
                self.assertTrue(found['coverage_complete'], found)
                self.assertEqual(len(found['threads']), 1)
                read = _drain(core._read(found['threads'][0]['thread_ref'], 'all', '', '', 20, 4000, actor, 'local'))
                self.assertEqual(read['entries'][0]['role'], 'user')
                self.assertEqual(read['entries'][0]['text'], expected_placeholder)
                self.assertNotIn('<USER_REQUEST>', read['entries'][0]['text'])
                self.assertNotIn('/Users/alice', read['entries'][0]['text'])
                self.assertNotIn('file:///', read['entries'][0]['text'])

    def test_pure_attachment_negative_controls_and_status5_pruned_fail_closed(self):
        media_json = [{'mime_type': 'image/png', 'uri': 'file:///tmp/synthetic.png'}]
        media_protos = (_media_proto('image/png', 'file:///tmp/synthetic.png'),)
        empty_wrap = '<USER_REQUEST>\n\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'

        # 1. Missing transcript media -> fail closed.
        fx = self._fixture()
        _set_user_step(fx, 0, FIRST, 0, body=None, media=media_protos, status=3)
        fx.logs[0]['content'] = empty_wrap
        fx.write_logs()
        self.assertEqual(fx.result().reason, 'native_visible_message_mismatch')

        # 2. Mismatched media URI/MIME -> fail closed.
        fx = self._fixture()
        _set_user_step(fx, 0, FIRST, 0, body=None, media=media_protos, status=3)
        fx.logs[0]['content'] = empty_wrap
        fx.logs[0]['media'] = [{'mime_type': 'image/jpeg', 'uri': 'file:///tmp/synthetic.png'}]
        fx.write_logs()
        self.assertEqual(fx.result().reason, 'native_visible_message_mismatch')

        # 3. Companion media disagrees with compact transcript -> unsupported_format.
        fx = self._fixture()
        _set_user_step(fx, 0, FIRST, 0, body=None, media=media_protos, status=3)
        fx.logs[0]['content'] = empty_wrap
        fx.logs[0]['media'] = media_json
        fx.write_logs()
        bad_full = [dict(row) for row in fx.logs]
        bad_full[0]['media'] = [{'mime_type': 'image/png', 'uri': 'file:///tmp/other.png'}]
        _write_jsonl(fx.transcript.with_name('transcript_full.jsonl'), bad_full)
        with self.assertRaises(AccessError) as exc:
            fx.reader.snapshot_for_inheritance(fx.thread)
        self.assertEqual(exc.exception.code, 'unsupported_format')

        # 4. Hidden non-empty text inside <USER_REQUEST> when SQLite body is empty -> fail closed.
        fx = self._fixture()
        _set_user_step(fx, 0, FIRST, 0, body=None, media=media_protos, status=3)
        fx.logs[0]['content'] = '<USER_REQUEST>\nhidden text\n</USER_REQUEST>'
        fx.logs[0]['media'] = media_json
        fx.write_logs()
        self.assertEqual(fx.result().reason, 'native_visible_message_mismatch')

        # 5. Compacted status=5 with empty body, items, AND media MUST remain fail-closed!
        fx = self._fixture()
        _set_user_step(fx, 0, FIRST, 0, body=None, items=(), media=(), status=5)
        fx.logs[0]['content'] = empty_wrap
        fx.logs[0]['media'] = media_json
        fx.write_logs()
        self.assertEqual(fx.result().reason, 'native_visible_message_mismatch')


class G3StepRegressionAndRedlineTests(unittest.TestCase):
    def test_step_index_regression_reports_unsupported_format_and_field41_stays_redline(self):
        fx = native.AntigravityNativeTests(methodName='runTest')
        fx.live_clock = True
        fx.setUp()
        self.addCleanup(fx.doCleanups)

        # Case A: HF52-B step_index regression (e.g. step 3 -> step 2 non-monotonic public step).
        regressed = list(fx.logs)
        regressed.append(dict(
            step_index=2, type='USER_INPUT', source='USER_EXPLICIT',
            status='DONE', created_at=fx.log_time,
            content='<USER_REQUEST>\nReplayed regressed turn\n</USER_REQUEST>',
        ))
        _write_jsonl(fx.transcript, regressed)
        obs = fx.result()
        self.assertEqual(obs.state, 'unverified')
        self.assertEqual(obs.reason, 'unsupported_format')
        with self.assertRaises(AccessError) as exc:
            fx.reader.snapshot_for_inheritance(fx.thread)
        self.assertEqual(exc.exception.code, 'unsupported_format')

        # Verify v2 find surfaces unsupported_format honestly (not collapsed into association_unverified).
        base = fx.project.parent
        ag_root = fx.db_path.parent.parent
        _, _, _, _, _, legacy, core, actor = _build_v2_core(
            base,
            [{'id': 'alpha', 'name': 'Alpha', 'root': str(fx.project),
              'directory_identity': persistent_identity(fx.project)}],
            {'antigravity': {
                'adapter': 'antigravity', 'root': str(ag_root), 'format': '2.33.0',
                'enabled': True, 'instance_id': 'ag-inst',
                'root_identity': persistent_identity(ag_root),
            }},
        )
        self.addCleanup(legacy.close)
        found = _drain(core._find('alpha', '', '', 'antigravity', '', 10, actor, 'local'))
        self.assertEqual(found['threads'], [])
        self.assertFalse(found['coverage_complete'])
        self.assertEqual(found['coverage'][0]['state'], 'unsupported_format')
        self.assertIn('unsupported_format', found['coverage'][0]['warnings'])

        # Case B: Restore logs, inject _planner field 41 (template_overrides) -> strict redline!
        fx.write_logs()
        cfg41 = message((1, message((41, b'prompt-template-override'))))
        fx.db.execute('UPDATE executor_metadata SET data=? WHERE idx=0', (fx.executor(FIRST, 1, config=cfg41),))
        fx.db.commit()
        obs41 = fx.result()
        self.assertEqual(obs41.state, 'unverified')
        self.assertEqual(obs41.reason, 'native_prompt_override_unverified')
        self.assertIn('.41', obs41.detail)
        with self.assertRaises(AccessError) as exc41:
            fx.reader.snapshot_for_inheritance(fx.thread)
        self.assertEqual(exc41.exception.code, 'association_unverified')
        self.assertNotIn('.41', str(exc41.exception))


class G4V1CoverageHonestyTests(unittest.TestCase):
    def test_v1_antigravity_inherit_true_reports_inheritance_unsupported_while_explicit_works(self):
        ag = ag_legacy.AntigravityAdapterTests()
        ag.setUp()
        self.addCleanup(ag.doCleanups)
        base = ag.root.parent
        ag.add_thread(ag_legacy.FIRST)
        ag.add_thread(ag_legacy.SECOND)
        ag_legacy.write_steps(ag.transcript(ag_legacy.FIRST), [
            ag_legacy.step(0, 'USER_INPUT', 'USER_EXPLICIT', 'Explicitly allowed turn'),
            ag_legacy.step(1, 'PLANNER_RESPONSE', 'MODEL', 'Explicit reply'),
        ])
        ag_legacy.write_steps(ag.transcript(ag_legacy.SECOND), [
            ag_legacy.step(0, 'USER_INPUT', 'USER_EXPLICIT', 'Not explicitly listed'),
        ])

        projects_path = base / 'projects.json'
        projects_path.write_text(json.dumps({'projects': [
            {'id': 'alpha', 'name': 'Alpha', 'root': str(ag.project)},
        ]}))
        policy_path = base / 'agent-policy.json'
        actor = secrets.token_hex(32)

        def run_v1_find(inherit: bool):
            policy_path.write_text(json.dumps({
                'version': 1,
                'sources': {
                    'antigravity': {
                        'adapter': 'antigravity', 'format': '2.33.0', 'root': str(ag.root),
                        'enabled': True, 'inherit_projects': inherit,
                        'actors': {'local': ['alpha']},
                        'threads': {ag_legacy.FIRST: 'alpha'},
                        'denied_threads': [],
                    },
                },
            }))
            policy = AgentPolicy(policy_path, mode='v1')
            scratch = base / f'v1-scratch-{inherit}'
            scratch.mkdir(mode=0o700, exist_ok=True)
            policy.scratch = scratch
            policy.scratch_identity = SourceRoot(scratch).identity
            catalog = Catalog([Project(id='alpha', name='Alpha', root=ag.project)])
            catalog.set_agent_history_policy(policy)
            legacy = HistoryAccess(catalog=catalog)
            self.addCleanup(legacy.close)
            core = AgentHistoryCore(policy, catalog, legacy, secrets.token_bytes(32))
            return _drain(core._find('alpha', '', '', 'antigravity', '', 10, actor, 'local'))

        with_inherit = run_v1_find(True)
        self.assertFalse(with_inherit['coverage_complete'], with_inherit)
        self.assertEqual(with_inherit['coverage'][0]['warnings'], ['inheritance_unsupported'])
        self.assertEqual(len(with_inherit['threads']), 1)

        without_inherit = run_v1_find(False)
        self.assertTrue(without_inherit['coverage_complete'], without_inherit)
        self.assertEqual(without_inherit['coverage'][0]['warnings'], [])
        self.assertEqual(len(without_inherit['threads']), 1)


class G5DeepSeekDiscoveryWarningFidelityTests(unittest.TestCase):
    def test_foreign_oversized_header_and_unknown_version_surface_real_warnings_without_blocking_v4(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            project = base / 'alpha'
            ds_root = base / 'deepseek'
            scratch = base / 'scratch'
            for d in (project, ds_root, scratch):
                d.mkdir(mode=0o700)

            time.sleep(0.05)
            now_ms = int(time.time() * 1000)
            slug = deepseek_project_key(str(project))
            good_path = ds_root / slug / 'good-session' / 'session.v4.jsonl.zstd'
            good_path.parent.mkdir(parents=True)
            good_path.write_bytes(
                deepseek.frame(deepseek.header('good-session', str(project), createdAt=now_ms))
                + deepseek.frame(
                    deepseek.user(0, 'DeepSeek verified question', time=now_ms),
                    {**deepseek.assistant(1, 'DeepSeek reply'), 'time': now_ms + 1},
                )
            )
            time.sleep(0.05)

            # Foreign oversized header (> 64 KiB) in v4 session -> resource_exhausted.
            oversized = ds_root / '--foreign-big--' / 'big-session' / 'session.v4.jsonl'
            oversized.parent.mkdir(parents=True)
            oversized.write_bytes(b'{"type":"session","pad":"' + b'x' * (70 * 1024) + b'"}\n')

            # Foreign unknown version v5 -> unsupported_format.
            v5 = ds_root / '--foreign-v5--' / 'v5-session' / 'session.v5.jsonl.zstd'
            v5.parent.mkdir(parents=True)
            v5.write_bytes(b'not-a-v4-zstd-session')

            adapter = DeepSeekAdapter(SourceRoot(ds_root, scratch=scratch), '0.2.2-rc.3')
            found_threads = tuple(adapter.discover_project((str(project),)))
            self.assertEqual([t.native_id for t in found_threads], ['good-session'])
            self.assertFalse(adapter.project_partition_complete)
            self.assertEqual(
                adapter.warnings,
                ('association_unverified', 'resource_exhausted', 'unsupported_format'),
            )

            # Full v2 core find + read: target v4 session still reads cleanly while find reports all 3 warnings.
            _, _, _, _, _, legacy, core, actor = _build_v2_core(
                base,
                [{'id': 'alpha', 'name': 'Alpha', 'root': str(project),
                  'directory_identity': persistent_identity(project)}],
                {'deepseek': {
                    'adapter': 'deepseek_harness', 'root': str(ds_root), 'format': '0.2.2-rc.3',
                    'enabled': True, 'instance_id': 'ds-inst',
                    'root_identity': persistent_identity(ds_root),
                }},
            )
            self.addCleanup(legacy.close)
            found = _drain(core._find('alpha', '', '', 'deepseek', '', 10, actor, 'local'))
            self.assertEqual(len(found['threads']), 1)
            self.assertFalse(found['coverage_complete'])
            self.assertEqual(
                found['coverage'][0]['warnings'],
                ['association_unverified', 'resource_exhausted', 'unsupported_format'],
            )
            read = _drain(core._read(found['threads'][0]['thread_ref'], 'all', '', '', 10, 4000, actor, 'local'))
            self.assertEqual([e['text'] for e in read['entries']], ['DeepSeek verified question', 'DeepSeek reply'])
            self.assertFalse(read['has_more'])


class G6V2LifecycleAndContentFreeDiagnoseTests(unittest.TestCase):
    def test_v2_hot_add_auto_inheritance_revoke_and_content_free_diagnose(self):
        fx = native.AntigravityNativeTests(methodName='runTest')
        fx.live_clock = True
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        base = fx.project.parent
        ag_root = fx.db_path.parent.parent
        other_project = base / 'other-project'
        other_project.mkdir(mode=0o700)

        # Start with only `other` authorized (`alpha` is NOT yet authorized).
        store, descriptor, doc, policy, catalog, legacy, core, actor = _build_v2_core(
            base,
            [{'id': 'other', 'name': 'Other', 'root': str(other_project),
              'directory_identity': persistent_identity(other_project)}],
            {'antigravity': {
                'adapter': 'antigravity', 'root': str(ag_root), 'format': '2.33.0',
                'enabled': True, 'instance_id': 'ag-inst',
                'root_identity': persistent_identity(ag_root),
            }},
        )
        self.addCleanup(legacy.close)

        # 1. Pre-grant: `alpha` is unauthorized.
        with self.assertRaises(AccessError) as denied:
            _drain(core._find('alpha', '', '', 'antigravity', '', 10, actor, 'local'))
        self.assertEqual(denied.exception.code, 'unauthorized')

        # 2. Hot-add `alpha` via v2 generation activation (no explicit thread list!).
        doc_added = json.loads(json.dumps(doc))
        doc_added['projects'].append({
            'id': 'alpha', 'name': 'Alpha', 'root': str(fx.project),
            'directory_identity': persistent_identity(fx.project),
        })
        prev = policy.snapshot()
        pv, dg = preview_activation(doc_added, previous=prev)
        activate_preview(store, pv, dg)

        # Modify existing session to use `/compact ` chip so auto-inheritance exercises v0.5.9 robustness!
        body0 = '/compact check @[Doc:Plan]'
        wrapped0 = f'<USER_REQUEST>\n{body0}\n</USER_REQUEST>\n<ADDITIONAL_METADATA>h</ADDITIONAL_METADATA>'
        _set_user_step(fx, 0, FIRST, 0, body=body0,
                       items=(_scope_slash('compact'), _scope_text(' check '), _scope_link('Doc', 'Plan')))
        fx.db.execute('UPDATE gen_metadata SET data=? WHERE idx=0', (fx.invocation(FIRST, 1, wrapped0, 0),))
        fx.db.commit()
        fx.logs[0]['content'] = wrapped0
        fx.write_logs()

        # 3. Post-grant: automatically inherited & paginated read reaches has_more=False.
        found = _drain(core._find('alpha', '', '', 'antigravity', '', 10, actor, 'local'))
        self.assertTrue(found['coverage_complete'], found)
        self.assertEqual(len(found['threads']), 1)
        thread_ref = found['threads'][0]['thread_ref']
        page = _drain(core._read(thread_ref, 'all', '', '', 2, 4000, actor, 'local'))
        collected = list(page['entries'])
        while page['has_more']:
            page = _drain(core._read(thread_ref, 'all', '', page['next_cursor'], 2, 4000, actor, 'local'))
            collected.extend(page['entries'])
        self.assertEqual(collected[0]['text'], body0)
        self.assertEqual(len(collected), 4)

        # 4. Local content-free `diagnose_project` on a redline-blocked session (inject field 41).
        secret_title = 'SECRET_TITLE_CANARY_DO_NOT_LEAK'
        fx.index.execute('UPDATE conversation_summaries SET title=? WHERE conversation_id=?', (secret_title, SESSION))
        fx.index.commit()
        cfg41 = message((1, message((41, b'override'))))
        fx.db.execute('UPDATE executor_metadata SET data=? WHERE idx=0', (fx.executor(FIRST, 1, config=cfg41),))
        fx.db.commit()

        diag = diagnose_project(descriptor, projects=['alpha'], sources=['antigravity'])
        diag_json = json.dumps(diag, ensure_ascii=False)
        entry = diag['projects']['alpha']['antigravity']
        self.assertFalse(entry['coverage_complete'])
        self.assertEqual(entry['verified_threads'], 0)
        self.assertEqual(entry['reason_counts'], {'native_prompt_override_unverified': 1})
        self.assertEqual(len(entry['items']), 1)
        self.assertEqual(entry['items'][0]['stage'], 'native_verify')
        self.assertEqual(entry['items'][0]['reason'], 'native_prompt_override_unverified')
        self.assertIn('.41', entry['items'][0]['detail'])
        # Strict content-free verification: zero titles, zero user text, zero native UUID, zero local path!
        self.assertNotIn(secret_title, diag_json)
        self.assertNotIn(body0, diag_json)
        self.assertNotIn(SESSION, diag_json)
        self.assertNotIn(str(fx.project), diag_json)

        # Also verify CLI `diagnose` entrypoint works cleanly.
        proc = subprocess.run(
            [sys.executable, '-B', '-m', 'peters_mcp.agent_history_admin', 'diagnose',
             '--descriptor', str(descriptor), '--project', 'alpha', '--source', 'antigravity'],
            cwd=str(Path(__file__).resolve().parent.parent),
            capture_output=True, text=True, check=True,
        )
        cli_diag = json.loads(proc.stdout)
        self.assertEqual(cli_diag['projects']['alpha']['antigravity']['reason_counts'],
                         {'native_prompt_override_unverified': 1})

        # 5. Revoke via denied_threads -> find excludes and old thread_ref read fails with unauthorized.
        fx.db.execute('UPDATE executor_metadata SET data=? WHERE idx=0', (fx.executor(FIRST, 1),))
        fx.db.commit()
        doc_revoked = json.loads(json.dumps(doc_added))
        doc_revoked['sources']['antigravity']['denied_threads'] = [SESSION]
        pv2, dg2 = preview_activation(doc_revoked, previous=policy.snapshot())
        activate_preview(store, pv2, dg2)

        after_revoke = _drain(core._find('alpha', '', '', 'antigravity', '', 10, actor, 'local'))
        self.assertEqual(after_revoke['threads'], [])
        with self.assertRaises(AccessError) as old_ref_err:
            _drain(core._read(thread_ref, 'all', '', '', 10, 4000, actor, 'local'))
        self.assertIn(old_ref_err.exception.code, {'unauthorized', 'restart_required'})


if __name__ == '__main__':
    unittest.main()
