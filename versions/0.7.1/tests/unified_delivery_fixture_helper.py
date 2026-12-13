"""Shared synthetic unified v2 HTTP delivery fixture for MCP integration tests."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from starlette.testclient import TestClient

from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.catalog import Catalog
from peters_mcp.cloudflare import AccessSettings, build_app
from peters_mcp.fs_identity import persistent_identity
from tests.test_history import encode, message, record


THREAD = 'ab123456-1234-1234-1234-123456789abc'
OWNER = 'synthetic-owner'
VISITOR = 'synthetic-visitor'
UNLISTED = 'synthetic-unlisted'
FIRST_TEXT = 'public synthetic prompt'
SECOND_TEXT = 'public synthetic answer'


class UnifiedDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(self.tmp).resolve()
        control = root / 'control'
        control.mkdir(mode=0o700)
        project = root / 'project'
        project.mkdir()
        home = root / 'codex'
        (home / 'sessions').mkdir(parents=True)
        rollout = home / 'sessions' / f'rollout-synthetic-{THREAD}.jsonl'
        recorded = datetime.now(timezone.utc).isoformat()
        rollout.write_bytes(encode([{**item, "timestamp": recorded} for item in (
            record('session_meta', {'id': THREAD, 'cwd': str(project), 'timestamp': recorded}),
            message(FIRST_TEXT), message(SECOND_TEXT, 'assistant', 'final', native_id='synthetic-answer'),
        )]))
        with sqlite3.connect(home / 'state_5.sqlite') as db:
            db.execute('CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, '
                       'title TEXT, updated_at INTEGER, archived INTEGER)')
            db.execute('INSERT INTO threads VALUES (?,?,?,?,?,?)',
                       (THREAD, str(rollout), str(project), 'Synthetic thread', 100, 0))
        settings = AccessSettings('https://test-team.cloudflareaccess.com', 'a' * 64, 'mcp.example.com',
                                  (f'{OWNER}@example.com', f'{VISITOR}@example.com'))
        self.document = {
            'version': 2,
            'projects': [{'id': 'synthetic', 'name': 'Synthetic', 'root': str(project),
                          'directory_identity': persistent_identity(project)}],
            'sources': {'codex': {
                'adapter': 'codex', 'root': str(home), 'format': 'state_5', 'enabled': True,
                'instance_id': 'synthetic-codex', 'root_identity': persistent_identity(home),
            }},
            'legacy_history': {'codex_home': str(home), 'state_db': 'state_5.sqlite',
                               'tool_evidence': []},
        }
        self.store = initialize_store(control / 'policy-generations')
        self.epoch = self.store.activate(self.document, initial=True)
        descriptor = control / 'history-v2.json'
        descriptor.write_text(json.dumps({'version': 2, 'generation_directory': str(self.store.path)}))
        descriptor.chmod(0o600)
        self.policy = AgentPolicy(descriptor, mode='v2')
        app = build_app(Catalog.from_policy(self.policy), settings, agent_policy=self.policy)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = int(time.time())
        app.verifier.keys = Mock()
        app.verifier.keys.get_signing_key_from_jwt.return_value = SimpleNamespace(key=key.public_key())
        protocol_headers = {'Accept': 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-03-26'}
        self.headers = {None: protocol_headers}
        for subject in (OWNER, VISITOR, UNLISTED):
            token = jwt.encode({'iss': settings.team_domain, 'aud': [settings.audience], 'iat': now - 1,
                                'exp': now + 300, 'email': f'{subject}@example.com', 'sub': subject},
                               key, algorithm='RS256', headers={'kid': 'synthetic'})
            self.headers[subject] = {**protocol_headers, 'cf-access-jwt-assertion': token}
        self.client = self.enterContext(TestClient(app, base_url='https://mcp.example.com'))
        self.serial = 0

    def post_tool(self, name, arguments, *, subject=OWNER):
        self.serial += 1
        return self.client.post('/mcp', headers=self.headers[subject], json={
            'jsonrpc': '2.0', 'id': self.serial, 'method': 'tools/call',
            'params': {'name': name, 'arguments': arguments},
        })

    def call(self, name, arguments, *, subject=OWNER):
        response = self.post_tool(name, arguments, subject=subject)
        self.assertEqual(response.status_code, 200)
        envelope = response.json()
        self.assertEqual(envelope['jsonrpc'], '2.0')
        self.assertEqual(envelope['id'], self.serial)
        if 'error' in envelope:
            error = envelope['error']
            self.assertNotIn('result', envelope)
            self.assertNotIn('data', error)
            self.assertIsInstance(error['message'], str)
            return True, error['message']
        result = envelope['result']
        return result.get('isError', False), result['content'][0]['text']

    def complete(self, name, arguments, *, subject=OWNER):
        for _ in range(30):
            error, text = self.call(name, arguments, subject=subject)
            if error:
                return error, text
            page = json.loads(text)
            if page.get('status') not in ('processing', 'waiting_source_stable'):
                return error, page
            arguments = {**arguments, 'cursor': page['next_cursor']}
        self.fail('Worker did not finish the bounded test request')
