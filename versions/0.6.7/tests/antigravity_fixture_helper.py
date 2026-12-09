"""Shared synthetic Antigravity test fixture for MCP integration tests."""

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from peters_mcp.agent_history_antigravity import Adapter, INDEX
from peters_mcp.agent_history_source import SourceRoot


FIRST = '10101010-1010-1010-1010-101010101010'
SECOND = '20202020-2020-2020-2020-202020202020'
THIRD = '30303030-3030-3030-3030-303030303030'
TIME = '2026-11-16T03:00:00Z'


def step(index, type_name, source, content, *, status='DONE', **other):
    return dict(step_index=index, type=type_name, source=source, status=status,
                content=content, created_at=TIME, **other)


def write_steps(path, events):
    raw = b''.join(json.dumps(event, ensure_ascii=False).encode() + b'\n' for event in events)
    path.write_bytes(raw)
    return raw


class AntigravityAdapterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.root = base / 'app-data'
        self.root.mkdir()
        self.scratch = base / 'scratch'
        self.scratch.mkdir(mode=0o700)
        self.project = base / 'Example Project'
        self.project.mkdir()
        self.foreign = base / 'other-project'
        self.foreign.mkdir()
        self.db = sqlite3.connect(self.root / INDEX)
        self.addCleanup(self.db.close)
        self.db.executescript('''PRAGMA user_version = 3;
            CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY, title TEXT NOT NULL, preview TEXT,
                last_modified_time datetime NOT NULL, workspace_uris TEXT NOT NULL,
                parent_conversation_id TEXT NOT NULL, nesting_depth INTEGER NOT NULL,
                raw_summary BLOB);
            CREATE TABLE conversation_parents (
                conversation_id TEXT PRIMARY KEY, parent_id TEXT NOT NULL);''')
        self.reader = Adapter(SourceRoot(self.root, scratch=self.scratch), '2.37.0')

    def add_thread(self, identifier, *, parent='', workspaces=None, depth=0):
        self.db.execute('INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                        (identifier, f'Test dialog {identifier[:2]}', 'INDEX PREVIEW CANARY', TIME,
                         json.dumps([self.project.as_uri()] if workspaces is None else workspaces),
                         parent, depth, b'UNTRUSTED SUMMARY CANARY'))
        if parent:
            self.db.execute('INSERT INTO conversation_parents VALUES (?, ?)', (identifier, parent))
        self.db.commit()

    def transcript(self, identifier):
        path = self.root / 'brain' / identifier / '.system_generated' / 'logs' / 'transcript.jsonl'
        path.parent.mkdir(parents=True, exist_ok=True)
        return path
