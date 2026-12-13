"""Regression tests for v0.6.0 Codex metadata Background-QoS resilience.

Verifies:
1. HistoryAccess._metadata_iter() closes SQLite before Python eligibility / Git
   continuity checks run, so slow Background-QoS eligibility checks (>1.5s) never
   trigger sqlite3 OperationalError('interrupted') / resource_exhausted.
2. _metadata_iter() yields periodic scanning progress so the isolated history
   worker never trips step_timeout during metadata filtering.
3. ProjectGitIndex.prefetch_commits_iter() batches commit checks with a single
   `git cat-file --batch-check` per repository and matches single-commit semantics
   for commits, non-commit objects (trees/blobs), and missing SHAs.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from peters_mcp.catalog import Catalog, Project
from peters_mcp.git_continuity import ProjectGitIndex, _git_has_commits_batch
from peters_mcp.history import HistoryAccess


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), *args],
        stderr=subprocess.DEVNULL,
        text=True,
    ).strip()


def _init_repo(repo: Path) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial")
    commit_sha = _git(repo, "rev-parse", "HEAD")
    tree_sha = _git(repo, "rev-parse", "HEAD^{tree}")
    return commit_sha, tree_sha


class TestV060MetadataBackgroundQoS(unittest.TestCase):
    def test_batch_commit_check_matches_commit_tree_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            commit_sha, tree_sha = _init_repo(repo)
            missing_sha = "0" * 40
            res = _git_has_commits_batch(repo, [commit_sha, tree_sha, missing_sha])
            self.assertEqual(
                res,
                {
                    commit_sha: True,
                    tree_sha: False,
                    missing_sha: False,
                },
            )

    def test_prefetch_commits_batches_into_single_subprocess_per_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            commit_sha, tree_sha = _init_repo(repo)
            missing_sha = "a" * 40
            project = Project(id="proj-a", name="proj-a", root=repo)
            catalog = Catalog([project])
            snapshots = {
                "proj-a": {
                    "mode": "git",
                    "repository_id": "repo-a",
                    "worktrees": [{"root": str(repo), "state": "valid", "id": "main"}],
                }
            }
            index = ProjectGitIndex(catalog, snapshots)

            popen_calls = []
            orig_popen = subprocess.Popen

            def spy_popen(*args, **kwargs):
                popen_calls.append(args[0])
                return orig_popen(*args, **kwargs)

            with mock.patch("peters_mcp.git_continuity.subprocess.Popen", side_effect=spy_popen):
                steps = list(index.prefetch_commits_iter([commit_sha, tree_sha, missing_sha, commit_sha]))
                self.assertEqual(len(steps), 1)
                self.assertEqual(steps[0], {"phase": "scanning"})
                cat_file_calls = [c for c in popen_calls if "cat-file" in c]
                self.assertEqual(len(cat_file_calls), 1)
                self.assertIn("--batch-check=%(objecttype)", cat_file_calls[0])
                self.assertIn("--no-lazy-fetch", cat_file_calls[0])

                # Subsequent match_by_git_continuity for a deleted worktree uses cache with 0 new cat-file calls.
                deleted_wt = str(Path(tmp) / "deleted-worktree")
                matched = index.match_by_git_continuity(
                    deleted_wt,
                    git_origin_urls=(),
                    git_shas=(commit_sha,),
                    project_id="proj-a",
                )
                self.assertIsNotNone(matched)
                self.assertEqual(matched["project_id"], "proj-a")
                self.assertEqual(matched["reason"], "git_commit_continuity")
                cat_file_calls_after = [c for c in popen_calls if "cat-file" in c]
                self.assertEqual(len(cat_file_calls_after), 1)

    def test_metadata_iter_closes_sqlite_before_slow_eligibility_and_yields_progress(self):
        """Even if Python eligibility checks take >1.6s (simulating Background QoS),
        SQLite progress_handler must NEVER abort _metadata_iter with resource_exhausted."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            commit_sha, _ = _init_repo(repo)
            db_path = tmp_path / "state_5.sqlite"
            con = sqlite3.connect(db_path)
            con.execute(
                """
                CREATE TABLE threads (
                    id TEXT PRIMARY KEY,
                    rollout_path TEXT,
                    cwd TEXT,
                    title TEXT,
                    updated_at INTEGER,
                    archived INTEGER,
                    git_sha TEXT,
                    git_origin_url TEXT
                )
                """
            )
            now = int(time.time())
            for i in range(36):
                tid = f"019d0000-0000-7000-8000-{i:012d}"
                con.execute(
                    "INSERT INTO threads VALUES (?, ?, ?, ?, ?, 0, ?, '')",
                    (tid, str(tmp_path / f"r{i}.jsonl"), str(repo), f"Thread {i}", now - i, commit_sha),
                )
            con.commit()
            con.close()

            project = Project(id="proj-a", name="proj-a", root=repo)
            catalog = Catalog([project])
            access = HistoryAccess(catalog=catalog)
            snapshots = catalog.repositories.discover_all()
            config = {
                "database": db_path,
                "threads": {},
                "denied": set(),
                "inherit": True,
                "unified": True,
                "project_id": "proj-a",
                "snapshots": snapshots,
                "path_aliases": (),
            }

            # Simulate Background-QoS latency (>1.6s total > old 1.5s SQLite progress handler).
            orig_eligible = access._eligible

            def slow_eligible(cfg, row):
                time.sleep(0.05)
                return orig_eligible(cfg, row)

            with mock.patch.object(access, "_eligible", side_effect=slow_eligible):
                gen = access._metadata_iter(config, project_id="proj-a", query="")
                yielded = []
                try:
                    while True:
                        yielded.append(next(gen))
                except StopIteration as stop:
                    rows = stop.value

            self.assertEqual(len(rows), 36)
            self.assertGreaterEqual(len(yielded), 2)
            self.assertTrue(all(step == {"phase": "scanning"} for step in yielded))

    def test_isolated_history_delivers_large_frame_over_socketpair(self):
        """A >256 KiB worker delivery frame crosses the supervisor socketpair cleanly."""
        from peters_mcp.history_process import IsolatedHistory

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "proj"
            root.mkdir()
            worker = IsolatedHistory(
                HistoryAccess(catalog=Catalog([Project(id="p", name="p", root=root)])),
                _factory=_large_frame_factory,
                wait_seconds=5.0,
                step_seconds=5.0,
            )
            try:
                res = worker.find_codex_threads(project_id="p")
                self.assertEqual(res.get("status"), "ready")
                self.assertEqual(len(res.get("blob", "")), 300 * 1024)
            finally:
                worker.close()


def _large_frame_factory(_spec):
    payload = {"status": "ready", "blob": "x" * (300 * 1024)}

    class _Core:
        def operation_iter(self, op, args):
            yield {"phase": "scanning"}
            return payload

        def revalidate_result_iter(self, op, args, result):
            yield {"phase": "validation"}
            return result

    return _Core()


if __name__ == "__main__":
    unittest.main()
