"""v0.6.8 regression tests for Issue #43: request-scoped Git continuity caching,
hardware-independent O(N_projects) stamp/revalidation complexity across MBP-scale
multi-project / multi-worktree topologies, `[include]` fork-bomb prevention,
mid-request security revalidation, and macOS Background QoS (`taskpolicy -b`) continuity.

Synthetic fixtures only — zero real user paths, host configs, or business data.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from peters_mcp import git_continuity as gc
from peters_mcp.agent_history import AgentHistoryCore
from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.catalog import Catalog, Project
from peters_mcp.fs_identity import persistent_identity
from peters_mcp.git_continuity import ProjectGitIndex
from peters_mcp.history import HistoryAccess
from peters_mcp.project_guard import local_tool_scope
from tests.test_history import encode as codex_encode, message as codex_message, record as codex_record
from tests.test_workspaces import fixture_git


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_repo(root: Path, *, remote_url: str, filename: str = "README.md") -> str:
    root.mkdir(parents=True, exist_ok=True)
    fixture_git(root, "init", "-b", "main")
    (root / filename).write_text(f"synthetic repo {root.name} {remote_url}\n", encoding="utf-8")
    fixture_git(root, "add", filename)
    fixture_git(root, "commit", "-m", f"init {root.name}")
    if remote_url:
        fixture_git(root, "remote", "add", "origin", remote_url)
    return _git(root, "rev-parse", "HEAD")


def _build_mbp_scale_topology(
    root: Path,
    *,
    include_config_on_proj5: bool = False,
) -> dict:
    """Create a 6-project / 16-worktree topology matching MBP scale (1+9+2+1+1+2),
    including 1 partial-clone repo backed by a trapped promisor and 6 live foreign repos.
    """
    ws = root / "workspaces"
    ws.mkdir(parents=True, exist_ok=True)

    # Project 0: directory project (1 root)
    p0 = ws / "proj-docs"
    p0.mkdir()
    (p0 / "notes.md").write_text("docs\n", encoding="utf-8")

    # Project 1: repository project with 9 worktrees (main + 8 linked)
    p1 = ws / "proj-repo-nine"
    sha1 = _init_repo(p1, remote_url="https://github.com/example/repo-nine.git")
    p1_wts = [p1]
    for i in range(8):
        wt = ws / f"proj-repo-nine-wt-{i}"
        _git(p1, "worktree", "add", "-q", "-b", f"branch-{i}", str(wt))
        p1_wts.append(wt)

    # Project 2: repository project with 2 worktrees
    p2 = ws / "proj-repo-two-a"
    sha2 = _init_repo(p2, remote_url="https://github.com/example/repo-two-a.git")
    wt2 = ws / "proj-repo-two-a-wt-1"
    _git(p2, "worktree", "add", "-q", "-b", "wt-a1", str(wt2))

    # Project 3: directory project (1 root, with private/** exclude)
    p3 = ws / "proj-downloads"
    p3.mkdir()
    (p3 / "sample.md").write_text("dl\n", encoding="utf-8")
    (p3 / "private").mkdir()
    (p3 / "private" / "secret.md").write_text("hidden\n", encoding="utf-8")

    # Project 4: partial-clone repository (1 worktree) with trapped promisor + disjoint network origin
    bare4 = root / "bare4.git"
    seed4 = root / "seed4"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare4)], check=True)
    _git(bare4, "config", "uploadpack.allowFilter", "true")
    _git(bare4, "config", "uploadpack.allowAnySHA1InWant", "true")
    _init_repo(seed4, remote_url=bare4.as_uri())
    fixture_git(seed4, "push", "-q", "origin", "main")
    shutil.rmtree(seed4)
    p4 = ws / "proj-repo-partial"
    subprocess.run(
        ["git", "clone", "-q", "--filter=blob:none", "--depth=1", bare4.as_uri(), str(p4)],
        check=True,
    )
    marker = root / "promisor_called"
    wrapper = root / "trapped-upload-pack.sh"
    wrapper.write_text(f"#!/bin/sh\necho CALLED >> {json.dumps(str(marker))}\nexit 1\n", encoding="utf-8")
    wrapper.chmod(0o755)
    _git(p4, "config", "remote.origin.uploadpack", str(wrapper))
    _git(p4, "remote", "set-url", "origin", "https://github.com/example/repo-partial.git")
    _git(p4, "config", "http.proxy", "http://127.0.0.1:1")

    # Project 5: repository project with 2 worktrees (optionally with external [include])
    p5 = ws / "proj-repo-two-b"
    sha5 = _init_repo(p5, remote_url="https://github.com/example/repo-two-b.git")
    wt5 = ws / "proj-repo-two-b-wt-1"
    _git(p5, "worktree", "add", "-q", "-b", "wt-b1", str(wt5))
    inc_file = None
    if include_config_on_proj5:
        inc_file = root / "proj5-extra.gitconfig"
        inc_file.write_text(
            '[remote "extra"]\n\turl = https://github.com/example/repo-two-b-extra-v1.git\n',
            encoding="utf-8",
        )
        with (p5 / ".git" / "config").open("a", encoding="utf-8") as fh:
            fh.write(f"\n[include]\n\tpath = {inc_file}\n")

    # 4 live unrelated foreign repos outside all authorized projects
    foreign_repos = []
    for i in range(4):
        fr = root / f"foreign-live-{i}"
        fsha = _init_repo(fr, remote_url=f"https://github.com/unrelated/foreign-{i}.git")
        foreign_repos.append((fr, fsha, f"https://github.com/unrelated/foreign-{i}.git"))

    projects_doc = [
        {"id": "proj-docs", "name": "Docs", "root": str(p0)},
        {"id": "proj-repo-nine", "name": "RepoNine", "root": str(p1)},
        {"id": "proj-repo-two-a", "name": "RepoTwoA", "root": str(p2)},
        {"id": "proj-downloads", "name": "Downloads", "root": str(p3), "exclude": ["private/**"]},
        {"id": "proj-repo-partial", "name": "RepoPartial", "root": str(p4)},
        {"id": "proj-repo-two-b", "name": "RepoTwoB", "root": str(p5)},
    ]
    return {
        "projects_doc": projects_doc,
        "p0": p0,
        "p1": p1,
        "p1_wts": p1_wts,
        "p2": p2,
        "p3": p3,
        "p4": p4,
        "p5": p5,
        "wt5": wt5,
        "sha1": sha1,
        "sha2": sha2,
        "sha5": sha5,
        "bare4": bare4,
        "promisor_marker": marker,
        "inc_file": inc_file,
        "foreign_repos": foreign_repos,
    }


def _populate_codex_db(
    codex_home: Path,
    topo: dict,
    *,
    continuity_candidates: int,
    foreign_subdirs: int = 1,
) -> dict:
    """Populate state_5.sqlite with real authorized live + migrated rollouts AND
    `continuity_candidates` foreign rows carrying real git_sha + git_origin_url
    (50% live unrelated repos, 50% deleted foreign worktrees) that enter match_by_git_continuity().
    """
    if codex_home.exists():
        shutil.rmtree(codex_home)
    sdir = codex_home / "sessions" / "2026" / "12" / "10"
    sdir.mkdir(parents=True, exist_ok=True)
    db_path = codex_home / "state_5.sqlite"
    now = int(time.time())
    iso = datetime.now(timezone.utc).isoformat()
    rows = []

    def add_real_thread(tid: str, cwd: str, title: str, *, turns: int = 2, git_sha: str = "", git_url: str = "", updated: int = now):
        rollout = sdir / f"rollout-2026-12-10T01-00-00-{tid}.jsonl"
        meta = {"id": tid, "cwd": cwd, "timestamp": iso}
        if git_sha or git_url:
            meta["git"] = {
                **({"commit_hash": git_sha} if git_sha else {}),
                **({"repository_url": git_url} if git_url else {}),
            }
        lines = [codex_record("session_meta", meta)]
        for t_idx in range(turns):
            turn_id = f"turn-{t_idx + 1}"
            lines.append(codex_record("event_msg", {"type": "task_started", "turn_id": turn_id}))
            lines.append(codex_record("turn_context", {"turn_id": turn_id, "cwd": cwd}))
            lines.append(codex_message(f"Question {t_idx + 1} for {title} " + ("q" * 80), role="user", native_id=f"u-{t_idx + 1}"))
            lines.append(codex_message(f"Answer {t_idx + 1} for {title} " + ("a" * 120), role="assistant", phase="final_answer", native_id=f"a-{t_idx + 1}"))
        rollout.write_bytes(codex_encode(lines))
        rows.append((tid, str(rollout), cwd, title, updated, 0, updated - 10, git_sha, "main", git_url))

    # 3 live threads in proj-docs
    for i in range(3):
        add_real_thread(str(uuid.uuid4()), str(topo["p0"]), f"Docs Live {i}", turns=2, updated=now - i * 10)
    # 3 live threads across proj-repo-nine worktrees
    for i in range(3):
        add_real_thread(
            str(uuid.uuid4()),
            str(topo["p1_wts"][i]),
            f"RepoNine Live {i}",
            turns=2,
            git_sha=topo["sha1"],
            git_url="https://github.com/example/repo-nine.git",
            updated=now - 100 - i,
        )
    # 2 migrated-worktree threads belonging to proj-repo-nine (missing cwd, matched via git_sha!)
    migrated_ids = []
    for i in range(2):
        mtid = str(uuid.uuid4())
        migrated_ids.append(mtid)
        add_real_thread(
            mtid,
            str(codex_home.parent / f"pruned-repo-nine-wt-{i}"),
            f"RepoNine Migrated {i}",
            turns=4 if i == 0 else 2,
            git_sha=topo["sha1"],
            git_url="https://github.com/example/repo-nine.git",
            updated=now - 40 - i,
        )
    # 1 explicitly excluded thread under proj-downloads/private/** carrying proj-repo-nine's SHA (MUST NOT match!)
    add_real_thread(
        str(uuid.uuid4()),
        str(topo["p3"] / "private" / "nested"),
        "Excluded Private Thread",
        turns=1,
        git_sha=topo["sha1"],
        git_url="https://github.com/example/repo-nine.git",
        updated=now - 5,
    )

    # Continuity candidate load: half live unrelated repos, half missing-cwd foreign worktrees
    live_n = continuity_candidates // 2
    gone_n = continuity_candidates - live_n
    foreign_repos = topo["foreign_repos"]
    live_targets: list[tuple[Path, str, str]] = []
    for fr, fsha, furl in foreign_repos:
        if foreign_subdirs <= 1:
            live_targets.append((fr, fsha, furl))
        else:
            for sub_i in range(foreign_subdirs):
                sub_dir = fr / f"component-{sub_i}"
                sub_dir.mkdir(exist_ok=True)
                live_targets.append((sub_dir, fsha, furl))
    for i in range(live_n):
        tid = f"2000{i:04x}-0000-4000-8000-{i:012x}"
        fr, fsha, furl = live_targets[i % len(live_targets)]
        rows.append((tid, str(sdir / f"rollout-livef-{tid}.jsonl"), str(fr), f"LiveForeign {i}", now - 10000 - i, 1, now - 10010 - i, fsha, "main", furl))
    for i in range(gone_n):
        tid = f"3000{i:04x}-0000-4000-8000-{i:012x}"
        fake_sha = f"{(i % 80) + 1:040x}"
        fake_url = f"https://github.com/unrelated/gone-{i % 25}.git"
        rows.append((tid, str(sdir / f"rollout-gonef-{tid}.jsonl"), f"/nonexistent/pruned-foreign-{i % 40}", f"GoneForeign {i}", now - 20000 - i, 1, now - 20010 - i, fake_sha, "main", fake_url))

    with sqlite3.connect(db_path) as db:
        db.execute(
            "CREATE TABLE threads ("
            "id TEXT PRIMARY KEY, rollout_path TEXT, cwd TEXT, title TEXT, "
            "updated_at INTEGER, archived INTEGER, created_at INTEGER, "
            "git_sha TEXT, git_branch TEXT, git_origin_url TEXT)"
        )
        db.executemany("INSERT INTO threads VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
        db.commit()
    return {"migrated_ids": migrated_ids, "total_rows": len(rows)}


def _setup_v2_policy(root: Path, projects_doc: list[dict], codex_home: Path) -> tuple[Path, AgentPolicy, Catalog]:
    ctrl = root / "control"
    ctrl.mkdir(parents=True, exist_ok=True)
    ctrl.chmod(0o700)
    enriched = [{**p, "directory_identity": persistent_identity(Path(p["root"]))} for p in projects_doc]
    doc = {
        "version": 2,
        "projects": enriched,
        "sources": {
            "codex": {
                "adapter": "codex",
                "root": str(codex_home),
                "format": "local",
                "enabled": True,
                "instance_id": "codex",
                "root_identity": persistent_identity(codex_home),
                "denied_threads": [],
            },
        },
        "legacy_history": {
            "codex_home": str(codex_home),
            "state_db": "state_5.sqlite",
            "tool_evidence": [],
        },
    }
    store = initialize_store(ctrl / "generations")
    pv, dg = preview_activation(doc, previous=None)
    activate_preview(store, pv, dg, initial=True)
    desc = ctrl / "policy.json"
    write_descriptor(desc, store)
    policy = AgentPolicy(desc, mode="v2")
    catalog = Catalog.from_policy(policy)
    return desc, policy, catalog


class TestV068GitContinuityPerformance(unittest.TestCase):
    def test_complexity_invariant_across_mbp_scale_candidate_growth(self) -> None:
        """Prove O(1) stamp/revalidation scaling w.r.t. candidate count (N=200 vs N=2,000)
        on a 6-project / 16-worktree topology with partial clone & migrated worktrees."""
        with tempfile.TemporaryDirectory(prefix="v068-complexity-") as td:
            root = Path(td).resolve()
            topo = _build_mbp_scale_topology(root)
            n_projects = len(topo["projects_doc"])
            stats_by_n: dict[int, dict] = {}

            for n_cands in (200, 2000):
                codex_home = root / f"codex-{n_cands}"
                _populate_codex_db(codex_home, topo, continuity_candidates=n_cands)
                _, policy, catalog = _setup_v2_policy(root / f"pol-{n_cands}", topo["projects_doc"], codex_home)
                legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)
                core = AgentHistoryCore(policy, catalog, legacy, b"p" * 32)

                counts = {
                    "match_by_git_continuity": 0,
                    "_invalidate_stale_projects": 0,
                    "_compute_project_stamp": 0,
                    "_fast_git_common_dir": 0,
                    "_git_remote_urls": 0,
                    "_git_has_commits_batch_iter": 0,
                }
                orig_match = ProjectGitIndex.match_by_git_continuity
                orig_inv = ProjectGitIndex._invalidate_stale_projects
                orig_stamp = ProjectGitIndex._compute_project_stamp
                orig_fast = gc._fast_git_common_dir
                orig_rem_iter = gc._git_remote_urls_iter
                orig_batch_iter = gc._git_has_commits_batch_iter

                def spy_match(self_idx, *a, **kw):
                    counts["match_by_git_continuity"] += 1
                    return orig_match(self_idx, *a, **kw)

                def spy_inv(self_idx, *a, **kw):
                    counts["_invalidate_stale_projects"] += 1
                    return orig_inv(self_idx, *a, **kw)

                def spy_stamp(self_idx, *a, **kw):
                    counts["_compute_project_stamp"] += 1
                    return orig_stamp(self_idx, *a, **kw)

                def spy_fast(*args, **kwargs):
                    counts["_fast_git_common_dir"] += 1
                    return orig_fast(*args, **kwargs)

                def spy_rem_iter(repo_root):
                    counts["_git_remote_urls"] += 1
                    return (yield from orig_rem_iter(repo_root))

                def spy_batch_iter(repo_root, shas, **kw):
                    counts["_git_has_commits_batch_iter"] += 1
                    return (yield from orig_batch_iter(repo_root, shas, **kw))

                with (
                    patch.object(ProjectGitIndex, "match_by_git_continuity", spy_match),
                    patch.object(ProjectGitIndex, "_invalidate_stale_projects", spy_inv),
                    patch.object(ProjectGitIndex, "_compute_project_stamp", spy_stamp),
                    patch.object(gc, "_fast_git_common_dir", side_effect=spy_fast),
                    patch.object(gc, "_git_remote_urls_iter", side_effect=spy_rem_iter),
                    patch.object(gc, "_git_has_commits_batch_iter", side_effect=spy_batch_iter),
                    local_tool_scope(catalog),
                ):
                    # Browse + revalidate proj-docs (exercises all N_cands foreign continuity rejections)
                    find_args = {
                        "project_id": "proj-docs", "query": "", "agent": "", "source_id": "codex",
                        "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
                    }
                    res_docs = legacy._drain(core.operation_iter("find_agent_threads", find_args))
                    res_docs = legacy._drain(core.revalidate_result_iter("find_agent_threads", find_args, res_docs))
                    self.assertEqual(res_docs["status"], "ready")
                    self.assertEqual(len(res_docs["threads"]), 3)
                    self.assertTrue(res_docs["coverage_complete"], res_docs)
                    single_browse_counts = dict(counts)

                    # Warm second request on proj-repo-nine (reuses cached ProjectGitIndex + discovers migrated worktrees!)
                    find_nine = {
                        "project_id": "proj-repo-nine", "query": "", "agent": "", "source_id": "codex",
                        "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
                    }
                    res_nine = legacy._drain(core.operation_iter("find_agent_threads", find_nine))
                    res_nine = legacy._drain(core.revalidate_result_iter("find_agent_threads", find_nine, res_nine))
                    self.assertEqual(res_nine["status"], "ready")
                    titles_nine = sorted(t["title"] for t in res_nine["threads"])
                    self.assertEqual(
                        titles_nine,
                        ["RepoNine Live 0", "RepoNine Live 1", "RepoNine Live 2", "RepoNine Migrated 0", "RepoNine Migrated 1"],
                    )
                    self.assertTrue(res_nine["coverage_complete"], res_nine)

                    # Full pagination + latest_turn read on migrated worktree thread
                    mig = next(t for t in res_nine["threads"] if t["title"] == "RepoNine Migrated 0")
                    pages, entries, cur = 0, 0, ""
                    while True:
                        r_args = {
                            "thread_ref": mig["thread_ref"], "view": "all", "turn_id": "",
                            "cursor": cur, "limit": 2, "max_chars": 400,
                            "actor": "a" * 64, "policy_actor": "local",
                        }
                        page = legacy._drain(core.operation_iter("read_agent_thread", r_args))
                        page = legacy._drain(core.revalidate_result_iter("read_agent_thread", r_args, page))
                        self.assertEqual(page["status"], "ready")
                        pages += 1
                        entries += len(page["entries"])
                        if not page["has_more"]:
                            break
                        cur = page["next_cursor"]
                    self.assertGreaterEqual(pages, 4)
                    self.assertEqual(entries, 8)
                    lt_args = {
                        "thread_ref": mig["thread_ref"], "view": "latest_turn", "turn_id": "",
                        "cursor": "", "limit": 10, "max_chars": 4000,
                        "actor": "a" * 64, "policy_actor": "local",
                    }
                    lt = legacy._drain(core.operation_iter("read_agent_thread", lt_args))
                    self.assertEqual(lt["status"], "ready")
                    self.assertEqual(len(lt["entries"]), 2)

                stats_by_n[n_cands] = {"single_browse": single_browse_counts, "total": counts}

            # 1. Confirm BOTH runs genuinely exercised match_by_git_continuity at scale (10x growth)!
            self.assertGreaterEqual(stats_by_n[200]["single_browse"]["match_by_git_continuity"], 200)
            self.assertGreaterEqual(stats_by_n[2000]["single_browse"]["match_by_git_continuity"], 2000)

            # 2. Single-browse structural upper bounds (O(1) invalidations, O(N_projects) stamps, NOT O(N_candidates)!):
            sb200 = stats_by_n[200]["single_browse"]
            sb2000 = stats_by_n[2000]["single_browse"]
            self.assertLessEqual(sb2000["_invalidate_stale_projects"], 2, sb2000)
            self.assertLessEqual(sb2000["_compute_project_stamp"], 2 * n_projects, sb2000)
            self.assertEqual(sb2000["_git_remote_urls"], 4, sb2000)

            # 3. Hardware-independent O(1) complexity invariants across 10x candidate growth (200 -> 2,000):
            #    Global stamp / invalidation / remote / common_dir counts MUST be IDENTICAL
            #    between N=200 and N=2,000 (ZERO multiplicative growth with candidate count!).
            for phase in ("single_browse", "total"):
                for key in ("_invalidate_stale_projects", "_compute_project_stamp", "_fast_git_common_dir", "_git_remote_urls"):
                    self.assertEqual(
                        stats_by_n[200][phase][key],
                        stats_by_n[2000][phase][key],
                        f"{phase}.{key} grew with candidate count! N=200 -> {stats_by_n[200][phase][key]}, N=2000 -> {stats_by_n[2000][phase][key]}",
                    )
            # Tight absolute bounds across all 13 operations (2 finds + 2 revals + 4 pages + 4 revals + 1 latest_turn):
            tot2000 = stats_by_n[2000]["total"]
            self.assertLessEqual(tot2000["_invalidate_stale_projects"], 20, tot2000)
            self.assertLessEqual(tot2000["_compute_project_stamp"], 20 * n_projects, tot2000)
            # Only 4 unique git common_dirs across 14 repo checkouts -> exactly 4 git remote -v calls!
            self.assertEqual(tot2000["_git_remote_urls"], 4, tot2000)
            # 80 unique foreign SHAs -> 2 chunks of 64 across 4 unique stores = 8 cat-file batch calls (NOT 14 worktrees * 2 = 28!)
            self.assertLessEqual(tot2000["_git_has_commits_batch_iter"], 10, tot2000)
            self.assertFalse(topo["promisor_marker"].exists(), "Promisor upload-pack must NEVER be invoked!")

    def test_include_config_repo_does_not_amplify_subprocess_forks_per_candidate(self) -> None:
        """An authorized project with `[include]` MUST NOT re-fork `git remote -v` N_candidates
        times inside a single request, while still failing closed and reloading fresh on the
        next request (and on explicit _ensure_git_metadata_loaded())."""
        with tempfile.TemporaryDirectory(prefix="v068-include-scale-") as td:
            root = Path(td).resolve()
            topo = _build_mbp_scale_topology(root, include_config_on_proj5=True)
            codex_home = root / "codex-inc"
            _populate_codex_db(codex_home, topo, continuity_candidates=1000)
            _, policy, catalog = _setup_v2_policy(root / "pol-inc", topo["projects_doc"], codex_home)
            legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)
            core = AgentHistoryCore(policy, catalog, legacy, b"i" * 32)

            remote_calls: list[str] = []
            orig_rem_iter = gc._git_remote_urls_iter

            def spy_rem_iter(repo_root):
                remote_calls.append(str(repo_root))
                return (yield from orig_rem_iter(repo_root))

            with patch.object(gc, "_git_remote_urls_iter", side_effect=spy_rem_iter), local_tool_scope(catalog):
                # Query proj-repo-nine (whose migrated commit cannot be proved disjoint from
                # [include]-configured proj-repo-two-b -> must fail closed & warn coverage_unverified,
                # while still calling git remote -v ONCE per checkout, NOT 1,000 times!).
                find_nine = {
                    "project_id": "proj-repo-nine", "query": "", "agent": "", "source_id": "codex",
                    "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
                }
                res1 = legacy._drain(core.operation_iter("find_agent_threads", find_nine))
                self.assertEqual(res1["status"], "ready")
                # 3 live threads returned; migrated threads fail closed because proj5 has [include]!
                self.assertEqual(len(res1["threads"]), 3)
                self.assertFalse(res1["coverage_complete"], res1)
                self.assertIn("coverage_unverified", res1["coverage"][0]["warnings"])
                # 3 non-varying stores (1 call each) + proj5 with 2 checkouts (2 calls) = 5 total (NOT 1,000+!)
                self.assertEqual(len(remote_calls), 5, remote_calls)

                # Mutate the external included .gitconfig file WITHOUT touching proj5/.git/config!
                topo["inc_file"].write_text(
                    '[remote "extra"]\n\turl = https://github.com/example/repo-two-b-extra-v2.git\n',
                    encoding="utf-8",
                )
                remote_calls.clear()
                # Next request starts a new request_gen -> reloads ONLY proj5 (2 checkouts), NOT the 3 clean stores!
                res2 = legacy._drain(core.operation_iter("find_agent_threads", find_nine))
                self.assertEqual(res2["status"], "ready")
                self.assertEqual(len(remote_calls), 2, remote_calls)
                cached_idx = legacy._git_index_cache[1]
                self.assertIn("github.com/example/repo-two-b-extra-v2", cached_idx._projects["proj-repo-two-b"]["remotes"])
                self.assertTrue(cached_idx._projects["proj-repo-two-b"]["metadata_incomplete"])

                # Direct explicit _ensure_git_metadata_loaded() without reset ALSO reloads external include immediately!
                topo["inc_file"].write_text(
                    '[remote "extra"]\n\turl = https://github.com/example/repo-two-b-extra-v3.git\n',
                    encoding="utf-8",
                )
                cached_idx._ensure_git_metadata_loaded()
                self.assertIn("github.com/example/repo-two-b-extra-v3", cached_idx._projects["proj-repo-two-b"]["remotes"])
            self.assertFalse(topo["promisor_marker"].exists())

    def test_mid_request_security_invalidation_cwd_replacement_and_cancelled_scan(self) -> None:
        """Verify request-scoped caching preserves strict fail-closed security across:
        (1) mid-request .git/config + worktreeConfig mutation caught at revalidate_result_iter;
        (2) live directory appearing at a formerly deleted cwd between requests;
        (3) project revocation & exclude boundary;
        (4) mid-scan cancelled ensure_git_metadata_loaded_iter() never sealing _loaded_gen.
        """
        with tempfile.TemporaryDirectory(prefix="v068-sec-inval-") as td:
            root = Path(td).resolve()
            topo = _build_mbp_scale_topology(root)
            codex_home = root / "codex-sec"
            _populate_codex_db(codex_home, topo, continuity_candidates=40)
            _, policy, catalog = _setup_v2_policy(root / "pol-sec", topo["projects_doc"], codex_home)
            legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)
            core = AgentHistoryCore(policy, catalog, legacy, b"s" * 32)

            with local_tool_scope(catalog):
                find_nine = {
                    "project_id": "proj-repo-nine", "query": "", "agent": "", "source_id": "codex",
                    "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
                }
                prepared = legacy._drain(core.operation_iter("find_agent_threads", find_nine))
                self.assertEqual(prepared["status"], "ready")
                titles = {t["title"] for t in prepared["threads"]}
                self.assertIn("RepoNine Migrated 0", titles)
                self.assertNotIn("Excluded Private Thread", titles)

                # (1) Mid-request mutation: BEFORE revalidate_result_iter runs, proj-repo-two-b enables
                #     worktreeConfig + local file:// promisor remote on its linked worktree!
                #     Because revalidate_result_iter opens a fresh codex_config -> reset_transient_failures(),
                #     it MUST detect the stamp change and fail closed on the migrated thread!
                _git(topo["p5"], "config", "extensions.worktreeConfig", "true")
                _git(topo["wt5"], "config", "--worktree", "remote.localwt.url", topo["bare4"].as_uri())
                _git(topo["wt5"], "config", "--worktree", "remote.localwt.promisor", "true")
                with self.assertRaises(Exception) as ctx_reval:
                    legacy._drain(core.revalidate_result_iter("find_agent_threads", find_nine, prepared))
                self.assertIn(getattr(ctx_reval.exception, "code", ""), {"unauthorized", "restart_required", "authorization_changed"})

                # Revert proj5 back to clean state so subsequent check verifies recovery!
                _git(topo["wt5"], "config", "--worktree", "--remove-section", "remote.localwt")
                _git(topo["p5"], "config", "--unset", "extensions.worktreeConfig")
                (gc._resolve_linked_gitdir(topo["wt5"]) / "config.worktree").unlink(missing_ok=True)
                recovered = legacy._drain(core.operation_iter("find_agent_threads", find_nine))
                recovered = legacy._drain(core.revalidate_result_iter("find_agent_threads", find_nine, recovered))
                self.assertIn("RepoNine Migrated 0", {t["title"] for t in recovered["threads"]})

                # (2) Live foreign directory created at a previously deleted cwd MUST be observed
                #     on the next request (request-local _cwd_state_cache cleared on reset)!
                mig0_cwd = root / "pruned-repo-nine-wt-0"
                _init_repo(mig0_cwd, remote_url="https://github.com/unrelated/new-foreign-at-old-path.git")
                after_live = legacy._drain(core.operation_iter("find_agent_threads", find_nine))
                after_live = legacy._drain(core.revalidate_result_iter("find_agent_threads", find_nine, after_live))
                after_titles = {t["title"] for t in after_live["threads"]}
                self.assertNotIn("RepoNine Migrated 0", after_titles)
                self.assertIn("RepoNine Migrated 1", after_titles)

            # (3) Cancelled mid-scan ensure_git_metadata_loaded_iter() MUST NOT seal _loaded_gen!
            idx = ProjectGitIndex(catalog, catalog.repositories.discover_all())
            gen = idx.ensure_git_metadata_loaded_iter()
            self.assertEqual(next(gen), {"phase": "scanning"})
            gen.close()
            self.assertNotEqual(idx._loaded_gen, idx._request_gen)
            hit = idx.match_by_git_continuity(
                str(root / "pruned-repo-nine-wt-1"), (), (topo["sha1"],), project_id="proj-repo-nine"
            )
            self.assertIsNotNone(hit)
            self.assertEqual(hit["project_id"], "proj-repo-nine")
            self.assertEqual(idx._loaded_gen, idx._request_gen)

    def test_mbp_scale_background_qos_end_to_end_browse_read_pagination(self) -> None:
        """Real `taskpolicy -b` Background QoS subprocess verification of MBP-scale
        6-project / 16-worktree / 1 partial-clone / 2,000 continuity-candidate workload
        through AgentHistoryService + IsolatedHistory worker (step_seconds=3.0)."""
        with tempfile.TemporaryDirectory(prefix="v068-bg-mbp-") as td:
            root = Path(td).resolve()
            topo = _build_mbp_scale_topology(root)
            codex_home = root / "codex-bg"
            _populate_codex_db(codex_home, topo, continuity_candidates=2000)
            policy_path, _, _ = _setup_v2_policy(root / "pol-bg", topo["projects_doc"], codex_home)

            script = root / "bg_mbp_verify.py"
            script.write_text(
                "\n".join([
                    "import json, sys, time",
                    "from pathlib import Path",
                    "from peters_mcp.agent_history_policy import AgentPolicy",
                    "from peters_mcp.agent_history_service import AgentHistoryService",
                    "from peters_mcp.catalog import Catalog",
                    "from peters_mcp.history import HistoryAccess",
                    "from peters_mcp.project_guard import local_tool_scope",
                    "def main():",
                    "    t0 = time.monotonic()",
                    "    policy = AgentPolicy(Path(sys.argv[1]), mode='v2')",
                    "    catalog = Catalog.from_policy(policy)",
                    "    legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)",
                    "    svc = AgentHistoryService(policy, legacy, local=True)",
                    "    try:",
                    "        with local_tool_scope(catalog):",
                    "            r0 = svc.find_agent_threads(project_id='proj-docs', query='', source_id='codex', limit=10)",
                    "            while r0.get('status') == 'processing':",
                    "                r0 = svc.find_agent_threads(project_id='proj-docs', query='', source_id='codex', limit=10, cursor=r0['next_cursor'])",
                    "            assert r0['status'] == 'ready' and len(r0['threads']) == 3 and r0['coverage_complete'] is True, r0",
                    "            r1 = svc.find_agent_threads(project_id='proj-repo-nine', query='', source_id='codex', limit=10)",
                    "            while r1.get('status') == 'processing':",
                    "                r1 = svc.find_agent_threads(project_id='proj-repo-nine', query='', source_id='codex', limit=10, cursor=r1['next_cursor'])",
                    "            assert r1['status'] == 'ready' and len(r1['threads']) == 5 and r1['coverage_complete'] is True, r1",
                    "            mig = next(t for t in r1['threads'] if t['title'] == 'RepoNine Migrated 0')",
                    "            pages, entries, cur = 0, 0, ''",
                    "            while True:",
                    "                pg = svc.read_agent_thread(thread_ref=mig['thread_ref'], view='all', cursor=cur, limit=2, max_chars=400)",
                    "                while pg.get('status') == 'processing':",
                    "                    pg = svc.read_agent_thread(thread_ref=mig['thread_ref'], view='all', cursor=pg['next_cursor'], limit=2, max_chars=400)",
                    "                assert pg['status'] == 'ready', pg",
                    "                pages += 1; entries += len(pg['entries'])",
                    "                if not pg['has_more']: break",
                    "                cur = pg['next_cursor']",
                    "            assert pages >= 4 and entries == 8, (pages, entries)",
                    "        print(json.dumps({'ok': True, 'elapsed_s': round(time.monotonic() - t0, 3), 'pages': pages}))",
                    "    finally:",
                    "        svc.close()",
                    "if __name__ == '__main__':",
                    "    main()",
                ]),
                encoding="utf-8",
            )
            cmd = [sys.executable, "-B", str(script), str(policy_path)]
            if sys.platform == "darwin" and Path("/usr/sbin/taskpolicy").exists():
                cmd = ["/usr/sbin/taskpolicy", "-b", *cmd]
            version_root = str(Path(__file__).resolve().parents[1])
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": f"{version_root}:{version_root}/tests"}
            proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=90)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            out = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertTrue(out["ok"])
            self.assertFalse(topo["promisor_marker"].exists(), "Promisor upload-pack must NEVER be invoked!")

    def test_diverse_live_subdirectories_yield_cooperatively_without_step_timeout(self) -> None:
        """Issue #43 R1 regression: 6 live foreign repos x 24 distinct subdirectories
        (= 144 distinct live cwds, 2,000 continuity candidates) MUST:
        1. Still run real `catalog.repositories.associate()` for every distinct live cwd
           (preserving full authorization & symlink/boundary checks);
        2. Execute at most 1 fresh `associate()` call per generator yield step (zero
           un-yielded pre-scan batching and zero 16-call step spikes);
        3. Resolve subdirectory common_dir via pure-Python parent walk with zero
           redundant `git rev-parse --git-common-dir` subprocess forks;
        4. Complete end-to-end through cross-process `AgentHistoryService` under
           `taskpolicy -b` with default step budget (no `processing_timeout`).
        """
        with tempfile.TemporaryDirectory(prefix="v068-diverse-cwd-") as td:
            root = Path(td).resolve()
            topo = _build_mbp_scale_topology(root)
            codex_home = root / "codex-diverse"
            _populate_codex_db(codex_home, topo, continuity_candidates=2000, foreign_subdirs=24)
            policy_path, policy, catalog = _setup_v2_policy(root / "pol-diverse", topo["projects_doc"], codex_home)
            legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)
            core = AgentHistoryCore(policy, catalog, legacy, b"d" * 32)

            orig_assoc = catalog.repositories.associate
            assoc_calls = 0

            def spy_associate(*args, **kwargs):
                nonlocal assoc_calls
                assoc_calls += 1
                return orig_assoc(*args, **kwargs)

            orig_run_git = gc._run_git_local_iter
            common_dir_subprocs = 0

            def spy_run_git(repo_root, git_args, *args, **kwargs):
                nonlocal common_dir_subprocs
                if "--git-common-dir" in git_args:
                    common_dir_subprocs += 1
                return (yield from orig_run_git(repo_root, git_args, *args, **kwargs))

            max_assoc_per_step = 0
            find_docs = {
                "project_id": "proj-docs", "query": "", "agent": "", "source_id": "codex",
                "cursor": "", "limit": 10, "actor": "a" * 64, "policy_actor": "local",
            }
            with patch.object(catalog.repositories, "associate", side_effect=spy_associate), \
                 patch.object(gc, "_run_git_local_iter", side_effect=spy_run_git), \
                 local_tool_scope(catalog):
                it = core.operation_iter("find_agent_threads", find_docs)
                while True:
                    before = assoc_calls
                    try:
                        next(it)
                    except StopIteration as stop:
                        res = stop.value
                        step_delta = assoc_calls - before
                        if step_delta > max_assoc_per_step:
                            max_assoc_per_step = step_delta
                        break
                    step_delta = assoc_calls - before
                    if step_delta > max_assoc_per_step:
                        max_assoc_per_step = step_delta

            self.assertEqual(res["status"], "ready", res)
            self.assertEqual(len(res["threads"]), 3, res)
            self.assertTrue(res["coverage_complete"], res)
            self.assertGreaterEqual(assoc_calls, 144, f"Expected real associate() on all 144 live subdirs, got {assoc_calls}")
            self.assertLessEqual(max_assoc_per_step, 1, f"Un-yielded associate() batching detected: max={max_assoc_per_step}")
            self.assertEqual(common_dir_subprocs, 0, f"Unexpected git rev-parse --git-common-dir forks: {common_dir_subprocs}")
            self.assertFalse(topo["promisor_marker"].exists(), "Promisor upload-pack must NEVER be invoked!")

            # Cross-process AgentHistoryService under real macOS Background QoS (`taskpolicy -b`)
            script = root / "bg_diverse_verify.py"
            script.write_text(
                "\n".join([
                    "import json, os, sys, time",
                    "from pathlib import Path",
                    "from peters_mcp.agent_history_policy import AgentPolicy",
                    "from peters_mcp.agent_history_service import AgentHistoryService",
                    "from peters_mcp.catalog import Catalog",
                    "from peters_mcp.history import HistoryAccess",
                    "from peters_mcp.project_guard import local_tool_scope",
                    "def main():",
                    "    os.environ['PETERS_MCP_WORK_DIR'] = sys.argv[2]",
                    "    policy = AgentPolicy(Path(sys.argv[1]), mode='v2')",
                    "    catalog = Catalog.from_policy(policy)",
                    "    legacy = HistoryAccess(None, tuple(catalog.projects), catalog, unified_policy=policy)",
                    "    svc = AgentHistoryService(policy, legacy, local=True)",
                    "    try:",
                    "        with local_tool_scope(catalog):",
                    "            out = {}",
                    "            for pid, exp_count in (('proj-docs', 3), ('proj-repo-nine', 5)):",
                    "                states = []",
                    "                r = svc.find_agent_threads(project_id=pid, query='', source_id='codex', limit=10)",
                    "                states.append(r.get('status'))",
                    "                steps = 0",
                    "                while r.get('status') == 'processing' and steps < 40:",
                    "                    r = svc.find_agent_threads(project_id=pid, query='', source_id='codex', limit=10, cursor=r['next_cursor'])",
                    "                    states.append(r.get('status'))",
                    "                    steps += 1",
                    "                assert r.get('status') == 'ready', (pid, states, r)",
                    "                assert len(r.get('threads') or ()) == exp_count, (pid, r)",
                    "                assert r.get('coverage_complete') is True, (pid, r)",
                    "                out[pid] = {'states': states, 'titles': [t['title'] for t in r['threads']]}",
                    "        print(json.dumps({'ok': True, 'results': out}))",
                    "    finally:",
                    "        svc.close()",
                    "if __name__ == '__main__':",
                    "    main()",
                ]),
                encoding="utf-8",
            )
            cmd = [sys.executable, "-B", str(script), str(policy_path), str(root / "work-diverse")]
            if sys.platform == "darwin" and Path("/usr/sbin/taskpolicy").exists():
                cmd = ["/usr/sbin/taskpolicy", "-b", *cmd]
            version_root = str(Path(__file__).resolve().parents[1])
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": f"{version_root}:{version_root}/tests"}
            proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            bg_out = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertTrue(bg_out["ok"], bg_out)
            self.assertIn("RepoNine Migrated 0", bg_out["results"]["proj-repo-nine"]["titles"])
            self.assertFalse(topo["promisor_marker"].exists(), "Promisor upload-pack must NEVER be invoked!")

    def test_fast_negative_parent_walk_never_expands_affirmative_live_ownership(self) -> None:
        """Hand-written ancestor lookup MUST ONLY accelerate negative rejection of unrelated
        repos and MUST NEVER expand affirmative live-directory ownership:
        1. A spoofed directory whose `.git` pointer/commondir points into an authorized
           repo's `.git` (which real `git rev-parse` rejects due to invalid HEAD/gitdir)
           MUST fall back to real `git rev-parse --git-common-dir` and be denied (`None`).
        2. A real subdirectory inside a genuine linked worktree of an authorized repo
           MUST ALSO consult real `git rev-parse --git-common-dir` (not hand-written walk)
           before granting affirmative live-directory continuity.
        """
        with tempfile.TemporaryDirectory(prefix="v068-affirm-git-") as td:
            root = Path(td).resolve()
            topo = _build_mbp_scale_topology(root)
            codex_home = root / "codex-affirm"
            _populate_codex_db(codex_home, topo, continuity_candidates=10)
            _, _, catalog = _setup_v2_policy(root / "pol-affirm", topo["projects_doc"], codex_home)
            idx = ProjectGitIndex(catalog, catalog.repositories.discover_all())
            idx._ensure_git_metadata_loaded()

            auth_cdir = (topo["p1"] / ".git").resolve()

            # Case 1: Spoofed fake gitdir with commondir pointing at authorized repo's .git
            # and invalid/empty HEAD so real `git rev-parse --git-common-dir` rejects it!
            spoof_work = root / "spoof-work"
            spoof_sub = spoof_work / "nested"
            spoof_sub.mkdir(parents=True)
            fake_gitdir = root / "spoof-gitdir"
            fake_gitdir.mkdir()
            (fake_gitdir / "HEAD").write_text("not-a-valid-ref-or-sha\n", encoding="utf-8")
            (fake_gitdir / "commondir").write_text(f"{auth_cdir}\n", encoding="utf-8")
            (spoof_work / ".git").write_text(f"gitdir: {fake_gitdir}\n", encoding="utf-8")
            # Confirm pure-Python walk WOULD see auth_cdir (proving the guard actually triggers!)
            self.assertEqual(gc._fast_git_common_dir(spoof_sub, walk_parents=True), str(auth_cdir))

            subproc_calls: list[Path] = []
            orig_sub = gc._git_common_dir_subprocess_iter

            def spy_sub(p: Path):
                subproc_calls.append(p)
                return (yield from orig_sub(p))

            with patch.object(gc, "_git_common_dir_subprocess_iter", side_effect=spy_sub):
                spoof_hit = idx.match_by_git_continuity(
                    str(spoof_sub),
                    ("https://github.com/example/repo-nine.git",),
                    (topo["sha1"],),
                    project_id="proj-repo-nine",
                )
            self.assertIsNone(spoof_hit, f"Spoofed .git directory MUST NOT receive affirmative ownership: {spoof_hit}")
            self.assertEqual(len(subproc_calls), 1, "Potential affirmative hit MUST consult real git rev-parse")

            # Case 2: Genuine linked worktree subdirectory sharing auth_cdir MUST also
            # verify via real `git rev-parse` before granting affirmative continuity.
            real_sub = topo["p1_wts"][1] / "legit-sub"
            real_sub.mkdir()
            subproc_calls.clear()
            with patch.object(gc, "_git_common_dir_subprocess_iter", side_effect=spy_sub):
                real_hit = idx.match_by_git_continuity(
                    str(real_sub),
                    ("https://github.com/example/repo-nine.git",),
                    (topo["sha1"],),
                    project_id="proj-repo-nine",
                )
            self.assertIsNotNone(real_hit, "Genuine linked worktree subdir should pass real Git verification")
            self.assertEqual(real_hit["project_id"], "proj-repo-nine")
            self.assertEqual(len(subproc_calls), 1, "Affirmative live-cwd attribution MUST consult real git rev-parse")

            # Case 3: Clearly unrelated live foreign subdirectory MUST skip subprocess entirely!
            foreign_sub = topo["foreign_repos"][0][0] / "unrelated-sub"
            foreign_sub.mkdir()
            subproc_calls.clear()
            with patch.object(gc, "_git_common_dir_subprocess_iter", side_effect=spy_sub):
                foreign_hit = idx.match_by_git_continuity(
                    str(foreign_sub),
                    ("https://github.com/example/repo-nine.git",),
                    (topo["sha1"],),
                    project_id="proj-repo-nine",
                )
            self.assertIsNone(foreign_hit)
            self.assertEqual(len(subproc_calls), 0, "Unrelated live foreign subdir should be rejected via fast negative filter")


if __name__ == "__main__":
    unittest.main()
