"""Objective Git & path continuity for moved worktrees and deleted subdirectories (v0.6.0).

Strictly respects:
- Authorized project scope (revoked projects are never indexed or matched).
- Explicit project `exclude` rules (excluded subtrees are NEVER rescued by continuity).
- Live unrelated repositories (a live directory belonging to another git repo is never matched).
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

from .catalog import path_excluded


_HEX_SHA = re.compile(r'^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$')
_SCP_GIT = re.compile(r'^(?:[^@\s]+@)?([^:/\s]+):(.+)$')


def normalize_git_url(raw: str | None) -> str:
    """Normalize HTTPS / SSH / SCP git remote URLs to a canonical host/path string."""
    if not isinstance(raw, str):
        return ''
    text = raw.strip()
    if not text:
        return ''
    if '://' in text:
        parts = urlsplit(text)
        host = (parts.hostname or '').casefold()
        path = (parts.path or '').strip('/')
    else:
        match = _SCP_GIT.fullmatch(text)
        if not match:
            return ''
        host = match.group(1).casefold()
        path = match.group(2).strip('/')
    if not host or not path:
        return ''
    if path.endswith('.git'):
        path = path[:-4]
    path = path.strip('/')
    if not path:
        return ''
    return f'{host}/{path}'


def _git_remote_urls(repo_root: Path) -> frozenset[str]:
    try:
        out = subprocess.check_output(
            ['git', '-C', str(repo_root), 'remote', '-v'],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3.0,
        )
    except (OSError, subprocess.SubprocessError):
        return frozenset()
    urls = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            norm = normalize_git_url(parts[1])
            if norm:
                urls.add(norm)
    return frozenset(urls)


def _git_common_dir(path: Path) -> str:
    try:
        out = subprocess.check_output(
            ['git', '-C', str(path), 'rev-parse', '--path-format=absolute', '--git-common-dir'],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3.0,
        ).strip()
        return str(Path(out).resolve()) if out else ''
    except (OSError, subprocess.SubprocessError):
        return ''


def _git_has_commit(repo_root: Path, sha: str) -> bool:
    if not _HEX_SHA.fullmatch(sha):
        return False
    try:
        res = subprocess.run(
            ['git', '-C', str(repo_root), 'cat-file', '-e', f'{sha}^{{commit}}'],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _git_has_commits_batch(repo_root: Path, shas: list[str]) -> dict[str, bool]:
    """Batch-check multiple commit SHAs in one git cat-file --batch-check process."""
    valid = [s for s in shas if _HEX_SHA.fullmatch(s)]
    if not valid:
        return {}
    results: dict[str, bool] = {}
    chunk_size = 512
    for idx in range(0, len(valid), chunk_size):
        batch = valid[idx:idx + chunk_size]
        payload = ''.join(f'{sha}^{{commit}}\n' for sha in batch)
        try:
            proc = subprocess.run(
                ['git', '-C', str(repo_root), 'cat-file', '--batch-check=%(objecttype)'],
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=5.0,
            )
            lines = proc.stdout.splitlines() if proc.returncode == 0 else []
            if len(lines) == len(batch):
                for sha, line in zip(batch, lines):
                    results[sha] = (line.strip() == 'commit')
                continue
        except (OSError, subprocess.SubprocessError):
            pass
        for sha in batch:
            results[sha] = _git_has_commit(repo_root, sha)
    return results


class ProjectGitIndex:
    """Request-local index of authorized project roots, exclusions, aliases, and Git identities."""

    def __init__(self, catalog, snapshots, path_aliases=()):
        self.catalog = catalog
        self.snapshots = snapshots or {}
        self._projects: dict[str, dict] = {}
        self._commit_cache: dict[tuple[str, str], bool] = {}
        self._common_dir_cache: dict[str, str] = {}
        self._url_to_projects: dict[str, set[str]] = {}

        aliases_by_project: dict[str, list[Path]] = {}
        for alias in path_aliases or ():
            pid = alias.get('project_id')
            old_root = alias.get('old_root')
            if isinstance(pid, str) and isinstance(old_root, str) and old_root.startswith('/'):
                aliases_by_project.setdefault(pid, []).append(Path(os.path.normpath(old_root)))

        self._remotes_loaded = False
        self._loaded_projects: set[str] = set()
        self._common_dir_remotes: dict[str, frozenset[str]] = {}
        for pid, project in (catalog.projects or {}).items():
            snap = self.snapshots.get(pid) or {}
            root = Path(project.root).resolve()
            excludes = tuple(getattr(project, 'exclude', ()) or ())
            git_repos: list[Path] = []
            seen_repo: set[str] = set()

            def _add_repo(candidate: Path):
                try:
                    resolved = candidate.resolve()
                except OSError:
                    return
                key = str(resolved)
                if key in seen_repo or not resolved.is_dir():
                    return
                if not (resolved / '.git').exists():
                    return
                seen_repo.add(key)
                git_repos.append(resolved)

            for wt in snap.get('worktrees', ()):
                if wt.get('state') == 'valid' and wt.get('root'):
                    _add_repo(Path(wt['root']))
            _add_repo(root)
            try:
                for child in root.iterdir():
                    if child.is_dir() and not child.is_symlink():
                        if not path_excluded((child.name,), excludes):
                            _add_repo(child)
                        elif any(p.startswith('!') for p in excludes):
                            for pat in excludes:
                                if pat.startswith('!'):
                                    rel_parts = tuple(p for p in pat[1:].split('/') if p)
                                    if rel_parts and rel_parts[0].casefold() == child.name.casefold():
                                        target = root.joinpath(*rel_parts)
                                        if target.is_dir() and not path_excluded(rel_parts, excludes):
                                            _add_repo(target)
            except OSError:
                pass

            self._projects[pid] = {
                'root': root,
                'excludes': excludes,
                'aliases': tuple(aliases_by_project.get(pid, ())),
                'git_repos': tuple(git_repos),
                'remotes': frozenset(),
                'common_dirs': frozenset(),
                'repository_id': snap.get('repository_id'),
            }

    def ensure_git_metadata_loaded_iter(self):
        if self._remotes_loaded:
            return
        for pid, info in self._projects.items():
            if pid in self._loaded_projects:
                continue
            remotes: set[str] = set()
            common_dirs: set[str] = set()
            for repo in info['git_repos']:
                cdir = _git_common_dir(repo)
                if cdir:
                    common_dirs.add(cdir)
                    cached_urls = self._common_dir_remotes.get(cdir)
                    if cached_urls is None:
                        cached_urls = _git_remote_urls(repo)
                        self._common_dir_remotes[cdir] = cached_urls
                    repo_urls = cached_urls
                else:
                    repo_urls = _git_remote_urls(repo)
                for url in repo_urls:
                    remotes.add(url)
                    self._url_to_projects.setdefault(url, set()).add(pid)
                yield {'phase': 'scanning'}
            info['remotes'] = frozenset(remotes)
            info['common_dirs'] = frozenset(common_dirs)
            self._loaded_projects.add(pid)
        self._remotes_loaded = True

    def _ensure_git_metadata_loaded(self):
        if self._remotes_loaded:
            return
        for _ in self.ensure_git_metadata_loaded_iter():
            pass

    def is_explicitly_excluded(self, cwd: str | None) -> bool:
        if not isinstance(cwd, str) or not cwd.startswith('/'):
            return False
        norm = Path(os.path.normpath(cwd))
        for info in self._projects.values():
            excludes = info['excludes']
            if not excludes:
                continue
            for base in (info['root'], *info['aliases']):
                try:
                    rel = norm.relative_to(base)
                except ValueError:
                    continue
                if rel.parts and path_excluded(rel.parts, excludes):
                    return True
        return False

    def match_deleted_or_alias_subdir(self, cwd: str | None, *, project_id: str = '') -> dict | None:
        """Match a deleted/moved subdir or alias path lexically inside an authorized project root.

        Always resolves uniqueness across ALL authorized projects first before comparing with project_id.
        """
        if not isinstance(cwd, str) or not cwd.startswith('/'):
            return None
        if self.is_explicitly_excluded(cwd):
            return None
        norm = Path(os.path.normpath(cwd))
        matches = []
        for pid, info in self._projects.items():
            for is_alias, base in [(False, info['root']), *[(True, a) for a in info['aliases']]]:
                try:
                    rel = norm.relative_to(base)
                except ValueError:
                    continue
                if rel.parts and path_excluded(rel.parts, info['excludes']):
                    continue
                if not is_alias:
                    # Only apply deleted-subdir continuity when the path does NOT currently exist
                    # on disk (never override live symlink escapes or live foreign nested repos!).
                    if norm.exists() or norm.is_symlink():
                        continue
                    # Walk existing ancestors to ensure no symlink escapes outside the authorized root.
                    probe = norm
                    escaped = False
                    while probe != base and probe != probe.parent:
                        if probe.exists() or probe.is_symlink():
                            try:
                                if probe.is_symlink():
                                    escaped = True
                                    break
                                resolved = probe.resolve()
                                resolved.relative_to(base)
                            except (OSError, ValueError):
                                escaped = True
                            break
                        probe = probe.parent
                    if escaped:
                        continue
                matches.append((len(base.parts), pid, info, is_alias))
        if not matches:
            return None
        # Prefer deepest matching project root across ALL authorized projects.
        matches.sort(key=lambda x: x[0], reverse=True)
        top_depth = matches[0][0]
        top_pids = {m[1] for m in matches if m[0] == top_depth}
        if len(top_pids) != 1:
            return None
        _, pid, info, is_alias = matches[0]
        if project_id and pid != project_id:
            return None
        return {
            'state': 'matched',
            'project_id': pid,
            'worktree_id': 'main',
            'root': str(info['root']),
            'repository_id': info['repository_id'],
            'reason': 'path_alias_continuity' if is_alias else 'project_subdir_continuity',
        }

    def _live_common_dir(self, cwd: str) -> str:
        if cwd not in self._common_dir_cache:
            p = Path(cwd)
            self._common_dir_cache[cwd] = _git_common_dir(p) if p.is_dir() else ''
        return self._common_dir_cache[cwd]

    def prefetch_commits_iter(self, shas):
        """Pre-warm commit existence cache via one batch git cat-file call per authorized repo."""
        clean = list(dict.fromkeys(
            s.strip() for s in (shas or ()) if isinstance(s, str) and _HEX_SHA.fullmatch(s.strip())
        ))
        if not clean:
            return
        seen_repos: set[str] = set()
        for info in self._projects.values():
            for repo in info['git_repos']:
                rkey = str(repo)
                if rkey in seen_repos:
                    continue
                seen_repos.add(rkey)
                missing = [sha for sha in clean if (rkey, sha) not in self._commit_cache]
                if not missing:
                    continue
                batch_res = _git_has_commits_batch(repo, missing)
                for sha, present in batch_res.items():
                    self._commit_cache[(rkey, sha)] = present
                yield {'phase': 'scanning'}

    def prefetch_commits(self, shas):
        for _ in self.prefetch_commits_iter(shas):
            pass

    def match_by_git_continuity(
        self,
        cwd: str | None,
        git_origin_urls=(),
        git_shas=(),
        *,
        project_id: str = '',
    ) -> dict | None:
        """Match a migrated/pruned worktree thread via objective Git repo identity.

        Always evaluates uniqueness across ALL registered authorized projects first so
        cross-project shared commits or shared remotes fail closed as ambiguous rather than
        being narrowed away by an expected project_id.
        """
        if self.is_explicitly_excluded(cwd):
            return None
        self._ensure_git_metadata_loaded()

        # Guard: if cwd currently exists on disk (or is a symlink), Git continuity ONLY
        # applies when cwd itself belongs to a live checkout sharing common_dirs with the
        # candidate project. Never match a live unrelated git repo, live non-git directory,
        # or live symlink escape via historical Git continuity.
        cwd_path = Path(cwd) if isinstance(cwd, str) and cwd.startswith('/') else None
        cwd_exists = bool(cwd_path is not None and (cwd_path.exists() or cwd_path.is_symlink()))
        live_cdir = self._live_common_dir(cwd) if (cwd_exists and not cwd_path.is_symlink()) else ''
        if cwd_exists and not any(live_cdir and live_cdir in info['common_dirs'] for info in self._projects.values()):
            return None

        def _allowed_for_cwd(pid: str) -> bool:
            if not cwd_exists:
                return True
            info = self._projects[pid]
            return bool(live_cdir and live_cdir in info['common_dirs'])

        # Evaluate ALL commit and remote observations across ALL authorized projects before
        # deciding attribution. Any ambiguity or contradiction across observations fails closed
        # irrespective of input order or expected project_id.
        observed_commit_pids: set[str] = set()
        clean_shas = list(dict.fromkeys(
            s.strip() for s in (git_shas or ()) if isinstance(s, str) and _HEX_SHA.fullmatch(s.strip())
        ))
        if len(clean_shas) > 1:
            for pid, info in self._projects.items():
                if not _allowed_for_cwd(pid):
                    continue
                for repo in info['git_repos']:
                    rkey = str(repo)
                    missing = [sha for sha in clean_shas if (rkey, sha) not in self._commit_cache]
                    if len(missing) > 1:
                        for sha, present in _git_has_commits_batch(repo, missing).items():
                            self._commit_cache[(rkey, sha)] = present
        for sha in clean_shas:
            matched_pids = []
            for pid, info in self._projects.items():
                if not _allowed_for_cwd(pid):
                    continue
                for repo in info['git_repos']:
                    key = (str(repo), sha)
                    if key not in self._commit_cache:
                        self._commit_cache[key] = _git_has_commit(repo, sha)
                    if self._commit_cache[key]:
                        matched_pids.append(pid)
                        break
            if len(matched_pids) > 1:
                # Commit exists in multiple authorized projects -> genuinely ambiguous; fail closed!
                return None
            if len(matched_pids) == 1:
                observed_commit_pids.add(matched_pids[0])
        if len(observed_commit_pids) > 1:
            return None

        observed_url_pids: set[str] = set()
        for raw_url in git_origin_urls or ():
            norm = normalize_git_url(raw_url)
            if not norm:
                continue
            candidates = [pid for pid in self._url_to_projects.get(norm, ()) if _allowed_for_cwd(pid)]
            if len(candidates) > 1:
                return None
            if len(candidates) == 1:
                observed_url_pids.add(candidates[0])
        if len(observed_url_pids) > 1:
            return None

        reconciled = observed_commit_pids | observed_url_pids
        if len(reconciled) != 1:
            return None
        pid = next(iter(reconciled))
        if project_id and pid != project_id:
            return None
        info = self._projects[pid]
        return {
            'state': 'matched',
            'project_id': pid,
            'worktree_id': 'migrated-worktree',
            'root': str(info['root']),
            'repository_id': info['repository_id'],
            'reason': 'git_commit_continuity' if observed_commit_pids else 'git_origin_continuity',
        }
