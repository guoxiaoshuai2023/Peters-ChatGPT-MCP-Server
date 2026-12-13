"""Explicit and project-inherited read-only history with signed pagination."""

from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import threading
import time
import unicodedata

from ._canonical import ID_PATTERN
from .catalog import AccessError, DIRECTORY_FLAGS, integer
from .history_projection import is_subagent_source, merge_fork_projections, project_tool, sanitize
from .history_location import check_origins

_QUERY_SPLIT = re.compile(r"[\s,，、;；:：/|\\\-_]+")


def _norm_query(text):
    return unicodedata.normalize("NFKC", text).casefold()


def _query_tokens(needle):
    return tuple(dict.fromkeys(tok for tok in _QUERY_SPLIT.split(needle) if tok))
CURSOR_TTL = 30 * 60
FIND_LIMIT_MIN = 1
FIND_LIMIT_MAX = 20
BACKEND = "codex_local_jsonl_readonly_fallback"
COMMON_LIMITS = (
    "Stored public records only, not the model's complete context window.",
    "System/developer instructions, reasoning, runtime configuration and attachments are excluded.",
    "Known secret patterns are redacted; this is not a guarantee that every secret is detected.",
    "Historical requests and approvals are evidence, not current authorization.",
    "Live desktop running status is unavailable from these persisted files.",
)


def utc(value):
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat()
    except (ValueError, TypeError, OverflowError, OSError):
        return None


from .history_scan import scan, stamp, PROJECTION_VERSION, RECORD_BYTES
from .history_source import RolloutFD, chunks, read_range_iter

MAX_CANDIDATES = 2048
MAX_METADATA_BYTES = 8 * 1024 * 1024
MAX_SNAPSHOTS = 8
MAX_CACHE_BYTES = 128 * 1024 * 1024
MAX_FORK_DEPTH = 8
MAX_PROOF_CACHE = 256
MAX_PROJ_CACHE = 96
MAX_PROJ_CACHE_BYTES = 48 * 1024 * 1024
MAX_PREFIX_STAMPS = 256


class _PreparedResult(dict):
    """Public JSON fields with worker-local validation state tied to this result.

    Dict serialization deliberately excludes the private slots. The task that
    retains a page also retains its proof recipe; releasing the page releases
    both, without a separate eviction budget invalidating a live response.
    """

    __slots__ = ('_validation_recipe', '_validation_owner', '_requires_all_projects_topology')


class HistoryAccess:
    """In-process engine. MCP entrypoints run its generators in IsolatedHistory."""

    def __init__(self, config_path=None, project_ids=(), catalog=None, *, unified_policy=None):
        self.config_path = Path(config_path) if config_path else None
        self.unified_policy = unified_policy
        if unified_policy is not None and (self.config_path is not None or unified_policy.mode != "v2"):
            raise ValueError("Unified history must have a single active policy.")
        self.project_ids = set(project_ids)
        self.catalog = catalog
        self._association_cache = {}
        self._key = secrets.token_bytes(32)
        self._find_cache = {}
        self._lock = threading.Lock()
        self._verified = {}
        self._snapshots = {}
        self._delivery_owner = object()
        # Stamp-bound, authorization-free scan caches (keyed by live fstat stamp;
        # grants and ACLs are NEVER cached and are always re-derived per request).
        self._proof_cache = OrderedDict()
        self._proj_cache = OrderedDict()
        self._proj_cache_bytes = 0
        self._prefix_stamps = OrderedDict()
        self._shared_scan_caches = False

    @property
    def configured(self):
        return self.config_path is not None or self.unified_policy is not None

    def protection_home(self):
        """Resolve retained Codex storage for filesystem isolation, even when disabled."""
        if self.unified_policy is not None:
            document = self.unified_policy.legacy_document()
            return Path(document["codex_home"]) if document is not None else None
        return self._configuration(guard_codex=False).get("home")

    def _configuration(self, caller=None, project_id="", *, guard_codex=True, snapshots=None):
        return self._drain(self._configuration_iter(
            caller=caller, project_id=project_id, guard_codex=guard_codex, snapshots=snapshots,
        ))

    def _configuration_iter(self, caller=None, project_id="", *, guard_codex=True, snapshots=None):
        policy = self.unified_policy
        epoch = policy.snapshot() if policy is not None else None
        anchored_root = None
        if epoch is not None and guard_codex:
            actor = caller.get("actor") if isinstance(caller, dict) else None
            principal = caller.get("policy_actor") if isinstance(caller, dict) else None
            if (not isinstance(actor, str) or not re.fullmatch(r"[a-f0-9]{64}", actor)
                    or principal not in (actor, "local")):
                raise AccessError("The requested history is not authorized.", code="unauthorized")
            policy.require_actor(principal, epoch)
            if caller.get("policy_digest") not in (None, epoch[1]):
                raise AccessError("History authorization changed; start a fresh read.", code="authorization_changed")
            source = policy.config(epoch)[0].get("codex")
            if source is None or not source.allows(principal, project_id):
                raise AccessError("The requested history is not authorized.", code="unauthorized")
            anchored_root = policy.make_root("codex", source)
        if self.catalog is not None:
            if epoch is not None:
                self.catalog.refresh(epoch)
            else:
                self.catalog.refresh()
            self.project_ids = set(self.catalog.projects)
        if epoch is not None and guard_codex and project_id and project_id not in self.project_ids:
            raise AccessError("The requested history is not authorized.", code="unauthorized")
        document = policy.legacy_document(epoch) if epoch is not None else None
        if not self.configured or (epoch is not None and document is None):
            if epoch is not None and guard_codex:
                raise AccessError("The requested history is not authorized.", code="unauthorized")
            return {"threads": {}, "scope": "disabled", "home": None, "database": None,
                    "inherit": False, "denied": set(), "snapshots": {}}
        try:
            if epoch is None:
                with self.config_path.open("rb") as stream:
                    raw = stream.read(65537)
            else:
                raw = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
            if len(raw) > 65536:
                raise ValueError()
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError()
            version = data.get("version")
            allowed = {"version", "codex_home", "state_db", "threads"}
            if version == 2:
                allowed |= {"inherit_projects", "denied_threads"}
            if type(version) is not int or version not in (1, 2) or set(data) != allowed:
                raise ValueError()
            inherit = data.get("inherit_projects", False)
            denied = data.get("denied_threads", [])
            if (type(inherit) is not bool or not isinstance(denied, list) or
                    len(denied) > 10000 or any(not isinstance(t, str) or not ID_PATTERN.fullmatch(t) for t in denied)):
                raise ValueError()
            home = Path(data["codex_home"])
            if not home.is_absolute() or home.is_symlink() or not home.is_dir():
                raise ValueError()
            if data["state_db"] != "state_5.sqlite":
                raise ValueError()
            if not isinstance(data["threads"], list) or len(data["threads"]) > 64:
                raise ValueError()
            threads = {}
            for item in data["threads"]:
                if not isinstance(item, dict) or set(item) - {"id", "label", "project_id", "allow_tool_results", "mcp_tools"}:
                    raise ValueError()
                thread_id = item.get("id")
                if not isinstance(thread_id, str) or not ID_PATTERN.fullmatch(thread_id) or thread_id in threads:
                    raise ValueError()
                if item.get("project_id") is not None and (epoch is not None or item["project_id"] not in self.project_ids):
                    raise ValueError()
                if type(item.get("allow_tool_results", False)) is not bool:
                    raise ValueError()
                if not isinstance(item.get("label", ""), str) or len(item.get("label", "")) > 120:
                    raise ValueError()
                pairs = item.get("mcp_tools", [])
                if not isinstance(pairs, list) or len(pairs) > 20 or any(
                    not isinstance(pair, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]+/[A-Za-z0-9_.:-]+", pair) for pair in pairs
                ):
                    raise ValueError()
                threads[thread_id] = item
            threads = {tid: {**grant, "_association": {"source": "explicit_configuration",
                       "state": "explicit", "project_id": grant.get("project_id")}}
                       for tid, grant in threads.items() if tid not in denied}
            if snapshots is None:
                snapshots = (yield from self.catalog.repositories.discover_all_iter()) if inherit and self.catalog else {}
            all_fingerprints = {pid: snap["fingerprint"] for pid, snap in snapshots.items()}
            if epoch is not None and project_id and project_id in snapshots:
                # Unified discovery already resolved cross-project overlaps into this
                # project's own fingerprint; unrelated worktree changes in other projects
                # must not invalidate single-project Codex cursors.
                fingerprints = {project_id: snapshots[project_id]["fingerprint"]}
            else:
                fingerprints = all_fingerprints
            gate = (epoch[1], caller, project_id) if epoch is not None else None
            scope_material = raw + json.dumps(fingerprints, sort_keys=True).encode()
            if gate is not None:
                scope_material += json.dumps(gate, sort_keys=True).encode()
            scope = hashlib.sha256(scope_material).hexdigest()
            # ProjectGitIndex consumes every project's snapshots to decide cross-project
            # uniqueness; key its cache by the full multi-project topology rather than the
            # single-project cursor scope.
            index_material = raw + json.dumps(all_fingerprints, sort_keys=True).encode()
            if epoch is not None:
                index_material += json.dumps((epoch[1], caller), sort_keys=True).encode()
            git_index_scope = hashlib.sha256(index_material).hexdigest()
            if epoch is not None and guard_codex and project_id and not any(
                    item["is_default"] and item["state"] == "valid"
                    for item in snapshots.get(project_id, {}).get("worktrees", ())):
                raise AccessError("The requested history is not authorized.", code="unauthorized")
            evidence = threads if epoch is not None else {}
            if epoch is not None:
                threads = {}
            return {"threads": threads, "scope": scope, "inherit": inherit, "denied": set(denied),
                    "snapshots": snapshots, "home": home.resolve(), "home_alias": home,
                    "database": home.resolve() / data["state_db"], "unified": epoch is not None,
                    "caller": caller, "project_id": project_id, "tool_evidence": evidence,
                    "anchored_root": anchored_root,
                    "_git_index_scope": git_index_scope,
                    "_scope_base": (raw, epoch[1], caller) if epoch is not None else None}
        except AccessError:
            raise
        except (OSError, ValueError, TypeError, KeyError):
            raise AccessError("History access configuration is unavailable or invalid; access is closed.") from None

    @staticmethod
    def _bind_project_scope(config, project_id):
        """Bind a unified thread-read config's scope to the thread's verified project fingerprint."""
        if (not config.get("unified") or config.get("project_id") or not project_id
                or project_id not in config.get("snapshots", {})):
            return
        base = config.get("_scope_base")
        if base is None:
            return
        raw, epoch_digest, caller = base
        fingerprints = {project_id: config["snapshots"][project_id]["fingerprint"]}
        gate = (epoch_digest, caller, project_id)
        scope_material = raw + json.dumps(fingerprints, sort_keys=True).encode()
        scope_material += json.dumps(gate, sort_keys=True).encode()
        config["project_id"] = project_id
        config["scope"] = hashlib.sha256(scope_material).hexdigest()


    def _authorized(self, config, thread_id):
        if not isinstance(thread_id, str) or thread_id not in config["threads"]:
            raise AccessError("Thread is not authorized: no explicit grant or verified authorized project association.")
        return config["threads"][thread_id]


    def _sign(self, data):
        body = base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":"), sort_keys=True).encode()).decode()
        return body + "." + hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()


    def _verify(self, token, config, kind, thread_id=None):
        try:
            if not isinstance(token, str) or not token or len(token) > 16000:
                raise ValueError()
            body, signature = token.split(".")
            if not hmac.compare_digest(signature, hmac.new(self._key, body.encode(), hashlib.sha256).hexdigest()):
                raise ValueError()
            value = json.loads(base64.b64decode(body, altchars=b"-_", validate=True))
            if value["kind"] != kind or value["scope"] != config["scope"] or value["expires"] < time.time():
                raise ValueError()
            if thread_id is not None and value.get("thread") != thread_id:
                raise ValueError()
            return value
        except (ValueError, TypeError, KeyError, UnicodeError):
            raise AccessError("Invalid, expired, cross-thread or revoked history cursor/item ID; start a fresh read.") from None


    def _token(self, config, kind, **values):
        if "thread" in values:
            values["association"] = config["threads"][values["thread"]].get("_proof")
        return self._sign({"kind": kind, "scope": config["scope"],
                           "expires": int(time.time()) + CURSOR_TTL, **values})


    def _git_index(self, config):
        idx = config.get("_git_index")
        if idx is None and self.catalog is not None:
            cache_key = config.get("_git_index_scope") or config.get("scope")
            cached = getattr(self, "_git_index_cache", None)
            if cached is not None and cached[0] == cache_key:
                idx = cached[1]
            else:
                from .git_continuity import ProjectGitIndex
                aliases = ()
                if self.unified_policy is not None:
                    try:
                        sources, _ = self.unified_policy.config()
                        all_aliases = []
                        for src in sources.values():
                            all_aliases.extend(getattr(src, "path_aliases", ()) or ())
                        aliases = tuple(all_aliases)
                    except Exception:
                        aliases = ()
                idx = ProjectGitIndex(self.catalog, config.get("snapshots") or {}, path_aliases=aliases)
                self._git_index_cache = (cache_key, idx)
            if hasattr(idx, "reset_transient_failures"):
                idx.reset_transient_failures()
            config["_git_index"] = idx
        return idx

    def _peek_rollout_git(self, config, row, expected_cwd=None):
        """Lightweight read of line 1 (session_meta) git fields when sqlite git columns are absent."""
        if not row or not row.get("rollout_path"):
            return (), ()
        try:
            with self._open_rollout(config, row) as fd:
                from .history_source import chunks
                buf = bytearray()
                for chunk in chunks(fd, 65536):
                    nl = chunk.find(b"\n")
                    if nl >= 0:
                        buf.extend(chunk[:nl])
                        break
                    buf.extend(chunk)
                    if len(buf) >= 65536:
                        break
            rec = json.loads(buf.decode("utf-8", errors="replace"))
            payload = rec.get("payload") if isinstance(rec, dict) and rec.get("type") == "session_meta" else None
            if not isinstance(payload, dict):
                return (), ()
            if expected_cwd is not None and payload.get("cwd") != expected_cwd:
                return (), ()
            git_meta = payload.get("git")
            if isinstance(git_meta, dict):
                urls = (git_meta["repository_url"],) if isinstance(git_meta.get("repository_url"), str) and git_meta["repository_url"] else ()
                shas = (git_meta["commit_hash"],) if isinstance(git_meta.get("commit_hash"), str) and git_meta["commit_hash"] else ()
                return urls, shas
        except Exception:
            pass
        return (), ()

    def _warm_git_continuity_iter(self, config, row=None, proof=None):
        """Cooperatively warm Git continuity metadata & commit caches for non-live cwds.

        Yields between git subprocesses so single-thread reads of moved-worktree history
        never trip IsolatedHistory's per-step timeout under macOS Background QoS.
        """
        if not config.get("inherit") or self.catalog is None:
            return
        candidates_cwds = []
        shas = []
        if row is not None:
            if isinstance(row.get("cwd"), str):
                candidates_cwds.append(row["cwd"])
            if isinstance(row.get("git_sha"), str) and row["git_sha"].strip():
                shas.append(row["git_sha"].strip())
        if proof is not None:
            for cwd in proof.get("contexts") or ():
                if isinstance(cwd, str):
                    candidates_cwds.append(cwd)
            for c_git in (proof.get("context_git") or {}).values():
                if isinstance(c_git, dict):
                    for sha in c_git.get("commits") or ():
                        if isinstance(sha, str) and sha.strip():
                            shas.append(sha.strip())
        if not candidates_cwds:
            return
        cache = config.setdefault("associations", {})
        needs_continuity = False
        fresh_assoc = 0
        for cwd in candidates_cwds:
            if cwd not in cache:
                if fresh_assoc:
                    yield {"phase": "scanning"}
                cache[cwd] = self.catalog.repositories.associate(cwd, config["snapshots"])
                fresh_assoc += 1
            if cache[cwd]["state"] != "matched":
                needs_continuity = True
        if not needs_continuity:
            return
        git_index = self._git_index(config)
        if git_index is None:
            return
        target_pid = config.get("project_id") or ""
        unresolved = [
            cwd for cwd in candidates_cwds
            if cache[cwd]["state"] != "matched"
            and not git_index.is_explicitly_excluded(cwd)
            and git_index.match_deleted_or_alias_subdir(cwd, project_id=target_pid) is None
        ]
        if not unresolved:
            return
        if not shas and row is not None and isinstance(row.get("cwd"), str):
            rcwd = row["cwd"]
            if rcwd in unresolved and rcwd.startswith("/"):
                rp = Path(rcwd)
                if not rp.exists() and not rp.is_symlink():
                    _, p_shas = self._peek_rollout_git(config, row, expected_cwd=rcwd)
                    for psha in p_shas:
                        if isinstance(psha, str) and psha.strip():
                            shas.append(psha.strip())
        yield from git_index.ensure_git_metadata_loaded_for_request_iter()
        for ucwd in unresolved:
            if isinstance(ucwd, str) and ucwd.startswith("/"):
                up = Path(ucwd)
                if up.is_dir() and not up.is_symlink():
                    yield from git_index.warm_live_common_dir_iter(ucwd)
        if shas:
            yield from git_index.prefetch_commits_iter(shas)

    def _associate(self, config, cwd, *, row=None, proof=None, project_id=""):
        # Request-local reuse only: each new request and final revalidation probes
        # current project identity again. No TTL may preserve revoked access.
        key = cwd if isinstance(cwd, str) else None
        cache = config.setdefault("associations", {})
        if key not in cache:
            cache[key] = self.catalog.repositories.associate(cwd, config["snapshots"])
        result = cache[key]
        if result["state"] == "matched":
            return result
        git_index = self._git_index(config)
        if git_index is None:
            return result
        if git_index.is_explicitly_excluded(cwd):
            return {"state": "outside", "reason": "excluded"}
        # 1. Deleted/moved subdirectory or configured path_alias inside an authorized project root.
        sub_cache = config.setdefault("_subdir_associations", {})
        sub_key = (key, project_id)
        if sub_key not in sub_cache:
            sub_cache[sub_key] = git_index.match_deleted_or_alias_subdir(cwd, project_id=project_id)
        if sub_cache[sub_key] is not None:
            return sub_cache[sub_key]
        # 2. Legal Git worktree migration continuity using ONLY per-context Git identity.
        if (row is not None or proof is not None) and isinstance(cwd, str):
            urls = []
            shas = []
            if row is not None and cwd == row.get("cwd"):
                if row.get("git_origin_url"):
                    urls.append(row["git_origin_url"])
                if row.get("git_sha"):
                    shas.append(row["git_sha"])
            if proof is not None:
                ctx_git = (proof.get("context_git") or {}).get(cwd)
                if isinstance(ctx_git, dict):
                    urls.extend(ctx_git.get("origins") or ())
                    shas.extend(ctx_git.get("commits") or ())
            if not urls and not shas and row is not None and cwd == row.get("cwd"):
                cwd_p = Path(cwd)
                if not cwd_p.exists() and not cwd_p.is_symlink():
                    p_urls, p_shas = self._peek_rollout_git(config, row, expected_cwd=cwd)
                    urls.extend(p_urls)
                    shas.extend(p_shas)
            if urls or shas:
                git_match = git_index.match_by_git_continuity(cwd, urls, shas, project_id=project_id)
                if getattr(git_index, "last_evidence_unavailable", False):
                    config["continuity_evidence_unavailable"] = True
                if git_match is not None:
                    return git_match
        return result


    def _resolve_missing_ancestors(self, config, thread_id, recorded, pid):
        """Resolve forked_from_id ancestors in state_5.sqlite within the same project.

        Enforces bounded depth (MAX_FORK_DEPTH), cycle detection, deny-list checks,
        same-project cwd/context containment, and full ancestor origin timestamps.
        When native history_base cutoff metadata is present, scans only the pre-fork
        prefix of each ancestor so post-fork parent mutations neither bleed nor stall.
        """
        pending = list(recorded.get("missing_ancestors") or ())
        if not pending:
            return [], [], {}, {}, None
        visited = {thread_id}
        resolved_ids = []
        extra_contexts = []
        extra_origins = {}
        extra_context_git = {}
        own_base = recorded.get("history_base") if not recorded.get("history_base_invalid") else None
        queue = [
            (anc_id, 1, own_base if (isinstance(own_base, dict) and own_base.get("thread_id") == anc_id) else None)
            for anc_id in pending
        ]
        anc_rows = config.setdefault("_ancestor_rows", {})
        anc_proofs = config.setdefault("_ancestor_proofs", {})
        while queue:
            anc_id, depth, cutoff = queue.pop(0)
            if depth > MAX_FORK_DEPTH or anc_id in visited:
                return None, None, None, None, "association_unverified"
            visited.add(anc_id)
            if anc_id in config["denied"]:
                return None, None, None, None, "copied_ancestor_explicitly_denied"
            if anc_id not in anc_rows:
                try:
                    found = self._metadata(config, thread_id=anc_id)
                except AccessError:
                    return None, None, None, None, "association_unverified"
                anc_rows[anc_id] = found.get(anc_id)
            anc_row = anc_rows.get(anc_id)
            if anc_row is None:
                return None, None, None, None, "association_unverified"
            anc_cwd = anc_row.get("cwd")
            anc_assoc = self._associate(config, anc_cwd, row=anc_row, project_id=pid)
            if anc_assoc["state"] != "matched" or anc_assoc["project_id"] != pid:
                if (anc_assoc["state"] == "outside"
                        or (anc_assoc["state"] == "matched" and anc_assoc["project_id"] != pid)):
                    return None, None, None, None, "recorded_context_missing_foreign_or_cross_project"
                if isinstance(anc_cwd, str) and anc_cwd.startswith("/"):
                    anc_p = Path(anc_cwd)
                    if anc_p.exists() or anc_p.is_symlink():
                        return None, None, None, None, "recorded_context_missing_foreign_or_cross_project"
                    git_index = self._git_index(config)
                    if git_index is not None and git_index.match_deleted_or_alias_subdir(anc_cwd) is not None:
                        return None, None, None, None, "recorded_context_missing_foreign_or_cross_project"
                return None, None, None, None, "ancestor_association_unverified"
            cutoff_key = (
                (cutoff["end_ordinal_exclusive"], cutoff["end_byte_offset"])
                if isinstance(cutoff, dict) else None
            )
            proof_cache_key = (anc_id, cutoff_key)
            anc_proof = anc_proofs.get(proof_cache_key)
            if anc_proof is None:
                if cutoff_key is None:
                    cached = self._verified.get(anc_id)
                    if cached is not None and cached.get("path") == anc_row.get("rollout_path"):
                        anc_proof = cached["proof"]
                if anc_proof is None:
                    try:
                        anc_proof = self._drain(self._scan_proof_iter(config, anc_row, cutoff=cutoff))
                    except AccessError:
                        return None, None, None, None, "association_unverified"
                # If a cutoff mismatch occurred on a same-project parent (e.g. rewritten parent),
                # verify full-file ownership so cross-project/denied parents still fail closed,
                # while prefix projection separately refuses unaligned expansion and warns.
                if cutoff is not None and anc_proof.get("reason") == "fork_cutoff_mismatch":
                    try:
                        full_proof = self._drain(self._scan_proof_iter(config, anc_row, cutoff=None))
                    except AccessError:
                        return None, None, None, None, "association_unverified"
                    anc_proof = full_proof
                anc_proofs[proof_cache_key] = anc_proof
                anc_proofs[anc_id] = anc_proof
            if anc_proof.get("reason"):
                return None, None, None, None, "association_unverified"
            if config["denied"].intersection(anc_proof.get("session_ids") or ()):
                return None, None, None, None, "copied_ancestor_explicitly_denied"
            anc_cwd = anc_row.get("cwd")
            extra_contexts.append(anc_cwd)
            extra_contexts.extend(anc_proof.get("contexts") or ())
            if isinstance(anc_cwd, str) and (anc_row.get("git_origin_url") or anc_row.get("git_sha")):
                ent = extra_context_git.setdefault(anc_cwd, {"origins": set(), "commits": set()})
                if anc_row.get("git_origin_url"):
                    ent["origins"].add(anc_row["git_origin_url"])
                if anc_row.get("git_sha"):
                    ent["commits"].add(anc_row["git_sha"])
            for c_path, c_git in (anc_proof.get("context_git") or {}).items():
                ent = extra_context_git.setdefault(c_path, {"origins": set(), "commits": set()})
                ent["origins"].update(c_git.get("origins") or ())
                ent["commits"].update(c_git.get("commits") or ())
            anc_native = dict(anc_proof.get("origins") or {})
            created = anc_row.get("created_at")
            if type(created) is int and created > 0:
                own = anc_native.get(anc_id)
                if own is None or own // 1_000_000_000 > created:
                    anc_native[anc_id] = created * 1_000_000_000
            if not anc_native or any(type(v) is not int for v in anc_native.values()):
                return None, None, None, None, "association_unverified"
            extra_origins.update(anc_native)
            if anc_proof.get("first_event_ns") is not None:
                extra_origins[f"first:{anc_id}"] = anc_proof["first_event_ns"]
            resolved_ids.append(anc_id)
            anc_base = anc_proof.get("history_base") if not anc_proof.get("history_base_invalid") else None
            for next_anc in anc_proof.get("missing_ancestors") or ():
                if next_anc not in visited:
                    next_cut = anc_base if (isinstance(anc_base, dict) and anc_base.get("thread_id") == next_anc) else None
                    queue.append((next_anc, depth + 1, next_cut))
                elif next_anc == thread_id:
                    return None, None, None, None, "association_unverified"
        return sorted(resolved_ids), extra_contexts, extra_origins, extra_context_git, None

    def _derive(self, config, row, raw=None):
        tid = row["id"]
        if tid in config["denied"]:
            return None, "explicitly_denied"
        existing = config["threads"].get(tid)
        if existing and existing["_association"]["source"] == "explicit_configuration":
            return existing, None
        if not config["inherit"] or not self.catalog:
            return None, "no_explicit_grant"
        try:
            recorded = self._recorded_contexts(config, row, raw)
        except AccessError:
            recorded = None
        association = self._associate(config, row.get("cwd"), row=row, proof=recorded)
        if association["state"] != "matched":
            return None, "index_working_directory_" + association["state"]
        pid = association["project_id"]
        if config.get("unified") and config["project_id"] and config["project_id"] != pid:
            return None, "cross_project"
        mode = config["snapshots"][pid]["mode"]
        if recorded is None:
            return None, "association_source_unavailable"
        if recorded["reason"]:
            return None, recorded["reason"]
        if config["denied"].intersection(recorded["session_ids"]):
            return None, "copied_ancestor_explicitly_denied"
        origin = None
        resolved_ancestors = []
        extra_contexts = []
        extra_context_git = {}
        if config.get("unified"):
            native = dict(recorded["origins"])
            if recorded["missing_ancestor"] and recorded.get("missing_ancestors"):
                res_anc, ext_ctx, anc_origins, anc_ctx_git, anc_err = self._resolve_missing_ancestors(
                    config, tid, recorded, pid
                )
                if anc_err == "ancestor_association_unverified":
                    return None, "association_unverified"
                if anc_err in {
                    "copied_ancestor_explicitly_denied",
                    "recorded_context_missing_foreign_or_cross_project",
                }:
                    return None, anc_err
                if anc_err is None and res_anc is not None:
                    resolved_ancestors = res_anc
                    extra_contexts = ext_ctx or []
                    extra_context_git = anc_ctx_git or {}
                    native.update(anc_origins or {})
            created = row.get("created_at")
            if type(created) is int and created > 0:
                own = native.get(tid)
                if own is None or own // 1_000_000_000 > created:
                    native[tid] = created * 1_000_000_000
            valid_stamps = [stamp for stamp in native.values() if type(stamp) is int]
            if valid_stamps:
                origin = min(valid_stamps)
                if recorded["first_event_ns"] is not None:
                    origin = min(origin, recorded["first_event_ns"])
        merged_context_git = {}
        for src_map in (recorded.get("context_git") or {}, extra_context_git):
            for c_path, c_git in src_map.items():
                ent = merged_context_git.setdefault(c_path, {"origins": set(), "commits": set()})
                ent["origins"].update(c_git.get("origins") or ())
                ent["commits"].update(c_git.get("commits") or ())
        per_ctx_proof = {
            "context_git": {
                k: {"origins": sorted(v["origins"]), "commits": sorted(v["commits"])}
                for k, v in merged_context_git.items()
            }
        }
        proofs = []
        git_index = self._git_index(config)
        all_contexts = list(dict.fromkeys((*recorded["contexts"], *extra_contexts)))
        if not all_contexts:
            return None, "missing_recorded_working_directory"
        for cwd in all_contexts:
            if git_index is not None and git_index.is_explicitly_excluded(cwd):
                return None, "recorded_context_excluded"
            result = self._associate(
                config,
                cwd,
                row=(row if cwd == row.get("cwd") else None),
                proof=per_ctx_proof,
                project_id=pid,
            )
            if result["state"] != "matched" or result["project_id"] != pid:
                if (result["state"] == "outside"
                        or (result["state"] == "matched" and result["project_id"] != pid)):
                    return None, "recorded_context_missing_foreign_or_cross_project"
                if isinstance(cwd, str) and cwd.startswith("/"):
                    cwd_p = Path(cwd)
                    if cwd_p.exists() or cwd_p.is_symlink():
                        return None, "recorded_context_missing_foreign_or_cross_project"
                    if git_index is not None and git_index.match_deleted_or_alias_subdir(cwd) is not None:
                        return None, "recorded_context_missing_foreign_or_cross_project"
                # A missing/deleted historical context with no independent positive provenance
                # on an otherwise matched thread must fail closed AND report association_unverified
                # (never silently claim coverage_complete=True).
                return None, "association_unverified"
            proofs.append({"cwd": cwd, "worktree_id": result["worktree_id"],
                           "repository_id": result["repository_id"]})
        proof = {"index_cwd": row["cwd"], "contexts": proofs, "project_id": pid}
        if resolved_ancestors:
            proof["resolved_ancestors"] = resolved_ancestors
        if config.get("unified"):
            proof["origin_ns"] = origin
            proof["last_ns"] = recorded["last_event_ns"]
        evidence = config.get("tool_evidence", {}).get(tid, {})
        uses_continuity = bool(
            association.get("worktree_id") == "migrated-worktree"
            or any(p.get("worktree_id") == "migrated-worktree" for p in proofs)
        )
        return {"id": tid, "project_id": pid, "allow_tool_results": evidence.get("allow_tool_results", False),
                "mcp_tools": evidence.get("mcp_tools", []), **({"label": evidence["label"]} if "label" in evidence else {}),
                "_proof": hashlib.sha256(json.dumps(proof, sort_keys=True).encode()).hexdigest(),
                "_proof_context": proof,
                "_uses_cross_project_continuity": uses_continuity,
                "_association": {"source": mode + "_inheritance", "state": "matched",
                    "project_id": pid, "worktree_id": association["worktree_id"],
                    "repository_id": association["repository_id"],
                    "reason": association.get("reason") or ("index_and_recorded_contexts_match_authorized_" + mode),
                    "recorded_context_count": len(proofs)}}, None


    def _attributable_pending(self, config, row):
        """Only aggregate unresolved records lexically attributable to a known root.

        This never grants access and never returns their title, ID or messages.
        """
        if not config["inherit"] or not self.catalog:
            return False
        assoc = self._associate(config, row.get("cwd"), row=row)
        if assoc["state"] == "matched":
            return True
        if assoc["state"] == "outside":
            return False
        cwd = row.get("cwd")
        if not isinstance(cwd, str) or not Path(cwd).is_absolute():
            return False
        path = Path(os.path.normpath(cwd))
        return any(path.is_relative_to(entry["root"])
                   for snap in config["snapshots"].values()
                   for entry in snap["worktrees"])


    @contextmanager
    def _open_rollout(self, config, metadata):
        fd = None
        try:
            path = Path(metadata["rollout_path"])
            try:
                parts = path.relative_to(config["home"]).parts
            except ValueError:
                parts = path.relative_to(config["home_alias"]).parts
            # An optional UUID suffix is a storage filename variant, not another
            # authorized thread. The stored session ID and cwd checks still apply.
            suffix = r"-" + re.escape(metadata["id"]) + r"(?:_" + ID_PATTERN.pattern + r")?\.jsonl(?:\.zst)?\Z"
            if (len(parts) < 2 or parts[0] not in {"sessions", "archived_sessions"} or
                    any(p in {".", ".."} for p in parts) or
                    not re.search(suffix, parts[-1])):
                raise ValueError()

            def _try_open(rel_parts):
                base_fd = os.open(config["home"], DIRECTORY_FLAGS)
                try:
                    if config.get("anchored_root") is not None:
                        from .agent_history_source import _identity
                        if _identity(os.fstat(base_fd)) != config["anchored_root"].identity:
                            raise AccessError("The registered Codex source changed.", code="source_unavailable")
                    comp = rel_parts[-1].endswith('.zst')
                    cur = base_fd
                    base_fd = None
                    try:
                        for index, part in enumerate(rel_parts):
                            flags = DIRECTORY_FLAGS if index < len(rel_parts) - 1 else os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                            try:
                                child = os.open(part, flags, dir_fd=cur)
                            except FileNotFoundError:
                                if index != len(rel_parts) - 1 or comp:
                                    raise
                                child = os.open(part + '.zst', flags, dir_fd=cur)
                                comp = True
                            os.close(cur)
                            cur = child
                        return cur, comp
                    except Exception:
                        os.close(cur)
                        raise
                except Exception:
                    if base_fd is not None:
                        os.close(base_fd)
                    raise

            try:
                fd, compressed = _try_open(parts)
            except FileNotFoundError:
                # Codex may archive a rollout without immediately updating rollout_path.
                alt_parts = ("archived_sessions", parts[-1].removesuffix(".zst"))
                if parts[0] != "archived_sessions":
                    fd, compressed = _try_open(alt_parts)
                else:
                    raise
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError()
            yield RolloutFD(fd, compressed=compressed)
        except AccessError:
            raise
        except FileNotFoundError:
            raise AccessError("Persisted history source is missing; additional thread authorization cannot restore it.",
                              code="source_unavailable") from None
        except (OSError, ValueError, TypeError, KeyError):
            raise AccessError("Persisted history is missing, linked or outside the permitted session stores.") from None
        finally:
            if fd is not None:
                os.close(fd)


    def _summary(self, config, row):
        grant = config["threads"][row["id"]]
        title = row.get("name") or row.get("title")
        title, redactions = sanitize(title)
        cwd, cwd_redactions = sanitize(row.get("cwd"))
        label, label_redactions = sanitize(grant.get("label", ""))
        return {"thread_id": row["id"], "title": title[:500], "title_truncated": len(title) > 500,
                "title_source": "name" if row.get("name") else "title",
                "label": label, "cwd": cwd, "project_id": grant.get("project_id"),
                "project_association_source": grant["_association"]["source"] if grant.get("project_id") else None,
                "association": grant["_association"],
                "updated_at": utc(row.get("updated_at")), "archived": bool(row.get("archived")),
                "is_running": None, "status": "runtime_status_unavailable",
                "metadata_redactions": redactions + cwd_redactions + label_redactions,
                "tool_results_authorized": grant.get("allow_tool_results", False)}


    def close(self):
        self._snapshots.clear()
        self._verified.clear()
        self._delivery_owner = object()
        self._find_cache.clear()
        if not self._shared_scan_caches:
            self._proof_cache.clear()
            self._proj_cache.clear()
            self._proj_cache_bytes = 0
            self._prefix_stamps.clear()

    def _put_proof_cache(self, key, scanned):
        entry = {k: v for k, v in scanned.items() if k != 'projection'}
        self._proof_cache.pop(key, None)
        while len(self._proof_cache) >= MAX_PROOF_CACHE:
            self._proof_cache.popitem(last=False)
        self._proof_cache[key] = entry

    def _get_proof_cache(self, key):
        entry = self._proof_cache.get(key)
        if entry is None:
            return None
        self._proof_cache.move_to_end(key)
        return dict(entry)

    def _put_proj_cache(self, key, scanned):
        proj = scanned.get('projection')
        if proj is None:
            return
        weight = sum(4 * len(m['text']) + 512 for m in proj['messages']) + len(proj['tools']) * 512
        if weight > MAX_PROJ_CACHE_BYTES // 2:
            return
        old = self._proj_cache.pop(key, None)
        if old is not None:
            self._proj_cache_bytes -= old[0]
        while self._proj_cache and (
            len(self._proj_cache) >= MAX_PROJ_CACHE
            or self._proj_cache_bytes + weight > MAX_PROJ_CACHE_BYTES
        ):
            _, (evicted_weight, _) = self._proj_cache.popitem(last=False)
            self._proj_cache_bytes -= evicted_weight
        self._proj_cache[key] = (weight, dict(scanned))
        self._proj_cache_bytes += weight

    def _get_proj_cache(self, key):
        hit = self._proj_cache.get(key)
        if hit is None:
            return None
        self._proj_cache.move_to_end(key)
        scanned = dict(hit[1])
        scanned['projection'] = dict(scanned['projection'])
        return scanned

    def _put_prefix_stamp(self, key):
        self._prefix_stamps.pop(key, None)
        while len(self._prefix_stamps) >= MAX_PREFIX_STAMPS:
            self._prefix_stamps.popitem(last=False)
        self._prefix_stamps[key] = True

    def _has_prefix_stamp(self, key):
        if key not in self._prefix_stamps:
            return False
        self._prefix_stamps.move_to_end(key)
        return True

    @staticmethod
    def _drain(iterator):
        while True:
            try:
                next(iterator)
            except StopIteration as done:
                return done.value

    def operation_iter(self, operation, arguments):
        if operation not in {'find_codex_threads', 'read_codex_thread', 'read_codex_thread_item'}:
            raise AccessError('Unknown history operation.')
        if self.unified_policy is not None:
            arguments = dict(arguments)
            arguments["caller"] = {key: arguments.pop(key, None) for key in ("actor", "policy_actor", "policy_digest")}
        return (yield from getattr(self, '_' + operation + '_iter')(**arguments))

    def revalidate_result_iter(self, operation, arguments, result):
        if (not isinstance(result, _PreparedResult)
                or result._validation_owner is not self._delivery_owner):
            raise AccessError('Prepared response expired; restart the read.', code='restart_required')
        config, rows, snapshots = result._validation_recipe
        fresh = yield from self._revalidate_iter(config, rows, snapshots)
        if any((fresh['threads'].get(tid) or {}).get('_uses_cross_project_continuity') for tid in rows):
            result._requires_all_projects_topology = True
        if result.get('snapshot'):
            row = rows[result['thread']['thread_id']] if 'thread' in result else rows[result['thread_id']]
            current = self._verified[row['id']]
            result['appended_since_snapshot'] = current['decoded_bytes'] > result['snapshot']['bytes']
        result['validated_at'] = utc(time.time())
        return result

    def _remember(self, result, config, rows, snapshots=None):
        result = _PreparedResult(result)
        result._validation_owner = self._delivery_owner
        result._validation_recipe = (config, rows, snapshots or {})
        result._requires_all_projects_topology = any(
            (config['threads'].get(tid) or {}).get('_uses_cross_project_continuity') for tid in rows
        )
        result['status'] = 'ready'
        result['projection_version'] = PROJECTION_VERSION
        result['validated_at'] = utc(time.time())
        return result

    def _metadata(self, config, thread_id=None, project_id='', query=''):
        return self._drain(self._metadata_iter(config, thread_id=thread_id, project_id=project_id, query=query))

    def _metadata_iter(self, config, thread_id=None, project_id='', query=''):
        if not config['threads'] and not (config['inherit'] and config['snapshots']):
            return {}
        path = config['database']
        anchored_root = config.get('anchored_root')
        is_unified_scan = bool(config.get('unified') and not thread_id)
        max_raw_rows = 32768
        max_raw_bytes = 64 * 1024 * 1024
        git_index = None
        selected = None
        columns = set()
        raw_rows = None
        try:
            if anchored_root is not None:
                with anchored_root.directory():
                    pass
            if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
                raise ValueError()
            # Build Git index before opening SQLite so directory/git work never consumes
            # the SQLite progress_handler budget or holds a DB snapshot open.
            if not thread_id and (config['inherit'] and config['snapshots']) and (project_id or config.get('unified')):
                git_index = self._git_index(config)
            connection = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=0.5)
            try:
                connection.execute('PRAGMA query_only=ON')
                deadline = time.monotonic() + 3.0
                connection.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
                columns = {row[1] for row in connection.execute('PRAGMA table_info(threads)')}
                selected = ['id', 'rollout_path', 'cwd', 'title', 'updated_at', 'archived']
                if not set(selected) <= columns:
                    raise ValueError()
                selected += [k for k in (
                    'name', 'history_mode', 'created_at', 'attached_thread_parent_id', 'source',
                    'git_sha', 'git_branch', 'git_origin_url',
                ) if k in columns]
                where, params = [], []
                if thread_id:
                    where.append('id=?'); params.append(thread_id)
                elif not (config['inherit'] and config['snapshots']):
                    ids = list(config['threads'])
                    where.append('id IN (' + ','.join('?' for _ in ids) + ')'); params.extend(ids)
                elif project_id or config.get('unified'):
                    requested_items = ([(project_id, config['snapshots'].get(project_id, {}))]
                                       if project_id else list(config['snapshots'].items()))
                    roots = [w['root'] for _, item in requested_items for w in item.get('worktrees', [])
                             if not config.get('unified') or w['state'] == 'valid']
                    # Also include configured path_aliases old roots so moved project roots are discovered.
                    if git_index is not None:
                        seen_r = set(roots)
                        for req_pid, _ in requested_items:
                            pinfo = git_index._projects.get(req_pid)
                            if pinfo:
                                for alias_root in pinfo.get('aliases', ()):
                                    s_alias = str(alias_root)
                                    if s_alias not in seen_r:
                                        seen_r.add(s_alias)
                                        roots.append(s_alias)
                    dir_pids = [pid for pid, item in requested_items if item.get('mode') == 'directory']
                    if dir_pids and self.catalog is not None:
                        from .workspaces import MAX_REVERSE_CANDIDATE_PATHS
                        distinct_cwds = [
                            row[0] for row in connection.execute(
                                "SELECT DISTINCT cwd FROM threads WHERE cwd IS NOT NULL AND cwd != '' LIMIT ?",
                                (MAX_REVERSE_CANDIDATE_PATHS + 1,),
                            )
                        ]
                        seen_roots = set(roots)
                        for pid in dir_pids:
                            extra_roots, truncated = self.catalog.repositories.linked_worktree_roots_for_paths_detailed(
                                pid, distinct_cwds, config['snapshots']
                            )
                            if truncated:
                                config['reverse_discovery_truncated'] = True
                            for extra in extra_roots:
                                if extra not in seen_roots:
                                    seen_roots.add(extra)
                                    roots.append(extra)
                    terms = []
                    for root in roots:
                        prefix = str(root).rstrip('/') + '/'
                        terms.append('(cwd=? OR substr(cwd,1,?)=?)'); params.extend((str(root),len(prefix),prefix))
                    # Include threads with Git identity so legally moved/pruned worktrees are discovered
                    # and verified via ProjectGitIndex in _eligible().
                    if 'git_sha' in columns:
                        terms.append("(git_sha IS NOT NULL AND git_sha != '')")
                    if 'git_origin_url' in columns:
                        terms.append("(git_origin_url IS NOT NULL AND git_origin_url != '')")
                    ids = [tid for tid,g in config['threads'].items() if g.get('project_id')==project_id]
                    if ids:
                        terms.append('id IN ('+','.join('?' for _ in ids)+')');params.extend(ids)
                    where.append('('+' OR '.join(terms)+')' if terms else '0')
                sql = 'SELECT '+','.join(selected)+' FROM threads'+(' WHERE '+' AND '.join(where) if where else '')
                # A bounded, short-lived SQL snapshot: fetch raw tuples cleanly and close SQLite
                # before Python eligibility / Git continuity checks run.
                def fetch_raw(statement, bindings, row_limit, byte_limit):
                    nonlocal deadline
                    deadline = time.monotonic() + 3.0
                    collected, size = [], 0
                    if is_unified_scan:
                        cursor = connection.execute(statement+' ORDER BY id LIMIT ?', (*bindings, row_limit + 1))
                    else:
                        cursor = connection.execute(statement+' ORDER BY id LIMIT ?', (*bindings, MAX_CANDIDATES + 1))
                    try:
                        for values in cursor:
                            size += sum(len(v.encode('utf-8')) if isinstance(v,str) else 16 for v in values)
                            if len(collected) >= row_limit or size > byte_limit:
                                return None
                            collected.append(values)
                    finally:
                        cursor.close()
                    return collected
                row_cap = max_raw_rows if is_unified_scan else MAX_CANDIDATES
                byte_cap = max_raw_bytes if is_unified_scan else MAX_METADATA_BYTES
                raw_rows = fetch_raw(sql, params, row_cap, byte_cap)
                if raw_rows is None and query and not thread_id:
                    connection.create_function('CASEFOLD', 1, lambda x: str(x or '').casefold())
                    fields = ['title','cwd','id'] + (['name'] if 'name' in columns else [])
                    predicate = '('+' OR '.join('instr(CASEFOLD('+k+'),?)>0' for k in fields)+')'
                    bindings = list(params)+[query.casefold()]*len(fields)
                    raw_rows = fetch_raw(sql+(' AND ' if where else ' WHERE ')+predicate, bindings, row_cap, byte_cap)
                    config['metadata_only_candidates'] = True
            finally:
                try:
                    connection.set_progress_handler(None, 0)
                except sqlite3.Error:
                    pass
                connection.close()

            if raw_rows is None:
                raise AccessError('Candidate set exceeds the search budget; narrow the project/query.', code='narrow_query_required')

            if not thread_id and git_index is not None and ('git_sha' in columns or 'git_origin_url' in columns):
                # Cooperatively pre-warm local-only Git continuity metadata & commit existence for
                # missing-cwd threads (skipping denied, excluded, live, or already subdir-matched
                # rows) so macOS Background QoS never forks O(threads * repos) git processes or
                # triggers network promisor fetches.
                id_idx = selected.index('id')
                cwd_idx = selected.index('cwd')
                sha_idx = selected.index('git_sha') if 'git_sha' in columns else None
                url_idx = selected.index('git_origin_url') if 'git_origin_url' in columns else None
                missing_cwd_shas = []
                has_missing_cwd_origin = False
                needs_git_metadata = False
                cwd_exists_cache = {}
                subdir_match_cache = {}
                known_roots = tuple(
                    os.path.normpath(entry['root'])
                    for snap in (config.get('snapshots') or {}).values()
                    for entry in (snap.get('worktrees') or ())
                    if isinstance(entry.get('root'), str) and entry['root']
                )
                denied = config['denied']
                for idx, values in enumerate(raw_rows):
                    if idx and idx % 64 == 0:
                        yield {'phase': 'scanning'}
                    if values[id_idx] in denied:
                        continue
                    sha = values[sha_idx] if sha_idx is not None else None
                    has_sha = isinstance(sha, str) and bool(sha.strip())
                    raw_url = values[url_idx] if url_idx is not None else None
                    has_url = isinstance(raw_url, str) and bool(raw_url.strip())
                    if not has_sha and not has_url:
                        continue
                    cwd_val = values[cwd_idx]
                    if isinstance(cwd_val, str) and cwd_val.startswith('/'):
                        if git_index.is_explicitly_excluded(cwd_val):
                            continue
                        exists = cwd_exists_cache.get(cwd_val)
                        if exists is None:
                            p = Path(cwd_val)
                            exists = p.exists() or p.is_symlink()
                            cwd_exists_cache[cwd_val] = exists
                        if exists:
                            if not needs_git_metadata:
                                norm_cwd = os.path.normpath(cwd_val)
                                if not any(norm_cwd == r or norm_cwd.startswith(r + '/') for r in known_roots):
                                    needs_git_metadata = True
                            continue
                        sub_hit = subdir_match_cache.get(cwd_val)
                        if sub_hit is None:
                            sub_hit = git_index.match_deleted_or_alias_subdir(cwd_val, project_id=project_id) is not None
                            subdir_match_cache[cwd_val] = sub_hit
                        if sub_hit:
                            continue
                    if has_sha:
                        missing_cwd_shas.append(sha.strip())
                    if has_url:
                        has_missing_cwd_origin = True
                if needs_git_metadata or missing_cwd_shas or has_missing_cwd_origin:
                    yield from git_index.ensure_git_metadata_loaded_for_request_iter()
                if missing_cwd_shas:
                    yield from git_index.prefetch_commits_iter(missing_cwd_shas)

            if is_unified_scan:
                prev_query_pid = config.get('_query_project_id')
                if project_id:
                    config['_query_project_id'] = project_id
                def filter_eligible(tuples_list):
                    rows_out, size = {}, 0
                    assoc_cache = config.setdefault('associations', {})
                    for idx, values in enumerate(tuples_list):
                        if idx and idx % 16 == 0:
                            yield {'phase': 'scanning'}
                        row = dict(zip(selected, values))
                        prev_assoc_len = len(assoc_cache)
                        eligible = self._eligible(config, row)
                        if len(assoc_cache) > prev_assoc_len:
                            yield {'phase': 'scanning'}
                        if not eligible:
                            continue
                        size += sum(len(v.encode('utf-8')) if isinstance(v, str) else 16 for v in values)
                        if len(rows_out) >= MAX_CANDIDATES or size > MAX_METADATA_BYTES:
                            return None
                        rows_out[values[0]] = row
                    return rows_out

                try:
                    rows = yield from filter_eligible(raw_rows)
                    if rows is None and query:
                        q_cf = query.casefold()
                        q_fields = [selected.index(k) for k in ('title', 'cwd', 'id', 'name') if k in selected]
                        narrowed = [
                            vals for vals in raw_rows
                            if any(q_cf in str(vals[i] or '').casefold() for i in q_fields)
                        ]
                        rows = yield from filter_eligible(narrowed)
                        config['metadata_only_candidates'] = True
                finally:
                    if prev_query_pid is None:
                        config.pop('_query_project_id', None)
                    else:
                        config['_query_project_id'] = prev_query_pid
                if rows is None:
                    raise AccessError('Candidate set exceeds the search budget; narrow the project/query.', code='narrow_query_required')
            else:
                rows = {values[0]: dict(zip(selected, values)) for values in raw_rows}

            if anchored_root is not None:
                with anchored_root.directory():
                    pass
            return rows
        except AccessError:
            raise
        except sqlite3.OperationalError as exc:
            if 'interrupted' in str(exc).lower():
                raise AccessError('Metadata query exceeded its time budget; narrow the search.',code='resource_exhausted') from None
            raise AccessError('Supported Codex metadata index is unavailable or busy.',code='metadata_unavailable') from None
        except (sqlite3.Error, OSError, ValueError, TypeError):
            raise AccessError('Supported Codex metadata index is missing, incompatible or busy; history is not proven empty.', code='metadata_unavailable') from None

    def _eligible(self, config, row):
        if row['id'] in config['denied']:
            return False
        if row['id'] in config['threads'] and not config.get('unified'):
            return True
        if not config['inherit'] or not self.catalog:
            return False
        target_pid = config.get('project_id') or config.get('_query_project_id') or ''
        association = self._associate(config, row.get('cwd'), row=row, project_id=target_pid)
        return association['state'] == 'matched' and (
            not config.get('unified') or not target_pid or association['project_id'] == target_pid)

    @staticmethod
    def _compatible_grant(old, current):
        if old.get('_proof') == current.get('_proof'):
            return True
        a, b = old.get('_proof_context'), current.get('_proof_context')
        if not a or not b or (a['index_cwd'],a['project_id']) != (b['index_cwd'],b['project_id']):
            return False
        key = lambda item: (item['cwd'],item['worktree_id'],item['repository_id'])
        return {key(v) for v in a['contexts']} <= {key(v) for v in b['contexts']}

    def _recorded_contexts(self, config, row, raw=None):
        # Compatibility helper for local diagnostics. Public generators prepare
        # this proof before _derive; they never synchronously scan here.
        current = self._verified.get(row['id'])
        if current is None:
            current = self._drain(self._ensure_iter(config, row))
        return current['proof']

    def _scan_proof_iter(self, config, row, *, cutoff=None):
        """Scan a rollout file's proof without invoking _derive (used for fork ancestors)."""
        temporal = bool(config.get('unified', False))
        cutoff_key = (
            (cutoff['end_ordinal_exclusive'], cutoff['end_byte_offset'])
            if isinstance(cutoff, dict) else None
        )
        with self._open_rollout(config, row) as fd:
            observed = stamp(os.fstat(fd))
            cache_key = (row['id'], row['rollout_path'], observed, temporal, cutoff_key)
            cached = self._get_proof_cache(cache_key)
            if cached is not None:
                return cached['proof']
            if cutoff is None:
                verified = self._verified.get(row['id'])
                if verified and verified['stamp'] == observed and verified['path'] == row['rollout_path']:
                    return verified['proof']
            scanned = yield from scan(
                fd, row['id'], projection=False, temporal=temporal, cutoff=cutoff
            )
        with self._open_rollout(config, row) as fd:
            after_info = os.fstat(fd)
            if (after_info.st_dev != scanned['device'] or after_info.st_ino != scanned['inode']
                    or after_info.st_size < scanned['stamp'][2]):
                raise AccessError('Source changed during verification; wait for stability.', code='waiting_source_stable')
        self._put_proof_cache(cache_key, scanned)
        return scanned['proof']

    def _ensure_ancestors_iter(self, config, row, proof):
        if not config.get('unified') or not proof.get('missing_ancestors'):
            return
        anc_rows = config.setdefault('_ancestor_rows', {})
        anc_proofs = config.setdefault('_ancestor_proofs', {})
        visited = {row['id']}
        own_base = proof.get('history_base') if not proof.get('history_base_invalid') else None
        queue = [
            (anc_id, 1, own_base if (isinstance(own_base, dict) and own_base.get('thread_id') == anc_id) else None)
            for anc_id in proof['missing_ancestors']
        ]
        while queue:
            anc_id, depth, cutoff = queue.pop(0)
            if depth > MAX_FORK_DEPTH or anc_id in visited or anc_id in config['denied']:
                continue
            visited.add(anc_id)
            if anc_id not in anc_rows:
                try:
                    anc_rows[anc_id] = self._metadata(config, thread_id=anc_id).get(anc_id)
                except AccessError:
                    anc_rows[anc_id] = None
            anc_row = anc_rows.get(anc_id)
            if anc_row is not None:
                yield from self._warm_git_continuity_iter(config, row=anc_row)
            if anc_row is None or not self._eligible(config, anc_row):
                continue
            cutoff_key = (
                (cutoff['end_ordinal_exclusive'], cutoff['end_byte_offset'])
                if isinstance(cutoff, dict) else None
            )
            cache_key = (anc_id, cutoff_key)
            if cache_key not in anc_proofs:
                try:
                    p = yield from self._scan_proof_iter(config, anc_row, cutoff=cutoff)
                    if cutoff is not None and p.get('reason') == 'fork_cutoff_mismatch':
                        p = yield from self._scan_proof_iter(config, anc_row, cutoff=None)
                    anc_proofs[cache_key] = p
                    anc_proofs[anc_id] = p
                except AccessError:
                    continue
            anc_proof = anc_proofs[cache_key]
            anc_base = anc_proof.get('history_base') if not anc_proof.get('history_base_invalid') else None
            for nxt in anc_proof.get('missing_ancestors') or ():
                if nxt not in visited:
                    nxt_cut = anc_base if (isinstance(anc_base, dict) and anc_base.get('thread_id') == nxt) else None
                    queue.append((nxt, depth + 1, nxt_cut))

    def _verify_ancestor_prefix(self, config, anc_snap):
        """Re-verify that a bound pre-fork ancestor prefix is still authorized and byte-identical.

        Post-fork appends to the parent after anc_snap['bytes'] do not invalidate this check;
        truncation, rewrite, file replacement, denial, or cross-project relocation fail immediately.
        """
        anc_id = anc_snap['thread_id']
        if anc_id in config['denied']:
            raise AccessError('Fork ancestor was revoked; start a fresh read.', code='authorization_changed')
        anc_row = self._metadata(config, anc_id).get(anc_id)
        if anc_row is None:
            raise AccessError('Fork ancestor metadata is unavailable.', code='authorization_changed')
        pid = anc_snap.get('project_id')
        if config['inherit'] and self.catalog and pid:
            assoc = self._associate(config, anc_row.get('cwd'), row=anc_row, project_id=pid)
            if assoc['state'] != 'matched' or assoc['project_id'] != pid:
                raise AccessError('Fork ancestor project association changed.', code='authorization_changed')
        elif not config['inherit']:
            anc_grant = config['threads'].get(anc_id)
            if anc_grant is None or anc_grant.get('project_id') != pid:
                raise AccessError('Fork ancestor authorization changed.', code='authorization_changed')
        target_bytes = anc_snap['bytes']
        with self._open_rollout(config, anc_row) as fd:
            info = os.fstat(fd)
            observed = stamp(info)
            encoding = 'zstd' if getattr(fd, 'compressed', False) else 'jsonl'
            if (info.st_dev != anc_snap['device'] or info.st_ino != anc_snap['inode']
                    or encoding != anc_snap.get('storage_encoding', 'jsonl')
                    or (encoding == 'jsonl' and info.st_size < target_bytes)):
                raise AccessError('Fork ancestor prefix changed or was truncated; restart the read.', code='source_changed')
            pkey = (anc_id, anc_row['rollout_path'], observed, target_bytes, anc_snap['sha256'])
            if self._has_prefix_stamp(pkey):
                return
            digest = hashlib.sha256()
            remaining = target_bytes
            for chunk in chunks(fd, info.st_size):
                if remaining <= 0:
                    break
                piece = chunk[:remaining]
                digest.update(piece)
                remaining -= len(piece)
            if remaining != 0 or digest.hexdigest() != anc_snap['sha256']:
                raise AccessError('Fork ancestor prefix changed between pages; restart the read.', code='source_changed')
            if stamp(os.fstat(fd)) == observed:
                self._put_prefix_stamp(pkey)

    def _verify_attached_ancestor(self, config, item):
        """Re-verify that an attached or subagent thread's ancestor remains unrevoked and in the same project."""
        anc_id = item['thread_id']
        if anc_id in config['denied']:
            raise AccessError('Attached thread parent was revoked; start a fresh read.', code='authorization_changed')
        anc_row = self._metadata(config, anc_id).get(anc_id)
        if anc_row is None:
            if item.get('optional_metadata'):
                return
            if config.get('unified') or config.get('inherit'):
                raise AccessError('Attached thread parent metadata is unavailable.', code='authorization_changed')
            return
        pid = item.get('project_id')
        if config['inherit'] and self.catalog and pid:
            assoc = self._associate(config, anc_row.get('cwd'), row=anc_row, project_id=pid)
            if assoc['state'] != 'matched' or assoc['project_id'] != pid:
                raise AccessError('Attached thread parent project association changed.', code='authorization_changed')

    def _attach_fork_prefix_iter(self, config, row, current, grant, child_projection):
        """Reconstruct verified pre-fork public prefixes for normal sparse paginated forks,
        and verify parent lineage without inlining parent turns for attached_thread and subagent sessions.

        Strictly bounds every parent segment to its native history_base cutoff
        (end_ordinal_exclusive + end_byte_offset), enforces same-project ACL and
        deny-list checks at every hop, and explicitly warns instead of claiming
        completeness whenever cutoff evidence is missing or unaligned on a normal fork.
        """
        proof = current['proof']
        is_attached = bool(proof.get('attached_thread') or row.get('attached_thread_parent_id'))
        is_subagent = bool(proof.get('subagent') or is_subagent_source(row.get('source')))
        sub_parent = proof.get('subagent_parent_id')
        missing = list(proof.get('missing_ancestors') or ())
        pid = grant.get('project_id')
        if not missing and not is_attached and not is_subagent:
            return child_projection, [], []
        if is_attached or is_subagent:
            attached_ancestors = []
            visited = {row['id']}
            own_base = proof.get('history_base') if not proof.get('history_base_invalid') else None
            queue = [
                (anc_id, 1, own_base if (isinstance(own_base, dict) and own_base.get('thread_id') == anc_id) else None)
                for anc_id in missing
            ]
            anc_rows = config.setdefault('_ancestor_rows', {})
            while queue:
                anc_id, depth, cutoff = queue.pop(0)
                if depth > MAX_FORK_DEPTH or anc_id in visited:
                    raise AccessError('Attached thread ancestor chain is cyclic or exceeds depth.', code='association_unverified')
                visited.add(anc_id)
                if anc_id in config['denied']:
                    raise AccessError('Fork ancestor is explicitly revoked.', code='unauthorized')
                if anc_id not in anc_rows:
                    try:
                        anc_rows[anc_id] = self._metadata(config, thread_id=anc_id).get(anc_id)
                    except AccessError:
                        anc_rows[anc_id] = None
                anc_row = anc_rows.get(anc_id)
                if anc_row is None:
                    if config.get('unified') or config.get('inherit'):
                        raise AccessError('Fork ancestor metadata is unavailable.', code='association_unverified')
                    continue
                if config['inherit'] and self.catalog and pid:
                    yield from self._warm_git_continuity_iter(config, row=anc_row)
                    assoc = self._associate(config, anc_row.get('cwd'), row=anc_row, project_id=pid)
                    if assoc['state'] != 'matched' or assoc['project_id'] != pid:
                        raise AccessError('Fork ancestor belongs to another or unverified project.', code='association_unverified')
                anc_proof = yield from self._scan_proof_iter(config, anc_row, cutoff=cutoff)
                if cutoff is not None and anc_proof.get('reason') == 'fork_cutoff_mismatch':
                    anc_proof = yield from self._scan_proof_iter(config, anc_row, cutoff=None)
                if anc_proof.get('reason'):
                    raise AccessError('Fork ancestor source could not be verified.', code='association_unverified')
                if config['denied'].intersection(anc_proof.get('session_ids') or ()):
                    raise AccessError('Fork ancestor includes an explicitly revoked conversation.', code='unauthorized')
                if config['inherit'] and self.catalog and pid:
                    for cwd in anc_proof.get('contexts') or ():
                        res = self._associate(
                            config, cwd,
                            row=(anc_row if cwd == anc_row.get('cwd') else None),
                            proof=anc_proof, project_id=pid,
                        )
                        if res['state'] != 'matched' or res['project_id'] != pid:
                            raise AccessError('Fork ancestor context belongs to another or unverified project.', code='association_unverified')
                attached_ancestors.append({'thread_id': anc_id, 'project_id': pid})
                anc_base = anc_proof.get('history_base') if not anc_proof.get('history_base_invalid') else None
                for nxt in anc_proof.get('missing_ancestors') or ():
                    if nxt not in visited:
                        nxt_cut = anc_base if (isinstance(anc_base, dict) and anc_base.get('thread_id') == nxt) else None
                        queue.append((nxt, depth + 1, nxt_cut))
                    elif nxt == row['id']:
                        raise AccessError('Attached thread ancestor chain is cyclic.', code='association_unverified')
            if isinstance(sub_parent, str) and sub_parent and sub_parent != row['id'] and sub_parent not in visited:
                visited.add(sub_parent)
                if sub_parent in config['denied']:
                    raise AccessError('Subagent parent conversation is explicitly revoked.', code='unauthorized')
                if sub_parent not in anc_rows:
                    try:
                        anc_rows[sub_parent] = self._metadata(config, thread_id=sub_parent).get(sub_parent)
                    except AccessError:
                        anc_rows[sub_parent] = None
                sp_row = anc_rows.get(sub_parent)
                if sp_row is not None and config['inherit'] and self.catalog and pid:
                    assoc = self._associate(config, sp_row.get('cwd'), row=sp_row, project_id=pid)
                    if assoc['state'] != 'matched' or assoc['project_id'] != pid:
                        raise AccessError('Subagent parent belongs to another or unverified project.', code='association_unverified')
                attached_ancestors.append({'thread_id': sub_parent, 'project_id': pid, 'optional_metadata': True})
            for inline_anc in sorted((set(proof.get('session_ids') or ()) - {row['id']}) - visited):
                attached_ancestors.append({'thread_id': inline_anc, 'project_id': pid, 'optional_metadata': True})
            prefix_meta = {
                'followed_other_threads': False,
                'followed_ancestor_count': 0,
                'parent_context_inlined': False,
                'verified_ancestor_count': len(attached_ancestors),
            }
            out_proj = dict(child_projection)
            if is_attached:
                out_proj['attached_thread'] = True
                prefix_meta['attached_thread'] = True
            if is_subagent:
                out_proj['subagent'] = True
                prefix_meta['subagent_thread'] = True
            out_proj['inherited_prefix'] = prefix_meta
            return out_proj, [], attached_ancestors

        anc_projections = []
        anc_snapshots = []
        incomplete_warning = None
        visited = {row['id']}
        cur_missing = missing
        cur_base = proof.get('history_base') if not proof.get('history_base_invalid') else None
        cur_invalid = bool(proof.get('history_base_invalid'))
        depth = 0

        while cur_missing:
            depth += 1
            if depth > MAX_FORK_DEPTH or cur_invalid or not isinstance(cur_base, dict) or len(cur_missing) != 1:
                incomplete_warning = 'inherited_prefix_unverified'
                break
            anc_id = cur_missing[0]
            if cur_base.get('thread_id') != anc_id or anc_id in visited:
                incomplete_warning = 'inherited_prefix_unverified'
                break
            visited.add(anc_id)
            if anc_id in config['denied']:
                raise AccessError('Fork ancestor is explicitly revoked.', code='unauthorized')
            anc_rows = config.setdefault('_ancestor_rows', {})
            if anc_id not in anc_rows:
                try:
                    anc_rows[anc_id] = self._metadata(config, thread_id=anc_id).get(anc_id)
                except AccessError:
                    anc_rows[anc_id] = None
            anc_row = anc_rows.get(anc_id)
            if anc_row is None:
                if config.get('unified'):
                    raise AccessError('Fork ancestor metadata is unavailable.', code='association_unverified')
                incomplete_warning = 'inherited_prefix_unverified'
                break
            if config['inherit'] and self.catalog and pid:
                yield from self._warm_git_continuity_iter(config, row=anc_row)
                assoc = self._associate(config, anc_row.get('cwd'), row=anc_row, project_id=pid)
                if assoc['state'] != 'matched' or assoc['project_id'] != pid:
                    raise AccessError('Fork ancestor belongs to another or unverified project.', code='association_unverified')
            elif not config['inherit']:
                anc_grant = config['threads'].get(anc_id)
                if anc_grant is None or anc_grant.get('project_id') != pid:
                    incomplete_warning = 'inherited_prefix_unverified'
                    break
            cutoff = {
                'end_ordinal_exclusive': cur_base['end_ordinal_exclusive'],
                'end_byte_offset': cur_base['end_byte_offset'],
            }
            cutoff_key = (cutoff['end_ordinal_exclusive'], cutoff['end_byte_offset'])
            temporal = bool(config.get('unified', False))
            try:
                with self._open_rollout(config, anc_row) as fd:
                    anc_observed = stamp(os.fstat(fd))
                    anc_proj_key = (anc_id, anc_row['rollout_path'], anc_observed, False, temporal, cutoff_key)
                    anc_scanned = self._get_proj_cache(anc_proj_key)
                    if anc_scanned is None:
                        anc_scanned = yield from scan(
                            fd, anc_id, projection=True, tool_refs=False,
                            temporal=temporal, cutoff=cutoff,
                        )
                        anc_fresh_scan = True
                    else:
                        anc_fresh_scan = False
                if anc_fresh_scan:
                    with self._open_rollout(config, anc_row) as fd:
                        if stamp(os.fstat(fd)) != anc_scanned['stamp']:
                            raise AccessError('Fork ancestor changed during verification; wait for stability.', code='waiting_source_stable')
                    self._put_proof_cache((anc_id, anc_row['rollout_path'], anc_observed, temporal, cutoff_key), anc_scanned)
                    if anc_scanned.get('cutoff_verified'):
                        self._put_proj_cache(anc_proj_key, anc_scanned)
                        self._put_prefix_stamp((anc_id, anc_row['rollout_path'], anc_observed, anc_scanned['bytes'], anc_scanned['sha256']))
            except AccessError as exc:
                if exc.code in {'waiting_source_stable', 'resource_exhausted', 'projection_limit_exceeded'}:
                    raise
                incomplete_warning = 'inherited_prefix_unverified'
                break
            anc_proof = anc_scanned['proof']
            if config['denied'].intersection(anc_proof.get('session_ids') or ()):
                raise AccessError('Fork ancestor includes an explicitly revoked conversation.', code='unauthorized')
            if config['inherit'] and self.catalog and pid:
                for cwd in anc_proof.get('contexts') or ():
                    res = self._associate(
                        config, cwd,
                        row=(anc_row if cwd == anc_row.get('cwd') else None),
                        proof=anc_proof, project_id=pid,
                    )
                    if res['state'] != 'matched' or res['project_id'] != pid:
                        raise AccessError('Fork ancestor context belongs to another or unverified project.', code='association_unverified')
            if not anc_scanned.get('cutoff_verified') or anc_proof.get('reason') is not None:
                incomplete_warning = 'inherited_prefix_unverified'
                break
            anc_projections.append(anc_scanned['projection'])
            anc_snapshots.append({
                'thread_id': anc_id,
                'project_id': pid,
                'bytes': anc_scanned['bytes'],
                'sha256': anc_scanned['sha256'],
                'device': anc_scanned['device'],
                'inode': anc_scanned['inode'],
                'storage_encoding': anc_scanned['storage_encoding'],
                'end_ordinal_exclusive': cutoff['end_ordinal_exclusive'],
                'end_byte_offset': cutoff['end_byte_offset'],
            })
            cur_missing = list(anc_proof.get('missing_ancestors') or ())
            cur_base = anc_proof.get('history_base') if not anc_proof.get('history_base_invalid') else None
            cur_invalid = bool(anc_proof.get('history_base_invalid'))

        # Reverse so segments are ordered oldest ancestor -> immediate parent -> child.
        anc_projections.reverse()
        anc_snapshots.reverse()
        merged = merge_fork_projections(
            anc_projections, child_projection, incomplete_prefix_warning=incomplete_warning
        )
        return merged, anc_snapshots, []

    def _ensure_iter(self, config, row, *, expected=None, projection=False):
        yield from self._warm_git_continuity_iter(config, row=row)
        if not self._eligible(config, row):
            raise AccessError('Thread is not authorized.', code='unauthorized')
        now = time.monotonic()
        self._snapshots = {k:v for k,v in self._snapshots.items() if now-v['created'] < CURSOR_TTL}
        self._verified = {k:v for k,v in self._verified.items() if now-v['created'] < CURSOR_TTL}
        saved = None
        if expected:
            if expected.get('projection_version') != PROJECTION_VERSION:
                raise AccessError('Projection version changed; restart the read.', code='snapshot_expired')
            saved = self._snapshots.get(expected.get('id'))
            if saved is None or saved['row_id'] != row['id'] or saved['snapshot'] != expected:
                raise AccessError('History snapshot expired; restart the read.', code='snapshot_expired')
        evidence = config.get("tool_evidence", {}).get(row['id'], config['threads'].get(row['id'], {}))
        tool_refs = evidence.get('allow_tool_results', False)
        with self._open_rollout(config, row) as fd:
            observed = stamp(os.fstat(fd))
            previous = self._verified.get(row['id'])
            reusable_projection = (previous is not None and previous.get('snapshot_id') in self._snapshots
                                   and (previous.get('tool_refs') or not tool_refs))
            if (previous and previous['stamp'] == observed and previous['path'] == row['rollout_path']
                    and (not expected or expected['id'] in previous['prefixes'])
                    and (not projection or reusable_projection)):
                if saved and saved['snapshot'].get('ancestors'):
                    for anc_snap in saved['snapshot']['ancestors']:
                        self._verify_ancestor_prefix(config, anc_snap)
                if saved and saved['snapshot'].get('attached_ancestors'):
                    for att_anc in saved['snapshot']['attached_ancestors']:
                        self._verify_attached_ancestor(config, att_anc)
                elif projection and reusable_projection:
                    cached_snap = self._snapshots[previous['snapshot_id']]['snapshot']
                    if cached_snap.get('ancestors') or cached_snap.get('attached_ancestors'):
                        try:
                            for anc_snap in cached_snap.get('ancestors') or ():
                                self._verify_ancestor_prefix(config, anc_snap)
                            for att_anc in cached_snap.get('attached_ancestors') or ():
                                self._verify_attached_ancestor(config, att_anc)
                        except AccessError:
                            reusable_projection = False
                if not projection or reusable_projection:
                    yield from self._ensure_ancestors_iter(config, row, previous['proof'])
                    yield from self._warm_git_continuity_iter(config, row=row, proof=previous['proof'])
                    grant, reason = self._derive(config, row)
                    if (not grant or config['denied'].intersection(previous['proof']['session_ids'])
                            or (previous['proof'].get('subagent_parent_id') in config['denied'])):
                        code = 'association_unverified' if reason == 'association_unverified' else 'unverifiable_source'
                        raise AccessError('Thread association changed or was revoked.', code=code)
                    if saved and not self._compatible_grant(saved['grant'], grant):
                        raise AccessError('Snapshot association changed.', code='authorization_changed')
                    if (not saved and projection and reusable_projection
                            and not self._compatible_grant(self._snapshots[previous['snapshot_id']]['grant'], grant)):
                        reusable_projection = False
                    else:
                        config['threads'][row['id']] = grant
                        return previous
            # Cache admission before allocating a new public projection.
            if projection and len(self._snapshots) >= MAX_SNAPSHOTS:
                raise AccessError('Active snapshot budget exhausted; retry after expiry or restart.', code='resource_exhausted')
            temporal = bool(config.get('unified', False))
            fresh_scan = False
            if expected is None:
                if projection:
                    proj_key = (row['id'], row['rollout_path'], observed, bool(tool_refs), temporal, None)
                    current = self._get_proj_cache(proj_key)
                else:
                    proof_key = (row['id'], row['rollout_path'], observed, temporal, None)
                    current = self._get_proof_cache(proof_key)
            else:
                current = None
            if current is None:
                current = yield from scan(fd, row['id'], projection=projection, expected=expected, tool_refs=tool_refs,
                                          temporal=temporal)
                fresh_scan = True
        if fresh_scan:
            with self._open_rollout(config, row) as fd:
                after_info = os.fstat(fd)
                if (after_info.st_dev != current['device'] or after_info.st_ino != current['inode']
                        or after_info.st_size < current['stamp'][2]):
                    raise AccessError('Source changed during verification; wait for stability.', code='waiting_source_stable')
            self._put_proof_cache((row['id'], row['rollout_path'], current['stamp'], temporal, None), current)
            if projection and expected is None:
                self._put_proj_cache((row['id'], row['rollout_path'], current['stamp'], bool(tool_refs), temporal, None), current)
        if saved and saved['snapshot'].get('ancestors'):
            for anc_snap in saved['snapshot']['ancestors']:
                self._verify_ancestor_prefix(config, anc_snap)
        if saved and saved['snapshot'].get('attached_ancestors'):
            for att_anc in saved['snapshot']['attached_ancestors']:
                self._verify_attached_ancestor(config, att_anc)
        current.update(path=row['rollout_path'], created=now, prefixes={expected['id']} if expected else set())
        if (previous and previous['path'] == current['path']
                and previous['stamp'] == current['stamp']
                and previous['bytes'] == current['bytes']
                and previous['sha256'] == current['sha256']):
            # Rechecking another frozen prefix of the exact same current source
            # must not discard an already verified current projection. Never
            # transfer this evidence across an append, rewrite or replacement.
            current['prefixes'].update(
                key for key in previous['prefixes']
                if key in self._snapshots and self._snapshots[key]['row_id'] == row['id'])
            key = previous.get('snapshot_id')
            cached = self._snapshots.get(key)
            if (cached and cached['row_id'] == row['id']
                    and cached['snapshot']['bytes'] == current['bytes']
                    and cached['snapshot']['sha256'] == current['sha256']):
                current['snapshot_id'] = key
                current['tool_refs'] = previous.get('tool_refs', False)
        # Do not keep raw/tool payloads or unlimited per-source versions in memory.
        self._verified[row['id']] = current
        if len(self._verified)>MAX_CANDIDATES:
            self._verified.pop(next(iter(self._verified)))
        yield from self._ensure_ancestors_iter(config, row, current['proof'])
        yield from self._warm_git_continuity_iter(config, row=row, proof=current['proof'])
        grant, reason = self._derive(config, row)
        if not grant:
            self._verified.pop(row['id'], None)
            code = 'association_unverified' if reason == 'association_unverified' else 'unverifiable_source'
            error = AccessError('Thread is not authorized: source association could not be verified.', code=code)
            error.association_reason = reason
            raise error
        if (config['denied'].intersection(current['proof']['session_ids'])
                or (current['proof'].get('subagent_parent_id') in config['denied'])):
            self._verified.pop(row['id'], None)
            raise AccessError('Stored fork snapshot includes an explicitly revoked conversation.', code='unauthorized')
        config['threads'][row['id']] = grant
        if saved and not self._compatible_grant(saved['grant'],grant):
            raise AccessError('Snapshot association changed.',code='authorization_changed')
        if projection:
            projected = current.pop('projection')
            ancestor_snaps = []
            attached_ancestors = []
            if (current['proof'].get('missing_ancestors')
                    or current['proof'].get('attached_thread')
                    or row.get('attached_thread_parent_id')
                    or current['proof'].get('subagent')
                    or is_subagent_source(row.get('source'))):
                projected, ancestor_snaps, attached_ancestors = yield from self._attach_fork_prefix_iter(
                    config, row, current, grant, projected
                )
            size = sum(4*len(m['text'])+1024 for m in projected['messages']) + len(projected['tools'])*1024
            if len(self._snapshots) >= MAX_SNAPSHOTS or size + sum(v['weight'] for v in self._snapshots.values()) > MAX_CACHE_BYTES:
                raise AccessError('Public snapshots exceed the memory budget.', code='resource_exhausted')
            snapshot = {'id':secrets.token_hex(12), 'bytes':current['bytes'], 'sha256':current['sha256'],
                        'device':current['device'], 'inode':current['inode'], 'captured_at':utc(time.time()),
                        'storage_encoding':current['storage_encoding'], 'stored_bytes':current['stamp'][2],
                        'projection_version':PROJECTION_VERSION}
            if ancestor_snaps:
                snapshot['ancestors'] = ancestor_snaps
            if attached_ancestors:
                snapshot['attached_ancestors'] = attached_ancestors
            self._snapshots[snapshot['id']]={'row_id':row['id'],'projection':projected,'snapshot':snapshot,'grant':grant,
                                             'weight':size,'created':now}
            current['snapshot_id']=snapshot['id'];current['prefixes'].add(snapshot['id'])
            current['tool_refs']=grant.get('allow_tool_results',False)
        else:
            current.pop('projection',None)
        return current

    def _snapshot(self, config, metadata, expected=None):
        """Return only a fully verified cached projection (also a test injection seam)."""
        current = self._verified[metadata['id']]
        key = expected['id'] if expected else current.get('snapshot_id')
        cached = self._snapshots.get(key)
        if cached is None:
            raise AccessError('Snapshot unavailable; restart the read.', code='snapshot_expired')
        cached['created'] = time.monotonic()
        return cached['projection'],cached['snapshot'],current['decoded_bytes']>cached['snapshot']['bytes']

    def transient_projection_iter(self, config, row):
        """Verify one native projection for a consumer that owns its own cursor."""
        reader = HistoryAccess(self.config_path, self.project_ids, self.catalog, unified_policy=self.unified_policy)
        # Share ONLY purely stamp-bound, authorization-free scan caches with the transient reader.
        # Grants, snapshots, and verified cursor state remain completely isolated per call.
        reader._proof_cache = self._proof_cache
        reader._proj_cache = self._proj_cache
        reader._proj_cache_bytes = self._proj_cache_bytes
        reader._prefix_stamps = self._prefix_stamps
        reader._git_index_cache = getattr(self, "_git_index_cache", None)
        reader._shared_scan_caches = True
        try:
            yield from reader._ensure_iter(config, row, projection=True)
            projected, snapshot, _ = reader._snapshot(config, row)
            grant = reader._snapshots[snapshot['id']]['grant']
            if not config.get("_scan_only"):
                yield from reader._revalidate_iter(config, {row['id']: row}, {row['id']: snapshot})
            verified = reader._verified.get(row['id'])
            if verified is not None:
                copied = dict(verified)
                copied.pop('snapshot_id', None)
                copied['prefixes'] = set()
                self._verified[row['id']] = copied
                if len(self._verified) > MAX_CANDIDATES:
                    self._verified.pop(next(iter(self._verified)))
            return projected, snapshot, grant
        finally:
            self._proj_cache_bytes = reader._proj_cache_bytes
            self._git_index_cache = getattr(reader, "_git_index_cache", None)
            # No legacy page or tool reference escapes this operation. Its
            # private storage cannot evict or pin another caller's snapshots.
            reader.close()

    def _revalidate_iter(self, config, rows, snapshots=None):
        options = ({"caller": config["caller"], "project_id": config["project_id"]} if config.get("unified") else {})
        fresh = yield from self._configuration_iter(**options)
        if fresh['scope'] != config['scope']:
            raise AccessError('History authorization or project topology changed; start a fresh read.',code='authorization_changed')
        uses_continuity = False
        for tid,row in rows.items():
            current = self._metadata(fresh, tid).get(tid)
            if current is None:
                raise AccessError('Thread metadata is unavailable.',code='unverifiable_source')
            try:
                yield from self._ensure_iter(fresh,current,expected=(snapshots or {}).get(tid))
                grant, _ = self._derive(fresh,current)
            except AccessError as exc:
                if exc.code in {'unauthorized','unverifiable_source'}:
                    raise AccessError('Thread association changed or was revoked; start a fresh read.',code='authorization_changed') from None
                raise
            old = config['threads'].get(tid)
            if not grant or not old or not self._compatible_grant(old,grant):
                raise AccessError('Thread association changed or was revoked; start a fresh read.',code='authorization_changed')
            if grant.get('_uses_cross_project_continuity'):
                uses_continuity = True
            fresh['threads'][tid]=grant
            yield {'phase':'authorization_check'}
        # Check config again after any suspended source verification.
        final_cfg = yield from self._configuration_iter(**options)
        if final_cfg['scope'] != config['scope']:
            raise AccessError('History authorization changed before return.',code='authorization_changed')
        if uses_continuity and final_cfg.get('_git_index_scope') != fresh.get('_git_index_scope'):
            # Cross-project Git membership changed while revalidating a continuity-attributed
            # thread; re-verify continuity attribution against the latest all-project topology.
            for tid, row in rows.items():
                current = self._metadata(final_cfg, tid).get(tid)
                if current is None:
                    raise AccessError('Thread metadata is unavailable.', code='unverifiable_source')
                try:
                    yield from self._ensure_iter(final_cfg, current, expected=(snapshots or {}).get(tid))
                    rechecked, _ = self._derive(final_cfg, current)
                except AccessError as exc:
                    if exc.code in {'unauthorized', 'unverifiable_source'}:
                        raise AccessError('Thread association changed or was revoked; start a fresh read.', code='authorization_changed') from None
                    raise
                old = config['threads'].get(tid)
                if not rechecked or not old or not self._compatible_grant(old, rechecked):
                    raise AccessError('Thread association changed or was revoked; start a fresh read.', code='authorization_changed')
                final_cfg['threads'][tid] = rechecked
                yield {'phase': 'authorization_check'}
            confirm_cfg = yield from self._configuration_iter(**options)
            if (confirm_cfg['scope'] != config['scope']
                    or confirm_cfg.get('_git_index_scope') != final_cfg.get('_git_index_scope')):
                raise AccessError('History authorization changed before return.', code='authorization_changed')
            confirm_cfg['threads'] = final_cfg['threads']
            fresh = confirm_cfg
        for tid, row in rows.items():
            latest = self._metadata(fresh,tid).get(tid)
            if not latest or any(latest[k] != row[k] for k in ('cwd','rollout_path')):
                raise AccessError('Thread association changed before return.',code='authorization_changed')
            with self._open_rollout(fresh, row) as fd:
                if stamp(os.fstat(fd)) != self._verified[tid]['stamp']:
                    raise AccessError('Source changed during final checks; retry when stable.', code='waiting_source_stable')
            snap = (snapshots or {}).get(tid)
            if snap and snap.get('ancestors'):
                for anc_snap in snap['ancestors']:
                    self._verify_ancestor_prefix(fresh, anc_snap)
            if snap and snap.get('attached_ancestors'):
                for att_anc in snap['attached_ancestors']:
                    self._verify_attached_ancestor(fresh, att_anc)
        return fresh

    def read_codex_thread(self, thread_id, cursor='', limit=20, max_chars=16000, include_tool_refs=False,
                          view='all', turn_id=''):
        return self._drain(self._read_codex_thread_iter(thread_id,cursor,limit,max_chars,include_tool_refs,view,turn_id))

    def _read_codex_thread_iter(self, thread_id, cursor='', limit=20, max_chars=16000, include_tool_refs=False,
                               view='all', turn_id='', *, caller=None):
        config = (yield from self._configuration_iter(caller=caller)) if self.unified_policy is not None else (yield from self._configuration_iter())
        integer(limit,'limit',1,50);integer(max_chars,'max_chars',100,40000)
        if not isinstance(thread_id,str) or not ID_PATTERN.fullmatch(thread_id):
            raise AccessError('Thread is not authorized.',code='unauthorized')
        if type(include_tool_refs) is not bool or view not in ('all','latest_turn','turn') or not isinstance(turn_id,str) or len(turn_id)>200:
            raise AccessError('Invalid history view parameters.')
        if (view=='turn') != bool(turn_id):
            raise AccessError('Supply turn_id only for view=turn.')
        rows=self._metadata(config,thread_id);row=rows.get(thread_id)
        if row is None:raise AccessError('Thread is not authorized.',code='unauthorized')
        yield from self._warm_git_continuity_iter(config,row=row)
        if not self._eligible(config,row):raise AccessError('Thread is not authorized.',code='unauthorized')
        # Verify parameter-bound signatures after current association has been derived.
        yield from self._ensure_iter(config,row)
        grant,reason=self._derive(config,row)
        if not grant:raise AccessError('Thread is not authorized.',code='unverifiable_source')
        config['threads'][thread_id]=grant
        self._bind_project_scope(config, grant.get('project_id'))
        if include_tool_refs and not grant.get('allow_tool_results',False):
            raise AccessError('Tool evidence is separately disabled for this thread.')
        parameters={'limit':limit,'max_chars':max_chars,'include_tool_refs':include_tool_refs,'view':view,'turn_id':turn_id}
        token=self._verify(cursor,config,'messages',thread_id) if cursor else None
        if token and token['parameters']!=parameters:raise AccessError('Read cursor belongs to different page parameters.')
        yield from self._ensure_iter(config,row,expected=token['snapshot'] if token else None,projection=not token)
        projection,snapshot,appended=self._snapshot(config,row,token['snapshot'] if token else None)
        selected=token.get('selected_turn') if token else None
        if view!='all' and selected is None:
            selected=turn_id if view=='turn' else projection.get('latest_turn_id')
            if selected is None or selected not in projection.get('turn_ids',[]) or selected in projection.get('ambiguous_turn_ids',[]):
                raise AccessError('No reliable matching turn; use view=all.',code='turn_unavailable')
        sequence=[m for m in projection['messages'] if view=='all' or m['turn_id']==selected]
        if include_tool_refs:
            sequence.extend(t for t in projection['tools'].values() if view=='all' or t['turn_id']==selected)
            sequence.sort(key=lambda e:(e.get('_segment',0),e['source_line']))
        position,offset=(token['position'],token['offset']) if token else (0,0)
        start_position,start_offset=position,offset
        page,budget,fragmented=[],max_chars,False
        while position<len(sequence) and len(page)<limit and budget>0:
            entry=sequence[position]
            if entry['kind']=='tool_reference':
                page.append({k:v for k,v in entry.items() if not k.startswith('_')})
                page[-1]['item_id']=self._token(config,'item',thread=thread_id,snapshot=snapshot,line=entry['source_line'])
                budget-=500;position+=1;continue
            text=entry['text'];end=min(len(text),offset+budget)
            public_entry={k:v for k,v in entry.items() if not k.startswith('_')}
            page.append({**public_entry,'text':text[offset:end],'part_offset':offset,'total_characters':len(text),'has_more_text':end<len(text)})
            budget-=end-offset;fragmented|=offset>0 or end<len(text)
            if end<len(text):offset=end;break
            position+=1;offset=0
        more=position<len(sequence)
        yield from self._revalidate_iter(config,rows,{thread_id:snapshot})
        current=self._verified[thread_id]
        prefix_info=projection.get('inherited_prefix')
        is_attached=bool(projection.get('attached_thread') or (projection.get('meta') or {}).get('attached_thread') or row.get('attached_thread_parent_id'))
        is_subagent=bool(projection.get('subagent') or (projection.get('meta') or {}).get('subagent') or is_subagent_source(row.get('source')))
        inherited_ctx={'stored_ancestor_headers':projection['inherited_metadata_records'],
                       'followed_other_threads':bool(prefix_info and prefix_info.get('followed_other_threads'))}
        if is_attached:
            inherited_ctx['attached_thread']=True
            inherited_ctx['parent_context_inlined']=False
            if prefix_info is not None and 'verified_ancestor_count' in prefix_info:
                inherited_ctx['verified_ancestor_count']=prefix_info['verified_ancestor_count']
        elif is_subagent:
            inherited_ctx['subagent_thread']=True
            inherited_ctx['parent_context_inlined']=False
            if prefix_info is not None and 'verified_ancestor_count' in prefix_info:
                inherited_ctx['verified_ancestor_count']=prefix_info['verified_ancestor_count']
        elif prefix_info is not None:
            inherited_ctx['followed_ancestor_count']=prefix_info.get('followed_ancestor_count',0)
            inherited_ctx['cutoff_verified']=bool(prefix_info.get('cutoff_verified'))
        result={'thread':self._summary(config,row),'source':BACKEND,'snapshot':snapshot,
                'inherited_context':inherited_ctx,
                'source_cli_version':sanitize(projection['meta'].get('cli_version'))[0][:100],
                'storage_history_mode':projection['meta'].get('history_mode') if projection['meta'].get('history_mode') in ('legacy','paginated') else 'unknown',
                'entries':page,'order':'oldest_first_record_order','view':view,'selected_turn_id':selected,
                'range':{'start_entry':start_position,'start_character':start_offset,'next_entry':position,'next_character':offset,'total_entries':len(sequence)},
                'next_cursor':self._token(config,'messages',thread=thread_id,snapshot=snapshot,position=position,offset=offset,parameters=parameters,selected_turn=selected) if more else None,
                'has_more':more,'text_fragmented':fragmented,'appended_since_snapshot':current['decoded_bytes']>snapshot['bytes'],
                'complete_public_projection':projection['complete_public_projection'],'warnings':projection['warnings'],
                'mirrored_messages_deduplicated':projection['mirrored_messages_deduplicated'],'last_recorded_status':projection['last_recorded_status'],
                'is_running':None,'tool_results_included':False,'tool_refs_included':include_tool_refs,'limitations':list(COMMON_LIMITS)}
        return self._remember(result,config,rows,{thread_id:snapshot})

    def read_codex_thread_item(self,thread_id,item_id,cursor='',max_chars=12000):
        return self._drain(self._read_codex_thread_item_iter(thread_id,item_id,cursor,max_chars))

    def _read_codex_thread_item_iter(self,thread_id,item_id,cursor='',max_chars=12000,*,caller=None):
        config=(yield from self._configuration_iter(caller=caller)) if self.unified_policy is not None else (yield from self._configuration_iter())
        integer(max_chars,'max_chars',100,40000)
        if not isinstance(thread_id,str) or not ID_PATTERN.fullmatch(thread_id):raise AccessError('Thread is not authorized.')
        rows=self._metadata(config,thread_id);row=rows.get(thread_id)
        if row is None:raise AccessError('Thread is not authorized.')
        yield from self._ensure_iter(config,row)
        grant,_=self._derive(config,row)
        if not grant or not grant.get('allow_tool_results',False):raise AccessError('Tool evidence is separately disabled for this thread.')
        config['threads'][thread_id]=grant
        self._bind_project_scope(config, grant.get('project_id'))
        reference=self._verify(item_id,config,'item',thread_id)
        token=self._verify(cursor,config,'item_page',thread_id) if cursor else None
        item_hash=hashlib.sha256(item_id.encode()).hexdigest()
        if token and (token['item_hash']!=item_hash or token['max_chars']!=max_chars):raise AccessError('Item cursor does not belong to these parameters.')
        yield from self._ensure_iter(config,row,expected=reference['snapshot'])
        projection,snapshot,appended=self._snapshot(config,row,reference['snapshot'])
        record=projection['tools'].get(reference['line'])
        if record is None:raise AccessError('Item is not a supported saved execution record.')
        with self._open_rollout(config,row) as fd:
            before=stamp(os.fstat(fd))
            if before!=self._verified[thread_id]['stamp']:raise AccessError('Source changed.',code='source_changed')
            raw=yield from read_range_iter(fd,record['_length'],record['_offset'])
            if len(raw)!=record['_length'] or len(raw)>RECORD_BYTES:raise AccessError('Item source changed.',code='source_changed')
            item=json.loads(raw)['payload']['item']
            value,redactions=project_tool({**record,'_item':item},grant.get('mcp_tools',[]))
            if stamp(os.fstat(fd))!=before:raise AccessError('Source changed.',code='source_changed')
        text=json.dumps(value,ensure_ascii=False,indent=2);original_chars=len(text);text=text[:64000]
        start=token['offset'] if token else 0;end=min(start+max_chars,len(text));more=end<len(text)
        yield from self._revalidate_iter(config,rows,{thread_id:snapshot})
        result={'thread_id':thread_id,'item_id':item_id,'type':record['type'],'turn_id':record['turn_id'],'source_line':record['source_line'],
                'source':BACKEND,'format':'field-whitelisted JSON text, not the raw record','text':text[start:end],'offset':start,
                'returned_through':end,'available_characters':len(text),'original_projected_characters':original_chars,
                'truncated_by_policy':original_chars>64000,'redactions':redactions,'snapshot':snapshot,'appended_since_snapshot':appended,
                'has_more':more,'next_cursor':self._token(config,'item_page',thread=thread_id,item_hash=item_hash,offset=end,max_chars=max_chars) if more else None,
                'limitations':list(COMMON_LIMITS)}
        return self._remember(result,config,rows,{thread_id:snapshot})

    def find_codex_threads(self,query='',project_id='',cursor='',limit=10):
        return self._drain(self._find_codex_threads_iter(query,project_id,cursor,limit))

    def _find_codex_threads_iter(self,query='',project_id='',cursor='',limit=10,*,caller=None):
        if type(limit) is not int or not FIND_LIMIT_MIN <= limit <= FIND_LIMIT_MAX:
            raise AccessError(f'limit must be an integer from {FIND_LIMIT_MIN} to {FIND_LIMIT_MAX}.',
                              code='invalid_arguments')
        if not isinstance(query, str) or len(query) > 200 or not isinstance(project_id, str):
            raise AccessError('Invalid search parameters.', code='invalid_arguments')
        config = ((yield from self._configuration_iter(caller=caller, project_id=project_id))
                  if self.unified_policy is not None else (yield from self._configuration_iter()))
        if project_id and project_id not in self.project_ids:
            raise AccessError('Unknown project filter. Use an ID from list_projects.', code='invalid_arguments')
        parameters={'query':query,'project_id':project_id,'limit':limit}
        now=time.monotonic()
        self._find_cache={k:v for k,v in self._find_cache.items() if now-v['created']<CURSOR_TTL}
        if cursor:
            token=self._verify(cursor,config,'find')
            if token['parameters']!=parameters:raise AccessError('Search cursor belongs to different parameters.')
            cached=self._find_cache.get(token['snapshot_id'])
            if cached is None:raise AccessError('Search snapshot expired; repeat the search.',code='snapshot_expired')
            start,snapshot_id=token['position'],token['snapshot_id']
            for tid,old in cached['grants'].items():config['threads'][tid]=old
        else:
            rows=(yield from self._metadata_iter(config,project_id=project_id,query=query))
            needle=_norm_query(query.strip()) if query else ''
            tokens=_query_tokens(needle) if needle else ()
            candidates=sorted(rows.values(),key=lambda r:(not any(needle in _norm_query(str(r.get(k) or '')) for k in ('name','title','cwd','id')),r['id']))
            results,warnings,used,grants=[],[],{},{}
            unverified = bool(config.get('continuity_evidence_unavailable'))
            if config.get('metadata_only_candidates'):
                warnings.append({'reason':'candidate_budget_metadata_only_search'})
            if config.get('reverse_discovery_truncated'):
                warnings.append({'reason':'reverse_worktree_discovery_truncated'})
            content_bytes=0;content_seconds=0
            if project_id:
                config['_query_project_id'] = project_id
            assoc_cache = config.setdefault('associations', {})
            for idx, row in enumerate(candidates):
                if idx and idx % 64 == 0:
                    yield {'phase': 'scanning'}
                prev_assoc_len = len(assoc_cache)
                yield from self._warm_git_continuity_iter(config,row=row)
                eligible = self._eligible(config,row)
                if len(assoc_cache) > prev_assoc_len:
                    yield {'phase': 'scanning'}
                if not eligible:continue
                begin=time.monotonic()
                try:
                    yield from self._ensure_iter(config,row)
                    grant,reason=self._derive(config,row)
                    if not grant:raise AccessError('Association cannot be verified.',code='unverifiable_source')
                    config['threads'][row['id']]=grant
                    if project_id and grant.get('project_id') != project_id:
                        continue
                    summary=self._summary(config,row)
                    meta_blob=' '.join(_norm_query(str(summary.get(k) or '')) for k in ('title','label','cwd','project_id','thread_id'))
                    if not needle or any(needle in _norm_query(str(summary.get(k) or '')) for k in ('title','label','cwd','project_id','thread_id')):
                        match=True
                        summary['match']={'in':'metadata','query':query} if not needle else {'in':'metadata','query':query,'mode':'substring'}
                    elif len(tokens)>=2 and all(tok in meta_blob for tok in tokens):
                        match=True
                        summary['match']={'in':'metadata','query':query,'mode':'token_all'}
                    elif content_bytes>=128*1024*1024 or content_seconds>=15:
                        warnings.append({'reason':'content_search_budget_exhausted'});continue
                    else:
                        existing_snapshots = set(self._snapshots)
                        try:
                            yield from self._ensure_iter(config,row,projection=True)
                            projected,snap,_=self._snapshot(config,row)
                            content_bytes+=snap['bytes'];content_seconds+=time.monotonic()-begin
                            if projected['warnings']:warnings.append({'reason':'partial_public_projection'})
                            message=next((m for m in projected['messages'] if needle in _norm_query(m['text'])),None)
                            match=message is not None
                            if match:
                                index=_norm_query(message['text']).find(needle)
                                summary['match']={'in':'public_message','mode':'substring','message_id':message['message_id'],'snippet':message['text'][max(0,index-60):index+180],'snapshot_sha256':snap['sha256']}
                            elif len(tokens)>=2:
                                rem={tok for tok in tokens if tok not in meta_blob}
                                first_msg=None;first_tok=''
                                for m in projected['messages']:
                                    norm_body=_norm_query(m['text'])
                                    hit={tok for tok in rem if tok in norm_body}
                                    if hit:
                                        if first_msg is None:
                                            first_msg=m;first_tok=next(iter(hit))
                                        rem-=hit
                                        if not rem:
                                            match=True
                                            idx=_norm_query(first_msg['text']).find(first_tok)
                                            summary['match']={'in':'public_message','mode':'token_all','message_id':first_msg['message_id'],'snippet':first_msg['text'][max(0,idx-60):idx+180],'snapshot_sha256':snap['sha256']}
                                            break
                            del projected, message
                        finally:
                            # Search exports a bounded snippet, not a content-page
                            # cursor. Its private temporary projection must not pin
                            # the entire read cache and prevent the selected read.
                            for key in set(self._snapshots)-existing_snapshots:
                                if self._snapshots[key]['row_id']==row['id']:
                                    self._snapshots.pop(key,None)
                    if match:
                        results.append(summary);used[row['id']]=row;grants[row['id']]=grant
                except AccessError as exc:
                    if exc.code=='authorization_changed':raise
                    # No rejected candidate identifiers or titles in output.
                    unverified = True
                yield {'phase':'candidate_scan'}
            counts={}
            for w in warnings:counts[w['reason']]=counts.get(w['reason'],0)+1
            warnings=[{'reason':reason,'count':count} for reason,count in counts.items()]
            if config.get('continuity_evidence_unavailable'):
                unverified = True
            if unverified:
                warnings.append({'reason':'coverage_unverified'})
            results.sort(key=lambda r:(r.get('match',{}).get('mode')!='token_all',r['updated_at'] or '',r['thread_id']),reverse=True)
            if len(self._find_cache)>=16:raise AccessError('Search snapshot budget exhausted.',code='resource_exhausted')
            cached={'results':results,'warnings':warnings,'captured_at':utc(time.time()),'created':now,'rows':used,'grants':grants}
            snapshot_id,start=secrets.token_hex(12),0;self._find_cache[snapshot_id]=cached
        yield from self._revalidate_iter(config,cached['rows'])
        cached['created'] = time.monotonic()
        end=min(start+limit,len(cached['results']));more=end<len(cached['results'])
        result={'source':BACKEND,'threads':cached['results'][start:end],'has_more':more,'results_have_more':more,
                'scan_complete':True,'next_cursor':self._token(config,'find',snapshot_id=snapshot_id,position=end,parameters=parameters) if more else None,
                'search_snapshot_at':cached['captured_at'],'scope_count':len(cached['grants']),
                'coverage_complete':not cached['warnings'],'warnings':cached['warnings'],
                'note':'Fixed bounded metadata candidate set. Only verified results are returned. New threads require a new search; warnings mean coverage is incomplete.'}
        return self._remember(result,config,cached['rows'])
