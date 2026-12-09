"""MCP facade for the additional supervised history readers."""

from contextlib import contextmanager
from copy import copy
from dataclasses import dataclass, field
import fcntl
import multiprocessing
import os
from pathlib import Path
import secrets
import shutil
import stat
import tempfile
import threading
import time

from .agent_history import AgentHistoryCore, build_core, verify_token
from .agent_history_policy import SOURCE
from .agent_history_source import SourceRoot, clear_snapshot_copies
from .catalog import AccessError
from .file_context import current_file_actor
from .history_process import IsolatedHistory
from .history_location import CHECKPOINT_SECONDS

# Empirically sized on the 4-source Mac mini corpus (WS4 S5 benchmark):
# 2 or 3 slots caused 49-58 worker evictions per 14 queries; 4 slots (1 per
# registered source) eliminated churn (0 stops) at ~308 MB combined RSS while
# preserving the strict 256 MiB per-worker RSS ceiling.
_MAX_WORKERS = 4
_MAX_WORKER_TASKS = 3
_CHECKPOINT_BUDGET = 3.0


def _monitor_locations(store, stop, ready, interval):
    """Own the vnode watches in a supervised process, independently of the source readers."""
    parent = multiprocessing.parent_process()
    next_project, checkout_indexes = 0, {}
    try:
        while parent.is_alive():
            closing = stop.is_set()
            try:
                next_project = store.checkpoint_locations(next_project, checkout_indexes,
                    deadline=time.monotonic() + _CHECKPOINT_BUDGET, stop=None if closing else stop)
            except (AccessError, OSError):
                pass
            ready.set()
            if closing:
                break
            stop.wait(interval)
    finally:
        store.locations.close()


def _private():
    return AccessError("Agent history workspace could not be safely initialized.", code="private_protection_unavailable")


def _prepare_workspace(path):
    path.mkdir(mode=0o700, exist_ok=True)
    root = SourceRoot(path)
    with root.directory() as directory:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise _private()
        descriptor = os.open(".reader-lock", os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW,
                             0o600, dir_fd=directory)
        try:
            file_info = os.fstat(descriptor)
            if (not stat.S_ISREG(file_info.st_mode) or file_info.st_nlink != 1
                    or file_info.st_uid != os.getuid() or stat.S_IMODE(file_info.st_mode) != 0o600):
                raise _private()
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            clear_snapshot_copies(path, root.identity, include_workers=True)
            return descriptor, root.identity
        except (OSError, AccessError):
            os.close(descriptor)
            raise _private() from None


@dataclass
class Slot:
    worker: IsolatedHistory
    scratch: Path
    scratch_identity: tuple
    users: int = 0
    pending_until: float = 0
    pending_cursor: str = ""
    pending_cursors: dict = field(default_factory=dict)
    last_use: float = 0


_SOURCE_ALIASES = {
    "antigravity": "antigravity",
    "anti-gravity": "antigravity",
    "anti_gravity": "antigravity",
    "ag": "antigravity",
    "agy": "antigravity",
    "codex": "codex",
    "codeg": "codeg",
    "deepseek": "deepseek",
    "deepseek_harness": "deepseek",
    "deepseek-harness": "deepseek",
    "dsh": "deepseek",
}

_AGENT_ALIASES = {
    "antigravity": "antigravity",
    "anti-gravity": "antigravity",
    "anti_gravity": "antigravity",
    "ag": "antigravity",
    "agy": "antigravity",
    "codex": "codex",
    "codeg": "codeg",
    "deepseek": "deepseek_harness",
    "deepseek_harness": "deepseek_harness",
    "deepseek-harness": "deepseek_harness",
    "dsh": "deepseek_harness",
}


def _normalize_source_filter(value):
    if not isinstance(value, str):
        return value
    trimmed = value.strip()
    if not trimmed:
        return ""
    lowered = trimmed.casefold()
    return _SOURCE_ALIASES.get(lowered, lowered)


def _normalize_agent_filter(value):
    if not isinstance(value, str):
        return value
    trimmed = value.strip()
    if not trimmed:
        return ""
    lowered = trimmed.casefold()
    return _AGENT_ALIASES.get(lowered, lowered)


class AgentHistoryService:
    def __init__(self, policy, legacy, *, local=False, audit=None):
        self.policy, self.legacy, self.local, self.audit = policy, legacy, local, audit
        self.key = secrets.token_bytes(32)
        self.local_actor = secrets.token_hex(32)
        self._lock = threading.RLock()
        self._workers = {}
        self._workspace = None
        self._closed = False
        self._checkpoint_stop = None
        self._checkpoint_process = None
        from .agent_history_aggregate import AggregateFind
        self._aggregate = AggregateFind(AgentHistoryCore(policy, legacy.catalog, legacy, self.key),
                                        self._run, self._abandon)

    def start(self, *, monitor_locations=False):
        with self._lock:
            if self._closed:
                raise _private()
            if self._workspace is None and self.policy.path is not None:
                try:
                    self._workspace, self.policy.scratch_identity = _prepare_workspace(self.policy.scratch)
                except OSError:
                    raise _private() from None
            if monitor_locations and self.policy.mode == "v2" and self._checkpoint_process is None:
                context = multiprocessing.get_context("spawn")
                self._checkpoint_stop, ready = context.Event(), context.Event()
                process = context.Process(target=_monitor_locations, args=(self.policy.store,
                    self._checkpoint_stop, ready, CHECKPOINT_SECONDS), name="project-history-locations", daemon=True)
                process.start()
                self._checkpoint_process = process
                if not ready.wait(_CHECKPOINT_BUDGET + 3):
                    self._stop_monitor()
                    raise AccessError("The project location observer could not start.", code="history_observer_unavailable")

    def _stop_monitor(self):
        process = self._checkpoint_process
        if process is None:
            return
        self._checkpoint_stop.set()
        process.join(_CHECKPOINT_BUDGET * 2 + 1)
        forced = process.is_alive()
        if forced:
            process.terminate()
            process.join(0.5)
        if process.is_alive():
            process.kill()
            process.join(0.5)
        if process.is_alive():
            raise AccessError("Project location observer shutdown is pending.", code="history_observer_shutdown_pending")
        status = process.exitcode
        process.close()
        self._checkpoint_process = self._checkpoint_stop = None
        if forced or status != 0:
            raise AccessError("The last project location checkpoint did not finish.", code="history_checkpoint_incomplete")

    def caller(self):
        if self.local:
            return {"actor": self.local_actor, "policy_actor": "local"}
        actor = current_file_actor()
        return {"actor": actor, "policy_actor": actor}

    @contextmanager
    def worker(self, route, cursor):
        with self._lock:
            if self._closed:
                raise _private()
            slot = self._workers.get(route)
            if slot is None and not cursor:
                if len(self._workers) == _MAX_WORKERS:
                    now = time.monotonic()
                    idle = [(key, value) for key, value in self._workers.items()
                            if value.users == 0 and value.pending_until <= now]
                    if idle:
                        evicted, _ = min(idle, key=lambda item: item[1].last_use)
                        # Terminate the evicted child before admitting a new one.
                        self._close_slot(self._workers.pop(evicted))
                if len(self._workers) < _MAX_WORKERS:
                    self.start()
                    worker_policy = self._worker_policy()
                    reader = IsolatedHistory(self.legacy, _factory=build_core,
                        _spec_extra={"agent_policy": worker_policy, "agent_key": self.key}, _max_tasks=_MAX_WORKER_TASKS)
                    if self.audit is not None:
                        reader.set_diagnostic_sink(self._diagnostic_sink(route))
                    slot = Slot(reader, worker_policy.scratch, worker_policy.scratch_identity)
                    self._workers[route] = slot
            if slot is not None:
                slot.users += 1
        try:
            yield slot
        finally:
            if slot is not None:
                with self._lock:
                    slot.users -= 1
                    slot.last_use = time.monotonic()

    def _worker_policy(self):
        SourceRoot(self.policy.scratch, expected_identity=self.policy.scratch_identity)
        try:
            scratch = Path(tempfile.mkdtemp(prefix="worker-", dir=self.policy.scratch))
        except OSError:
            raise _private() from None
        policy = copy(self.policy)
        policy.scratch = scratch
        policy.scratch_identity = SourceRoot(scratch).identity
        return policy

    def _close_slot(self, slot):
        slot.worker.close()
        try:
            SourceRoot(slot.scratch, expected_identity=slot.scratch_identity)
            shutil.rmtree(slot.scratch)
        except (OSError, AccessError):
            # Startup cleanup retries any abandoned service-owned copies.
            pass

    def _abandon(self, route, cursor):
        with self._lock:
            slot = self._workers.get(route)
            if slot is None:
                return
            slot.pending_cursors.pop(cursor, None)
            if slot.pending_cursor == cursor:
                slot.pending_cursor = next(iter(slot.pending_cursors), "")
            slot.pending_until = max(slot.pending_cursors.values(), default=0)
            slot.worker.forget_cursor(cursor)
            if slot.users == 0 and not slot.pending_cursors and len(self._workers) >= _MAX_WORKERS:
                self._close_slot(self._workers.pop(route))

    def _diagnostic_sink(self, route):
        import json
        return lambda event: self.audit.info(json.dumps({"component": "agent_history_worker",
                                                          "source": route, **event}, ensure_ascii=True))

    def _run(self, route, operation, cursor, arguments):
        with self.worker(route, cursor) as slot:
            if slot is None:
                return {"status": "restart_required" if cursor else "busy", "coverage_complete": False}
            response = slot.worker._call(operation, {**arguments, "cursor": cursor})
            with self._lock:
                now = time.monotonic()
                slot.pending_cursors = {k: exp for k, exp in slot.pending_cursors.items() if exp > now}
                if response["status"] in {"processing", "waiting_source_stable"}:
                    next_cursor = response.get("next_cursor") or ""
                    if cursor and cursor != next_cursor:
                        slot.pending_cursors.pop(cursor, None)
                    if next_cursor:
                        slot.pending_cursors[next_cursor] = now + 20
                        slot.pending_cursor = next_cursor
                elif response["status"] != "busy":
                    if cursor:
                        slot.pending_cursors.pop(cursor, None)
                    if slot.pending_cursor == cursor:
                        slot.pending_cursor = next(iter(slot.pending_cursors), "")
                slot.pending_until = max(slot.pending_cursors.values(), default=0)
            return response

    def _require_authorized_scope(self, project_id, caller, *, source_id="", native_id=""):
        if self.legacy.catalog is not None:
            self.legacy.catalog.refresh()
            if project_id not in self.legacy.catalog.projects:
                raise AccessError("The requested history is not authorized.", code="unauthorized")
        if self.policy.mode == "v2":
            from .project_guard import has_operation_scope, project_token
            if self.legacy.catalog is not None and has_operation_scope(self.policy):
                project_token(self.legacy.catalog, project_id)
            sources, _ = self.policy.config()
            if source_id:
                source = sources.get(source_id)
                if (source is None or not source.allows(caller["policy_actor"], project_id)
                        or (native_id and native_id in source.denied)):
                    raise AccessError("The requested history is not authorized.", code="unauthorized")
        elif source_id and source_id != "codex" and self.policy.path is not None:
            sources, _ = self.policy.config()
            source = sources.get(source_id)
            if (source is None or not source.allows(caller["policy_actor"], project_id)
                    or (native_id and native_id in source.denied)):
                raise AccessError("The requested history is not authorized.", code="unauthorized")

    def find_agent_threads(self, project_id, query="", agent="", source_id="", cursor="", limit=10):
        source_id = _normalize_source_filter(source_id)
        agent = _normalize_agent_filter(agent)
        if source_id and not SOURCE.fullmatch(source_id):
            raise AccessError(
                "Invalid source_id filter. Use a registered source ID such as 'codex' or 'antigravity', or omit source_id to search all enabled sources.",
                code="invalid_arguments",
            )
        caller = self.caller()
        if isinstance(project_id, str) and 0 < len(project_id) <= 200:
            self._require_authorized_scope(project_id, caller, source_id="")
        if source_id and source_id != "codex" and source_id not in self.policy.fixed:
            enabled = sorted(
                name for name, src in self.policy.config()[0].items()
                if src.allows(caller["policy_actor"], project_id)
            ) if self.policy.path is not None else []
            hint = f" Enabled sources for this project: {', '.join(enabled)}." if enabled else ""
            raise AccessError(f"History source '{source_id}' is not enabled or not authorized.{hint}", code="unauthorized")
        if isinstance(project_id, str) and 0 < len(project_id) <= 200 and source_id:
            self._require_authorized_scope(project_id, caller, source_id=source_id)
        if not source_id:
            return self._aggregate.find(project_id, query, agent, cursor, limit, caller)
        return self._run(source_id, "find_agent_threads", cursor,
                         {"project_id": project_id, "query": query, "agent": agent, "source_id": source_id,
                          "limit": limit, **caller})

    def read_agent_thread(self, thread_ref, cursor="", view="all", turn_id="", limit=20, max_chars=16000):
        caller = self.caller()
        if isinstance(thread_ref, str) and thread_ref and not thread_ref.startswith("ah1."):
            raise AccessError(
                "Invalid thread_ref: pass the exact 'thread_ref' token (starting with 'ah1.') returned by find_agent_threads, not stable_thread_id or native UUID.",
                code="invalid_cursor",
            )
        reference = verify_token(self.key, thread_ref, "thread")
        if reference["actor"] != caller["actor"]:
            raise AccessError("The requested history is not authorized.", code="unauthorized")
        self._require_authorized_scope(
            reference["project"], caller,
            source_id=reference.get("source", ""), native_id=reference.get("native", ""),
        )
        return self._run(reference["source"], "read_agent_thread", cursor,
                         {"thread_ref": thread_ref, "view": view, "turn_id": turn_id, "limit": limit,
                          "max_chars": max_chars, **caller})

    def close(self):
        with self._lock:
            if self._closed:
                self._stop_monitor()
                return
            self._closed = True
            if self._checkpoint_stop is not None:
                self._checkpoint_stop.set()
            for slot in self._workers.values():
                self._close_slot(slot)
            self._workers.clear()
            if self._workspace is not None:
                os.close(self._workspace)
                self._workspace = None
            self._stop_monitor()
