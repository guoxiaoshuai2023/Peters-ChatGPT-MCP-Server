#!/usr/bin/env python3
"""Isolated Normal + macOS Background QoS transport soak & Issue #46 benchmark.

Runs apples-to-apples comparisons across Peters MCP version directories (e.g. frozen
v0.7.0 vs candidate v0.7.1) over a live loopback Uvicorn origin with limit_concurrency=16,
measuring:
  1. Scenario A: Authenticated GET /mcp SSE flood across protocol eras (Issue #46).
  2. Scenario B: Persistent HTTP/1.1 keep-alive pool burst (> limit_concurrency=16).
  3. Scenario C: Multi-client continuous soak (2025-11-25, 2025-06-18, 2026-07-28)
     with abrupt disconnects, FD/task/RSS deltas, and POST latency percentiles.

Strictly read-only against the repository; uses ephemeral synthetic projects/policies
and synthetic RSA-2048 JWT keys with zero network access or production side effects.
"""

from __future__ import annotations

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import logging
import os
from pathlib import Path
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock


REPO_ROOT = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _open_fds() -> int:
    try:
        return len(os.listdir("/dev/fd"))
    except OSError:
        return -1


def _rss_kib() -> int:
    val = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # macOS reports ru_maxrss in bytes; Linux reports KiB.
    return int(val // 1024) if sys.platform == "darwin" else int(val)


def _percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Synthetic Benchmark",
            "GIT_AUTHOR_EMAIL": "bench@example.invalid",
            "GIT_COMMITTER_NAME": "Synthetic Benchmark",
            "GIT_COMMITTER_EMAIL": "bench@example.invalid",
        },
    )


class _WarningCounter(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.concurrency_warnings = 0
        self.other_warnings = 0

    def emit(self, record: logging.LogRecord) -> None:
        msg = record.getMessage()
        if "Exceeded concurrency limit" in msg:
            self.concurrency_warnings += 1
        else:
            self.other_warnings += 1


def _run_worker(version: str, *, soak_turns: int) -> dict[str, Any]:
    ver_dir = (REPO_ROOT / "versions" / version).resolve()
    if not ver_dir.is_dir():
        raise FileNotFoundError(f"Version directory not found: {ver_dir}")
    sys.path.insert(0, str(ver_dir))

    from cryptography.hazmat.primitives.asymmetric import rsa
    import inspect
    import jwt
    import uvicorn

    from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
    from peters_mcp.agent_history_generation import initialize_store
    from peters_mcp.agent_history_policy import AgentPolicy
    from peters_mcp.catalog import Catalog
    from peters_mcp.cloudflare import AccessSettings, build_app
    from peters_mcp.history import HistoryAccess

    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    settings = AccessSettings(
        "https://bench-team.cloudflareaccess.com",
        "b" * 64,
        "bench.example.invalid",
        ("bench@example.invalid",),
    )

    def _make_jwt() -> str:
        now = int(time.time())
        return jwt.encode(
            {
                "iss": settings.team_domain,
                "aud": [settings.audience],
                "exp": now + 600,
                "iat": now - 10,
                "sub": "bench-user-1",
                "email": "bench@example.invalid",
            },
            priv_key,
            algorithm="RS256",
            headers={"kid": "bench-kid"},
        )

    token = _make_jwt()

    def _auth_headers(
        *,
        protocol_version: str | None = "2025-11-25",
        accept: str = "application/json, text/event-stream",
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        hdrs = {
            "Host": settings.public_hostname,
            "CF-Access-JWT-Assertion": token,
            "Accept": accept,
            "Content-Type": "application/json",
            "Connection": "keep-alive",
        }
        if protocol_version is not None:
            hdrs["MCP-Protocol-Version"] = protocol_version
        if extra:
            hdrs.update(extra)
        return hdrs

    with tempfile.TemporaryDirectory(prefix=f"peters-soak-{version}-") as td:
        root = Path(td).resolve()
        proj = root / "proj-bench"
        proj.mkdir(parents=True)
        _git(proj, "init", "-b", "main")
        (proj / "README.md").write_text("# Synthetic Bench\nneedle token\n", encoding="utf-8")
        (proj / "server.mjs").write_text("export const ready = true;\n", encoding="utf-8")
        _git(proj, "add", "README.md", "server.mjs")
        _git(proj, "commit", "-m", "initial")

        infra = root / "infra"
        infra.mkdir(mode=0o700)
        store_dir = infra / "serving-v2" / "generations-state"
        store_dir.parent.mkdir(mode=0o700)
        desc_path = infra / "serving-v2" / "policy.json"
        codex_dir = infra / "codex"
        codex_dir.mkdir(mode=0o700)
        doc = {
            "version": 2,
            "projects": [{"id": "bench", "name": "Bench", "root": str(proj), "exclude": []}],
            "sources": {
                "codex": {
                    "adapter": "codex",
                    "root": str(codex_dir),
                    "format": "public-jsonl-stream-v4",
                    "enabled": True,
                    "instance_id": "bench-codex",
                    "denied_threads": [],
                }
            },
            "legacy_history": {"codex_home": str(codex_dir), "state_db": "state_5.sqlite", "tool_evidence": []},
        }
        prev, prev_sha = preview_activation(doc, previous=None)
        st = initialize_store(store_dir)
        activate_preview(st, prev, prev_sha, initial=True)
        write_descriptor(desc_path, st)

        policy = AgentPolicy(desc_path, mode="v2")
        catalog = Catalog.from_policy(policy)
        catalog.set_agent_history_policy(policy)
        history = HistoryAccess(catalog=catalog, unified_policy=policy)

        build_kwargs: dict[str, Any] = {"audit": None, "history": history}
        if "agent_policy" in inspect.signature(build_app).parameters:
            build_kwargs["agent_policy"] = policy
        app = build_app(catalog, settings, **build_kwargs)

        # Locate AccessMiddleware regardless of outer lifecycle wrapper.
        cur = app
        access_mw = None
        for _ in range(8):
            if hasattr(cur, "verifier"):
                access_mw = cur
                break
            cur = getattr(cur, "app", None)
            if cur is None:
                break
        if access_mw is None:
            raise RuntimeError("AccessMiddleware not found in app stack")
        access_mw.verifier.keys = Mock()
        access_mw.verifier.keys.get_signing_key_from_jwt.return_value = SimpleNamespace(
            key=priv_key.public_key()
        )

        port = _free_port()
        cfg = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            proxy_headers=False,
            access_log=False,
            log_level="warning",
            limit_concurrency=16,
            timeout_keep_alive=5,
            timeout_graceful_shutdown=5,
        )
        server = uvicorn.Server(cfg)
        server.install_signal_handlers = lambda: None
        uv_loop: list[asyncio.AbstractEventLoop] = []
        ready = threading.Event()
        err_box: list[BaseException] = []

        def _serve() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            uv_loop.append(loop)
            ready.set()
            try:
                loop.run_until_complete(server.serve())
            except BaseException as exc:  # pragma: no cover
                err_box.append(exc)
            finally:
                loop.close()

        warn_counter = _WarningCounter()
        uv_logger = logging.getLogger("uvicorn.error")
        uv_logger.addHandler(warn_counter)

        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        ready.wait(timeout=5.0)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not server.started:
            if err_box:
                raise RuntimeError(f"Uvicorn failed: {err_box[0]!r}") from err_box[0]
            time.sleep(0.02)
        if not server.started:
            raise TimeoutError("Uvicorn did not start")

        def _state_counts() -> tuple[int, int]:
            return len(server.server_state.connections), len(server.server_state.tasks)

        def _wait_drained(timeout: float = 3.0) -> tuple[int, int, float]:
            t0 = time.monotonic()
            end = t0 + timeout
            while time.monotonic() < end:
                c, t = _state_counts()
                if c == 0 and t == 0:
                    return 0, 0, round((time.monotonic() - t0) * 1000.0, 2)
                time.sleep(0.02)
            c, t = _state_counts()
            return c, t, round((time.monotonic() - t0) * 1000.0, 2)

        def _loop_tasks() -> int:
            if not uv_loop or uv_loop[0].is_closed():
                return 0
            async def _cnt() -> int:
                return len(asyncio.all_tasks())
            return asyncio.run_coroutine_threadsafe(_cnt(), uv_loop[0]).result(timeout=3.0)

        def _raw_http(
            method: str,
            path: str = "/mcp",
            *,
            headers: dict[str, str] | None = None,
            body: bytes | None = None,
            timeout: float = 4.0,
        ) -> tuple[int, dict[str, str], bytes]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                resp = conn.getresponse()
                data = resp.read()
                return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
            finally:
                conn.close()

        list_proj_body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_projects", "arguments": {}}}
        ).encode("utf-8")

        try:
            # --- Scenario A: Issue #46 GET /mcp SSE flood (20 attempts against limit_concurrency=16) ---
            held_sse: list[http.client.HTTPConnection] = []
            get_statuses: dict[str, int] = {}
            versions_cycle = (None, "2025-03-26", "2025-06-18", "2025-11-25")
            try:
                for idx in range(20):
                    pv = versions_cycle[idx % len(versions_cycle)]
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
                    conn.request("GET", "/mcp", headers=_auth_headers(protocol_version=pv, accept="text/event-stream"))
                    resp = conn.getresponse()
                    code_key = str(resp.status)
                    get_statuses[code_key] = get_statuses.get(code_key, 0) + 1
                    ctype = (resp.getheader("content-type") or "").lower()
                    if resp.status == 200 and "text/event-stream" in ctype:
                        # Stream stays permanently open (Issue #46); keep connection open during follow-up probes.
                        held_sse.append(conn)
                    else:
                        resp.read()
                        conn.close()

                conns_during_a, tasks_during_a = _state_counts()
                post_after_get_statuses: list[int] = []
                for _ in range(5):
                    st_p, _, _ = _raw_http("POST", "/mcp", headers=_auth_headers(), body=list_proj_body, timeout=2.0)
                    post_after_get_statuses.append(st_p)
                unauth_probe_status, _, _ = _raw_http(
                    "POST", "/mcp", headers={"Content-Type": "application/json"}, body=b"{}", timeout=2.0
                )
            finally:
                for conn in held_sse:
                    try:
                        conn.close()
                    except Exception:
                        pass
            conns_after_a, tasks_after_a, drain_a_ms = _wait_drained(timeout=3.0)
            scenario_a = {
                "get_attempts": 20,
                "get_status_counts": get_statuses,
                "held_infinite_sse_streams": len(held_sse),
                "server_connections_during_probe": conns_during_a,
                "server_tasks_during_probe": tasks_during_a,
                "followup_auth_post_statuses": post_after_get_statuses,
                "followup_auth_post_503_count": sum(1 for s in post_after_get_statuses if s == 503),
                "followup_unauth_loopback_probe_status": unauth_probe_status,
                "post_close_connections": conns_after_a,
                "post_close_tasks": tasks_after_a,
                "drain_ms": drain_a_ms,
            }

            # Allow any lingering keep-alive sockets on legacy v0.7.0 to clear before Scenario B.
            if conns_after_a > 0:
                _wait_drained(timeout=6.0)

            # --- Scenario B: Persistent keep-alive pool burst (20 clients vs limit_concurrency=16) ---
            kept_pool: list[http.client.HTTPConnection] = []
            pool_statuses: dict[str, int] = {}
            pool_conns_peak = 0
            try:
                for idx in range(20):
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
                    kept_pool.append(c)
                    c.request("POST", "/mcp", body=list_proj_body, headers=_auth_headers())
                    resp = c.getresponse()
                    resp.read()
                    k = str(resp.status)
                    pool_statuses[k] = pool_statuses.get(k, 0) + 1
                    cur_c, _ = _state_counts()
                    if cur_c > pool_conns_peak:
                        pool_conns_peak = cur_c
                conns_before_client_close, tasks_before_client_close = _state_counts()
            finally:
                for c in kept_pool:
                    try:
                        c.close()
                    except Exception:
                        pass
            conns_after_b, tasks_after_b, drain_b_ms = _wait_drained(timeout=3.0)
            scenario_b = {
                "pool_requests": 20,
                "status_counts": pool_statuses,
                "http_503_count": pool_statuses.get("503", 0),
                "peak_server_connections": pool_conns_peak,
                "connections_before_client_close": conns_before_client_close,
                "tasks_before_client_close": tasks_before_client_close,
                "post_close_connections": conns_after_b,
                "post_close_tasks": tasks_after_b,
                "drain_ms": drain_b_ms,
            }
            if conns_after_b > 0:
                _wait_drained(timeout=6.0)

            # --- Scenario C: Multi-client continuous soak (only safe & meaningful when GET /mcp doesn't wedge) ---
            has_http_transport = (ver_dir / "peters_mcp" / "http_transport.py").is_file()
            scenario_c: dict[str, Any]
            if not has_http_transport:
                scenario_c = {
                    "skipped_reason": "legacy_version_wedged_in_scenario_a_get_sse_flood",
                }
            else:
                warn_before_c = warn_counter.concurrency_warnings
                _raw_http("POST", "/mcp", headers=_auth_headers(), body=list_proj_body)
                _wait_drained(timeout=2.0)
                tasks_base = _loop_tasks()
                fds_base = _open_fds()
                rss_base = _rss_kib()

                post_latencies_ms: list[float] = []
                soak_status_counts: dict[str, int] = {}
                lock = threading.Lock()

                def _record(code: int, lat_ms: float | None = None) -> None:
                    with lock:
                        k = str(code)
                        soak_status_counts[k] = soak_status_counts.get(k, 0) + 1
                        if lat_ms is not None:
                            post_latencies_ms.append(lat_ms)

                def _turn(idx: int) -> None:
                    pv = ("2025-11-25", "2025-06-18", "2026-07-28")[idx % 3]
                    if pv != "2026-07-28":
                        init_b = json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": f"i-{idx}",
                                "method": "initialize",
                                "params": {
                                    "protocolVersion": pv,
                                    "capabilities": {},
                                    "clientInfo": {"name": f"soak-{pv}", "version": "1"},
                                },
                            }
                        ).encode("utf-8")
                        t0 = time.monotonic()
                        s0, _, _ = _raw_http("POST", "/mcp", headers=_auth_headers(protocol_version=pv), body=init_b)
                        _record(s0, (time.monotonic() - t0) * 1000.0)
                        s1, _, _ = _raw_http(
                            "POST",
                            "/mcp",
                            headers=_auth_headers(protocol_version=pv),
                            body=b'{"jsonrpc":"2.0","method":"notifications/initialized"}',
                        )
                        _record(s1)
                        sg, _, _ = _raw_http(
                            "GET", "/mcp", headers=_auth_headers(protocol_version=pv, accept="text/event-stream")
                        )
                        _record(sg)
                        call_p = {"name": "read_files", "arguments": {"project_id": "bench", "items": [{"path": "server.mjs", "mode": "outline"}]}}
                        extra = None
                    else:
                        sg, _, _ = _raw_http(
                            "GET", "/mcp", headers=_auth_headers(protocol_version=pv, accept="text/event-stream")
                        )
                        _record(sg)
                        call_p = {
                            "name": "git_inspect",
                            "arguments": {"project_id": "bench", "action": "overview"},
                            "_meta": {
                                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                                "io.modelcontextprotocol/clientCapabilities": {},
                            },
                        }
                        extra = {"MCP-Method": "tools/call", "MCP-Name": "git_inspect"}

                    call_b = json.dumps(
                        {"jsonrpc": "2.0", "id": f"c-{idx}", "method": "tools/call", "params": call_p}
                    ).encode("utf-8")
                    t1 = time.monotonic()
                    sc, _, _ = _raw_http("POST", "/mcp", headers=_auth_headers(protocol_version=pv, extra=extra), body=call_b)
                    _record(sc, (time.monotonic() - t1) * 1000.0)
                    sd, _, _ = _raw_http("DELETE", "/mcp", headers=_auth_headers(protocol_version=pv))
                    _record(sd)

                    # Every 15th turn, also simulate an abrupt client disconnect mid-body.
                    if idx % 15 == 0:
                        sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                        try:
                            sock.sendall(
                                (
                                    f"POST /mcp HTTP/1.1\r\n"
                                    f"Host: {settings.public_hostname}\r\n"
                                    f"CF-Access-JWT-Assertion: {token}\r\n"
                                    f"Content-Type: application/json\r\n"
                                    f"Content-Length: 300\r\n\r\n{{"
                                ).encode("ascii")
                            )
                        finally:
                            sock.close()

                soak_t0 = time.monotonic()
                with ThreadPoolExecutor(max_workers=6) as pool:
                    list(pool.map(_turn, range(soak_turns)))
                soak_wall_s = round(time.monotonic() - soak_t0, 3)

                conns_after_c, tasks_after_c, drain_c_ms = _wait_drained(timeout=3.0)
                tasks_after = _loop_tasks()
                fds_after = _open_fds()
                rss_after = _rss_kib()
                scenario_c = {
                    "turns": soak_turns,
                    "total_http_requests": sum(soak_status_counts.values()),
                    "status_counts": soak_status_counts,
                    "http_503_count": soak_status_counts.get("503", 0),
                    "concurrency_warnings_during_soak": warn_counter.concurrency_warnings - warn_before_c,
                    "wall_seconds": soak_wall_s,
                    "post_latency_ms_p50": _percentile(post_latencies_ms, 50),
                    "post_latency_ms_p95": _percentile(post_latencies_ms, 95),
                    "post_latency_ms_max": _percentile(post_latencies_ms, 100),
                    "post_soak_connections": conns_after_c,
                    "post_soak_tasks": tasks_after_c,
                    "drain_ms": drain_c_ms,
                    "asyncio_tasks_before": tasks_base,
                    "asyncio_tasks_after": tasks_after,
                    "open_fds_before": fds_base,
                    "open_fds_after": fds_after,
                    "rss_kib_before": rss_base,
                    "rss_kib_after": rss_after,
                }

            return {
                "version": version,
                "has_http_transport": has_http_transport,
                "limit_concurrency": 16,
                "total_uvicorn_concurrency_warnings": warn_counter.concurrency_warnings,
                "scenario_a_get_sse_flood": scenario_a,
                "scenario_b_keep_alive_pool_burst": scenario_b,
                "scenario_c_multi_client_soak": scenario_c,
            }
        finally:
            server.should_exit = True
            th.join(timeout=8.0)
            uv_logger.removeHandler(warn_counter)
            history.close()
            policy.store.locations.close()


def _invoke_version(version: str, *, qos: str, soak_turns: int) -> dict[str, Any]:
    cmd = [
        sys.executable,
        "-B",
        str(Path(__file__).resolve()),
        "--worker-version",
        version,
        "--soak-turns",
        str(soak_turns),
    ]
    if qos == "background":
        tp = next((p for p in ("/usr/sbin/taskpolicy", "/usr/bin/taskpolicy") if Path(p).is_file()), None)
        if tp is None:
            raise RuntimeError("Background QoS requested but taskpolicy is not available")
        cmd = [tp, "-b", *cmd]
    res = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        timeout=120,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Worker failed for {version} ({qos}): {(res.stderr or res.stdout).strip()}")
    return json.loads(res.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated v0.7.0 vs v0.7.1 transport soak & Issue #46 benchmark.")
    parser.add_argument("--versions", nargs="+", default=["0.7.0", "0.7.1"])
    parser.add_argument("--qos", nargs="+", choices=("normal", "background"), default=["normal", "background"])
    parser.add_argument("--soak-turns", type=int, default=45)
    parser.add_argument("--output", type=Path, help="Optional JSON output file (written 0600).")
    parser.add_argument("--worker-version", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.worker_version:
        out = _run_worker(args.worker_version, soak_turns=args.soak_turns)
        print(json.dumps(out, sort_keys=True))
        return 0

    report: dict[str, Any] = {
        "benchmark": "issue_46_remote_transport_soak",
        "versions": list(args.versions),
        "qos_modes": list(args.qos),
        "soak_turns": args.soak_turns,
        "results": {},
    }
    for qos in args.qos:
        report["results"][qos] = {}
        for ver in args.versions:
            report["results"][qos][ver] = _invoke_version(ver, qos=qos, soak_turns=args.soak_turns)

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        out_path = args.output.expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(out_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, rendered.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(out_path, 0o600)
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
