"""v0.7.1 regression tests for Issue #46: stateless HTTP transport lifecycle,
connection reclamation, multi-client continuous availability, stalled-body/disconnect
recovery, clean shutdown, full export compatibility, and security ordering.
"""

from __future__ import annotations

import asyncio
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import json
import logging
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import uvicorn

from peters_mcp.agent_history_admin import activate_preview, preview_activation, write_descriptor
from peters_mcp.agent_history_generation import initialize_store
from peters_mcp.agent_history_policy import AgentPolicy
from peters_mcp.catalog import Catalog
from peters_mcp.cloudflare import AccessSettings, build_app
from peters_mcp.file_config import load_file_service
from peters_mcp.file_setup import bootstrap_file_service
from peters_mcp.file_export import load_export_service
from peters_mcp.history import HistoryAccess
from peters_mcp.http_transport import (
    UVICORN_LIMIT_CONCURRENCY,
    UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN,
    UVICORN_TIMEOUT_KEEP_ALIVE,
)


BASE = Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _count_open_fds() -> int:
    return len(os.listdir("/dev/fd"))


class _LogCaptureHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


class _LiveUvicornOrigin:
    """Runs a real Uvicorn server in a dedicated background asyncio thread."""

    def __init__(
        self,
        app,
        *,
        limit_concurrency: int = UVICORN_LIMIT_CONCURRENCY,
        timeout_keep_alive: int = UVICORN_TIMEOUT_KEEP_ALIVE,
        timeout_graceful_shutdown: int = UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN,
    ) -> None:
        self.port = _free_port()
        self.config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=self.port,
            proxy_headers=False,
            access_log=False,
            log_level="warning",
            limit_concurrency=limit_concurrency,
            timeout_keep_alive=timeout_keep_alive,
            timeout_graceful_shutdown=timeout_graceful_shutdown,
        )
        self.server = uvicorn.Server(self.config)
        self.server.install_signal_handlers = lambda: None
        self.loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._error: BaseException | None = None

    def start(self) -> None:
        ready = threading.Event()

        def _run() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self.loop = loop
            ready.set()
            try:
                loop.run_until_complete(self.server.serve())
            except BaseException as exc:  # pragma: no cover
                self._error = exc
            finally:
                loop.close()

        self._thread = threading.Thread(target=_run, daemon=True, name="test-uvicorn-origin")
        self._thread.start()
        ready.wait(timeout=5.0)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self._error is not None:
                raise RuntimeError(f"Uvicorn failed to start: {self._error!r}") from self._error
            if self.server.started:
                return
            time.sleep(0.02)
        raise TimeoutError("Uvicorn test server did not start within 10s")

    def state_counts(self) -> tuple[int, int]:
        return len(self.server.server_state.connections), len(self.server.server_state.tasks)

    def wait_drained(self, *, timeout: float = 3.0) -> tuple[int, int]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            conns, tasks = self.state_counts()
            if conns == 0 and tasks == 0:
                return conns, tasks
            time.sleep(0.02)
        return self.state_counts()

    def task_count(self) -> int:
        if self.loop is None or self.loop.is_closed():
            return 0
        fut = asyncio.run_coroutine_threadsafe(self._count_loop_tasks(), self.loop)
        return fut.result(timeout=3.0)

    @staticmethod
    async def _count_loop_tasks() -> int:
        return len(asyncio.all_tasks())

    def stop(self) -> None:
        self.server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=8.0)


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Synthetic Tester",
            "GIT_AUTHOR_EMAIL": "tester@example.com",
            "GIT_COMMITTER_NAME": "Synthetic Tester",
            "GIT_COMMITTER_EMAIL": "tester@example.com",
        },
    )


class RemoteTransportLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.settings = AccessSettings(
            "https://test-team.cloudflareaccess.com",
            "a" * 64,
            "mcp.example.com",
            ("owner@example.com",),
        )

    def _make_jwt(self, *, ttl: int = 300) -> str:
        now = int(time.time())
        claims = {
            "iss": self.settings.team_domain,
            "aud": [self.settings.audience],
            "exp": now + ttl,
            "iat": now - 10,
            "sub": "synthetic-user-1",
            "email": "owner@example.com",
        }
        return jwt.encode(claims, self.private_key, algorithm="RS256", headers={"kid": "test-kid"})

    def _make_v2_stack(self, root: Path, *, with_exports: bool = False, body_read_timeout: float | None = None):
        proj = root / "proj-alpha"
        proj.mkdir(parents=True)
        _git(proj, "init", "-b", "main")
        (proj / "README.md").write_text("# Alpha Project\nneedle line\n", encoding="utf-8")
        (proj / "server.mjs").write_text(
            "import http from 'node:http';\nexport function startServer() { return http; }\n",
            encoding="utf-8",
        )
        # > 64 KiB binary fixture for multi-chunk export testing
        binary_payload = (b"%PDF-1.4\n" + bytes(range(256)) * 320)
        (proj / "sample.pdf").write_bytes(binary_payload)
        _git(proj, "add", "README.md", "server.mjs", "sample.pdf")
        _git(proj, "commit", "-m", "initial commit")

        infra = root / "private-infra"
        infra.mkdir(mode=0o700)
        os.chmod(infra, 0o700)
        store_dir = infra / "serving-v2" / "generations-state"
        store_dir.parent.mkdir(mode=0o700)
        os.chmod(store_dir.parent, 0o700)
        desc_path = infra / "serving-v2" / "policy.json"
        codex_dir = infra / "codex-home"
        codex_dir.mkdir(parents=True, mode=0o700)
        doc = {
            "version": 2,
            "projects": [
                {
                    "id": "alpha",
                    "name": "Alpha Project",
                    "root": str(proj),
                    "exclude": [],
                }
            ],
            "sources": {
                "codex": {
                    "adapter": "codex",
                    "root": str(codex_dir),
                    "format": "public-jsonl-stream-v4",
                    "enabled": True,
                    "instance_id": "test-codex",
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

        files = None
        exports = None
        if with_exports:
            ctrl = infra / "control"
            spool = infra / "spool"
            exp_spool = infra / "exp-spool"
            file_cfg = infra / "original-files.json"
            file_cfg.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "enabled": True,
                        "control_directory": str(ctrl),
                        "spool_roots": [str(spool), str(exp_spool)],
                        "sources": {"files.example.com": None},
                        "special_exceptions": [],
                        "min_free_bytes": 0,
                        "max_workers": 1,
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(file_cfg, 0o600)
            bootstrap_file_service(file_cfg, catalog, history)
            _, files = load_file_service(file_cfg, catalog, history, inspection_only=False)
            exp_cfg = infra / "original-exports.json"
            exp_cfg.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "enabled": True,
                        "spool_root": str(exp_spool),
                        "profile_id": "chatgpt-web-gpt56sol-high-mcp-resource-20261003-v1",
                        "max_file_bytes": 12659780,
                        "min_free_bytes": 0,
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(exp_cfg, 0o600)
            exports = load_export_service(
                exp_cfg,
                catalog,
                history,
                files=files,
                protected_paths=(desc_path, infra / "work"),
                inspection_only=False,
            )

        app = build_app(
            catalog,
            self.settings,
            audit=None,
            history=history,
            files=files,
            file_inspection_only=not with_exports,
            exports=exports,
            agent_policy=policy,
            body_read_timeout=body_read_timeout,
        )
        # Bind synthetic public key directly via build_app().verifier (transparently forwarded).
        app.verifier.keys = Mock()
        app.verifier.keys.get_signing_key_from_jwt.return_value = SimpleNamespace(
            key=self.private_key.public_key()
        )

        def cleanup() -> None:
            if exports is not None:
                exports.close()
            if files is not None:
                files.close()
            history.close()
            policy.store.locations.close()

        return app, binary_payload, cleanup

    def _raw_http(
        self,
        port: int,
        method: str,
        path: str = "/mcp",
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 5.0,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, hdrs, data
        finally:
            conn.close()

    def _auth_headers(
        self,
        *,
        protocol_version: str | None = "2025-11-25",
        accept: str = "application/json, text/event-stream",
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        hdrs = {
            "Host": self.settings.public_hostname,
            "CF-Access-JWT-Assertion": self._make_jwt(),
            "Accept": accept,
            "Content-Type": "application/json",
            "Connection": "keep-alive",
        }
        if protocol_version is not None:
            hdrs["MCP-Protocol-Version"] = protocol_version
        if extra:
            hdrs.update(extra)
        return hdrs

    def test_01_issue46_get_sse_flood_never_exhausts_limit_concurrency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="peters-t01-") as td:
            root = Path(td).resolve()
            app, _, cleanup = self._make_v2_stack(root)
            self.addCleanup(cleanup)
            origin = _LiveUvicornOrigin(app, limit_concurrency=16, timeout_keep_alive=5)
            log_cap = _LogCaptureHandler()
            uv_logger = logging.getLogger("uvicorn.error")
            uv_logger.addHandler(log_cap)
            self.addCleanup(uv_logger.removeHandler, log_cap)
            origin.start()
            self.addCleanup(origin.stop)

            # Fire 32 authenticated GET /mcp SSE attempts (2x limit_concurrency=16) across all eras + methods.
            versions = (None, "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28")
            with ThreadPoolExecutor(max_workers=12) as pool:
                futs = []
                for idx in range(32):
                    pv = versions[idx % len(versions)]
                    path = "/mcp/" if idx % 7 == 0 else "/mcp"
                    futs.append(
                        pool.submit(
                            self._raw_http,
                            origin.port,
                            "GET",
                            path,
                            headers=self._auth_headers(protocol_version=pv, accept="text/event-stream"),
                        )
                    )
                for fut in futs:
                    status, hdrs, body = fut.result(timeout=5.0)
                    self.assertEqual(status, 405, f"Expected 405 on stateless GET /mcp, got {status}: {body!r}")
                    self.assertEqual(hdrs.get("allow"), "POST")
                    self.assertEqual(hdrs.get("cache-control"), "no-store")
                    self.assertEqual(hdrs.get("connection"), "close")

            # DELETE, HEAD, PUT, OPTIONS on /mcp also cleanly return 405 with Allow: POST and Connection: close.
            for method in ("DELETE", "HEAD", "PUT", "OPTIONS"):
                status, hdrs, body = self._raw_http(
                    origin.port,
                    method,
                    "/mcp",
                    headers=self._auth_headers(protocol_version="2025-11-25"),
                )
                self.assertEqual(status, 405, f"method={method}")
                self.assertEqual(hdrs.get("allow"), "POST")
                self.assertEqual(hdrs.get("connection"), "close")
                if method == "HEAD":
                    self.assertEqual(body, b"")

            # All connections and tasks MUST drain immediately to 0 (no 15s SSE streams, no idle keep-alives).
            self.assertEqual(origin.wait_drained(timeout=2.0), (0, 0))

            # Subsequent authenticated POST /mcp and unauthenticated loopback probe MUST succeed (zero 503).
            init_payload = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": {"name": "test-client", "version": "1.0"},
                    },
                }
            ).encode("utf-8")
            status, hdrs, body = self._raw_http(
                origin.port, "POST", "/mcp", headers=self._auth_headers(protocol_version="2025-11-25"), body=init_payload
            )
            self.assertEqual(status, 200, body)
            self.assertEqual(hdrs.get("connection"), "close")
            self.assertEqual(json.loads(body)["result"]["protocolVersion"], "2025-11-25")

            # Unauthenticated loopback probe returns 401 (never 503).
            unauth_status, unauth_hdrs, _ = self._raw_http(
                origin.port, "POST", "/mcp", headers={"Content-Type": "application/json"}, body=b"{}"
            )
            self.assertEqual(unauth_status, 401)
            self.assertEqual(unauth_hdrs.get("connection"), "close")

            self.assertFalse(
                any("Exceeded concurrency limit" in msg for msg in log_cap.messages),
                f"Unexpected concurrency warning: {log_cap.messages}",
            )
            self.assertEqual(origin.wait_drained(timeout=2.0), (0, 0))

    def test_02_security_ordering_auth_and_dns_rebinding_before_405(self) -> None:
        with tempfile.TemporaryDirectory(prefix="peters-t02-") as td:
            root = Path(td).resolve()
            app, _, cleanup = self._make_v2_stack(root)
            self.addCleanup(cleanup)
            origin = _LiveUvicornOrigin(app)
            origin.start()
            self.addCleanup(origin.stop)

            # 1) Unauthenticated requests MUST get 401 BEFORE any 405 method disclosure.
            for method in ("GET", "POST", "DELETE", "HEAD", "OPTIONS"):
                status, hdrs, _ = self._raw_http(
                    origin.port,
                    method,
                    "/mcp",
                    headers={"Host": self.settings.public_hostname, "Accept": "text/event-stream"},
                )
                self.assertEqual(status, 401, f"Unauthenticated {method} must return 401")
                self.assertEqual(hdrs.get("cache-control"), "no-store")
                self.assertEqual(hdrs.get("connection"), "close")

            # 2) Authenticated GET with untrusted Host -> 421; untrusted Origin -> 403 (DNS rebinding BEFORE 405).
            bad_host_status, bad_host_hdrs, _ = self._raw_http(
                origin.port,
                "GET",
                "/mcp",
                headers=self._auth_headers(extra={"Host": "evil.example"}),
            )
            self.assertEqual(bad_host_status, 421)
            self.assertEqual(bad_host_hdrs.get("cache-control"), "no-store")
            self.assertEqual(bad_host_hdrs.get("connection"), "close")

            bad_origin_status, bad_origin_hdrs, _ = self._raw_http(
                origin.port,
                "GET",
                "/mcp",
                headers=self._auth_headers(extra={"Origin": "https://evil.example"}),
            )
            self.assertEqual(bad_origin_status, 403)
            self.assertEqual(bad_origin_hdrs.get("cache-control"), "no-store")
            self.assertEqual(bad_origin_hdrs.get("connection"), "close")

            # 3) Authenticated GET on unknown paths -> 404 (not 405), and /mcp// -> 307 redirect (never 200 SSE).
            for bad_path in ("/unknown-path", "/mcp/extra"):
                nf_status, nf_hdrs, _ = self._raw_http(
                    origin.port,
                    "GET",
                    bad_path,
                    headers=self._auth_headers(),
                )
                self.assertEqual(nf_status, 404, f"path={bad_path}")
                self.assertEqual(nf_hdrs.get("connection"), "close")
            redir_status, redir_hdrs, _ = self._raw_http(
                origin.port,
                "GET",
                "/mcp//",
                headers=self._auth_headers(),
            )
            self.assertIn(redir_status, (307, 404, 405))
            self.assertEqual(redir_hdrs.get("connection"), "close")
            self.assertEqual(origin.wait_drained(timeout=2.0), (0, 0))

    def test_03_keep_alive_pool_burst_never_starves_limit_concurrency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="peters-t03-") as td:
            root = Path(td).resolve()
            app, _, cleanup = self._make_v2_stack(root)
            self.addCleanup(cleanup)
            # Even with a long fallback timeout_keep_alive=30, Connection: close MUST reclaim every socket immediately.
            origin = _LiveUvicornOrigin(app, limit_concurrency=16, timeout_keep_alive=30)
            origin.start()
            self.addCleanup(origin.stop)

            payload = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "list_projects", "arguments": {}},
                }
            ).encode("utf-8")

            # Open 24 persistent HTTP/1.1 clients sequentially WITHOUT closing them on client side first;
            # because server sends Connection: close, Uvicorn closes each completed socket immediately,
            # so none of the 24 sockets can accumulate to saturate limit_concurrency=16!
            kept_conns: list[http.client.HTTPConnection] = []
            try:
                for idx in range(24):
                    conn = http.client.HTTPConnection("127.0.0.1", origin.port, timeout=5.0)
                    kept_conns.append(conn)
                    conn.request("POST", "/mcp", body=payload, headers=self._auth_headers())
                    resp = conn.getresponse()
                    raw = resp.read()
                    self.assertEqual(resp.status, 200, f"req #{idx} got {resp.status}: {raw!r}")
                    self.assertEqual(resp.getheader("connection"), "close")
                    self.assertIn("alpha", raw.decode("utf-8"))
                # Must drain in < 1s (NOT waiting 30s for timeout_keep_alive!).
                self.assertEqual(origin.wait_drained(timeout=2.0), (0, 0))
            finally:
                for conn in kept_conns:
                    conn.close()

    def test_04_multi_client_continuous_soak_and_resource_reclamation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="peters-t04-") as td:
            root = Path(td).resolve()
            app, _, cleanup = self._make_v2_stack(root)
            self.addCleanup(cleanup)
            origin = _LiveUvicornOrigin(app, limit_concurrency=16, timeout_keep_alive=5)
            log_cap = _LogCaptureHandler()
            uv_logger = logging.getLogger("uvicorn.error")
            uv_logger.addHandler(log_cap)
            self.addCleanup(uv_logger.removeHandler, log_cap)
            origin.start()
            self.addCleanup(origin.stop)

            # Warm up once to establish baseline FDs and asyncio task count.
            warm_payload = json.dumps(
                {"jsonrpc": "2.0", "id": 0, "method": "tools/call", "params": {"name": "list_projects", "arguments": {}}}
            ).encode("utf-8")
            st0, _, _ = self._raw_http(origin.port, "POST", "/mcp", headers=self._auth_headers(), body=warm_payload)
            self.assertEqual(st0, 200)
            self.assertEqual(origin.wait_drained(timeout=2.0), (0, 0))
            baseline_tasks = origin.task_count()
            baseline_fds = _count_open_fds()

            def _run_client_turn(turn_idx: int) -> None:
                # Cycle across Gemini Web (2025-11-25), Gemini for Mac (2025-06-18), and ChatGPT Web (2026-07-28).
                pv = ("2025-11-25", "2025-06-18", "2026-07-28")[turn_idx % 3]
                if pv != "2026-07-28":
                    init_body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": f"init-{turn_idx}",
                            "method": "initialize",
                            "params": {
                                "protocolVersion": pv,
                                "capabilities": {},
                                "clientInfo": {"name": f"client-{pv}", "version": "1.0"},
                            },
                        }
                    ).encode("utf-8")
                    s_init, _, b_init = self._raw_http(
                        origin.port, "POST", "/mcp", headers=self._auth_headers(protocol_version=pv), body=init_body
                    )
                    self.assertEqual(s_init, 200, b_init)
                    notif_body = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
                    s_not, _, _ = self._raw_http(
                        origin.port, "POST", "/mcp", headers=self._auth_headers(protocol_version=pv), body=notif_body
                    )
                    self.assertEqual(s_not, 202)
                    # Simulate client opening standalone GET /mcp SSE channel.
                    s_get, h_get, _ = self._raw_http(
                        origin.port, "GET", "/mcp", headers=self._auth_headers(protocol_version=pv, accept="text/event-stream")
                    )
                    self.assertEqual(s_get, 405)
                    self.assertEqual(h_get.get("allow"), "POST")
                    call_params = {"name": "read_files", "arguments": {"project_id": "alpha", "items": [{"path": "server.mjs", "mode": "outline"}]}}
                else:
                    # Modern 2026-07-28 self-contained POST + GET 405 + subscriptions/listen non-hang check.
                    s_get, _, _ = self._raw_http(
                        origin.port, "GET", "/mcp", headers=self._auth_headers(protocol_version=pv, accept="text/event-stream")
                    )
                    self.assertEqual(s_get, 405)
                    sub_body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": f"sub-{turn_idx}",
                            "method": "subscriptions/listen",
                            "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}},
                        }
                    ).encode("utf-8")
                    s_sub, h_sub, _ = self._raw_http(
                        origin.port,
                        "POST",
                        "/mcp",
                        headers=self._auth_headers(protocol_version=pv, extra={"MCP-Method": "subscriptions/listen"}),
                        body=sub_body,
                    )
                    self.assertNotEqual(h_sub.get("content-type", ""), "text/event-stream")
                    self.assertIn(s_sub, (200, 400, 404))
                    call_params = {
                        "name": "git_inspect",
                        "arguments": {"project_id": "alpha", "action": "overview"},
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {},
                        },
                    }

                call_body = json.dumps(
                    {"jsonrpc": "2.0", "id": f"call-{turn_idx}", "method": "tools/call", "params": call_params}
                ).encode("utf-8")
                call_extra = (
                    {"MCP-Method": "tools/call", "MCP-Name": call_params["name"]}
                    if pv == "2026-07-28"
                    else None
                )
                s_call, _, b_call = self._raw_http(
                    origin.port,
                    "POST",
                    "/mcp",
                    headers=self._auth_headers(protocol_version=pv, extra=call_extra),
                    body=call_body,
                )
                self.assertEqual(s_call, 200, b_call)
                parsed = json.loads(b_call)
                self.assertIn("result", parsed, parsed)
                self.assertFalse(parsed["result"].get("isError", False), parsed)

                # Simulate client session teardown DELETE /mcp.
                s_del, _, _ = self._raw_http(
                    origin.port, "DELETE", "/mcp", headers=self._auth_headers(protocol_version=pv)
                )
                self.assertEqual(s_del, 405)

            # Execute 30 concurrent multi-client turns (~150+ real HTTP requests) across 6 parallel workers.
            with ThreadPoolExecutor(max_workers=6) as pool:
                list(pool.map(_run_client_turn, range(30)))

            self.assertEqual(origin.wait_drained(timeout=3.0), (0, 0))
            self.assertFalse(
                any("Exceeded concurrency limit" in msg for msg in log_cap.messages),
                f"Unexpected concurrency warning during soak: {log_cap.messages}",
            )
            after_tasks = origin.task_count()
            after_fds = _count_open_fds()
            self.assertLessEqual(after_tasks, baseline_tasks + 1, f"Task leak: {baseline_tasks} -> {after_tasks}")
            self.assertLessEqual(after_fds, baseline_fds + 4, f"FD leak: {baseline_fds} -> {after_fds}")

    def test_05_abrupt_disconnect_stalled_body_timeout_and_clean_shutdown(self) -> None:
        with tempfile.TemporaryDirectory(prefix="peters-t05-") as td:
            root = Path(td).resolve()
            app, _, cleanup = self._make_v2_stack(root, body_read_timeout=0.35)
            self.addCleanup(cleanup)
            origin = _LiveUvicornOrigin(app, limit_concurrency=16, timeout_keep_alive=5, timeout_graceful_shutdown=5)
            log_cap = _LogCaptureHandler()
            uv_logger = logging.getLogger("uvicorn.error")
            uv_logger.addHandler(log_cap)
            self.addCleanup(uv_logger.removeHandler, log_cap)
            origin.start()

            try:
                # (a) Stalled request body MUST return 408 Request Timeout and reclaim slot cleanly.
                token = self._make_jwt()
                with socket.create_connection(("127.0.0.1", origin.port), timeout=5.0) as raw_sock:
                    raw_sock.settimeout(3.0)
                    partial_req = (
                        f"POST /mcp HTTP/1.1\r\n"
                        f"Host: {self.settings.public_hostname}\r\n"
                        f"CF-Access-JWT-Assertion: {token}\r\n"
                        f"Accept: application/json, text/event-stream\r\n"
                        f"Content-Type: application/json\r\n"
                        f"MCP-Protocol-Version: 2025-11-25\r\n"
                        f"Content-Length: 512\r\n"
                        f"\r\n"
                        f'{{"jsonrpc":'
                    ).encode("ascii")
                    raw_sock.sendall(partial_req)
                    chunks = bytearray()
                    while True:
                        try:
                            data = raw_sock.recv(4096)
                        except socket.timeout:
                            break
                        if not data:
                            break
                        chunks.extend(data)
                resp_text = chunks.decode("latin-1")
                self.assertIn("408 Request Timeout", resp_text, resp_text)
                self.assertIn("connection: close", resp_text.lower(), resp_text)
                self.assertEqual(origin.wait_drained(timeout=2.0), (0, 0))

                # (b) 10 abrupt client disconnects mid-body and mid-request (< limit_concurrency=16)
                # MUST reclaim all slots cleanly with zero concurrency warnings, followed by recovery after a burst.
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 99,
                        "method": "tools/call",
                        "params": {"name": "search", "arguments": {"project_id": "alpha", "query": "http"}},
                    }
                ).encode("utf-8")
                for idx in range(10):
                    s = socket.create_connection(("127.0.0.1", origin.port), timeout=2.0)
                    try:
                        if idx % 2 == 0:
                            # Disconnect mid-body
                            s.sendall(
                                (
                                    f"POST /mcp HTTP/1.1\r\n"
                                    f"Host: {self.settings.public_hostname}\r\n"
                                    f"CF-Access-JWT-Assertion: {token}\r\n"
                                    f"Content-Type: application/json\r\n"
                                    f"Content-Length: 400\r\n\r\n"
                                    f"{{"
                                ).encode("ascii")
                            )
                        else:
                            # Send full POST then immediately drop socket before reading response
                            s.sendall(
                                (
                                    f"POST /mcp HTTP/1.1\r\n"
                                    f"Host: {self.settings.public_hostname}\r\n"
                                    f"CF-Access-JWT-Assertion: {token}\r\n"
                                    f"Accept: application/json, text/event-stream\r\n"
                                    f"Content-Type: application/json\r\n"
                                    f"MCP-Protocol-Version: 2025-11-25\r\n"
                                    f"Content-Length: {len(payload)}\r\n\r\n"
                                ).encode("ascii")
                                + payload
                            )
                    finally:
                        s.close()

                self.assertEqual(origin.wait_drained(timeout=4.0), (0, 0))
                self.assertFalse(
                    any("Exceeded concurrency limit" in msg for msg in log_cap.messages),
                    f"Unexpected concurrency warning during abrupt disconnect recovery: {log_cap.messages}",
                )

                # Subsequent normal request MUST still succeed with 200.
                ok_status, _, ok_body = self._raw_http(
                    origin.port, "POST", "/mcp", headers=self._auth_headers(), body=payload
                )
                self.assertEqual(ok_status, 200, ok_body)
                self.assertIn("server.mjs", ok_body.decode("utf-8"))
                self.assertEqual(origin.wait_drained(timeout=2.0), (0, 0))
            finally:
                # (c) Graceful shutdown MUST finish cleanly with zero incomplete-response ASGI errors.
                origin.stop()

            self.assertFalse(
                any("returned without completing response" in msg for msg in log_cap.messages),
                f"Incomplete response error on shutdown: {log_cap.messages}",
            )

    def test_06_full_export_middleware_stack_chunked_resource_with_connection_close(self) -> None:
        with tempfile.TemporaryDirectory(prefix="peters-t06-") as td:
            root = Path(td).resolve()
            app, expected_pdf, cleanup = self._make_v2_stack(root, with_exports=True)
            self.addCleanup(cleanup)
            origin = _LiveUvicornOrigin(app, limit_concurrency=16, timeout_keep_alive=5)
            origin.start()
            self.addCleanup(origin.stop)

            # GET /mcp still rejected with 405 on full 29-tool export stack.
            g_status, g_hdrs, _ = self._raw_http(
                origin.port, "GET", "/mcp", headers=self._auth_headers(protocol_version="2026-07-28")
            )
            self.assertEqual(g_status, 405)
            self.assertEqual(g_hdrs.get("allow"), "POST")

            meta = {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            }
            lp_req = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "lp-1",
                    "method": "tools/call",
                    "params": {"name": "list_projects", "arguments": {}, "_meta": meta},
                }
            ).encode("utf-8")
            st0, hdr0, body0 = self._raw_http(
                origin.port,
                "POST",
                "/mcp",
                headers=self._auth_headers(
                    protocol_version="2026-07-28",
                    extra={"MCP-Method": "tools/call", "MCP-Name": "list_projects"},
                ),
                body=lp_req,
            )
            self.assertEqual(st0, 200, body0)
            self.assertEqual(hdr0.get("connection"), "close")
            lp_payload = json.loads(json.loads(body0)["result"]["content"][0]["text"])
            cap = lp_payload["original_export"]

            exp_req = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "exp-1",
                    "method": "tools/call",
                    "params": {
                        "name": "export_file",
                        "arguments": {
                            "project_id": "alpha",
                            "worktree_id": "main",
                            "path": "sample.pdf",
                            "service_instance_id": cap["service_instance_id"],
                            "request_window_id": cap["request_window_id"],
                            "request_key": "t06-export-1",
                        },
                        "_meta": meta,
                    },
                }
            ).encode("utf-8")
            st1, hdr1, body1 = self._raw_http(
                origin.port,
                "POST",
                "/mcp",
                headers=self._auth_headers(
                    protocol_version="2026-07-28",
                    extra={"MCP-Method": "tools/call", "MCP-Name": "export_file"},
                ),
                body=exp_req,
            )
            self.assertEqual(st1, 200, body1)
            self.assertEqual(hdr1.get("connection"), "close")
            exp_result = json.loads(body1)["result"]
            exp_data = json.loads(exp_result["content"][0]["text"])
            self.assertEqual(exp_data["state"], "ready", exp_data)
            resource_uri = exp_result["content"][1]["uri"]

            read_req = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "read-1",
                    "method": "resources/read",
                    "params": {"uri": resource_uri, "_meta": meta},
                }
            ).encode("utf-8")
            st2, hdr2, body2 = self._raw_http(
                origin.port,
                "POST",
                "/mcp",
                headers=self._auth_headers(
                    protocol_version="2026-07-28",
                    extra={"MCP-Method": "resources/read", "MCP-Name": resource_uri},
                ),
                body=read_req,
            )
            self.assertEqual(st2, 200, body2)
            self.assertEqual(hdr2.get("connection"), "close")
            self.assertIn("no-store", hdr2.get("cache-control", ""))
            blob_b64 = json.loads(body2)["result"]["contents"][0]["blob"]
            delivered = base64.b64decode(blob_b64)
            self.assertEqual(hashlib.sha256(delivered).hexdigest(), hashlib.sha256(expected_pdf).hexdigest())
            self.assertEqual(origin.wait_drained(timeout=2.0), (0, 0))

    def test_07_local_http_entrypoint_rejects_get_and_delete_405(self) -> None:
        with tempfile.TemporaryDirectory(prefix="peters-t07-") as td:
            root = Path(td).resolve()
            proj = root / "demo"
            proj.mkdir()
            (proj / "README.md").write_text("hello local http\n", encoding="utf-8")
            cfg = root / "projects.json"
            cfg.write_text(json.dumps({"projects": [{"id": "demo", "name": "Demo", "root": str(proj)}]}), encoding="utf-8")
            port = _free_port()
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "peters_mcp",
                    "--transport",
                    "http",
                    "--port",
                    str(port),
                    "--config",
                    str(cfg),
                    "--audit-log",
                    str(root / "audit.jsonl"),
                ],
                cwd=BASE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            try:
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    self.assertIsNone(proc.poll(), "local HTTP server exited prematurely")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail("local HTTP server did not become ready")

                # GET /mcp and DELETE /mcp return 405 with Allow: POST and Connection: close.
                for method in ("GET", "DELETE"):
                    st, hdrs, _ = self._raw_http(
                        port,
                        method,
                        "/mcp",
                        headers={"Host": f"127.0.0.1:{port}", "Accept": "text/event-stream"},
                    )
                    self.assertEqual(st, 405)
                    self.assertEqual(hdrs.get("allow"), "POST")
                    self.assertEqual(hdrs.get("connection"), "close")

                # Untrusted Host on GET -> 421.
                st_host, _, _ = self._raw_http(
                    port,
                    "GET",
                    "/mcp",
                    headers={"Host": "untrusted.example", "Accept": "text/event-stream"},
                )
                self.assertEqual(st_host, 421)

                # Normal POST /mcp initialize works.
                init = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "clientInfo": {"name": "local-test", "version": "1"},
                        },
                    }
                ).encode("utf-8")
                with urlopen(
                    Request(
                        f"http://127.0.0.1:{port}/mcp",
                        data=init,
                        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
                    ),
                    timeout=5,
                ) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(json.load(resp)["result"]["protocolVersion"], "2025-11-25")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)

    def test_08_lazy_check_imports_zero_heavy_modules_with_http_transport(self) -> None:
        code = (
            "import json, sys\n"
            "import peters_mcp.cloudflare\n"
            "import peters_mcp.http_transport\n"
            "heavy = [m for m in ('mcp', 'uvicorn', 'starlette', 'anyio', 'jwt') if m in sys.modules]\n"
            "print(json.dumps(heavy))\n"
        )
        res = subprocess.run(
            [sys.executable, "-B", "-c", code],
            cwd=BASE,
            check=True,
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(json.loads(res.stdout), [])

    def test_09_real_mcp_sdk_streamable_http_client_interoperability(self) -> None:
        """Real mcp.client.streamable_http.streamable_http_client + ClientSession must cleanly
        complete repeated initialize -> list_tools -> call_tool -> close lifecycles over
        Connection: close and 405 GET /mcp without leaking connections or tasks.
        """
        import httpx2
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client

        with tempfile.TemporaryDirectory(prefix="peters-t09-") as td:
            root = Path(td).resolve()
            app, _, cleanup = self._make_v2_stack(root)
            self.addCleanup(cleanup)
            origin = _LiveUvicornOrigin(app, limit_concurrency=16, timeout_keep_alive=5)
            origin.start()
            self.addCleanup(origin.stop)

            headers = {
                "Host": self.settings.public_hostname,
                "CF-Access-JWT-Assertion": self._make_jwt(),
            }
            url = f"http://127.0.0.1:{origin.port}/mcp"

            async def _exercise_cycles() -> None:
                for _ in range(5):
                    async with httpx2.AsyncClient(headers=headers, trust_env=False) as http_client:
                        async with streamable_http_client(url, http_client=http_client) as (read_stream, write_stream):
                            async with ClientSession(read_stream, write_stream) as session:
                                init_res = await session.initialize()
                                self.assertTrue(getattr(init_res, "protocol_version", None) or getattr(init_res, "protocolVersion", None))
                                tools_res = await session.list_tools()
                                tool_names = {t.name for t in tools_res.tools}
                                self.assertIn("list_projects", tool_names)
                                self.assertIn("read_files", tool_names)
                                self.assertIn("git_inspect", tool_names)
                                call_res = await session.call_tool("list_projects", {})
                                self.assertFalse(bool(getattr(call_res, "is_error", getattr(call_res, "isError", False))))
                                payload = json.loads(call_res.content[0].text)
                                self.assertEqual(payload["projects"][0]["id"], "alpha")

            asyncio.run(_exercise_cycles())
            self.assertEqual(origin.wait_drained(timeout=2.0), (0, 0))


if __name__ == "__main__":
    unittest.main()
