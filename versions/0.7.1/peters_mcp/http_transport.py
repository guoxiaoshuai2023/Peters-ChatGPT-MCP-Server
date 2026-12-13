"""Stateless HTTP transport guards and connection lifecycle hygiene.

Heavy runtime dependencies (anyio, starlette, mcp) are imported lazily inside
ASGI construction/execution paths so configuration `--check` stays lightweight.
"""

from __future__ import annotations

import json


MCP_ENDPOINT_PATH = "/mcp"
DEFAULT_BODY_READ_TIMEOUT_SECONDS = 15.0
UVICORN_LIMIT_CONCURRENCY = 16
UVICORN_TIMEOUT_KEEP_ALIVE = 5
UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN = 5

_METHOD_NOT_ALLOWED_BODY = json.dumps(
    {
        "jsonrpc": "2.0",
        "id": None,
        "error": {
            "code": -32600,
            "message": "Method Not Allowed: Server only supports stateless HTTP POST on /mcp.",
        },
    },
    separators=(",", ":"),
).encode("utf-8")


class _RequestBodyTimeout(BaseException):
    """Internal sentinel raised when an inbound HTTP request body stalls past its read budget.

    Inherits from BaseException (like FileExportTools._TransmissionStopped) so Starlette's
    ServerErrorMiddleware (`except Exception`) does not hijack a clean 408 timeout into a 500
    before ConnectionLifecycleMiddleware sends the 408 response; all inner `finally` cleanup
    blocks still execute normally.
    """


def _is_body_timeout_error(exc: BaseException) -> bool:
    """Return True if exc is _RequestBodyTimeout or a BaseExceptionGroup containing only it."""
    if isinstance(exc, _RequestBodyTimeout):
        return True
    if isinstance(exc, BaseExceptionGroup):
        _, rest = exc.split(_RequestBodyTimeout)
        return rest is None
    return False


class StatelessPostOnlyMiddleware:
    """Reject non-POST requests to a stateless JSON-only MCP endpoint with HTTP 405.

    Under `mcp` 2.2.0 `stateless_http=True, json_response=True`, legacy/handshake-era
    `GET /mcp` requests otherwise reach `StreamableHTTPServerTransport._handle_get_request()`
    and hold open infinite SSE ping streams that can never carry server messages, exhausting
    Uvicorn's concurrency limit (Issue #46). Enforcing POST-only per the MCP Streamable HTTP
    specification (`405 Method Not Allowed`, `Allow: POST`) after authentication and DNS
    rebinding validation prevents useless per-request transports and leaked SSE tasks.
    """

    def __init__(self, app, *, transport_security=None, mcp_path: str = MCP_ENDPOINT_PATH):
        self.app = app
        self._transport_security = transport_security
        self._security_middleware = None
        if transport_security is not None:
            from mcp.server.transport_security import TransportSecurityMiddleware

            self._security_middleware = TransportSecurityMiddleware(transport_security)
        normalized = (mcp_path or MCP_ENDPOINT_PATH).rstrip("/")
        self._mcp_path = normalized if normalized else "/"
        self._mcp_paths = frozenset({self._mcp_path, f"{self._mcp_path}/"}) if self._mcp_path != "/" else frozenset({"/"})

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or ""
        if path not in self._mcp_paths:
            await self.app(scope, receive, send)
            return

        method = (scope.get("method") or "").upper()
        if method == "POST":
            await self.app(scope, receive, send)
            return

        from starlette.requests import Request
        from starlette.responses import Response

        if self._security_middleware is not None:
            error_response = await self._security_middleware.validate_request(
                Request(scope, receive), is_post=False
            )
            if error_response is not None:
                error_response.headers["Cache-Control"] = "no-store"
                await error_response(scope, receive, send)
                return

        response = Response(
            content=_METHOD_NOT_ALLOWED_BODY,
            status_code=405,
            media_type="application/json",
            headers={
                "Allow": "POST",
                "Cache-Control": "no-store",
            },
        )
        await response(scope, receive, send)


class ConnectionLifecycleMiddleware:
    """Enforce bounded request-body reads and immediate loopback connection reclamation.

    1. Bounds reading the HTTP request body (`<= 256 KiB` on `/mcp`) to `body_read_timeout`
       seconds total so stalled/slowloris uploads cannot pin worker slots indefinitely, while
       leaving post-body disconnect waits untouched for long-running tool calls or streaming
       responses.
    2. When `close_after_response=True`, appends hop-by-hop `Connection: close` on every HTTP
       response start so Uvicorn closes the loopback TCP socket immediately after sending the
       final body chunk (`more_body=False`) instead of holding idle keep-alive sockets in
       `server_state.connections` against `limit_concurrency`.
    """

    def __init__(
        self,
        app,
        *,
        close_after_response: bool = True,
        body_read_timeout: float | None = DEFAULT_BODY_READ_TIMEOUT_SECONDS,
    ):
        if body_read_timeout is not None and body_read_timeout <= 0:
            raise ValueError("body_read_timeout must be a positive number of seconds or None.")
        self.app = app
        self._close_after_response = bool(close_after_response)
        self._body_read_timeout = body_read_timeout

    @property
    def verifier(self):
        """Expose wrapped AccessMiddleware.verifier transparently for callers/tests."""
        if hasattr(self.app, "verifier"):
            return self.app.verifier
        raise AttributeError(f"{type(self).__name__!r} object has no attribute 'verifier'")

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        import anyio
        from starlette.responses import JSONResponse

        body_done = False
        body_deadline: float | None = None
        response_started = False

        async def guarded_receive():
            nonlocal body_done, body_deadline
            if body_done or self._body_read_timeout is None:
                return await receive()
            now = anyio.current_time()
            if body_deadline is None:
                body_deadline = now + self._body_read_timeout
            remaining = body_deadline - now
            if remaining <= 0:
                body_done = True
                raise _RequestBodyTimeout()
            try:
                with anyio.fail_after(remaining):
                    event = await receive()
            except TimeoutError:
                body_done = True
                raise _RequestBodyTimeout() from None
            event_type = event.get("type")
            if event_type == "http.disconnect" or (
                event_type == "http.request" and not event.get("more_body", False)
            ):
                body_done = True
            return event

        async def guarded_send(message):
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
                if self._close_after_response:
                    headers = [
                        (name, value)
                        for name, value in message.get("headers", ())
                        if name.lower() != b"connection"
                    ]
                    headers.append((b"connection", b"close"))
                    message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, guarded_receive, guarded_send)
        except BaseException as exc:
            if not _is_body_timeout_error(exc) or response_started:
                raise
            await JSONResponse(
                {"error": "Request body read timed out."},
                status_code=408,
                headers={"Cache-Control": "no-store", "Connection": "close"},
            )(scope, receive, guarded_send)
