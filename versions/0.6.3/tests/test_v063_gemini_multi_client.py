"""Regression tests for v0.6.3 multi-client (Gemini Web / Gemini for Mac + ChatGPT) support:
1. Optional PETERS_MCP_SERVER_NAME env var & create_server(server_name=...) validation
   so multi-host deployments advertise distinct serverInfo.name labels in Gemini without
   affecting CLI flags, ops/inspect_host.py, or rollback to v0.6.2/v0.6.1.
2. Client-neutral candidate Markdown attribution and write-confirmation review text.
3. Zero-dependency Cloudflare Managed OAuth helper (deployment/register_gemini_oauth_client.py)
   discovery, validation, RFC 7591 client registration, and 0600 secret hygiene.
"""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import urllib.error

from mcp.client import Client
from peters_mcp.candidates import CandidateDelivery
from peters_mcp.catalog import Catalog, Project
from peters_mcp.server import DEFAULT_SERVER_NAME, _resolve_server_name, create_server


def _load_register_helper():
    helper_path = Path(__file__).resolve().parents[3] / "deployment" / "register_gemini_oauth_client.py"
    spec = importlib.util.spec_from_file_location("register_gemini_oauth_client", helper_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestV063MultiClientServerIdentityAndCandidates(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "repo"
        (self.root / "docs/candidates/chatgpt").mkdir(parents=True)
        self.catalog = Catalog([
            Project("demo", "Demo", self.root, candidate_directory="docs/candidates/chatgpt")
        ])

    def test_server_name_resolution_default_env_explicit_and_validation(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PETERS_MCP_SERVER_NAME", None)
            self.assertEqual(_resolve_server_name(), DEFAULT_SERVER_NAME)
        with mock.patch.dict(os.environ, {"PETERS_MCP_SERVER_NAME": "  Peters MCP — Mac mini  "}):
            self.assertEqual(_resolve_server_name(), "Peters MCP — Mac mini")
        with mock.patch.dict(os.environ, {"PETERS_MCP_SERVER_NAME": "Env Name"}):
            self.assertEqual(_resolve_server_name("Explicit Name"), "Explicit Name")
        with mock.patch.dict(os.environ, {"PETERS_MCP_SERVER_NAME": "   "}):
            self.assertEqual(_resolve_server_name(), DEFAULT_SERVER_NAME)
        for bad in ("bad\nname", "bad\x00name", "x" * 81):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                _resolve_server_name(bad)

    def test_mcp_initialize_advertises_configured_server_name(self):
        async def _handshake(env_name: str | None) -> str:
            with mock.patch.dict(os.environ, {}, clear=False):
                if env_name is None:
                    os.environ.pop("PETERS_MCP_SERVER_NAME", None)
                else:
                    os.environ["PETERS_MCP_SERVER_NAME"] = env_name
                server = create_server(self.catalog)
            async with Client(server, mode="legacy") as client:
                assert client.server_info is not None
                return client.server_info.name

        self.assertEqual(asyncio.run(_handshake(None)), DEFAULT_SERVER_NAME)
        self.assertEqual(asyncio.run(_handshake("Peters MCP — Host A")), "Peters MCP — Host A")

    def test_candidate_delivery_uses_client_neutral_copy_and_preserves_contract(self):
        delivery = CandidateDelivery(self.catalog)
        preview = delivery.prepare_candidate("demo", "multi-client.md", "# Proposal\n\nContent.")
        self.assertEqual(preview["status"], "preview_only")
        doc = preview["save_arguments"]["document"]
        self.assertIn("本文由 AI 客户端经 MCP 交付", doc)
        self.assertNotIn("本文由 ChatGPT 经 MCP 交付", doc)
        self.assertIn("Use the client's write-action confirmation", preview["review"])
        self.assertNotIn("Use ChatGPT's write-action confirmation", preview["review"])

        saved = delivery.save_candidate(**preview["save_arguments"])
        self.assertEqual(saved["status"], "saved")
        self.assertEqual((self.root / saved["path"]).read_text(encoding="utf-8"), doc)


class _FakeResponse:
    def __init__(self, status: int, body: dict, headers: dict | None = None):
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")
        self.headers = headers or {}

    def read(self) -> bytes:
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class TestV063GeminiOAuthHelper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.helper = _load_register_helper()

    def test_url_and_google_redirect_validation(self):
        self.assertEqual(
            self.helper.validate_mcp_url("https://mcp.example.com/mcp/"),
            "https://mcp.example.com/mcp",
        )
        for bad_mcp in ("http://mcp.example.com/mcp", "https://user:pass@mcp.example.com/mcp", "https://mcp.example.com/mcp?a=1"):
            with self.subTest(bad_mcp=bad_mcp), self.assertRaises(ValueError):
                self.helper.validate_mcp_url(bad_mcp)

        valid_cb = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-0123456789abcdef01234567"
        self.assertEqual(self.helper.validate_redirect_uri(valid_cb), valid_cb)
        for bad_cb in (
            "http://oauth-redirect.googleusercontent.com/r/abc",
            "https://evil.example.com/r/abc",
            "https://oauth-redirect.googleusercontent.com/other/abc",
            "https://oauth-redirect.googleusercontent.com/r/",
        ):
            with self.subTest(bad_cb=bad_cb), self.assertRaises(ValueError):
                self.helper.validate_redirect_uri(bad_cb)

    def test_discover_and_register_writes_0600_secret_and_hides_secret_from_result(self):
        mcp_url = "https://mcp.example.com/mcp"
        team = "https://demo-team.cloudflareaccess.com"
        reg_url = f"{team}/cdn-cgi/access/oauth/registration"
        redirect_uri = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abcdef0123456789abcdef01"
        captured_posts = []

        def fake_opener(req, timeout=20.0):
            url = req.full_url
            method = req.get_method()
            if url == mcp_url and method == "POST":
                raise urllib.error.HTTPError(
                    url, 401, "Unauthorized",
                    {"WWW-Authenticate": f'Bearer realm="OAuth", resource_metadata="{mcp_url}"'},
                    io.BytesIO(b'{"error":"auth required"}'),
                )
            if url == "https://mcp.example.com/.well-known/oauth-protected-resource/mcp":
                return _FakeResponse(200, {"resource": mcp_url, "authorization_servers": [team]})
            if url == f"{team}/.well-known/oauth-authorization-server":
                return _FakeResponse(200, {
                    "issuer": team,
                    "authorization_endpoint": f"{team}/cdn-cgi/access/oauth/authorization",
                    "token_endpoint": f"{team}/cdn-cgi/access/oauth/token",
                    "registration_endpoint": reg_url,
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
                    "code_challenge_methods_supported": ["S256"],
                })
            if url == reg_url and method == "POST":
                body = json.loads(req.data.decode("utf-8"))
                captured_posts.append(body)
                return _FakeResponse(201, {
                    "client_id": "synthetic-client-id-1234",
                    "client_secret": "synthetic-secret-never-echo",
                    "client_name": body["client_name"],
                    "redirect_uris": body["redirect_uris"],
                    "grant_types": body["grant_types"],
                    "response_types": body["response_types"],
                    "token_endpoint_auth_method": body["token_endpoint_auth_method"],
                })
            raise AssertionError(f"Unexpected HTTP call: {method} {url}")

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "gemini-oauth-client.local.json"
            result = self.helper.register_oauth_client(
                mcp_url,
                redirect_uri,
                "Peters MCP - Gemini Test",
                output_path=out_file,
                opener=fake_opener,
            )
            self.assertEqual(result["status"], 201)
            self.assertEqual(result["client_id"], "synthetic-client-id-1234")
            self.assertNotIn("synthetic-secret-never-echo", json.dumps(result))
            self.assertEqual(len(captured_posts), 1)
            self.assertEqual(captured_posts[0]["redirect_uris"], [redirect_uri])
            self.assertEqual(captured_posts[0]["token_endpoint_auth_method"], "client_secret_post")

            mode = stat.S_IMODE(out_file.stat().st_mode)
            self.assertEqual(mode, 0o600)
            saved = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["client_id"], "synthetic-client-id-1234")
            self.assertEqual(saved["client_secret"], "synthetic-secret-never-echo")

    def test_http_error_sanitizes_upstream_body_and_never_leaks_secrets(self):
        mcp_url = "https://mcp.example.com/mcp"
        team = "https://demo-team.cloudflareaccess.com"
        reg_url = f"{team}/cdn-cgi/access/oauth/registration"
        redirect_uri = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abcdef0123456789abcdef01"

        def failing_opener(req, timeout=20.0):
            url = req.full_url
            if url == mcp_url:
                raise urllib.error.HTTPError(url, 401, "Unauthorized", {}, io.BytesIO(b"{}"))
            if url == "https://mcp.example.com/.well-known/oauth-protected-resource/mcp":
                return _FakeResponse(200, {"resource": mcp_url, "authorization_servers": [team]})
            if url == f"{team}/.well-known/oauth-authorization-server":
                return _FakeResponse(200, {
                    "issuer": team,
                    "registration_endpoint": reg_url,
                    "code_challenge_methods_supported": ["S256"],
                })
            if url == reg_url:
                body = json.dumps({
                    "error": "invalid_redirect_uri",
                    "error_description": "should-not-leak-sensitive-detail",
                    "client_secret": "leaky-upstream-secret-xyz",
                }).encode("utf-8")
                raise urllib.error.HTTPError(url, 400, "Bad Request", {}, io.BytesIO(body))
            raise AssertionError(f"Unexpected URL: {url}")

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "unused.json"
            with self.assertRaises(RuntimeError) as ctx:
                self.helper.register_oauth_client(
                    mcp_url, redirect_uri, "Peters MCP - Gemini Test", output_path=out_file, opener=failing_opener
                )
            msg = str(ctx.exception)
            self.assertIn("HTTP 400", msg)
            self.assertIn("error=invalid_redirect_uri", msg)
            self.assertNotIn("leaky-upstream-secret-xyz", msg)
            self.assertNotIn("should-not-leak-sensitive-detail", msg)
            self.assertFalse(out_file.exists())


if __name__ == "__main__":
    unittest.main()
