#!/usr/bin/env python3
"""Standard Cloudflare Managed OAuth helper for connecting Gemini Web / Gemini for Mac.

Zero external dependencies (Python standard library only).

Two modes:
1. Read-only discovery check (--check):
   Verifies the public MCP endpoint returns HTTP 401 with OAuth metadata and that
   Cloudflare Access exposes RFC 9728 / RFC 8414 OAuth discovery with PKCE S256
   and RFC 7591 client registration.

2. Pre-register a dedicated OAuth client for Gemini (--redirect-uri ... --output ...):
   Calls Cloudflare Access's standard RFC 7591 registration_endpoint using the exact
   Redirect URI copied from Gemini's "Copy redirect URI" button, writes the issued
   credentials to a 0600 local file, and prints only non-secret metadata to stdout.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

_GOOGLE_REDIRECT_HOSTS = frozenset({
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
})
_DEFAULT_USER_AGENT = "curl/8.7.1"
_MAX_CLIENT_NAME_CHARS = 80


def validate_mcp_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url.strip())
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("mcp_url must be a clean https://<host>/mcp URL without credentials, query, or fragment.")
    path = parsed.path or "/mcp"
    if not path.startswith("/"):
        raise ValueError("mcp_url path must start with '/'.")
    return urllib.parse.urlunsplit(("https", parsed.netloc, path.rstrip("/") or "/", "", ""))


def validate_redirect_uri(uri: str, *, allow_any_https: bool = False) -> str:
    cleaned = uri.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError("redirect_uri must be an https:// URI without embedded credentials or fragment.")
    if not allow_any_https:
        host = parsed.hostname.casefold()
        if host not in _GOOGLE_REDIRECT_HOSTS or not parsed.path.startswith("/r/") or len(parsed.path) <= 3:
            raise ValueError(
                "redirect_uri must match Google's OAuth redirect format "
                "(https://oauth-redirect.googleusercontent.com/r/<id>). "
                "Pass --allow-any-https-redirect only for non-standard test endpoints."
            )
    return cleaned


def validate_client_name(name: str) -> str:
    cleaned = name.strip()
    if (
        not cleaned
        or len(cleaned) > _MAX_CLIENT_NAME_CHARS
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned)
    ):
        raise ValueError("client_name must be 1-80 printable characters without control characters.")
    return cleaned


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    timeout: float = 20.0,
    opener=urllib.request.urlopen,
) -> tuple[int, dict]:
    headers = {"User-Agent": _DEFAULT_USER_AGENT, "Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body, ensure_ascii=True).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read().decode("utf-8", errors="replace")
            return status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        parsed = urllib.parse.urlsplit(url)
        safe_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
        oauth_err = None
        try:
            detail = json.loads(raw)
            if isinstance(detail, dict) and isinstance(detail.get("error"), str):
                candidate = detail["error"].strip()
                if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", candidate):
                    oauth_err = candidate
        except ValueError:
            pass
        suffix = f" (error={oauth_err})" if oauth_err else ""
        raise RuntimeError(f"HTTP {exc.code} from {safe_url}{suffix}") from None


def _probe_unauthenticated_mcp(mcp_url: str, *, timeout: float = 15.0, opener=urllib.request.urlopen) -> dict:
    req = urllib.request.Request(
        mcp_url,
        data=b"{}",
        headers={"Content-Type": "application/json", "User-Agent": _DEFAULT_USER_AGENT},
        method="POST",
    )
    try:
        with opener(req, timeout=timeout) as resp:
            return {"status": getattr(resp, "status", 200), "www_authenticate": resp.headers.get("WWW-Authenticate", "")}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "www_authenticate": exc.headers.get("WWW-Authenticate", "") if exc.headers else ""}


def discover_oauth_metadata(mcp_url: str, *, timeout: float = 20.0, opener=urllib.request.urlopen) -> dict:
    mcp_url = validate_mcp_url(mcp_url)
    parsed = urllib.parse.urlsplit(mcp_url)
    origin = f"https://{parsed.netloc}"
    path = parsed.path.rstrip("/")

    probe = _probe_unauthenticated_mcp(mcp_url, timeout=timeout, opener=opener)
    if probe["status"] != 401:
        raise RuntimeError(f"Expected HTTP 401 on unauthenticated {mcp_url}, got HTTP {probe['status']}.")

    candidates = []
    if path:
        candidates.append(f"{origin}/.well-known/oauth-protected-resource{path}")
    candidates.append(f"{origin}/.well-known/oauth-protected-resource")

    resource_meta = None
    last_err = None
    for candidate in candidates:
        try:
            _, resource_meta = _http_json(candidate, timeout=timeout, opener=opener)
            break
        except RuntimeError as exc:
            last_err = exc
    if not isinstance(resource_meta, dict):
        raise RuntimeError(f"Failed to fetch RFC 9728 protected-resource metadata: {last_err}")

    auth_servers = resource_meta.get("authorization_servers")
    if not isinstance(auth_servers, list) or not auth_servers or not isinstance(auth_servers[0], str):
        raise RuntimeError("Protected-resource metadata did not advertise authorization_servers.")
    issuer = auth_servers[0].rstrip("/")
    if not re.fullmatch(r"https://[^\s/]+", issuer):
        raise RuntimeError(f"Unexpected authorization server origin: {issuer}")

    _, auth_meta = _http_json(f"{issuer}/.well-known/oauth-authorization-server", timeout=timeout, opener=opener)
    reg_endpoint = auth_meta.get("registration_endpoint")
    if not isinstance(reg_endpoint, str) or not reg_endpoint.startswith("https://"):
        raise RuntimeError("Authorization server metadata missing HTTPS registration_endpoint.")
    pkce = auth_meta.get("code_challenge_methods_supported") or []
    if "S256" not in pkce:
        raise RuntimeError("Authorization server metadata does not advertise PKCE S256.")

    return {
        "mcp_url": mcp_url,
        "unauthenticated_status": probe["status"],
        "resource": resource_meta.get("resource"),
        "authorization_server": issuer,
        "authorization_endpoint": auth_meta.get("authorization_endpoint"),
        "token_endpoint": auth_meta.get("token_endpoint"),
        "registration_endpoint": reg_endpoint,
        "grant_types_supported": auth_meta.get("grant_types_supported", []),
        "token_endpoint_auth_methods_supported": auth_meta.get("token_endpoint_auth_methods_supported", []),
        "code_challenge_methods_supported": pkce,
    }


def write_secret_file(path: Path, payload: dict) -> Path:
    target = path.expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    encoded = (json.dumps(payload, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, encoded)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    return target


def register_oauth_client(
    mcp_url: str,
    redirect_uri: str,
    client_name: str,
    *,
    output_path: Path,
    allow_any_https_redirect: bool = False,
    timeout: float = 20.0,
    opener=urllib.request.urlopen,
) -> dict:
    clean_redirect = validate_redirect_uri(redirect_uri, allow_any_https=allow_any_https_redirect)
    clean_name = validate_client_name(client_name)
    meta = discover_oauth_metadata(mcp_url, timeout=timeout, opener=opener)

    req_body = {
        "client_name": clean_name,
        "redirect_uris": [clean_redirect],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "client_secret_post",
    }
    status, created = _http_json(
        meta["registration_endpoint"],
        method="POST",
        body=req_body,
        timeout=timeout,
        opener=opener,
    )
    if status not in (200, 201) or not created.get("client_id") or not created.get("client_secret"):
        raise RuntimeError(f"Unexpected registration response (HTTP {status}): missing client_id or client_secret.")

    saved_payload = {
        "mcp_url": meta["mcp_url"],
        "authorization_server": meta["authorization_server"],
        "registration_endpoint": meta["registration_endpoint"],
        **created,
    }
    saved = write_secret_file(output_path, saved_payload)
    return {
        "status": status,
        "mcp_url": meta["mcp_url"],
        "authorization_server": meta["authorization_server"],
        "client_id": created["client_id"],
        "client_name": created.get("client_name", clean_name),
        "redirect_uris": created.get("redirect_uris", [clean_redirect]),
        "token_endpoint_auth_method": created.get("token_endpoint_auth_method", "client_secret_post"),
        "credentials_file": str(saved),
        "credentials_file_mode": "0600",
        "note": "client_secret was saved only to credentials_file (0600) and omitted from stdout.",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Cloudflare Managed OAuth discovery and register a dedicated Gemini OAuth client."
    )
    parser.add_argument("--mcp-url", required=True, help="Public HTTPS MCP endpoint, e.g. https://mcp.example.com/mcp")
    parser.add_argument("--check", action="store_true", help="Read-only OAuth discovery check without registering a client.")
    parser.add_argument("--redirect-uri", help="Exact Redirect URI copied from Gemini's 'Copy redirect URI' button.")
    parser.add_argument("--client-name", default="Peters MCP - Gemini", help="Display name shown on Cloudflare Authorize Client.")
    parser.add_argument("--output", type=Path, help="Local private file path (mode 0600) to store issued OAuth credentials.")
    parser.add_argument(
        "--allow-any-https-redirect",
        action="store_true",
        help="Allow non-Google HTTPS redirect URIs (for isolated testing only).",
    )
    args = parser.parse_args(argv)

    try:
        if args.check:
            result = discover_oauth_metadata(args.mcp_url)
            print(json.dumps({"ok": True, "mode": "check", **result}, indent=2, ensure_ascii=True))
            return 0
        if not args.redirect_uri or not args.output:
            parser.error("Registration requires --redirect-uri and --output (or pass --check for read-only discovery).")
        result = register_oauth_client(
            args.mcp_url,
            args.redirect_uri,
            args.client_name,
            output_path=args.output,
            allow_any_https_redirect=args.allow_any_https_redirect,
        )
        print(json.dumps({"ok": True, "mode": "register", **result}, indent=2, ensure_ascii=True))
        return 0
    except (ValueError, RuntimeError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
