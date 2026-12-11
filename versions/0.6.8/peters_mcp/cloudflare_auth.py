"""Cloudflare Access JWT settings, verifier, and ASGI middleware.

Heavy runtime dependencies (jwt, anyio, starlette) are imported lazily inside
verifier/middleware execution paths so configuration checks stay lightweight.
"""

from dataclasses import dataclass
import json
from pathlib import Path
import re

from ._canonical import AccessError
from .file_context import (
    ExportActor,
    actor_digest,
    export_actor_from_verified,
    verified_export_actor,
    verified_file_actor,
)


@dataclass(frozen=True)
class AccessSettings:
    team_domain: str
    audience: str
    public_hostname: str
    allowed_emails: tuple[str, ...]

    def __post_init__(self):
        if not re.fullmatch(r"https://[a-z0-9-]+\.cloudflareaccess\.com", self.team_domain):
            raise ValueError("team_domain must be your HTTPS Cloudflare Access team origin.")
        if not re.fullmatch(r"[0-9a-f]{64}", self.audience):
            raise ValueError("audience must be the 64-character Application Audience tag.")
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
                            self.public_hostname):
            raise ValueError("public_hostname must be a DNS hostname without a path or port.")
        if not self.allowed_emails or any(
            not isinstance(email, str) or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)
            for email in self.allowed_emails
        ):
            raise ValueError("Set at least one exact allowed email address.")

    @classmethod
    def from_file(cls, path):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if set(data) != {"team_domain", "audience", "public_hostname", "allowed_emails"}:
            raise ValueError("Unexpected Access configuration fields.")
        if not isinstance(data["allowed_emails"], list):
            raise ValueError("allowed_emails must be an array.")
        return cls(data["team_domain"], data["audience"], data["public_hostname"],
                   tuple(email.casefold() for email in data["allowed_emails"]))


class AccessVerifier:
    def __init__(self, settings):
        import jwt

        self.settings = settings
        self.keys = jwt.PyJWKClient(
            settings.team_domain + "/cdn-cgi/access/certs",
            cache_keys=False, cache_jwk_set=True, lifespan=300, timeout=5,
        )

    def verify(self, token):
        import jwt

        if not isinstance(token, str) or not token or len(token) > 16384:
            raise jwt.InvalidTokenError("Invalid assertion.")
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise jwt.InvalidTokenError("Unsupported signing header.")
        key = self.keys.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token, key, algorithms=["RS256"], issuer=self.settings.team_domain,
            audience=self.settings.audience,
            options={"require": ["iss", "aud", "exp", "iat", "sub", "email"]},
        )
        email = claims.get("email")
        if not isinstance(email, str) or email.casefold() not in self.settings.allowed_emails:
            raise jwt.InvalidTokenError("Identity not permitted.")
        return claims


class AccessMiddleware:
    def __init__(self, app, verifier, audit=None):
        self.app, self.verifier, self.audit = app, verifier, audit

    async def __call__(self, scope, receive, send):
        import anyio
        import jwt
        from starlette.responses import JSONResponse

        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        tokens = [value for name, value in scope.get("headers", [])
                  if name.lower() == b"cf-access-jwt-assertion"]
        try:
            if len(tokens) != 1:
                raise jwt.InvalidTokenError("Missing or duplicate assertion.")
            token = tokens[0].decode("ascii")
            claims = await anyio.to_thread.run_sync(self.verifier.verify, token)
        except (jwt.PyJWTError, UnicodeDecodeError, ValueError, OSError):
            if self.audit:
                self.audit.info(json.dumps({"event": "access_denied"}))
            await JSONResponse(
                {"error": "Cloudflare Access authentication required."}, status_code=401,
                headers={"Cache-Control": "no-store"},
            )(scope, receive, send)
            return
        principal = None
        export_principal = ExportActor('', 0, 0)
        if isinstance(claims, dict) and isinstance(claims.get('iss'), str) and isinstance(claims.get('sub'), str):
            principal = actor_digest(claims['iss'], claims['sub'])
            try:
                export_principal = export_actor_from_verified(claims['iss'], claims['sub'], claims.get('exp'))
            except AccessError:
                # Existing non-export callers retain their prior contract; a
                # malformed verified context cannot fall back to another actor.
                pass
        identity_context = verified_file_actor.set(principal)
        export_context = verified_export_actor.set(export_principal)
        try:
            await self.app(scope, receive, send)
        finally:
            verified_export_actor.reset(export_context)
            verified_file_actor.reset(identity_context)
