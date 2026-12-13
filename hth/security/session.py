"""Session token, CSRF and loopback-only request validation.

Threat model
------------
The dashboard listens on 127.0.0.1, but "loopback only" is not an access
control: any web page the user visits can POST a simple form to
``http://127.0.0.1:<port>/...`` without a CORS preflight. Four independent
layers stop that:

1. **Random persistent token** in ``session.token`` (mode 0600) - the browser
   gets it once through ``/auth?t=...`` and stores it in an HttpOnly,
   SameSite=Strict cookie. A cross-site POST therefore arrives with no cookie.
2. **Host header check** - DNS-rebinding attacks send ``Host: evil.example``;
   anything that is not ``127.0.0.1:<port>`` or ``localhost:<port>`` is rejected.
3. **Origin check** on every unsafe method.
4. **CSRF header** (``X-HTH-CSRF``) which every htmx request sets from a value
   embedded in the page.
"""

from __future__ import annotations

import hmac
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from starlette.requests import HTTPConnection
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response

COOKIE_NAME = "hth_session"
CSRF_HEADER = "x-hth-csrf"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def load_or_create_token(path: Path) -> str:
    """Read the persistent session token, creating it with user-only perms."""
    if path.exists():
        token = path.read_text(encoding="utf-8").strip()
        if len(token) >= 32:
            return token
    token = secrets.token_urlsafe(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    handle = os.open(path, flags, 0o600)
    try:
        os.write(handle, token.encode("utf-8"))
    finally:
        os.close(handle)
    return token


@dataclass(frozen=True, slots=True)
class SecurityContext:
    """Per-process security material."""

    token: str
    host: str = "127.0.0.1"
    port: int = 8765

    @property
    def csrf_token(self) -> str:
        return hmac.new(self.token.encode(), b"csrf-v1", "sha256").hexdigest()

    @property
    def allowed_hosts(self) -> set[str]:
        return {
            f"127.0.0.1:{self.port}",
            f"localhost:{self.port}",
            f"[::1]:{self.port}",
        }

    @property
    def allowed_origins(self) -> set[str]:
        return {f"http://{host}" for host in self.allowed_hosts}

    def auth_url(self) -> str:
        return f"http://{self.host}:{self.port}/auth?t={self.token}"

    def is_authenticated(self, connection: HTTPConnection) -> bool:
        cookie = connection.cookies.get(COOKIE_NAME, "")
        return hmac.compare_digest(cookie, self.token)

    def host_ok(self, connection: HTTPConnection) -> bool:
        host = connection.headers.get("host", "")
        return host in self.allowed_hosts

    def csrf_ok(self, connection: HTTPConnection) -> bool:
        supplied = connection.headers.get(CSRF_HEADER, "")
        if supplied and hmac.compare_digest(supplied, self.csrf_token):
            return True
        # No-JS fallback: modern browsers mark same-origin fetches explicitly and
        # mark cross-site form posts as "cross-site".
        return connection.headers.get("sec-fetch-site", "").lower() == "same-origin"

    def origin_ok(self, connection: HTTPConnection) -> bool:
        origin = connection.headers.get("origin")
        if not origin:
            return True  # same-origin form posts may omit Origin
        return origin in self.allowed_origins


class SecurityMiddleware:
    """Pure-ASGI middleware implementing the checks above."""

    def __init__(self, app, context: SecurityContext) -> None:
        self.app = app
        self.context = context

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] not in {"http"}:
            await self.app(scope, receive, send)
            return

        request = HTTPConnection(scope)
        path = scope.get("path", "/")

        if not self.context.host_ok(request):
            await _send(PlainTextResponse("Forbidden host", status_code=403), scope, receive, send)
            return

        # Bootstrap endpoint and static assets are reachable without a cookie.
        if path == "/auth" or path.startswith("/static/"):
            await self.app(scope, receive, send)
            return

        if not self.context.is_authenticated(request):
            if scope["method"] in SAFE_METHODS:
                # Never put the token in the redirect: any local process (or
                # another user on this PC) could read it from the Location
                # header and then act with this app's rights.
                await _send(RedirectResponse("/auth", status_code=303), scope, receive, send)
            else:
                await _send(JSONResponse({"error": "unauthorized"}, status_code=401), scope, receive, send)
            return

        if scope["method"] not in SAFE_METHODS:
            if not self.context.origin_ok(request) or not self.context.csrf_ok(request):
                await _send(JSONResponse({"error": "csrf check failed"}, status_code=403), scope, receive, send)
                return

        await self.app(scope, receive, send)


async def _send(response: Response, scope, receive, send) -> None:
    await response(scope, receive, send)
