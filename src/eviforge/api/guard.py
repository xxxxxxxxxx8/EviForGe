"""What every request passes first: headers for the answer, a closed door for other websites that try to use a signed-in browser, and a limit for what somebody may send."""
from __future__ import annotations

import re

from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from eviforge.api.deps import largest_upload
from eviforge.config import load_settings
from eviforge.core.auth import get_current_active_user, get_current_user, oauth2_scheme, require_roles
from eviforge.core.db import create_session_factory

READING = {"GET", "HEAD", "OPTIONS"}
PAGES = "default-src 'self'; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'"
UPLOADS = re.compile(r"/api/cases/[^/]+/(evidence/upload|osint/actions/[^/]+/attachments)")
# The longest text is a note of 20,000 characters. Only files need more than this.
LARGEST_BODY = 1 << 20


def _most(request: Request, token: str | None) -> int:
    """How many bytes this request may bring. FastAPI reads the whole body before it asks who sends it, so the question has to come up here."""
    path = request.scope["path"]
    if not path.startswith("/api/") or path.startswith("/api/auth/"):
        return LARGEST_BODY
    user = get_current_active_user(get_current_user(request, token))
    if not UPLOADS.fullmatch(path):
        return LARGEST_BODY
    require_roles("admin", "analyst")(user)
    with create_session_factory(load_settings().database_url)() as db:
        return largest_upload(db) + LARGEST_BODY


def _too_long(path: str, most: int) -> HTTPException:
    if not UPLOADS.fullmatch(path):
        return HTTPException(413, f"This request is longer than {most:,} bytes")
    instead = ". Put it into the import folder instead" if path.endswith("/evidence/upload") else ""
    return HTTPException(413, f"The file is larger than the limit of {most - LARGEST_BODY:,} bytes{instead}")


class Guard:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        sent_by = Headers(scope=scope).get("sec-fetch-site", "none")
        if scope["method"] not in READING and sent_by not in {"same-origin", "none"}:
            return await JSONResponse({"detail": "This request came from another website"}, 403)(scope, receive, send)

        async def answer(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                # When only a slash is wrong, Starlette answers with a whole address: the Host header, and http even behind a proxy that speaks https.
                here = f"{scope['scheme']}://{Headers(scope=scope).get('host')}/"
                if headers.get("location", "").startswith(here):
                    headers["Location"] = "/" + headers["location"].removeprefix(here).lstrip("/")
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("Referrer-Policy", "same-origin")
                headers.setdefault("X-Frame-Options", "SAMEORIGIN")
                if scope["path"].startswith(("/web", "/api/docs")):
                    headers.setdefault("Content-Security-Policy", PAGES)
                if scope["path"].startswith("/static"):
                    headers.setdefault("Cache-Control", "no-cache")
                elif scope["path"].startswith(("/api", "/web")):
                    # Otherwise the browser keeps evidence and whole pages. It shows them after signing out, and the custody log misses the next download.
                    headers.setdefault("Cache-Control", "no-store")
            await send(message)

        if scope["method"] in READING:
            return await self.app(scope, receive, answer)
        request, came = Request(scope), 0
        try:
            most = await run_in_threadpool(_most, request, await oauth2_scheme(request))
            if int(request.headers.get("content-length") or 0) > most:
                raise _too_long(scope["path"], most)
        except HTTPException as error:
            return await JSONResponse({"detail": error.detail}, error.status_code, error.headers)(scope, receive, answer)

        async def counted() -> Message:
            nonlocal came
            message = await receive()
            came += len(message.get("body", b""))
            if came > most:
                raise _too_long(scope["path"], most)
            return message

        return await self.app(scope, counted, answer)
