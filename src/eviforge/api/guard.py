"""Headers for every answer, and a closed door for other websites that try to use a signed-in browser."""
from __future__ import annotations

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

READING = {"GET", "HEAD", "OPTIONS"}
PAGES = "default-src 'self'; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'"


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
                if scope["path"].startswith("/web"):
                    headers.setdefault("Content-Security-Policy", PAGES)
                if scope["path"].startswith("/static"):
                    headers.setdefault("Cache-Control", "no-cache")
                elif scope["path"].startswith(("/api", "/web")):
                    # Otherwise the browser keeps evidence and whole pages. It shows them after signing out, and the custody log misses the next download.
                    headers.setdefault("Cache-Control", "no-store")
            await send(message)

        return await self.app(scope, receive, answer)
