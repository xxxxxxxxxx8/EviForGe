"""What the server answers when its disk or its database does not do what it should. The log gets the details, the person gets words."""
from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from sqlalchemy.exc import OperationalError

from eviforge.core.problem import Problem
from eviforge.core.trouble import disk_is_full, in_words

logger = logging.getLogger("uvicorn.error")


async def _answer(request: Request, error: Exception) -> Response:
    logger.error("%s %s did not work", request.method, request.url.path, exc_info=error)
    if disk_is_full(error):
        status, words = 507, in_words(error)
    elif isinstance(error, Problem):
        status, words = 503, str(error)
    elif isinstance(error, OperationalError):
        status, words = 503, "The database does not answer. Try again in a moment. If that does not help, look into the log of the server"
    else:
        status, words = 500, f"The server could not use one of its files. {in_words(error)}"
    return PlainTextResponse(words, status) if "text/html" in request.headers.get("accept", "") else JSONResponse({"detail": words}, status)


def answer_in_words(app: FastAPI) -> None:
    for kind in (Problem, OSError, OperationalError):
        app.add_exception_handler(kind, _answer)
