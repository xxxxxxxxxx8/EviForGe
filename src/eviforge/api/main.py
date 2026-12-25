from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from json import dumps
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles

from eviforge import __version__
from eviforge.api.errors import answer_in_words
from eviforge.api.guard import Guard
from eviforge.api.routes import admin, artifacts, auth, cases, evidence, findings, health, iocs, jobs, modules, osint, pages, reference, root, tools
from eviforge.config import load_settings
from eviforge.core import private
from eviforge.core.auth import ensure_bootstrap_admin
from eviforge.core.db import create_session_factory
from eviforge.core.jobs import resume, watch
from eviforge.core.models import User
from eviforge.core.removal import finish_removals


@asynccontextmanager
async def lifespan(app: FastAPI):
    with create_session_factory(load_settings().database_url)() as session:
        private.close_to_others(load_settings())
        ensure_bootstrap_admin(session)
        app.state.setup_required = session.query(User).count() == 0
        finish_removals(session, load_settings())
    resume()
    watching = asyncio.create_task(watch())
    yield
    watching.cancel()


async def _refuse(_request: Request, error: RequestValidationError) -> Response:
    """The usual answer repeats what came in, and then it cannot be written when that was NaN or half a character."""
    return Response(dumps({"detail": jsonable_encoder(error.errors(), exclude={"input"})}), 422, media_type="application/json")


def create_app() -> FastAPI:
    app = FastAPI(title="EviForge", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url="/api/openapi.json")
    app.include_router(root.router)
    for router in (health.router, auth.router, admin.router, findings.router, artifacts.router, iocs.router, osint.router, modules.router, reference.router):
        app.include_router(router, prefix="/api")
    app.include_router(cases.router, prefix="/api/cases", tags=["cases"])
    app.include_router(evidence.router, prefix="/api/cases", tags=["evidence"])
    app.include_router(jobs.router, prefix="/api/jobs", tags=["jobs"])
    app.include_router(tools.router, prefix="/web")
    app.include_router(pages.router, prefix="/web")
    app.add_exception_handler(RequestValidationError, _refuse)
    app.add_middleware(Guard)
    answer_in_words(app)
    app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
    return app


app = create_app()
