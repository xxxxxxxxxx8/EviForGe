from __future__ import annotations

from fastapi import FastAPI

from eviforge.api.routes.admin import router as admin_router
from eviforge.api.routes.auth import router as auth_router
from eviforge.api.routes.cases import router as cases_router
from eviforge.api.routes.evidence import router as evidence_router
from eviforge.api.routes.health import router as health_router
from eviforge.api.routes.jobs import router as jobs_router
from eviforge.api.routes.iocs import router as iocs_router
from eviforge.api.routes.osint import router as osint_router
from eviforge.api.routes.modules import router as modules_router
from eviforge.api.routes.root import router as root_router
from eviforge.api.routes.webdev import router as web_router

from eviforge.api.routes.artifacts import router as artifacts_router


from contextlib import asynccontextmanager
from eviforge.config import load_settings
from eviforge.core.db import create_session_factory

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Ensure DB tables exist
    settings = load_settings()
    SessionLocal = create_session_factory(settings.database_url)
    from eviforge.core.auth import ensure_bootstrap_admin
    from eviforge.core.models import User as DbUser

    with SessionLocal() as session:
        ensure_bootstrap_admin(session)
        try:
            app.state.setup_required = session.query(DbUser).count() == 0
        except Exception:
            app.state.setup_required = True
    yield
    # Shutdown

def create_app() -> FastAPI:
    app = FastAPI(
        title="EviForge",
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
    )

    # Root routes
    app.include_router(root_router)

    # API
    app.include_router(health_router, prefix="/api")
    app.include_router(auth_router, prefix="/api")
    app.include_router(admin_router, prefix="/api")
    app.include_router(cases_router, prefix="/api/cases", tags=["cases"])
    app.include_router(evidence_router, prefix="/api/cases", tags=["evidence"])
    app.include_router(jobs_router, prefix="/api/jobs", tags=["jobs"])
    app.include_router(artifacts_router, prefix="/api", tags=["artifacts"])
    app.include_router(iocs_router, prefix="/api")
    app.include_router(osint_router, prefix="/api")
    app.include_router(modules_router, prefix="/api")

    # Web UI
    app.include_router(web_router, prefix="/web", tags=["web"])

    from fastapi.staticfiles import StaticFiles
    from pathlib import Path
    static_dir = Path(__file__).parent / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    return app


app = create_app()
