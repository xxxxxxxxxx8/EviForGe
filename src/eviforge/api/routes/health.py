from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text

from eviforge import __version__
from eviforge.api.deps import Db
from eviforge.core.auth import require_roles

router = APIRouter(prefix="/health", tags=["health"])


@router.get("")
def health(db: Db):
    """Whether the server is alive. It says nothing about the cases, because anyone can ask."""
    db.execute(text("SELECT 1"))
    return {"status": "ok", "version": __version__, "db": "connected"}


@router.get("/tools", dependencies=[Depends(require_roles("admin"))])
def health_tools():
    from eviforge.doctor import run_doctor

    return run_doctor()
