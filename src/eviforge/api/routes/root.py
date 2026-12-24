from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse, RedirectResponse

router = APIRouter(include_in_schema=False)
ICON = Path(__file__).resolve().parents[1] / "static" / "icon.svg"


@router.get("/")
def root_redirect():
    return RedirectResponse(url="/web", status_code=307)


@router.get("/favicon.ico")
def favicon():
    return FileResponse(ICON, media_type="image/svg+xml")
