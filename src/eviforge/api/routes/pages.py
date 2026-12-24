"""The pages. They carry almost no data: the scripts in static/js fetch it from the API."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from eviforge import __version__
from eviforge.api.deps import Db
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.auth import User, get_current_user
from eviforge.core.db import get_setting
from eviforge.core.models import AuditLog, Case, Job
from eviforge.modules.reports import clock

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parents[1] / "templates"))
templates.env.filters["clock"] = clock
templates.env.trim_blocks = templates.env.lstrip_blocks = True


def _user(request: Request) -> User | None:
    header = request.headers.get("authorization", "")
    try:
        user = get_current_user(request, header.removeprefix("Bearer ") or None)
    except HTTPException:
        return None
    return user if user.is_active else None


def _next_page(request: Request) -> str:
    """Where to go after signing in. Only pages of this site count, never a script or another site."""
    target = request.query_params.get("next", "")
    return target if re.fullmatch(r"/(?!/)[^\s\\]*", target) else "/web"


def show(request: Request, page: str, status: int = 200, **more: Any) -> HTMLResponse:
    more.setdefault("user", _user(request))
    return templates.TemplateResponse(request, page, {"version": __version__, **more}, status_code=status)


def _door(request: Request, db: Db) -> RedirectResponse | User:
    """The user, or the page that has to come first: setup, sign-in, or the authorisation."""
    here = quote(request.url.path + (f"?{request.url.query}" if request.url.query else ""))
    if getattr(request.app.state, "setup_required", False):
        return RedirectResponse("/web/setup", 302)
    user = _user(request)
    if not user:
        return RedirectResponse(f"/web/login?next={here}", 302)
    if not get_setting(db, "authorization_ack"):
        return RedirectResponse(f"/web/ack?next={here}", 302)
    return user


@router.get("/login")
def sign_in(request: Request):
    return show(request, "login.html", next=_next_page(request), user=None)


@router.get("/setup")
def setup(request: Request):
    return show(request, "setup.html", token=request.query_params.get("token", ""), user=None)


@router.get("/ack")
def authorise(request: Request):
    return show(request, "ack.html", next=_next_page(request), text=ACK_TEXT)


@router.get("")
def cases(request: Request, db: Db):
    user = _door(request, db)
    return show(request, "cases.html", user=user) if isinstance(user, User) else user


@router.get("/cases/{case_id}")
def case(request: Request, case_id: str, db: Db):
    user = _door(request, db)
    if not isinstance(user, User):
        return user
    found = db.get(Case, case_id)
    if not found:
        return lost(request, "There is no such case", "Somebody may have deleted it, or the address is incomplete.")
    return show(request, "case.html", user=user, case=found)


@router.get("/jobs/{job_id}")
def job(request: Request, job_id: str, db: Db):
    user = _door(request, db)
    if not isinstance(user, User):
        return user
    found = db.get(Job, job_id)
    if not found:
        return lost(request, "There is no such job", "It may belong to a case that was deleted.")
    return show(request, "job.html", user=user, job=found)


@router.get("/osint")
def privacy(request: Request, db: Db):
    user = _door(request, db)
    return show(request, "privacy.html", user=user) if isinstance(user, User) else user


@router.get("/admin")
def settings(request: Request, db: Db):
    user = _door(request, db)
    if not isinstance(user, User):
        return user
    if user.role != "admin":
        return lost(request, "This page is for administrators", "Ask an administrator of this workspace to change the settings for you.", 403)
    where = load_settings()
    log = db.query(AuditLog).order_by(AuditLog.ts.desc()).limit(100).all()
    return show(request, "settings.html", user=user, log=log, ack=get_setting(db, "authorization_ack"),
                places={"Data": where.data_dir, "Evidence": where.vault_dir, "Database": without_password(where.database_url), "Job queue": without_password(where.redis_url)})


def lost(request: Request, title: str, text: str, status: int = 404) -> HTMLResponse:
    return show(request, "lost.html", status, title=title, text=text)


def without_password(url: str) -> str:
    return re.sub(r"(://[^:/@]*:)[^@]*@", r"\1***@", url)
