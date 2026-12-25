"""The pages. They carry almost no data: the scripts in static/js fetch it from the API."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from eviforge import __version__
from eviforge.api.deps import Db, numbers_of
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.auth import User, get_current_user
from eviforge.core.db import get_setting
from eviforge.core.models import AuditLog, Case, Event, Evidence, Job
from eviforge.modules.reports import clock, custody_in_words

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parents[1] / "templates"))
templates.env.filters["clock"] = clock
templates.env.filters["day"] = lambda date: f"{date.day} {date:%B %Y}"
templates.env.trim_blocks = templates.env.lstrip_blocks = True

TABS = {"findings": "Findings", "timeline": "Timeline", "links": "Connections", "files": "Files", "watchlist": "Watchlist", "custody": "Custody"}
# What the custody log has no words for, because it happened outside of a case or changed nothing in it.
AUDIT = {
    "auth.login": "Signed in", "auth.logout": "Signed out", "auth.bootstrap": "Created the first account", "auth.ack": "Confirmed the authorisation",
    "admin.user.create": "Created an account for {username}", "admin.user.update": "Changed an account", "admin.user.reset_password": "Set a new password for an account", "admin.settings.update": "Changed the limits",
    "case.sample": "Opened the sample case", "case.delete": "Deleted the case “{name}”", "case.report": "Opened the report", "evidence.upload": "Added {filename}", "evidence.note": "Changed the note about {filename}",
    "event.remove": "Took “{what}” off the timeline", "artifact.download": "Opened {path}", "privacy.request": "Wrote down a request to {provider}", "privacy.change": "Changed a request to {provider}",
    "privacy.attachment": "Attached {filename} to a request",
    "auth.refused": "Typed a wrong password for {username}", "auth.unknown": "Tried to sign in with a name that nobody has",
}
REFUSED = ("auth.refused", "auth.unknown")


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
    user = more.setdefault("user", _user(request))
    more["editor"] = bool(user) and user.role in ("admin", "analyst")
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
def setup(request: Request, db: Db):
    """For the first account only. The command line can make that one too, and the pages do not hear of it."""
    if db.query(User.id).first():
        request.app.state.setup_required = False
        return sign_in(request)
    return show(request, "setup.html", token=request.query_params.get("token", ""), user=None)


@router.get("/ack")
def authorise(request: Request):
    return show(request, "ack.html", next=_next_page(request), text=ACK_TEXT)


@router.get("/help")
def help_page(request: Request):
    return show(request, "help.html")


@router.get("")
def cases(request: Request, db: Db):
    user = _door(request, db)
    return show(request, "cases.html", user=user, number=db.query(Case).count()) if isinstance(user, User) else user


@router.get("/cases/{case_id}")
def case(request: Request, case_id: str, db: Db):
    user = _door(request, db)
    if not isinstance(user, User):
        return user
    found = db.get(Case, case_id)
    if not found:
        return lost(request, "There is no such case", "Somebody may have deleted it, or the address is incomplete.")
    return show(request, "case.html", user=user, case=found, tabs=TABS.items(), exhibits=db.query(Evidence).filter_by(case_id=case_id).count(),
                dated=db.query(Event.id).filter_by(case_id=case_id).first() is not None)


@router.get("/jobs/{job_id}")
def job(request: Request, job_id: str, db: Db):
    user = _door(request, db)
    if not isinstance(user, User):
        return user
    found = db.get(Job, job_id)
    if not found:
        return lost(request, "There is no such job", "It may belong to a case that was deleted.")
    evidence = db.get(Evidence, found.evidence_id) if found.evidence_id else None
    return show(request, "job.html", user=user, job=found, case=db.get(Case, found.case_id), file=Path(evidence.path).name if evidence else None, number=numbers_of(db, found.case_id).get(found.evidence_id or ""))


@router.get("/osint")
def privacy(request: Request, db: Db):
    user = _door(request, db)
    return show(request, "privacy.html", user=user) if isinstance(user, User) else user


def _audit_in_words(rows: list[AuditLog], db: Db) -> list[dict[str, Any]]:
    cases = dict(db.query(Case.id, Case.name).filter(Case.id.in_({row.case_id for row in rows if row.case_id})).all())
    names = {number: Path(path).name for number, path in db.query(Evidence.id, Evidence.path).filter(Evidence.id.in_({row.evidence_id for row in rows if row.evidence_id}))}
    told = []
    for row in rows:
        details = defaultdict(lambda: "something", json.loads(row.details_json or "{}"), evidence_id=row.evidence_id)
        details["filename"] = details.get("filename") or names.get(row.evidence_id or "", "a file")
        what = AUDIT[row.action].format_map(details) if row.action in AUDIT else custody_in_words(row.action, details, names)
        told.append({"time": row.ts, "who": row.actor, "what": what, "action": row.action, "case_id": row.case_id, "case": cases.get(row.case_id or ""), "ip": row.ip})
    return told


@router.get("/admin")
def settings(request: Request, db: Db):
    user = _door(request, db)
    if not isinstance(user, User):
        return user
    if user.role != "admin":
        return lost(request, "This page is for administrators", "Ask an administrator of this workspace to change the settings for you.", 403)
    where = load_settings()
    # Whoever tries passwords for hours must not push everything else off the page.
    log = [row for wanted, most in ((AuditLog.action.not_in(REFUSED), 100), (AuditLog.action.in_(REFUSED), 20)) for row in db.query(AuditLog).filter(wanted).order_by(AuditLog.ts.desc()).limit(most)]
    log.sort(key=lambda row: row.ts, reverse=True)
    ack = get_setting(db, "authorization_ack")
    confirmed = ", later also ".join(f"{one['actor']} on {datetime.fromisoformat(one['ts']):%Y-%m-%d}" for one in (ack, *ack.get("others", []))) if ack else None
    return show(request, "settings.html", user=user, log=_audit_in_words(log, db), confirmed=confirmed,
                places={"Data": where.data_dir, "Evidence": where.vault_dir, "Database": without_password(where.database_url), "Job queue": without_password(where.redis_url)})


@router.get("/{page:path}")
def anything_else(request: Request, page: str):
    return lost(request, "There is no such page", "The address may be old, or a letter got lost on the way here.")


def lost(request: Request, title: str, text: str, status: int = 404) -> HTMLResponse:
    return show(request, "lost.html", status, title=title, text=text)


def without_password(url: str) -> str:
    return re.sub(r"(://[^:/@]*:)[^@]*@", r"\1***@", url)
