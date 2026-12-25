"""What the modules found, put together: findings, timeline, shared values, search and custody."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import tempfile
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from starlette.background import BackgroundTask

from eviforge.api.deps import Db, Editor, TheCase, note_down, numbers_of
from eviforge.api.routes.artifacts import REPORT_RULES
from eviforge.api.scale import is_time, scale
from eviforge.config import load_settings
from eviforge.core.auth import User, ack_dependency, get_current_active_user
from eviforge.core.indexer import threads
from eviforge.core.models import Entity, Event, Evidence, Finding, FindingSeverity, FindingStatus
from eviforge.modules.base import moment
from eviforge.modules.reports import LEVELS, ReportModule, custody_of
from eviforge.modules.timeline import TimelineModule, safe_cell

router = APIRouter(prefix="/cases/{case_id}", tags=["findings"], dependencies=[Depends(ack_dependency), Depends(get_current_active_user)])
STATUS = {"open": FindingStatus.OPEN, "confirmed": FindingStatus.TRIAGED, "dismissed": FindingStatus.CLOSED}
IN_WORDS = {status: word for word, status in STATUS.items()}


class FindingChange(BaseModel):
    status: Literal["open", "confirmed", "dismissed"] | None = None
    note: str | None = Field(None, max_length=20_000)


class FindingNew(BaseModel):
    title: str = Field(min_length=1, max_length=500)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    why: str | None = Field(None, max_length=20_000)
    evidence_id: str | None = None
    time: datetime | None = None


class EventNew(BaseModel):
    what: str = Field(min_length=1, max_length=2000)
    time: datetime
    evidence_id: str | None = None


def _finding(row: Finding, numbers: dict[str, int]) -> dict[str, Any]:
    return {"id": row.id, "title": row.title, "severity": row.severity.value, "status": IN_WORDS[row.status], "why": row.description, "evidence_id": row.evidence_id, "number": numbers.get(row.evidence_id or ""),
            "module": row.module, "time": row.time, "place": row.place, "note": row.note, "author": row.author, "created_at": row.created_at.isoformat()}


@router.get("/findings")
def list_findings(case: TheCase, db: Db, status: str | None = None, severity: str | None = None, evidence_id: str | None = None):
    rows = db.query(Finding).filter_by(case_id=case.id)
    if status:
        rows = rows.filter(Finding.status.in_([STATUS[word] for word in status.split(",") if word in STATUS]))
    if severity:
        rows = rows.filter(Finding.severity.in_([FindingSeverity(word) for word in severity.split(",") if word in LEVELS]))
    if evidence_id:
        rows = rows.filter_by(evidence_id=evidence_id)
    numbers = numbers_of(db, case.id)
    found = [_finding(row, numbers) for row in rows]
    found.sort(key=lambda item: (item["status"] == "dismissed", LEVELS.index(item["severity"]), item["time"] or "9", item["number"] or 0, item["title"]))
    return {"findings": found, "open": sum(item["status"] == "open" for item in found), "levels": Counter(item["severity"] for item in found if item["status"] != "dismissed")}


def _belongs(db: Db, case_id: str, evidence_id: str | None) -> None:
    if evidence_id and not db.query(Evidence.id).filter_by(id=evidence_id, case_id=case_id).first():
        raise HTTPException(404, "Evidence not found")


@router.post("/findings")
def add_finding(request: Request, case: TheCase, new: FindingNew, db: Db, user: Editor):
    """A finding that an analyst writes down by hand."""
    _belongs(db, case.id, new.evidence_id)
    row = Finding(case_id=case.id, evidence_id=new.evidence_id, title=new.title.strip(), severity=FindingSeverity(new.severity), status=FindingStatus.TRIAGED, description=new.why,
                  time=_in_utc(new.time), author=user.username)
    db.add(row)
    db.commit()
    note_down(db, request, user, "finding.add", case_id=case.id, custody=True, title=row.title)
    return _finding(row, numbers_of(db, case.id))


@router.patch("/findings/{finding_id}")
def change_finding(request: Request, case: TheCase, finding_id: str, change: FindingChange, db: Db, user: Editor):
    row = db.get(Finding, finding_id)
    if not row or row.case_id != case.id:
        raise HTTPException(404, "Finding not found")
    if change.status:
        row.status = STATUS[change.status]
    if change.note is not None:
        row.note = change.note.strip() or None
    db.commit()
    note_down(db, request, user, "finding.change", case_id=case.id, custody=True, title=row.title, status=IN_WORDS[row.status])
    return _finding(row, numbers_of(db, case.id))


def _events(db: Db, case_id: str, evidence_id: str | None, kind: str | None, q: str | None):
    rows = db.query(Event).filter(Event.case_id == case_id)
    if evidence_id:
        rows = rows.filter(Event.evidence_id == evidence_id)
    if kind:
        rows = rows.filter(Event.kind.in_(kind.split(",")))
    if q:
        rows = rows.filter(or_(Event.what.icontains(q, autoescape=True), Event.detail.icontains(q, autoescape=True)))
    return rows


def _times(start: str | None = None, end: str | None = None) -> None:
    for text in filter(None, (start, end)):
        if not is_time(text):
            raise HTTPException(422, f"{text[:40]} is not a time. Write it like 2026-03-14T02:20, or shorter")


def _in_utc(time: datetime | None) -> str | None:
    known = moment(time)
    if time and not known:
        raise HTTPException(422, "In UTC this time lies before the year 1 or after the year 9999")
    return known


@router.get("/timeline", dependencies=[Depends(_times)])
def timeline(case: TheCase, db: Db, evidence_id: str | None = None, kind: str | None = None, q: str | None = None, start: str | None = None, end: str | None = None, limit: int = 200, offset: int = 0):
    kinds = dict(_events(db, case.id, evidence_id, None, q).with_entities(Event.kind, func.count()).group_by(Event.kind).all())
    rows = _events(db, case.id, evidence_id, kind, q)
    if start:
        rows = rows.filter(Event.time >= start)
    if end:
        rows = rows.filter(Event.time < end + "~")
    numbers = numbers_of(db, case.id)
    page = rows.order_by(Event.time, Event.id).offset(max(0, offset)).limit(max(1, min(limit, 5000)))
    return {"total": rows.count(), "kinds": kinds, "events": [
        {"id": row.id, "time": row.time, "what": row.what, "kind": row.kind, "module": row.module, "evidence_id": row.evidence_id, "number": numbers.get(row.evidence_id or ""), "detail": row.detail,
         "zone_known": row.zone_known is not False, "author": row.author} for row in page]}


@router.get("/scale", dependencies=[Depends(_times)])
def time_scale(case: TheCase, db: Db, evidence_id: str | None = None, start: str | None = None, end: str | None = None, everything: bool = False, most: int = 150):
    findings = db.query(Finding).filter(Finding.case_id == case.id, Finding.status != FindingStatus.CLOSED)
    if evidence_id:
        findings = findings.filter(Finding.evidence_id == evidence_id)
    return scale(_events(db, case.id, evidence_id, None, None), findings.all(), start, end, everything, max(12, min(most, 400)))


@router.get("/report")
def report(request: Request, case: TheCase, db: Db, user: User = Depends(get_current_active_user)):
    """Write the report anew and open it."""
    path = Path(ReportModule().run(case.id)["output_file"])
    note_down(db, request, user, "case.report", case_id=case.id)
    return FileResponse(path, media_type="text/html", headers={"Content-Security-Policy": REPORT_RULES})


@router.post("/timeline")
def add_event(request: Request, case: TheCase, new: EventNew, db: Db, user: Editor):
    """Something that no file knows, such as a phone call."""
    _belongs(db, case.id, new.evidence_id)
    row = Event(case_id=case.id, evidence_id=new.evidence_id, time=_in_utc(new.time), kind="note", what=new.what.strip(), zone_known=True, author=user.username)
    db.add(row)
    db.commit()
    note_down(db, request, user, "event.add", case_id=case.id, custody=True, what=row.what)
    return {"id": row.id}


@router.delete("/timeline/{event_id}")
def remove_event(request: Request, case: TheCase, event_id: str, db: Db, user: Editor):
    row = db.get(Event, event_id)
    if not row or row.case_id != case.id or not row.author:
        raise HTTPException(404, "Only events that were added by hand can be removed")
    db.delete(row)
    db.commit()
    note_down(db, request, user, "event.remove", case_id=case.id, custody=True, what=row.what)
    return {"removed": event_id}


@router.get("/threads")
def list_threads(case: TheCase, db: Db):
    numbers = numbers_of(db, case.id)
    return [{**item, "numbers": sorted(numbers[place] for place in item["evidence"] if place in numbers)} for item in threads(db, case.id)]


def _around(text: str, at: int, size: int, room: int = 60) -> str:
    start, end = max(0, at - room), min(len(text), at + size + room)
    return ("…" if start else "") + " ".join(text[start:end].split()) + ("…" if end < len(text) else "")


@router.get("/search")
def search(case: TheCase, db: Db, q: str, limit: int = 100):
    """Look for words in the findings, the timeline, the known values and every result file."""
    words = q.strip()
    if len(words) < 2:
        raise HTTPException(422, "Type at least two characters")
    numbers = numbers_of(db, case.id)
    limit = max(1, min(limit, 500))
    findings = db.query(Finding).filter(Finding.case_id == case.id, or_(Finding.title.icontains(words, autoescape=True), Finding.description.icontains(words, autoescape=True), Finding.note.icontains(words, autoescape=True)))
    events = db.query(Event).filter(Event.case_id == case.id, or_(Event.what.icontains(words, autoescape=True), Event.detail.icontains(words, autoescape=True))).order_by(Event.time)
    values: dict[tuple[str, str], set[int]] = {}
    for row in db.query(Entity).filter(Entity.case_id == case.id, Entity.value.icontains(words, autoescape=True)).limit(2000):
        values.setdefault((row.type, row.value), set()).add(numbers.get(row.evidence_id, 0))
    files, root, pattern = [], load_settings().vault_dir / case.id / "artifacts", re.compile(re.escape(words), re.I)
    for path in sorted(root.rglob("*")) if root.is_dir() else []:
        if len(files) >= limit:
            break
        if path.suffix in {".json", ".txt", ".csv", ".log"} and path.is_file() and path.stat().st_size < 64 << 20:
            text = path.read_text(encoding="utf-8", errors="replace")
            hits = [match.start() for _, match in zip(range(1000), pattern.finditer(text))]
            if hits:
                place = path.relative_to(root).as_posix()
                owner = next((number for number in numbers if number in place), None)
                files.append({"path": place, "count": len(hits), "number": numbers.get(owner or ""), "module": place.split("/")[0], "excerpts": [_around(text, at, len(words)) for at in hits[:3]]})
    return {"query": words, "findings": [_finding(row, numbers) for row in findings.limit(limit)],
            "events": [{"time": row.time, "what": row.what, "number": numbers.get(row.evidence_id or "")} for row in events.limit(limit)],
            "values": [{"type": kind, "value": value, "numbers": sorted(places)} for (kind, value), places in list(values.items())[:limit]], "files": files}


@router.get("/custody")
def custody(case: TheCase, db: Db):
    return custody_of(case.id, {row.id: Path(row.path).name for row in db.query(Evidence).filter_by(case_id=case.id)})


@router.get("/export")
def export(request: Request, case: TheCase, db: Db, user: Editor, evidence: bool = False):
    """Everything about a case in one ZIP: report, timeline, findings, results, custody log, and a list of checksums to prove that nothing changed since."""
    note_down(db, request, user, "case.export", case_id=case.id, custody=True, with_evidence=evidence)
    root = load_settings().vault_dir / case.id
    report = Path(ReportModule().run(case.id)["output_file"])
    TimelineModule().run(case.id)
    numbers = numbers_of(db, case.id)
    findings = [_finding(row, numbers) for row in db.query(Finding).filter_by(case_id=case.id)]
    exhibits = [{"number": numbers[row.id], "id": row.id, "file": Path(row.path).name, "kind": row.kind, "size": row.size_bytes, "added": row.ingested_at.isoformat(), "sha256": row.sha256, "md5": row.md5, "note": row.note,
                 "origin": row.origin} for row in db.query(Evidence).filter_by(case_id=case.id).order_by(Evidence.ingested_at, Evidence.id)]
    table = io.StringIO()
    rows = csv.writer(table)
    rows.writerow(["Exhibit", "File", "Kind", "Size", "SHA-256", "MD5", "Added"])
    rows.writerows([safe_cell(item[key]) for key in ("number", "file", "kind", "size", "sha256", "md5", "added")] for item in exhibits)
    texts = {"case.json": json.dumps({"id": case.id, "name": case.name, "note": case.note, "opened": case.created_at.isoformat(), "exported": datetime.now(timezone.utc).isoformat(), "by": user.username, "exhibits": exhibits}, ensure_ascii=False, indent=1),
             "findings.json": json.dumps(findings, ensure_ascii=False, indent=1), "exhibits.csv": table.getvalue()}
    files = {"report.html": report, "timeline.csv": root / "artifacts" / "timeline" / "timeline.csv", "chain_of_custody.log": root / "chain_of_custody.log"}
    files |= {f"results/{path.relative_to(root / 'artifacts').as_posix()}": path for path in sorted((root / "artifacts").rglob("*")) if path.is_file() and path.relative_to(root / "artifacts").parts[0] not in {"reports", "timeline"}}
    if evidence:
        files |= {f"evidence/{numbers.get(path.parent.name, 0):03d}-{path.name}": path for path in sorted((root / "evidence").glob("*/*"))}

    with tempfile.NamedTemporaryFile(suffix=".zip", dir=_uploads(), delete=False) as empty:
        target = Path(empty.name)
    sums = []
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as pack:
        for name, text in texts.items():
            pack.writestr(name, text)
            sums.append((hashlib.sha256(text.encode()).hexdigest(), name))
        for name, path in files.items():
            if path.is_file():
                sha, about = hashlib.sha256(), zipfile.ZipInfo.from_file(path, name, strict_timestamps=False)
                about.compress_type = zipfile.ZIP_DEFLATED
                with path.open("rb") as source, pack.open(about, "w", force_zip64=True) as copy:
                    while block := source.read(1 << 20):
                        sha.update(block)
                        copy.write(block)
                sums.append((sha.hexdigest(), name))
        pack.writestr("SHA256SUMS", "".join(f"{digest}  {name}\n" for digest, name in sorted(sums, key=lambda item: item[1])))
    title = re.sub(r"[^\w-]+", "-", case.name).strip("-")[:60] or "case"
    return FileResponse(target, media_type="application/zip", filename=f"{title}.zip", background=BackgroundTask(target.unlink, missing_ok=True))


def _uploads() -> Path:
    folder = load_settings().data_dir / "uploads"
    folder.mkdir(parents=True, exist_ok=True)
    return folder
