from __future__ import annotations

import json
import shutil
from collections import Counter, defaultdict
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func

from eviforge import sample
from eviforge.api.deps import Admin, Db, Editor, TheCase, TheEvidence, must_be_open, note_down
from eviforge.config import load_settings
from eviforge.core.auth import User, ack_dependency, get_current_active_user, require_roles
from eviforge.core.db import utcnow
from eviforge.core.jobs import enqueue_job, execute_job_inline
from eviforge.core.models import (
    IOC, Case, ChainOfCustody, Entity, Event, Evidence, Finding, FindingStatus, IOCMatch, Job, JobStatus, Note, OSINTAction)
from eviforge.modules.kinds import recognise
from eviforge.worker import MODULE_REGISTRY, ensure_modules_registered, plan

router = APIRouter(dependencies=[Depends(ack_dependency), Depends(get_current_active_user)])
BUSY = (JobStatus.PENDING, JobStatus.RUNNING)


class CaseCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    note: str | None = Field(None, max_length=20_000)


class CaseChange(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=200)
    note: str | None = Field(None, max_length=20_000)
    closed: bool | None = None


class CaseDelete(BaseModel):
    name: str


class JobSubmission(BaseModel):
    module: str
    evidence_id: str | None = None
    params: dict[str, Any] = {}


def _clean(name: str) -> str:
    name = " ".join(name.split())
    if not name:
        raise HTTPException(422, "Give the case a name")
    return name


def _in_words(case: Case) -> dict[str, Any]:
    return {"id": case.id, "name": case.name, "note": case.note, "created_at": case.created_at.isoformat(), "closed_at": case.closed_at.isoformat() if case.closed_at else None, "sample": case.name == sample.TITLE}


@router.get("")
def list_cases(db: Db):
    exhibits = dict(db.query(Evidence.case_id, func.count()).group_by(Evidence.case_id).all())
    busy = dict(db.query(Job.case_id, func.count()).filter(Job.status.in_(BUSY)).group_by(Job.case_id).all())
    levels: dict[str, Counter] = defaultdict(Counter)
    for case_id, severity, number in db.query(Finding.case_id, Finding.severity, func.count()).filter(Finding.status != FindingStatus.CLOSED).group_by(Finding.case_id, Finding.severity):
        levels[case_id][severity.value] = number
    return [{**_in_words(case), "evidence": exhibits.get(case.id, 0), "findings": dict(levels[case.id]), "jobs_running": busy.get(case.id, 0)}
            for case in db.query(Case).order_by(Case.created_at.desc())]


@router.get("/stats/overview")
def case_overview_stats(db: Db):
    return {"cases": db.query(Case).count(), "evidence": db.query(Evidence).count(), "jobs_running": db.query(Job).filter(Job.status.in_(BUSY)).count()}


@router.post("")
def create_case(request: Request, new: CaseCreate, db: Db, user: Editor):
    case = Case(name=_clean(new.name), note=(new.note or "").strip() or None)
    db.add(case)
    db.commit()
    for folder in ("evidence", "artifacts", "manifests"):
        (load_settings().vault_dir / case.id / folder).mkdir(parents=True, exist_ok=True)
    note_down(db, request, user, "case.create", case_id=case.id, custody=True, name=case.name)
    return _in_words(case)


@router.get("/{case_id}")
def get_case(case: TheCase):
    return {**_in_words(case), "path": str(load_settings().vault_dir / case.id)}


@router.patch("/{case_id}")
def change_case(request: Request, case: TheCase, change: CaseChange, db: Db, user: User = Depends(require_roles("admin", "analyst"))):
    if change.closed is not False:
        must_be_open(case)
    told: dict[str, Any] = {}
    if change.name is not None:
        case.name = told["name"] = _clean(change.name)
    if change.note is not None:
        case.note = change.note.strip() or None
        told["note"] = "changed"
    if change.closed is not None:
        case.closed_at = utcnow() if change.closed else None
        told["closed"] = change.closed
    db.commit()
    note_down(db, request, user, "case.change", case_id=case.id, custody=True, **told)
    return _in_words(case)


@router.delete("/{case_id}")
def delete_case(request: Request, case: TheCase, sure: CaseDelete, db: Db, user: Admin):
    """Remove a case with all its evidence. The name has to be typed again, because nothing brings it back."""
    if sure.name != case.name:
        raise HTTPException(400, "The name does not match, so nothing was deleted")
    if db.query(Job).filter(Job.case_id == case.id, Job.status == JobStatus.RUNNING).count():
        raise HTTPException(409, "A module is still working on this case. Wait until it is done")
    number, name = case.id, case.name
    for table in (IOCMatch, Entity, IOC, Finding, Event, Note, OSINTAction, Job, ChainOfCustody, Evidence):
        db.query(table).filter_by(case_id=number).delete()
    db.delete(case)
    db.commit()
    folder = load_settings().vault_dir / number
    for file in (folder / "evidence").glob("*/*"):
        file.chmod(0o600)
    shutil.rmtree(folder, ignore_errors=True)
    note_down(db, request, user, "case.delete", case_id=number, name=name)
    return {"deleted": number, "left_over": folder.exists()}


@router.get("/{case_id}/jobs")
def list_case_jobs(case: TheCase, db: Db):
    return [
        {"id": job.id, "module": job.tool_name, "evidence_id": job.evidence_id, "status": job.status, "created_at": job.created_at.isoformat(),
         "seconds": round((job.completed_at - job.started_at).total_seconds(), 1) if job.completed_at and job.started_at else None,
         "output_files": json.loads(job.output_files_json or "[]"), "result": json.loads(job.result_preview_json or "null"), "error": job.error_message}
        for job in db.query(Job).filter_by(case_id=case.id).order_by(Job.created_at.desc())]


def _start(jobs: list[Job]) -> None:
    for job in jobs:
        if (job.rq_job_id or "").startswith("inline:"):
            execute_job_inline(job.id, async_mode=True)


@router.post("/{case_id}/jobs")
def create_case_job(request: Request, case: TheCase, new: JobSubmission, db: Db, user: Editor):
    ensure_modules_registered()
    if new.module not in MODULE_REGISTRY:
        raise HTTPException(400, "Unsupported module")
    if MODULE_REGISTRY[new.module]().requires_evidence and not new.evidence_id:
        raise HTTPException(400, "evidence_id is required for this module")
    # Which evidence, which case and who asked is decided here. The options of a module do not get a say in it.
    options = {key: value for key, value in new.params.items() if key not in {"case_id", "evidence_id"}} | {"actor": user.username}
    if new.evidence_id:
        evidence = db.get(Evidence, new.evidence_id)
        if not evidence or evidence.case_id != case.id:
            raise HTTPException(404, "Evidence not found")
        options["evidence_id"] = new.evidence_id
    job = enqueue_job(db, load_settings(), case.id, new.module, options)
    note_down(db, request, user, "job.enqueue", case_id=case.id, evidence_id=new.evidence_id, job_id=job.id, custody=True, module=new.module)
    _start([job])
    return {"id": job.id, "status": job.status, "module": job.tool_name, "created_at": job.created_at.isoformat()}


def examine(request: Request, db: Db, user: Editor, evidence: Evidence) -> list[Job]:
    """Run every module that has something to say about this kind of file."""
    copy = load_settings().vault_dir / evidence.path
    # Without a copy the first module still gets the job, so that the case shows why nothing came of it.
    fitting = plan(recognise(copy)) if copy.is_file() else ["inventory"]
    waiting = {job.tool_name for job in db.query(Job).filter(Job.evidence_id == evidence.id, Job.status.in_(BUSY))}
    names = [name for name in fitting if name not in waiting]
    jobs = [enqueue_job(db, load_settings(), evidence.case_id, name, {"evidence_id": evidence.id, "actor": user.username}) for name in names]
    note_down(db, request, user, "evidence.examine", case_id=evidence.case_id, evidence_id=evidence.id, custody=True, modules=names)
    _start(jobs)
    return jobs


@router.post("/{case_id}/evidence/{evidence_id}/examine")
def examine_evidence(request: Request, evidence: TheEvidence, db: Db, user: Editor):
    return {"jobs": [{"id": job.id, "module": job.tool_name} for job in examine(request, db, user, evidence)]}


@router.post("/{case_id}/examine")
def examine_case(request: Request, case: TheCase, db: Db, user: Editor):
    """Examine everything that nobody has examined yet."""
    done = {row.evidence_id for row in db.query(Job.evidence_id).filter(Job.case_id == case.id, Job.tool_name == "inventory")}
    fresh = [row for row in db.query(Evidence).filter_by(case_id=case.id).order_by(Evidence.ingested_at) if row.id not in done]
    return {"evidence": len(fresh), "jobs": sum(len(examine(request, db, user, row)) for row in fresh)}


@router.post("/sample")
def create_sample(request: Request, db: Db, user: Editor):
    """Open the invented case and examine it, to see what EviForge does before trusting it with real evidence."""
    case, exhibits = sample.open_sample(db, load_settings(), actor=user.username)
    note_down(db, request, user, "case.sample", case_id=case.id)
    for evidence in exhibits:
        examine(request, db, user, evidence)
    return _in_words(case)
