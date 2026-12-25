from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from eviforge.api.deps import Db
from eviforge.core.auth import User, ack_dependency, get_current_active_user
from eviforge.core.models import Job, JobStatus

router = APIRouter(dependencies=[Depends(ack_dependency), Depends(get_current_active_user)])


class JobResponse(BaseModel):
    id: str
    case_id: str
    evidence_id: str | None = None
    tool: str
    status: JobStatus
    queued_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    stdout: str | None = None
    stderr: str | None = None
    result_preview: dict[str, Any] | None = None
    output_files: list[str] = []
    error: str | None = None


def _find(job_id: str, db: Db) -> Job:
    job = db.get(Job, job_id)
    if not job:
        raise HTTPException(404, "Job not found")
    return job


@router.get("/{job_id}", response_model=JobResponse)
def get_job_details(job: Job = Depends(_find), user: User = Depends(get_current_active_user)):
    return JobResponse(
        id=job.id, case_id=job.case_id, evidence_id=job.evidence_id, tool=job.tool_name, status=job.status, queued_at=job.queued_at, started_at=job.started_at, completed_at=job.completed_at,
        stdout=job.stdout_text, stderr=job.stderr_text if user.role == "admin" else None, result_preview=json.loads(job.result_preview_json or "null"), output_files=json.loads(job.output_files_json or "[]"), error=job.error_message)


@router.get("/{job_id}/result")
def get_job_result(job: Job = Depends(_find)):
    return {"job_id": job.id, "case_id": job.case_id, "evidence_id": job.evidence_id, "module": job.tool_name, "status": job.status,
            "result_preview": json.loads(job.result_preview_json or "null"), "output_files": json.loads(job.output_files_json or "[]")}
