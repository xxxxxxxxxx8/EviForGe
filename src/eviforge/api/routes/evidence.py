from __future__ import annotations

import json
import os
import unicodedata
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.exc import OperationalError

from eviforge.api.deps import Admin, Db, Editor, TheCase, TheEvidence, largest_upload, note_down, numbers_of
from eviforge.config import load_settings
from eviforge.core import copies
from eviforge.core.auth import ack_dependency, get_current_active_user
from eviforge.core.ingest import ingest_file
from eviforge.core.models import Evidence, Finding, FindingStatus, Job, JobStatus
from eviforge.core.trouble import disk_is_full, in_words
from eviforge.modules.kinds import recognise

router = APIRouter(dependencies=[Depends(ack_dependency), Depends(get_current_active_user)])


class IngestRequest(BaseModel):
    filename: str = Field(max_length=2000)


class FromArtifact(BaseModel):
    path: str = Field(max_length=4000)


class EvidenceChange(BaseModel):
    note: str = Field(max_length=20_000)


def _import_folder() -> Path:
    folder = Path(os.getenv("EVIFORGE_IMPORT_DIR", "/import"))
    return folder if folder.exists() else Path.cwd() / "import"


def _listed(path: Path) -> str:
    """The name that the page shows and sends back. Linux allows bytes in a name that JSON cannot carry, so those are written out: caf\\xe9.txt."""
    return os.fsencode(path.name).decode("utf-8", "backslashreplace")


@router.get("/{case_id}/import-files")
def list_import_files(case: TheCase):
    """Files that wait in the import folder. Large disk images are quicker that way than through a browser."""
    from eviforge.modules.base import moment

    folder = _import_folder()
    files = []
    for path in sorted(folder.iterdir(), key=lambda path: path.name.lower()) if folder.exists() else []:
        if path.is_file():
            about = path.stat()
            files.append({"name": _listed(path), "size": about.st_size, "mtime": moment(about.st_mtime)})
    return {"root": str(folder), "files": files}


def _short(evidence: Evidence) -> dict[str, Any]:
    return {"id": evidence.id, "name": Path(evidence.path).name, "kind": evidence.kind, "md5": evidence.md5, "sha256": evidence.sha256, "size": evidence.size_bytes}


def _add(request: Request, db: Db, user: Editor, case_id: str, source: Path, action: str, **more: Any) -> dict[str, Any]:
    try:
        evidence = ingest_file(db, load_settings(), case_id, source, user=user.username, **more)
        db.commit()
    except (OSError, ValueError, OperationalError) as error:
        db.rollback()
        raise HTTPException(507 if disk_is_full(error) else 500, f"The file could not be added. {in_words(error)}") from error
    note_down(db, request, user, action, case_id=case_id, evidence_id=evidence.id, filename=Path(evidence.path).name, sha256=evidence.sha256, md5=evidence.md5, size=evidence.size_bytes)
    return _short(evidence)


@router.post("/{case_id}/evidence")
@router.post("/{case_id}/evidence/ingest")
def ingest_evidence(request: Request, case: TheCase, wanted: IngestRequest, db: Db, user: Editor):
    name = wanted.filename
    if name in {"", ".", ".."} or "/" in name:
        raise HTTPException(400, "Invalid filename")
    folder = _import_folder().resolve()
    source = next((path.resolve() for path in folder.iterdir() if _listed(path) == name), None) if folder.is_dir() else None
    if source and folder not in source.parents:
        raise HTTPException(403, "Access denied")
    if not source or not source.is_file():
        raise HTTPException(404, f"There is no {name} in the import folder")
    return _add(request, db, user, case.id, source, "evidence.ingest")


def _upload_name(raw: str | None) -> str:
    """The name the analyst's file had, without folders, control characters or an extreme length. Invisible characters stay, because they may be a trick that a module warns about."""
    name = Path((raw or "").replace("\\", "/")).name
    name = "".join(char for char in name if unicodedata.category(char) != "Cc")
    name = name.encode("utf-8", "ignore")[-200:].decode("utf-8", "ignore").strip()
    return "" if name in {".", ".."} else name


@router.post("/{case_id}/evidence/upload")
def upload_evidence(request: Request, case: TheCase, db: Db, user: Editor, file: UploadFile = File(...), modified: float | None = Form(None)):
    """Add a file from the analyst's computer. Browsers know when it was last changed, so the page sends that along (in milliseconds)."""
    name, most = _upload_name(file.filename), largest_upload(db)
    if not name:
        raise HTTPException(400, "Missing filename")
    folder = load_settings().data_dir / "uploads"
    folder.mkdir(parents=True, exist_ok=True)
    waiting, size = folder / f"{uuid.uuid4()}.upload", 0
    try:
        with waiting.open("wb") as out:
            while block := file.file.read(1 << 20):
                size += len(block)
                if size > most:
                    raise HTTPException(413, f"The file is larger than the limit of {most:,} bytes. Put it into the import folder instead")
                out.write(block)
        changed = modified / 1000 if modified and 0 < modified < 32503680000000 else 0
        os.utime(waiting, (changed, changed))
        return _add(request, db, user, case.id, waiting, "evidence.upload", filename=name, origin=f"upload of {name}")
    finally:
        file.file.close()
        waiting.unlink(missing_ok=True)


@router.post("/{case_id}/evidence/from-artifact")
def promote_artifact(request: Request, case: TheCase, wanted: FromArtifact, db: Db, user: Editor):
    """Make a recovered file an exhibit of its own, so that every module can look at it."""
    from eviforge.api.routes.artifacts import safe_artifact_path

    source = safe_artifact_path(case.id, wanted.path)
    if not source.is_file():
        raise HTTPException(404, "File not found")
    numbers = numbers_of(db, case.id)
    owner = next((number for key, number in numbers.items() if key in wanted.path), None)
    return _add(request, db, user, case.id, source, "evidence.ingest", origin=f"exhibit {owner}, {wanted.path.split('/')[0]}" if owner else wanted.path)


def _kind_of(evidence: Evidence, db: Db) -> str:
    """Evidence from older versions has no kind yet."""
    if not evidence.kind:
        path = load_settings().vault_dir / evidence.path
        evidence.kind = recognise(path).name if path.is_file() else "Missing file"
        db.commit()
    return evidence.kind


def _full(evidence: Evidence, number: int, db: Db) -> dict[str, Any]:
    return {"id": evidence.id, "number": number, "filename": Path(evidence.path).name, "kind": _kind_of(evidence, db), "size": evidence.size_bytes, "ingested_at": evidence.ingested_at.isoformat(),
            "hashes": {"sha256": evidence.sha256, "md5": evidence.md5}, "vault_relpath": evidence.path, "note": evidence.note, "origin": evidence.origin}


@router.get("/{case_id}/evidence")
def list_case_evidence(case: TheCase, db: Db):
    numbers = numbers_of(db, case.id)
    levels: dict[str, Counter] = {}
    for row in db.query(Finding).filter(Finding.case_id == case.id, Finding.status != FindingStatus.CLOSED):
        levels.setdefault(row.evidence_id or "", Counter())[row.severity.value] += 1
    jobs: dict[str, Counter] = {}
    for row in db.query(Job).filter_by(case_id=case.id):
        jobs.setdefault(row.evidence_id or "", Counter())[row.status.value] += 1
    rows = db.query(Evidence).filter_by(case_id=case.id).order_by(Evidence.ingested_at, Evidence.id)
    return [{**_full(row, numbers[row.id], db), "findings": levels.get(row.id, {}), "examined": row.id in jobs,
             "running": jobs.get(row.id, Counter())[JobStatus.PENDING.value] + jobs.get(row.id, Counter())[JobStatus.RUNNING.value]} for row in rows]


@router.get("/{case_id}/evidence/{evidence_id}")
def get_evidence_details(evidence: TheEvidence, db: Db):
    """An exhibit with the short result of every module that looked at it."""
    results: dict[str, dict[str, Any]] = {}
    for job in db.query(Job).filter_by(evidence_id=evidence.id).order_by(Job.created_at):
        about = json.loads(job.result_preview_json or "{}")
        results[job.tool_name] = {"module": job.tool_name, "job_id": job.id, "status": job.status.value, "skipped": about.get("status") == "skipped", "summary": about.get("summary") or about.get("reason") or job.error_message,
                                  "findings": about.get("findings", 0), "output_files": json.loads(job.output_files_json or "[]")}
    return {**_full(evidence, numbers_of(db, evidence.case_id)[evidence.id], db), "case_id": evidence.case_id, "results": list(results.values())}


@router.patch("/{case_id}/evidence/{evidence_id}")
def change_evidence(request: Request, evidence: TheEvidence, change: EvidenceChange, db: Db, user: Editor):
    evidence.note = change.note.strip() or None
    db.commit()
    note_down(db, request, user, "evidence.note", case_id=evidence.case_id, evidence_id=evidence.id, custody=True, filename=Path(evidence.path).name)
    return _full(evidence, numbers_of(db, evidence.case_id)[evidence.id], db)


@router.get("/{case_id}/evidence/{evidence_id}/download")
def download_evidence(request: Request, evidence: TheEvidence, db: Db, user: Admin):
    vault = load_settings().vault_dir
    path = (vault / evidence.path).resolve()
    if (vault / evidence.case_id / "evidence").resolve() not in path.parents:
        raise HTTPException(403, "Access denied")
    if not path.is_file():
        raise HTTPException(404, "Evidence file missing from vault")
    if changed := copies.what_changed(db, load_settings(), evidence, user.username):
        raise HTTPException(409, changed)
    note_down(db, request, user, "evidence.download", case_id=evidence.case_id, evidence_id=evidence.id, custody=True, filename=path.name)
    return FileResponse(path, filename=path.name, media_type="application/octet-stream")
