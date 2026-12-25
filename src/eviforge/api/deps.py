"""What most routes need: a database session, the case from the address, and a note in the audit log."""
from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from eviforge.config import load_settings
from eviforge.core.audit import audit_from_user
from eviforge.core.auth import User, require_roles
from eviforge.core.custody import append_entry
from eviforge.core.db import create_session_factory, get_setting
from eviforge.core.models import Case, Evidence

logger = logging.getLogger(__name__)
LARGEST_UPLOAD = 1 << 30


def open_db() -> Iterator[Session]:
    with create_session_factory(load_settings().database_url)() as session:
        yield session


Db = Annotated[Session, Depends(open_db)]


def must_be_open(case: Case | None) -> None:
    if case and case.closed_at:
        raise HTTPException(409, "This case is closed. Open it again before you change something in it")


def find_editor(request: Request, db: Db, user: User = Depends(require_roles("admin", "analyst"))) -> User:
    """Somebody who may work on cases. A closed case can still be read and exported, but it stays as it is until somebody opens it again."""
    if request.method != "GET" and "case_id" in request.path_params:
        must_be_open(db.get(Case, request.path_params["case_id"]))
    return user


Editor = Annotated[User, Depends(find_editor)]
Admin = Annotated[User, Depends(require_roles("admin"))]


def find_case(case_id: str, db: Db) -> Case:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    return case


TheCase = Annotated[Case, Depends(find_case)]


def find_evidence(case_id: str, evidence_id: str, db: Db) -> Evidence:
    evidence = db.get(Evidence, evidence_id)
    if not evidence or evidence.case_id != case_id:
        raise HTTPException(404, "Evidence not found")
    return evidence


TheEvidence = Annotated[Evidence, Depends(find_evidence)]


def largest_upload(db: Session) -> int:
    chosen = os.getenv("EVIFORGE_MAX_UPLOAD_BYTES") or get_setting(db, "max_upload_bytes")
    return int(chosen) if chosen and int(chosen) > 0 else LARGEST_UPLOAD


def numbers_of(db: Session, case_id: str) -> dict[str, int]:
    """The number on the yellow marker of every exhibit: the order in which they were added."""
    rows = db.query(Evidence.id).filter_by(case_id=case_id).order_by(Evidence.ingested_at, Evidence.id)
    return {row.id: number for number, row in enumerate(rows, 1)}


def note_down(db: Session, request: Request, user: User, action: str, *, case_id: str | None = None, evidence_id: str | None = None, job_id: str | None = None,
              custody: bool = False, **details: Any) -> None:
    """Every action goes to the audit log. With custody=True also to the chain of custody of the case."""
    audit_from_user(db, action=action, user=user, request=request, case_id=case_id, evidence_id=evidence_id, job_id=job_id, details=details)
    db.commit()
    if custody and case_id:
        if evidence_id:
            details["evidence_id"] = evidence_id
        append_entry(load_settings().vault_dir / case_id / "chain_of_custody.log", actor=user.username, action=action, details=details)
