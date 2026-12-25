"""Keeps track of requests to websites, for example to take down a photo or to delete personal data."""
from __future__ import annotations

import re
import shutil
from contextlib import suppress
from datetime import datetime
from itertools import count
from pathlib import Path
from typing import BinaryIO

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from pydantic import BaseModel, ConfigDict, Field

from eviforge.api.deps import Db, Editor, TheCase, note_down
from eviforge.config import load_settings
from eviforge.core.auth import ack_dependency, get_current_active_user
from eviforge.core.input import shows_something
from eviforge.core.models import OSINTAction, OSINTActionStatus

router = APIRouter(prefix="/cases/{case_id}/osint", tags=["osint"], dependencies=[Depends(ack_dependency), Depends(get_current_active_user)])


class ActionCreate(BaseModel):
    provider: str = Field(max_length=100)
    action_type: str = Field(max_length=100)
    target_label: str | None = Field(None, max_length=200)
    notes: str | None = Field(None, max_length=20_000)


class ActionUpdate(BaseModel):
    status: OSINTActionStatus | None = None
    target_label: str | None = Field(None, max_length=200)
    tracking_url: str | None = Field(None, max_length=2000)
    notes: str | None = Field(None, max_length=20_000)


class ActionResponse(BaseModel):
    id: str
    case_id: str
    provider: str
    action_type: str
    target_label: str | None
    status: OSINTActionStatus
    tracking_url: str | None
    notes: str | None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


def _find(db: Db, case_id: str, action_id: str) -> OSINTAction:
    action = db.query(OSINTAction).filter_by(id=action_id, case_id=case_id).first()
    if not action:
        raise HTTPException(404, "Action not found")
    return action


@router.get("/actions", response_model=list[ActionResponse])
def list_actions(case: TheCase, db: Db):
    return db.query(OSINTAction).filter_by(case_id=case.id).order_by(OSINTAction.updated_at.desc()).all()


@router.post("/actions", response_model=ActionResponse)
def create_action(request: Request, case: TheCase, new: ActionCreate, db: Db, user: Editor):
    provider, kind = new.provider.strip(), new.action_type.strip()
    if not shows_something(provider) or not shows_something(kind):
        raise HTTPException(400, "provider and action_type are required")
    action = OSINTAction(case_id=case.id, provider=provider, action_type=kind, target_label=(new.target_label or "").strip() or None, notes=(new.notes or "").strip() or None)
    db.add(action)
    db.commit()
    note_down(db, request, user, "privacy.request", case_id=case.id, custody=True, provider=provider, kind=kind)
    return action


@router.patch("/actions/{action_id}", response_model=ActionResponse)
def update_action(request: Request, case: TheCase, action_id: str, change: ActionUpdate, db: Db, user: Editor):
    action = _find(db, case.id, action_id)
    for field, value in change.model_dump(exclude_none=True).items():
        setattr(action, field, value.strip() or None if isinstance(value, str) and field != "status" else value)
    db.commit()
    note_down(db, request, user, "privacy.change", case_id=case.id, custody=True, provider=action.provider, status=action.status.value)
    return action


def _new_file(folder: Path, name: str) -> BinaryIO:
    """Open a file that nobody else has, under this name or with a number in front."""
    for number in count(1):
        with suppress(FileExistsError):
            return (folder / (name if number == 1 else f"{number}-{name}")).open("xb")


@router.post("/actions/{action_id}/attachments")
def upload_attachment(request: Request, case: TheCase, action_id: str, db: Db, user: Editor, file: UploadFile = File(...)):
    action = _find(db, case.id, action_id)
    # Most systems allow 255 bytes for a name. The end of it says what kind of file it is.
    name = re.sub(r"[^\w.-]+", "_", Path((file.filename or "").replace("\\", "/")).name).encode()[-200:].decode("utf-8", "ignore").lstrip(".")
    if not name:
        raise HTTPException(400, "Invalid filename")
    folder = load_settings().vault_dir / case.id / "artifacts" / "osint" / (re.sub(r"[^\w.-]+", "_", action.provider).encode()[:200].decode("utf-8", "ignore").strip("._-") or "unknown")
    folder.mkdir(parents=True, exist_ok=True)
    with _new_file(folder, name) as out:
        target = Path(out.name)
        try:
            shutil.copyfileobj(file.file, out)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
    note_down(db, request, user, "privacy.attachment", case_id=case.id, custody=True, provider=action.provider, filename=target.name)
    return {"filename": target.name, "path": f"osint/{folder.name}/{target.name}"}
