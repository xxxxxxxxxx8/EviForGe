from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from eviforge.api.deps import Admin, Db, note_down
from eviforge.core.auth import ack_dependency, hash_new, require_roles
from eviforge.core.db import get_setting, set_setting
from eviforge.core.models import User

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(ack_dependency), Depends(require_roles("admin"))])

USERNAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,48}[a-zA-Z0-9]$")
Role = Literal["admin", "analyst", "viewer"]
ALLOWED_SETTINGS = {
    "max_upload_bytes": "Largest file that can be added through the browser, in bytes. Larger ones go through the import folder.",
    "max_artifact_preview_bytes": "Largest result file that is shown in the browser, in bytes. Larger ones can be downloaded.",
}


class UserCreate(BaseModel):
    username: str
    password: str = Field(min_length=1)
    role: Role = "analyst"
    is_active: bool = True


class UserUpdate(BaseModel):
    role: Role | None = None
    is_active: bool | None = None


class PasswordReset(BaseModel):
    password: str = Field(min_length=1)


class SettingsUpdate(BaseModel):
    values: dict[Annotated[str, Field(max_length=50)], int | None]


def _strong(password: str) -> str:
    try:
        return hash_new(password)
    except ValueError as error:
        raise HTTPException(400, str(error)) from None


def _find(user_id: str, db: Db) -> User:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    return user


def _in_words(user: User) -> dict[str, Any]:
    return {"id": user.id, "username": user.username, "role": user.role, "is_active": bool(user.is_active), "created_at": user.created_at.isoformat()}


@router.get("/users")
def list_users(db: Db):
    return [_in_words(user) for user in db.query(User).order_by(User.created_at.desc())]


@router.post("/users")
def create_user(request: Request, new: UserCreate, db: Db, me: Admin):
    name = new.username.strip()
    if not USERNAME.match(name):
        raise HTTPException(400, "Invalid username (use 3-50 chars: letters, digits, . _ -)")
    password = _strong(new.password)
    if db.query(User).filter_by(username=name).first():
        raise HTTPException(409, "Username already exists")
    user = User(username=name, hashed_password=password, role=new.role, is_active=new.is_active)
    db.add(user)
    db.commit()
    note_down(db, request, me, "admin.user.create", username=name, role=new.role, is_active=new.is_active)
    return _in_words(user)


@router.patch("/users/{user_id}")
def update_user(request: Request, change: UserUpdate, db: Db, me: Admin, user: User = Depends(_find)):
    loses_admin = user.role == "admin" and user.is_active and (change.role not in (None, "admin") or change.is_active is False)
    if loses_admin and db.query(User).filter(User.role == "admin", User.is_active, User.id != user.id).count() == 0:
        raise HTTPException(409, "This is the last administrator. Give someone else the role first")
    changed = {field: {"from": getattr(user, field), "to": value} for field, value in change.model_dump(exclude_none=True).items() if value != getattr(user, field)}
    for field, step in changed.items():
        setattr(user, field, step["to"])
    db.commit()
    if changed:
        note_down(db, request, me, "admin.user.update", user_id=user.id, changes=changed)
    return _in_words(user)


@router.post("/users/{user_id}/reset-password")
def reset_password(request: Request, new: PasswordReset, db: Db, me: Admin, user: User = Depends(_find)):
    user.hashed_password = _strong(new.password)
    db.commit()
    note_down(db, request, me, "admin.user.reset_password", user_id=user.id)
    return {"ok": True}


@router.get("/settings")
def get_admin_settings(db: Db):
    return {"values": {key: get_setting(db, key) for key in ALLOWED_SETTINGS}, "help": ALLOWED_SETTINGS}


@router.patch("/settings")
def update_admin_settings(request: Request, change: SettingsUpdate, db: Db, me: Admin):
    unknown = sorted(set(change.values) - set(ALLOWED_SETTINGS))
    if unknown:
        raise HTTPException(400, {"error": "unknown_settings", "keys": unknown})
    if any(value is not None and value < 1 for value in change.values.values()):
        raise HTTPException(422, "A limit has to be at least one byte. Send null for the usual one")
    for key, value in change.values.items():
        set_setting(db, key, value)
    note_down(db, request, me, "admin.settings.update", keys=sorted(change.values))
    return {"ok": True}
