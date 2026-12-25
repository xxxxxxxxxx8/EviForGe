"""The watchlist of a case: values that should ring a bell when they turn up in evidence."""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func

from eviforge.api.deps import Db, Editor, TheCase, note_down, numbers_of
from eviforge.core.auth import ack_dependency, get_current_active_user
from eviforge.core.indexer import forget_watched, watch
from eviforge.core.input import shows_something
from eviforge.core.models import IOC, Entity, IOCMatch
from eviforge.modules.values import values_in

router = APIRouter(prefix="/cases/{case_id}/iocs", tags=["iocs"], dependencies=[Depends(ack_dependency), Depends(get_current_active_user)])


class IOCCreate(BaseModel):
    value: str = Field(min_length=3, max_length=1024)
    type: str | None = Field(None, max_length=50)
    confidence: str = Field("high", max_length=50)
    tags: str | None = Field(None, max_length=2000)


class IOCResponse(BaseModel):
    id: str
    value: str
    type: str
    confidence: str
    tags: str | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


def type_of(value: str) -> str:
    """What kind of value somebody typed: an address, a domain, a hash."""
    found = [kind for kind, text in values_in(value) if text.lower() == value.lower()]
    if found:
        return found[0]
    return "domain" if any(kind == "domain" for kind, _ in values_in(f"http://{value}/")) else "text"


@router.post("/", response_model=IOCResponse)
def add_ioc(request: Request, case: TheCase, new: IOCCreate, db: Db, user: Editor):
    value = new.value.strip()
    if not shows_something(value):
        raise HTTPException(422, "Type the value to watch for")
    known = db.query(IOC).filter(IOC.case_id == case.id, func.lower(IOC.value) == value.lower()).first()
    if known:
        raise HTTPException(409, f"{value} is already on the watchlist")
    item = IOC(case_id=case.id, type=new.type or type_of(value), value=value, confidence=new.confidence, tags=new.tags)
    db.add(item)
    db.flush()
    watch(db, case.id)
    db.commit()
    note_down(db, request, user, "watchlist.add", case_id=case.id, custody=True, value=value)
    return item


@router.get("/", response_model=list[IOCResponse])
def list_iocs(case: TheCase, db: Db):
    return db.query(IOC).filter_by(case_id=case.id).order_by(IOC.created_at).all()


@router.delete("/{ioc_id}")
def remove_ioc(request: Request, case: TheCase, ioc_id: str, db: Db, user: Editor):
    item = db.get(IOC, ioc_id)
    if not item or item.case_id != case.id:
        raise HTTPException(404, "Not on the watchlist")
    value = item.value
    forget_watched(db, item)
    db.commit()
    note_down(db, request, user, "watchlist.remove", case_id=case.id, custody=True, value=value)
    return {"removed": ioc_id}


@router.get("/matches")
def list_matches(case: TheCase, db: Db):
    numbers = numbers_of(db, case.id)
    rows = db.query(IOCMatch, IOC, Entity).join(IOC, IOCMatch.ioc_id == IOC.id).outerjoin(Entity, IOCMatch.entity_id == Entity.id).filter(IOCMatch.case_id == case.id)
    return [{"id": match.id, "ioc_id": item.id, "ioc_value": item.value, "ioc_type": item.type, "entity_value": entity.value if entity else None, "evidence_id": match.evidence_id,
             "number": numbers.get(match.evidence_id or ""), "module": match.module, "created_at": match.created_at} for match, item, entity in rows]
