"""Turns what a module saw into something a case can show: findings, events, and values that can be compared."""
from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from eviforge.core.models import IOC, Entity, Event, Evidence, Finding, FindingSeverity, IOCMatch
from eviforge.modules.values import host_of, is_ordinary, is_outside, values_in

TYPES = {"ip", "domain", "url", "email", "md5", "sha1", "sha256"}
MOST_TEXT = 40 << 20
MOST_VALUES = 20_000
# Raw text full of half words. The module "bulk" reads the same bytes and only keeps real addresses.
TOO_ROUGH = {"strings", "carve", "yara", "report", "timeline"}
PLACES_OF_NOTHING = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}


def remember(session: Session, case_id: str, evidence_id: str | None, module: str, output_file: str | None) -> None:
    """Replace what this module said about this evidence earlier. The caller commits."""
    result = _read(output_file)
    _findings(session, case_id, evidence_id, module, result.get("findings") or [])
    session.query(Event).filter_by(case_id=case_id, evidence_id=evidence_id, module=module).delete()
    for item in result.get("events") or []:
        if item.get("time") and item.get("what"):
            session.add(Event(case_id=case_id, evidence_id=evidence_id, module=module, time=item["time"][:40], kind=str(item.get("kind", "file"))[:20], what=item["what"][:2000],
                              detail=_line(item.get("detail")), zone_known=item.get("zone_known", True)))
    if evidence_id and module not in TOO_ROUGH:
        remember_values(session, case_id, evidence_id, module, _values(module, result))
        watch(session, case_id)


def _read(output_file: str | None) -> dict[str, Any]:
    if not output_file or not output_file.endswith(".json"):
        return {}
    try:
        found = json.loads(Path(output_file).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def _line(value: Any) -> str | None:
    return None if value in (None, "", [], {}) else (value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))[:2000]


def _findings(session: Session, case_id: str, evidence_id: str | None, module: str, items: list[dict[str, Any]]) -> None:
    """New findings come in, old ones that are still true keep their status and the note of the analyst."""
    known = {row.title: row for row in session.query(Finding).filter_by(case_id=case_id, evidence_id=evidence_id, module=module)}
    for item in items:
        title = str(item["title"])[:500]
        row = known.pop(title, None)
        if not row:
            row = Finding(case_id=case_id, evidence_id=evidence_id, module=module, title=title)
            session.add(row)
        row.severity = FindingSeverity(item.get("severity", "medium"))
        row.description, row.time, row.place = item.get("why"), item.get("time"), _line(item.get("where"))
    for row in known.values():
        session.delete(row)


def _texts(node: Any) -> Iterator[str]:
    todo, size = [node], 0
    while todo and size < MOST_TEXT:
        item = todo.pop()
        if isinstance(item, str):
            size += len(item)
            yield item
        elif isinstance(item, dict):
            todo += item.values()
        elif isinstance(item, list):
            todo += item


def _values(module: str, result: dict[str, Any]) -> set[tuple[str, str]]:
    if module == "bulk":
        return {(kind, item["value"]) for kind, items in (result.get("values") or {}).items() if kind in TYPES for item in items[:5000]}
    found: set[tuple[str, str]] = set()
    about = {key: value for key, value in result.items() if key not in ("evidence_id", "module", "findings", "events", "saved_as")}
    for text in _texts(about):
        found.update(values_in(text))
        if len(found) > MOST_VALUES:
            break
    return found


def remember_values(session: Session, case_id: str, evidence_id: str, module: str, values: set[tuple[str, str]]) -> None:
    old = select(Entity.id).where(Entity.case_id == case_id, Entity.evidence_id == evidence_id, Entity.source_module == module)
    session.query(IOCMatch).filter(IOCMatch.entity_id.in_(old)).delete(synchronize_session=False)
    session.query(Entity).filter_by(case_id=case_id, evidence_id=evidence_id, source_module=module).delete()
    for kind, value in sorted(values):
        if value not in PLACES_OF_NOTHING:
            session.add(Entity(case_id=case_id, evidence_id=evidence_id, source_module=module, type=kind, value=value[:1024]))


def watch(session: Session, case_id: str) -> int:
    """Compare the watchlist of a case with every value in it. A hit becomes a finding."""
    session.flush()
    fresh = 0
    for item in session.query(IOC).filter_by(case_id=case_id).all():
        seen = {row for (row,) in session.query(IOCMatch.entity_id).filter_by(ioc_id=item.id)}
        places: dict[str, Entity] = {}
        for entity in session.query(Entity).filter(Entity.case_id == case_id, func.lower(Entity.value) == item.value.lower()).all():
            places.setdefault(entity.evidence_id, entity)
            if entity.id not in seen:
                session.add(IOCMatch(case_id=case_id, ioc_id=item.id, entity_id=entity.id, evidence_id=entity.evidence_id, module=entity.source_module))
                fresh += 1
        for evidence_id, entity in places.items():
            title = f"{item.value} is on the watchlist"[:500]
            if not session.query(Finding).filter_by(case_id=case_id, evidence_id=evidence_id, module="watchlist", title=title).first():
                name = Path(session.get(Evidence, evidence_id).path).name
                session.add(Finding(case_id=case_id, evidence_id=evidence_id, module="watchlist", title=title, severity=FindingSeverity.HIGH,
                                    description=f"It appears in {name}." + (f" Your note about it: {item.tags}" if item.tags else ""), place=entity.value))
    return fresh


def forget_watched(session: Session, item: IOC) -> None:
    session.query(IOCMatch).filter_by(ioc_id=item.id).delete()
    session.query(Finding).filter_by(case_id=item.case_id, module="watchlist", title=f"{item.value} is on the watchlist"[:500]).delete()
    session.delete(item)


def threads(session: Session, case_id: str, limit: int = 200) -> list[dict[str, Any]]:
    """Values that turn up in more than one piece of evidence. They are what ties a case together."""
    rows = session.execute(
        select(Entity.type, Entity.value, func.count(func.distinct(Entity.evidence_id)).label("places"))
        .where(Entity.case_id == case_id).group_by(Entity.type, Entity.value).having(func.count(func.distinct(Entity.evidence_id)) > 1)
    ).all()
    order = {"ip": 0, "domain": 1, "email": 2, "url": 3}
    found = {True: [], False: []}
    for kind, value, places in sorted(rows, key=lambda row: (-row.places, order.get(row.type, 4), row.value)):
        if is_ordinary(host_of(value) if kind == "url" else value.rsplit("@", 1)[-1] if kind == "email" else value):
            continue
        outside = is_outside(value) if kind == "ip" else True
        found[outside].append({"type": kind, "value": value, "count": places, "evidence": [], "outside": outside})
        if len(found[True]) == limit:
            break
    # A big case shares many thousands of values. Where they are is only asked for the ones that are shown.
    shown = (found[True] + found[False])[:limit]
    for item in shown:
        item["evidence"] = [row for (row,) in session.execute(select(Entity.evidence_id).where(Entity.case_id == case_id, Entity.type == item["type"], Entity.value == item["value"]).distinct())]
    return shown
