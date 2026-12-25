"""Cuts a stretch of time into equal pieces and counts the events in each, for the measuring scale above the timeline."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Query

from eviforge.core.models import Event, Finding
from eviforge.modules.reports import LEVELS

# How much of 2026-03-14T02:11:09 names the piece, and how many seconds it lasts. Months and years differ in length.
UNITS = (("second", 19, 1), ("10 seconds", 18, 10), ("minute", 16, 60), ("10 minutes", 15, 600), ("hour", 13, 3600), ("day", 10, 86400), ("month", 7, None), ("year", 4, None))
WHOLE = "0001-01-01T00:00:00"
LATEST = "9999-12-31T23:59:59"
NOTHING = {"unit": None, "pieces": [], "earlier": 0, "later": 0}


def is_time(text: str) -> bool:
    """Whether this is a time, or the beginning of one, the way the pieces are named: 2026-03, 2026-03-14T02:1."""
    whole = text[:19] + WHOLE[len(text):]
    try:
        return datetime.fromisoformat(whole).isoformat() == whole
    except ValueError:
        return False


def _moved(at: datetime, by: timedelta) -> str:
    """Logs hold dates like 9999-12-31, and the calendar ends there."""
    try:
        return (at + by).isoformat()
    except OverflowError:
        return LATEST if by > timedelta() else WHOLE


def _pieces(start: str, end: str, length: int, seconds: int | None, most: int) -> list[str]:
    """The names of all pieces from start to end, or one more than allowed when there would be too many."""
    names, at = [], datetime.fromisoformat(start[:length] + WHOLE[length:])
    while (name := at.isoformat()[:length]) <= end[:length] and len(names) <= most:
        names.append(name)
        try:
            at = at + timedelta(seconds=seconds) if seconds else at.replace(year=at.year + (length == 4 or at.month == 12), month=1 if length == 4 else at.month % 12 + 1)
        except (OverflowError, ValueError):
            break
    return names


def _stretch(events: Query, findings: list[Finding], everything: bool, most: int) -> tuple[str, str] | None:
    """Where to look first: around the findings, or else where nine of ten events are. A single date from 1980 should not flatten everything.
    Dates like 1601 and 9999 lie so far away that no scale has room for them, so then it shows the years around the one in the middle."""
    times = sorted(datetime.fromisoformat(row.time[:19]) for row in findings if row.time)
    if times and not everything:
        middle = times[len(times) // 2].year
        times = [time for time in times if abs(time.year - middle) <= most // 4]
        room = max((times[-1] - times[0]) / 4, timedelta(minutes=5))
        return _moved(times[0], -room), _moved(times[-1], room)
    total = events.count()
    if not total:
        return None
    ordered, edge = events.with_entities(Event.time).order_by(Event.time), 0 if everything else total // 20
    first, last = ordered.offset(edge).first()[0], ordered.offset(total - 1 - edge).first()[0]
    if int(last[:4]) - int(first[:4]) >= most:
        middle = int(ordered.offset(total // 2).first()[0][:4])
        first, last = max(first, f"{max(1, middle - most // 2):04}"), min(last, f"{min(9999, middle + most // 2 - 1):04}")
    return first, last


def scale(events: Query, findings: list[Finding], start: str | None = None, end: str | None = None, everything: bool = False, most: int = 150) -> dict[str, Any]:
    stretch = (start, end) if start and end else _stretch(events, findings, everything, most)
    if not stretch:
        return NOTHING
    first, last = stretch[0][:19] + WHOLE[len(stretch[0][:19]):], stretch[1][:19] + LATEST[len(stretch[1][:19]):]
    if first > last:
        return NOTHING
    for unit, length, seconds in UNITS:
        names = _pieces(first, last, length, seconds, most)
        if len(names) <= most:
            break
    names = names[:most]
    counts = dict(events.filter(Event.time >= names[0], Event.time < names[-1] + "~").with_entities(func.substr(Event.time, 1, length), func.count()).group_by(func.substr(Event.time, 1, length)).all())
    worst: dict[str, int] = {}
    for row in findings:
        if row.time:
            worst[row.time[:length]] = min(worst.get(row.time[:length], 9), LEVELS.index(row.severity.value))
    return {"unit": unit, "pieces": [{"at": name, "count": counts.get(name, 0), "worst": LEVELS[worst[name]] if name in worst else None} for name in names],
            "earlier": events.filter(Event.time < names[0]).count(), "later": events.filter(Event.time >= names[-1] + "~").count()}
