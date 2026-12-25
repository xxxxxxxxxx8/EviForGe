"""The rule under the time scale: black and white parts that follow the calendar, and as many dates as fit below them."""
from __future__ import annotations

from collections.abc import Callable
from itertools import groupby

# For each unit of the scale: how many letters of 2026-03-14T02:11:09 name a longer stretch of time, the longest first. Twelve stands for a quarter of a day.
PARTS = {"second": (16, 18, 19), "10 seconds": (16, 18), "minute": (13, 15, 16), "10 minutes": (13, 15), "hour": (10, 12, 13), "day": (7, 9, 10), "month": (4, 7), "year": (3, 4)}
MONTHS = "January February March April May June July August September October November December".split()


def parts(unit: str, pieces: list[str]) -> list[tuple[str, int]]:
    """The longest stretches that still give the rule five parts, each with its first piece and the number of pieces."""
    made: list[tuple[str, int]] = []
    for length in PARTS[unit]:
        groups = [list(group) for _, group in groupby(pieces, lambda at, length=length: (at[:11], int(at[11:13]) // 6) if length == 12 else at[:length])]
        made = [(group[0], len(group)) for group in groups]
        if len(made) > 4:
            break
    return made


def _hours(time: str) -> str:
    return f"{time}:00" if len(time) == 2 else time.ljust(8 if len(time) > 5 else 5, "0")


def in_words(piece: str, before: str = "", short: bool = False) -> str:
    """2026-03-14T02:1 becomes 14 March 2026, 02:10. The short form leaves out what the date before it has already said."""
    date, _, time = piece.partition("T")
    year, month, day = [*date.split("-"), "", ""][:3]
    if time and before.startswith(date):
        return _hours(time)
    name = MONTHS[int(month) - 1] if month else ""
    said = short and day and before.startswith(f"{year}-")
    words = " ".join(part for part in (day.lstrip("0"), name[:3] if short else name, "" if said else year if len(year) == 4 else f"{year.ljust(4, '0')}s") if part)
    return f"{words}, {_hours(time)}" if time else words


def dates(rule: list[tuple[str, int]], width: float, measure: Callable[[str], float]) -> list[tuple[float, str]]:
    """Where to write which date. One that has no room is left out, so none is ever cut."""
    piece, at, free, before, placed = width / sum(span for _, span in rule), 0, 0.0, "", []
    for name, span in rule:
        text, x = in_words(name, before, short=True), at * piece
        at += span
        if x >= free and x + measure(text) <= width:
            placed.append((x, text))
            free, before = x + measure(text) + 20, name
    return placed
