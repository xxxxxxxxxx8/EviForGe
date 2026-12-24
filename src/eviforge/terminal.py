"""Tables for people, plain lines for pipes. Results go to stdout, everything else to stderr."""
from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text

from eviforge.modules.names import visible

out = Console(highlight=False, emoji=False, markup=False)
aside = Console(stderr=True, highlight=False, emoji=False, markup=False)
LEVEL_COLOURS = {"critical": "bold white on red3", "high": "bold red3", "medium": "dark_orange3", "low": "deep_sky_blue3"}


def pretty() -> bool:
    """Whether a person reads this. Colours can be forced into a pipe, but columns in a script have to stay columns."""
    return sys.stdout.isatty()


def clean(value: Any) -> str:
    """Evidence decides about names and titles, so they must not move the cursor, change colours or break a line."""
    text = value.plain if isinstance(value, Text) else "" if value is None else str(value)
    return visible(" ".join(text.split()))


def text(value: Any, style: str = "") -> Text:
    return Text(clean(value), style)


def level(name: str) -> Text:
    return Text(name, LEVEL_COLOURS[name])


def marker(number: int | None) -> Text:
    """The yellow marker that stands next to an exhibit."""
    return Text(f" {number} ", "bold black on yellow") if number else Text("")


def when(time: str | None, zone_known: bool = True) -> str:
    return re.sub(r"T(\d\d:\d\d:\d\d).*", r" \1", time or "") + ("" if zone_known else "*")


def table(heads: Iterable[str], rows: Iterable[Iterable[Any]], right: Iterable[str] = ()) -> None:
    """The first line of a cell counts in a pipe, so a second one is only for eyes."""
    if not pretty():
        for row in rows:
            say("\t".join(clean(cell) for cell in row))
        return
    grid = Table(box=None, pad_edge=False, padding=(0, 2, 0, 0), header_style="dim")
    for head in heads:
        grid.add_column(head, justify="right" if head in right else "left", overflow="fold", vertical="top")
    for row in rows:
        grid.add_row(*(cell if isinstance(cell, Text) else text(cell) for cell in row))
    out.print(grid)


def say(line: str | Text = "") -> None:
    """A result. In a pipe exactly this line, never wrapped."""
    if pretty():
        out.print(line)
    else:
        print(line.plain if isinstance(line, Text) else line)


def add(line: str | Text) -> None:
    """Something the person should know but a script should not have to read."""
    sys.stdout.flush()
    aside.print(line, soft_wrap=True)


def data(value: Any) -> None:
    print(json.dumps(value, indent=1, default=str))


class Progress:
    """One line that keeps changing while something takes long. Only on a terminal, and gone at the end."""

    def __init__(self) -> None:
        self.shown = sys.stderr.isatty()

    def __call__(self, line: str) -> None:
        if self.shown:
            line = clean(line)
            most = max(20, aside.width - 1)
            sys.stderr.write("\r\x1b[2K" + (line if len(line) <= most else line[: most - 1] + "…"))
            sys.stderr.flush()

    def __enter__(self) -> Progress:
        return self

    def __exit__(self, *_: Any) -> None:
        if self.shown:
            sys.stderr.write("\r\x1b[2K")
            sys.stderr.flush()
