from __future__ import annotations

import json
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eviforge.config import load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.models import Evidence
from eviforge.modules.kinds import Kind, recognise


class Skip(Exception):
    """A module raises this when a file is none of its business. The text says why."""


class ForensicModule(ABC):
    @property
    @abstractmethod
    def name(self) -> str:
        """Short name, for example 'strings'."""

    @property
    @abstractmethod
    def description(self) -> str:
        """One line for people."""

    @property
    def requires_evidence(self) -> bool:
        """False for modules that look at the whole case."""
        return True

    def fits(self, kind: Kind) -> bool:
        """Whether it makes sense to run this module on such a file without being asked."""
        return True

    @abstractmethod
    def run(self, case_id: str, evidence_id: str | None, **options) -> dict[str, Any]:
        """Do the work, write the result into the case and return a short version of it."""


class FileModule(ForensicModule):
    """A module that looks at one file. A subclass only says what it sees.

    look() returns a dictionary for the result file. Three keys have a meaning everywhere:
    summary (one sentence), findings (see finding) and events (see event).
    """

    name = ""
    description = ""

    @abstractmethod
    def look(self, path: Path, out: Path, **options) -> dict[str, Any]:
        """Examine the file. Whatever gets recovered from it may be saved in the folder out."""

    def run(self, case_id: str, evidence_id: str | None, **options) -> dict[str, Any]:
        if not evidence_id:
            raise ValueError("Pick a piece of evidence first")
        path, case = evidence_file(evidence_id)
        folder = case / "artifacts" / self.name
        earlier = {file: file.stat().st_mtime_ns for file in (folder / evidence_id).rglob("*") if file.is_file()}
        try:
            seen = self.look(path, folder / evidence_id, **options)
        except Skip as reason:
            return {"status": "skipped", "reason": str(reason)}
        # What an earlier run recovered and this one did not would lie around without an explanation.
        for file, written in earlier.items():
            if file.is_file() and file.stat().st_mtime_ns == written:
                file.unlink()
        seen["findings"] = merged(seen.get("findings", []))
        result = folder / f"{evidence_id}.json"
        write_result(result, {"module": self.name, "evidence_id": evidence_id, "file": path.name, **seen})
        return {"status": "success", "summary": seen["summary"], "findings": seen["findings"], "output_file": str(result)}


def merged(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The same finding again and again becomes one that says how often."""
    unique: dict[str, dict[str, Any]] = {}
    for item in findings:
        known = unique.setdefault(item["title"], {**item, "times": 0})
        known["times"] += 1
    for item in unique.values():
        times = item.pop("times")
        if times > 1:
            item["why"] += f" This happened {times} times."
    return list(unique.values())


def evidence_file(evidence_id: str) -> tuple[Path, Path]:
    """The verified copy of a piece of evidence and the folder of its case."""
    settings = load_settings()
    with create_session_factory(settings.database_url)() as session:
        evidence = session.get(Evidence, evidence_id)
        if not evidence:
            raise ValueError(f"There is no evidence {evidence_id}")
        path, case = settings.vault_dir / evidence.path, settings.vault_dir / evidence.case_id
    if not path.is_file():
        raise FileNotFoundError(f"The stored copy is gone: {path}")
    return path, case


def write_result(path: Path, result: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, indent=1, default=str) + "\n", encoding="utf-8", errors="replace")


def finding(title: str, severity: str, why: str, *, time: str | None = None, where: str | None = None) -> dict[str, Any]:
    """Something an analyst should see first. Severity is low, medium, high or critical."""
    return {"title": title, "severity": severity, "why": why, "time": time, "where": where}


def event(time: str | None, what: str, kind: str, **more) -> dict[str, Any]:
    """Something that happened at a known moment, for the timeline."""
    return {"time": time, "what": what, "kind": kind, **more}


def moment(value: float | datetime | None) -> str | None:
    """A date the way it is written everywhere in a case: ISO 8601, in UTC."""
    if value is None:
        return None
    try:
        date = value if isinstance(value, datetime) else datetime.fromtimestamp(value, timezone.utc)
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        return date.astimezone(timezone.utc).isoformat(timespec="milliseconds" if date.microsecond else "seconds")
    except (ValueError, OverflowError, OSError):
        return None


def count(number: int, thing: str, things: str | None = None) -> str:
    return f"{number:,} {thing if number == 1 else things or thing + 's'}"


def short(text: str, limit: int = 120) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def kind_of(path: Path) -> Kind:
    return recognise(path)
