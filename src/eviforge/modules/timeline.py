from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from eviforge.config import load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.models import Event, Evidence
from eviforge.modules.base import ForensicModule, count, write_result

# The columns that Timesketch and most spreadsheets expect.
COLUMNS = ["message", "datetime", "timestamp_desc", "source", "file", "detail", "time_zone_known"]


def safe_cell(value: Any) -> Any:
    """A spreadsheet runs a cell that starts with = or +. Evidence must not be able to do that."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def write_csv(path: Path, events: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", errors="replace", newline="") as file:
        table = csv.writer(file)
        table.writerow(COLUMNS)
        for item in events:
            table.writerow([safe_cell(item[key]) for key in ("what", "time", "kind", "module", "file", "detail")] + ["yes" if item["zone_known"] else "no"])


def events_of(case_id: str) -> list[dict[str, Any]]:
    """Everything that happened in a case, oldest first."""
    with create_session_factory(load_settings().database_url)() as session:
        names = {row.id: Path(row.path).name for row in session.query(Evidence).filter_by(case_id=case_id)}
        rows = session.query(Event).filter_by(case_id=case_id).order_by(Event.time, Event.id)
        return [{"time": row.time, "what": row.what, "kind": row.kind, "module": row.module or "by hand", "evidence_id": row.evidence_id, "file": names.get(row.evidence_id, ""),
                 "detail": row.detail, "zone_known": row.zone_known is not False} for row in rows]


class TimelineModule(ForensicModule):
    name = "timeline"
    description = "Everything that happened in the case, in order, as JSON and CSV"
    requires_evidence = False

    def run(self, case_id: str, evidence_id: str | None = None, **options) -> dict[str, Any]:
        folder = load_settings().vault_dir / case_id / "artifacts" / "timeline"
        events = events_of(case_id)
        summary = f"{count(len(events), 'event')}, {events[0]['time'][:10]} to {events[-1]['time'][:10]}" if events else "No events yet. Examine some evidence first"
        write_result(folder / "timeline.json", {"module": self.name, "summary": summary, "events_count": len(events), "timeline": events})
        write_csv(folder / "timeline.csv", events)
        return {"status": "success", "summary": summary, "count": len(events), "findings": [], "output_file": str(folder / "timeline.json"),
                "output_files": [str(folder / "timeline.csv")]}
