from __future__ import annotations

import base64
import re
from bisect import bisect_right
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from itertools import accumulate, islice
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from eviforge import __version__
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.custody import LOG_CHANGED, UNREADABLE, iter_entries, verify_chain
from eviforge.core.db import create_session_factory, get_setting
from eviforge.core.indexer import threads
from eviforge.core.models import Case, Evidence, Finding, FindingStatus, Job, JobStatus
from eviforge.modules.base import ForensicModule, count
from eviforge.modules.timeline import events_of

FONTS = Path(__file__).resolve().parents[1] / "api" / "static" / "fonts"
LEVELS = ("critical", "high", "medium", "low")
MOST_EVENTS = 250
AROUND = timedelta(minutes=10)
WORDS = {
    "case.create": "Opened the case", "case.change": "Changed the case", "case.sample": "Opened the sample case", "case.report": "Opened the report", "case.export": "Exported the case",
    "evidence.ingest": "Added {filename}", "evidence.note": "Changed the note about {filename}", "evidence.examine": "Had {filename} examined", "evidence.download": "Downloaded {filename}",
    "evidence.changed": "Noticed that the stored copy of {filename} is no longer the file that was added",
    "job.enqueue": "Started {module}", "job.complete": "{module} finished", "job.failed": "{module} failed", "finding.change": "Marked “{title}” as {status}", "finding.add": "Wrote down “{title}”",
    "event.add": "Added “{what}” to the timeline", "event.remove": "Took “{what}” off the timeline", "watchlist.add": "Put {value} on the watchlist", "watchlist.remove": "Took {value} off the watchlist",
    "privacy.request": "Wrote down a request to {provider}", "privacy.change": "Marked the request to {provider} as {status}", "privacy.attachment": "Attached {filename} to the request to {provider}",
    LOG_CHANGED: "Noticed that somebody removed or added entries before this one", UNREADABLE: "This entry cannot be read",
}


def clock(text: Any) -> str:
    text = text.isoformat() if isinstance(text, datetime) else str(text or "")
    return re.sub(r"T(\d\d:\d\d:\d\d).*", r" \1", text)


def bytes_in_words(size: int) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1000 or unit == "GB":
            return f"{size:,.0f} {unit}" if unit == "bytes" or size >= 100 else f"{size:.1f} {unit}"
        size /= 1000
    return ""


def custody_in_words(action: str, details: dict[str, Any], names: dict[str, str]) -> str:
    known = defaultdict(lambda: "something", {key: str(value) for key, value in details.items()})
    known["status"] = known["status"].replace("_", " ")
    known["filename"] = known.get("filename") or names.get(details.get("evidence_id", ""), "a file")
    text = WORDS.get(action, action).format_map(known)
    if action == "case.change":
        text = " and ".join(_changes(details)) or text
    elif action == "job.complete" and details.get("status") == "SKIPPED":
        text = f"{known['module']} had nothing to read in {names.get(details.get('evidence_id', ''), 'the case')}"
    elif action.startswith("job.") and details.get("evidence_id"):
        text += f" with {names.get(details['evidence_id'], 'a file')}"
    if details.get("error"):
        text += f": {str(details['error']).splitlines()[0][:200]}"
    return text


def _changes(details: dict[str, Any]) -> list[str]:
    found = [f"Renamed the case to “{details['name']}”"] if details.get("name") else []
    found += ["Changed the note of the case"] if "note" in details else []
    found += ["Closed the case" if details["closed"] else "Opened the case again"] if "closed" in details else []
    return [text if not index else text[0].lower() + text[1:] for index, text in enumerate(found)]


def custody_of(case_id: str, names: dict[str, str]) -> dict[str, Any]:
    log = load_settings().vault_dir / case_id / "chain_of_custody.log"
    entries, last = [], ""
    try:
        for entry in iter_entries(log):
            last = entry.entry_hash
            entries.append({"time": entry.ts, "who": entry.actor, "action": entry.action, "what": custody_in_words(entry.action, entry.details, names), "hash": entry.entry_hash})
        whole, reason = verify_chain(log)
    except (ValueError, KeyError):
        whole, reason = False, f"entry {len(entries) + 1} cannot be read"
    return {"whole": whole, "reason": reason, "entries": entries, "last": last}


def font_rules() -> str:
    found = []
    for family, weight, file in (("Barlow", 400, "barlow-regular"), ("Barlow", 600, "barlow-semibold"), ("Barlow Condensed", 600, "barlowcondensed-semibold")):
        path = FONTS / f"{file}.woff2"
        if path.is_file():
            data = base64.b64encode(path.read_bytes()).decode()
            found.append(f'@font-face {{ font-family: "{family}"; font-weight: {weight}; src: url(data:font/woff2;base64,{data}) format("woff2") }}')
    return "\n".join(found)


def closest(events: list[dict[str, Any]], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """When there are too many events for paper: those within ten minutes of a finding, then the first ones."""
    if len(events) <= MOST_EVENTS:
        return events
    windows = []
    for item in findings:
        try:
            date = datetime.fromisoformat(item["time"] or "").replace(tzinfo=None)
            windows.append(((date - AROUND).isoformat(), (date + AROUND).isoformat()))
        except (OverflowError, ValueError):
            continue
    # Sorted once, so that every event only has to look at the last window that is open by then.
    starts, ends = [start for start, _ in sorted(windows)], list(accumulate((end for _, end in sorted(windows)), max))

    def is_near(time: str) -> bool:
        open_by_then = bisect_right(starts, time)
        return open_by_then > 0 and time <= ends[open_by_then - 1]

    near = list(islice((event for event in events if is_near(event["time"][:19])), MOST_EVENTS))
    return near or events[:MOST_EVENTS]


class ReportModule(ForensicModule):
    name = "report"
    description = "A report of the whole case for reading and printing"
    requires_evidence = False

    def run(self, case_id: str, evidence_id: str | None = None, **options) -> dict[str, Any]:
        settings = load_settings()
        with create_session_factory(settings.database_url)() as session:
            case = session.get(Case, case_id)
            if not case:
                raise ValueError(f"There is no case {case_id}")
            evidence = session.query(Evidence).filter_by(case_id=case_id).order_by(Evidence.ingested_at, Evidence.id).all()
            findings = session.query(Finding).filter_by(case_id=case_id).all()
            jobs = session.query(Job).filter_by(case_id=case_id).all()
            ack, shared = get_setting(session, "authorization_ack"), threads(session, case_id, 40)
        numbers = {row.id: number for number, row in enumerate(evidence, 1)}
        names = {row.id: Path(row.path).name for row in evidence}
        tried: dict[str, dict[str, bool]] = defaultdict(dict)
        for job in sorted(jobs, key=lambda job: job.created_at):
            if job.evidence_id and '"skipped"' not in (job.result_preview_json or "") and job.status in (JobStatus.COMPLETED, JobStatus.FAILED):
                tried[job.evidence_id][job.tool_name] = job.status == JobStatus.COMPLETED

        rows = [{"title": row.title, "why": row.description or "", "severity": row.severity.value, "time": row.time, "place": row.place, "note": row.note,
                 "number": numbers.get(row.evidence_id), "confirmed": row.status == FindingStatus.TRIAGED, "dismissed": row.status == FindingStatus.CLOSED} for row in findings]
        rows.sort(key=lambda item: (LEVELS.index(item["severity"]), item["time"] or "9", item["number"] or 0))
        open_rows = [item for item in rows if not item["dismissed"]]
        levels = Counter(item["severity"] for item in open_rows)
        events = events_of(case_id)
        shown = [{**item, "number": numbers.get(item["evidence_id"])} for item in closest(events, open_rows)]
        now = datetime.now(timezone.utc)

        pages = Environment(loader=FileSystemLoader(Path(__file__).parent), autoescape=True, trim_blocks=True, lstrip_blocks=True)
        pages.filters["clock"] = clock
        page = pages.get_template("report.html").render(
            case={"name": case.name, "note": case.note, "opened": case.created_at, "closed": case.closed_at}, written=now, version=__version__, fonts=font_rules(),
            total_size=bytes_in_words(sum(row.size_bytes for row in evidence)), levels=[(level, levels[level]) for level in LEVELS if levels[level]],
            findings=open_rows, dismissed=[item for item in rows if item["dismissed"]], events=shown, events_total=len(events), span=(events[0]["time"], events[-1]["time"]) if events else None,
            threads=[{**item, "numbers": sorted(numbers[place] for place in item["evidence"] if place in numbers)} for item in shared], ack=ack, ack_text=ACK_TEXT,
            exhibits=[{"number": numbers[row.id], "name": names[row.id], "kind": row.kind or "File", "size": bytes_in_words(row.size_bytes), "added": row.ingested_at, "origin": row.origin, "note": row.note,
                       "sha256": row.sha256, "md5": row.md5, "modules": [name for name, fine in tried[row.id].items() if fine], "failed": [name for name, fine in tried[row.id].items() if not fine]} for row in evidence],
            custody=custody_of(case_id, names))
        folder = settings.vault_dir / case_id / "artifacts" / "reports"
        folder.mkdir(parents=True, exist_ok=True)
        file = folder / f"report-{now:%Y%m%d-%H%M%S}.html"
        file.write_text(page, encoding="utf-8", errors="replace")
        return {"status": "success", "summary": f"{count(len(open_rows), 'finding')}, {count(len(evidence), 'exhibit')}, {count(len(events), 'event')}", "findings": [], "output_file": str(file)}
