"""A case as one ZIP that anybody can check, even without EviForge: sha256sum -c SHA256SUMS."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from eviforge.config import Settings
from eviforge.core.copies import what_changed
from eviforge.core.models import Case, Evidence, Finding
from eviforge.core.workspace import finding_in_words, numbers_of, storable
from eviforge.modules.reports import ReportModule
from eviforge.modules.timeline import TimelineModule, safe_cell

SUMS, LOG, ABOUT = "SHA256SUMS", "chain_of_custody.log", "case.json"
COLUMNS = {"number": "Exhibit", "file": "File", "kind": "Kind", "size": "Size", "sha256": "SHA-256", "md5": "MD5", "added": "Added"}
BLOCK = 1 << 20
# Windows cannot unpack these, and not every sha256sum reads them back. The exhibit list keeps the real name.
UNPORTABLE = re.compile(r"[\\\x00-\x1f\x7f]")


def file_name(case_name: str) -> str:
    return (re.sub(r"[^\w-]+", "-", case_name).strip("-")[:60] or "case") + ".zip"


def sum_line(digest: str, name: str) -> str:
    """A line the way sha256sum writes it: a backslash in front says that the name contains a written-out line break or backslash."""
    written = name.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
    return ("" if written == name else "\\") + f"{digest}  {written}\n"


def whole_lines(log: Path) -> bytes:
    """The custody log without a line that somebody is writing at this moment."""
    data = log.read_bytes() if log.is_file() else b""
    return data[: data.rfind(b"\n") + 1]


def _last_hash(lines: bytes) -> str | None:
    try:
        return json.loads(lines.splitlines()[-1])["entry_hash"]
    except (IndexError, KeyError, TypeError, ValueError):
        return None


def _exhibits(db: Session, case_id: str, numbers: dict[str, int]) -> list[dict[str, Any]]:
    rows = db.query(Evidence).filter_by(case_id=case_id).order_by(Evidence.ingested_at, Evidence.id)
    return [{"number": numbers[row.id], "id": row.id, "file": Path(row.path).name, "kind": row.kind, "size": row.size_bytes, "added": row.ingested_at.isoformat(), "sha256": row.sha256, "md5": row.md5,
             "note": row.note, "origin": row.origin} for row in rows]


def _table(exhibits: list[dict[str, Any]]) -> str:
    table = io.StringIO()
    rows = csv.writer(table)
    rows.writerow(COLUMNS.values())
    rows.writerows([safe_cell(item[key]) for key in COLUMNS] for item in exhibits)
    return table.getvalue()


def write_export(db: Session, settings: Settings, case: Case, target: Path, *, by: str, evidence: bool = False) -> dict[str, Any]:
    """Write report, timeline, findings, results, custody log and, if wanted, the evidence into target.

    Put case.export into the custody log first. The export then shows its own entry, and a log that ends earlier was cut off.
    """
    root = settings.vault_dir / case.id
    if evidence:
        # A changed copy becomes a finding, so it has to be noticed before the report is written.
        for row in db.query(Evidence).filter_by(case_id=case.id).all():
            if (settings.vault_dir / row.path).is_file():
                what_changed(db, settings, row, by)
    report = Path(ReportModule().run(case.id)["output_file"])
    TimelineModule().run(case.id)
    numbers = numbers_of(db, case.id)
    exhibits, log = _exhibits(db, case.id, numbers), whole_lines(root / LOG)
    custody = {"entries": log.count(b"\n"), "last": _last_hash(log)}
    about = {"id": case.id, "name": case.name, "note": case.note, "opened": case.created_at.isoformat(), "exported": datetime.now(timezone.utc).isoformat(), "by": by, "custody": custody, "exhibits": exhibits}
    findings = [finding_in_words(row, numbers) for row in db.query(Finding).filter_by(case_id=case.id)]
    texts = {ABOUT: json.dumps(about, ensure_ascii=False, indent=1), "findings.json": json.dumps(findings, ensure_ascii=False, indent=1), "exhibits.csv": _table(exhibits), LOG: log}

    results = root / "artifacts"
    files = {"report.html": report, "timeline.csv": results / "timeline" / "timeline.csv"}
    files |= {f"results/{path.relative_to(results).as_posix()}": path for path in sorted(results.rglob("*")) if path.is_file() and path.relative_to(results).parts[0] not in {"reports", "timeline"}}
    if evidence:
        files |= {f"evidence/{numbers[path.parent.name]:03d}-{path.name}": path for path in sorted((root / "evidence").glob("*/*")) if path.parent.name in numbers}

    part = target.with_name(target.name + ".part")
    try:
        sums = _pack(part, texts, files)
        os.replace(part, target)
    finally:
        part.unlink(missing_ok=True)
    return {"path": target, "files": len(sums), "size": target.stat().st_size, **custody}


def _pack(target: Path, texts: dict[str, str | bytes], files: dict[str, Path]) -> dict[str, str]:
    sums: dict[str, str] = {}
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as pack:
        for name, text in texts.items():
            data = text if isinstance(text, bytes) else text.encode("utf-8", "replace")
            pack.writestr(name, data)
            sums[name] = hashlib.sha256(data).hexdigest()
        for place, path in files.items():
            name, sha = _free(UNPORTABLE.sub("_", storable(place)), sums), hashlib.sha256()
            try:
                # A ZIP knows no date before 1980, and evidence may have any date.
                about, source = zipfile.ZipInfo.from_file(path, name, strict_timestamps=False), path.open("rb")
            except FileNotFoundError:
                # A module that runs again at this moment replaces its results.
                continue
            about.compress_type = zipfile.ZIP_DEFLATED
            with source, pack.open(about, "w", force_zip64=True) as copy:
                while block := source.read(BLOCK):
                    sha.update(block)
                    copy.write(block)
            sums[about.filename] = sha.hexdigest()
        pack.writestr(SUMS, "".join(sum_line(digest, name) for name, digest in sorted(sums.items())).encode("utf-8", "replace"))
    return sums


def _free(name: str, taken: dict[str, str]) -> str:
    """Two names that differ only in bytes that nobody can read would otherwise become one."""
    number, free = 2, name
    while free in taken:
        free, number = f"{name}-{number}", number + 1
    return free
