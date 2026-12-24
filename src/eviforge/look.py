"""Examines files on the spot. There is no server and no case, and nothing is kept."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from collections import Counter
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from eviforge import __version__
from eviforge.config import load_settings
from eviforge.core.crew import work
from eviforge.core.ingest import calculate_hashes
from eviforge.core.problem import Problem
from eviforge.core.workspace import GAP, Workspace, passing, readable
from eviforge.modules.base import Skip, count, merged
from eviforge.modules.kinds import recognise
from eviforge.modules.reports import LEVELS
from eviforge.modules.values import host_of, is_ordinary, is_outside, values_in
from eviforge.worker import MODULE_REGISTRY, _time_limit, plan

# From this size on, every module gets a process of its own.
LARGE = 2 << 20
Tell = Callable[[int, int, str], None]


def look(paths: list[Path], *, level: str = "low", first: bool = False, tell: Tell = lambda done, all, name: None) -> dict[str, Any]:
    """Run every module that fits over every file. With first=True the first finding of that level is enough."""
    files, problems = _sorted_out(paths)
    folder = Path(tempfile.mkdtemp(prefix="eviforge-look-"))
    tasks = [(number, names) for number, item in enumerate(files) for names in _portions(item)]
    try:
        with closing(work([lambda number=number, names=names: _examine(files[number]["path"], names, folder) for number, names in tasks])) as results:
            for done, (task, result, problem) in enumerate(results, 1):
                number, names = tasks[task]
                files[number]["seen"] |= result if result else {name: {"status": "failed", "summary": problem} for name in names}
                tell(done, len(tasks), files[number]["file"])
                if first and any(_counts(item, level) for seen in (result or {}).values() for item in seen.get("findings", [])):
                    break
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return _put_together(files, problems, level)


def look_and_report(paths: list[Path], target: Path, *, level: str = "low", tell: Tell = lambda done, all, name: None) -> dict[str, Any]:
    """The same, through a temporary case, so that everything the report says about copies and custody is true."""
    files, problems = _sorted_out(paths)
    if not files:
        raise Problem("There is nothing to report. " + " ".join(problems))
    if not target.absolute().parent.is_dir() or target.is_dir():
        raise Problem(f"The report cannot be written to {target}. " + ("That is a folder" if target.is_dir() else f"There is no folder {target.parent}"))
    size, free, rules = sum(item["size"] for item in files), shutil.disk_usage(tempfile.gettempdir()).free, load_settings().data_dir / "rules"
    if size * 2 > free:
        raise Problem(f"The report needs room for a copy of every file, but {tempfile.gettempdir()} has only {free:,} bytes left. Set TMPDIR to a folder with more room")
    with passing("eviforge-look-") as workspace:
        if rules.is_dir():
            (workspace.settings.data_dir / "rules").symlink_to(rules)
        name = files[0]["path"].name if len(files) == 1 else count(len(files), "file")
        case = workspace.new_case(f"A look at {name}"[:200], "Made by “eviforge look”. The case was temporary and is gone, so keep the files themselves.")
        for item in files:
            item["exhibit"] = workspace.add(case["id"], item["path"].absolute())
        jobs = [job for item in files for job in workspace.queue(case["id"], item["exhibit"]["id"], workspace.to_do(case["id"], item["exhibit"]["id"]))]
        owners, done = {item["exhibit"]["id"]: item for item in files}, []

        def finished(job: dict[str, Any]) -> None:
            done.append(job)
            item = owners[job["evidence_id"]]
            item["seen"][job["module"]] = _from_case(workspace, case["id"], job)
            tell(len(done), len(jobs), item["file"])

        workspace.run(jobs, finished)
        for item in files:
            item["seen"]["hashes"] = {"md5": item["exhibit"]["md5"], "sha256": item["exhibit"]["sha256"]}
        report = workspace.report(case["id"])
        part = target.with_name(target.name + ".part")
        try:
            shutil.copyfile(report, part)
            part.replace(target)
        except OSError as error:
            part.unlink(missing_ok=True)
            raise Problem(f"The report cannot be written to {target}: {error.strerror or error}") from None
    return _put_together(files, problems, level)


def _sorted_out(paths: list[Path]) -> tuple[list[dict[str, Any]], list[str]]:
    files, problems = [], []
    for path in dict.fromkeys(paths):
        try:
            readable(path)
            kind = recognise(path)
            files.append({"file": str(path), "path": path, "kind": kind.name, "size": path.stat().st_size, "plan": [name for name in plan(kind) if hasattr(MODULE_REGISTRY[name], "look")], "seen": {}})
        except Problem as problem:
            problems.append(str(problem))
    return files, problems


def _portions(item: dict[str, Any]) -> list[list[str]]:
    names = ["hashes", *item["plan"]]
    return [names] if item["size"] < LARGE else [[name] for name in names]


def _examine(path: Path, names: list[str], folder: Path) -> dict[str, dict[str, Any]]:
    return {name: _hashes(path) if name == "hashes" else _module(path, name, folder) for name in names}


def _hashes(path: Path) -> dict[str, str]:
    md5, sha256 = calculate_hashes(path)
    return {"md5": md5, "sha256": sha256}


def _module(path: Path, name: str, folder: Path) -> dict[str, Any]:
    out = Path(tempfile.mkdtemp(dir=folder))
    try:
        with _time_limit(int(os.getenv("EVIFORGE_JOB_TIMEOUT_SECONDS", "900"))):
            seen = MODULE_REGISTRY[name]().look(path, out / "saved")
        return _seen(seen["summary"], seen | {"findings": merged(seen.get("findings", []))}, out / "saved")
    except Skip as reason:
        return _skipped(str(reason))
    except MemoryError:
        return {"status": "failed", "summary": "This file needs more memory than the limit allows. EVIFORGE_JOB_MAX_MB raises it."}
    except Exception as error:
        return {"status": "failed", "summary": str(error) or type(error).__name__}
    finally:
        shutil.rmtree(out, ignore_errors=True)


def _from_case(workspace: Workspace, case_id: str, job: dict[str, Any]) -> dict[str, Any]:
    if job["error"]:
        return {"status": "failed", "summary": job["error"]}
    if job["skipped"]:
        return _skipped(job["summary"])
    results = workspace.folder(case_id) / "artifacts"
    path = next((path for path in job["output_files"] if path.endswith(".json")), None)
    return _seen(job["summary"], json.loads((results / path).read_text(encoding="utf-8")) if path else {}, results / job["module"] / job["evidence_id"])


def _seen(summary: str, seen: dict[str, Any], saved: Path) -> dict[str, Any]:
    gap = "it is damaged, so its contents could not be listed completely" if seen.get("damaged") else "its contents could not be listed" if "cannot be listed" in summary else None
    # text.txt is what could be read in a document. It did not come back from anywhere.
    return {"status": "done", "summary": summary, "findings": seen.get("findings", []), "events": seen.get("events", []), "gap": gap, "saved": sum(path.is_file() and path.name != "text.txt" for path in saved.rglob("*"))}


def _skipped(reason: str) -> dict[str, Any]:
    return {"status": "skipped", "summary": reason, "gap": reason if GAP.search(reason) else None}


def _counts(item: dict[str, Any], level: str) -> bool:
    return LEVELS.index(item["severity"]) <= LEVELS.index(level)


def _put_together(files: list[dict[str, Any]], problems: list[str], level: str) -> dict[str, Any]:
    shown = []
    for item in files:
        hashes, seen = item["seen"].pop("hashes", {}), {name: item["seen"][name] for name in item["plan"] if name in item["seen"]}
        findings = [{"severity": row["severity"], "title": row["title"], "why": row["why"], "time": row.get("time"), "place": row.get("where"), "module": name} for name, result in seen.items() for row in result.get("findings", []) if _counts(row, level)]
        events = [{"time": row["time"], "kind": row.get("kind", "file"), "what": row["what"], "detail": row.get("detail"), "zone_known": row.get("zone_known", True), "module": name}
                  for name, result in seen.items() for row in result.get("events", []) if row.get("time") and row.get("what")]
        findings.sort(key=lambda row: (LEVELS.index(row["severity"]), row["time"] or "9"))
        events.sort(key=lambda row: row["time"])
        failed = {name: result["summary"] for name, result in seen.items() if result["status"] == "failed"}
        if "status" in hashes:
            failed, hashes = {"hashes": hashes["summary"]} | failed, {}
        problems += [f"{item['file']}: {name} could not finish. {why}" for name, why in failed.items()]
        # A reader that is not installed is missing for all files alike, so saying it once is enough.
        problems += [result["gap"] if "Install it with" in result["gap"] else f"{item['file']}: {result['gap']}" for result in seen.values() if result.get("gap")]
        shown.append({"file": item["file"], "kind": item["kind"], "size": item["size"], **hashes, "findings": findings, "events": events, "recovered": sum(result.get("saved", 0) for result in seen.values()),
                      "modules": {name: {"status": result["status"], "summary": result["summary"]} for name, result in seen.items()}})
    levels = Counter(row["severity"] for item in shown for row in item["findings"])
    return {"eviforge": __version__, "examined": datetime.now(timezone.utc).isoformat(timespec="seconds"), "files": shown, "findings": levels.total(), "levels": {name: levels[name] for name in LEVELS if levels[name]}, "problems": list(dict.fromkeys(problems))}


# The moments that matter

WEIGHT = {"attack": 5, "login": 4, "run": 4, "download": 4, "account": 4, "note": 4, "usb": 3, "mail": 3, "web": 2, "network": 2, "windows": 2}
WORTH = {"critical": 6, "high": 4, "medium": 2, "low": 1}
NEAR = timedelta(minutes=10)


def moments(findings: list[dict[str, Any]], events: list[dict[str, Any]], most: int = 12) -> list[dict[str, Any]]:
    """The few events that explain the findings, because they happen at the same time or share an address, a domain or a file name. The oldest comes first."""
    marks = [(WORTH[row["severity"]], _marks(row["title"], row["why"], row["place"]) | _file_name(row["place"]), _date(row["time"]), _source(row)) for row in findings]
    known: dict[tuple[Any, str], dict[str, Any]] = {}
    for row in events:
        if row["kind"] == "file" and row["what"].endswith(" was last changed"):
            continue
        same = known.setdefault((_source(row), row["what"]), {**row, "times": 0, "until": None, "worth": 0})
        same["times"] += 1
        same["until"] = row["time"] if same["times"] > 1 else None
        same["worth"] = max(same["worth"], _worth(row, marks))
    chosen = sorted((row for row in known.values() if row["worth"] > 3), key=lambda row: (-row["worth"], row["time"]))[:most]
    return sorted(chosen, key=lambda row: row["time"])


def _source(row: dict[str, Any]) -> Any:
    return row.get("file") or row.get("evidence_id")


def _worth(event: dict[str, Any], marks: list[tuple[int, set[str], datetime | None, Any]]) -> int:
    base, at, text, best = WEIGHT.get(event["kind"], 0), _date(event["time"]), f"{event['what']} {event.get('detail') or ''}", 0
    mine = _marks(text)
    for worth, shared, time, source in marks:
        away = abs(at - time) if at and time else None
        if away is not None and away < timedelta(seconds=1) and source == _source(event):
            best = max(best, worth + 3)
        elif shared & mine or any(mark in text for mark in shared):
            best = max(best, worth + (away is not None and away <= NEAR))
        elif base > 2 and away is not None and away <= NEAR:
            best = max(best, worth // 2)
    return base + best


def _marks(*texts: str | None) -> set[str]:
    """What two texts can have in common: addresses on the internet, domains, accounts and hashes."""
    found = {(kind, value) for text in texts if text for kind, value in values_in(text)}
    return {value for kind, value in found if (is_outside(value) if kind == "ip" else not is_ordinary(host_of(value) if kind == "url" else value.rsplit("@", 1)[-1]))}


def _file_name(place: str | None) -> set[str]:
    return {place} if place and len(place) > 5 and "." in place and " " not in place else set()


def _date(text: str | None) -> datetime | None:
    try:
        date = datetime.fromisoformat(text or "")
    except ValueError:
        return None
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)
