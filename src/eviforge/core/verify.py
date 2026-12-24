"""Looks for anything that does not fit: in an export, in its unpacked folder, in a custody log or in a case."""
from __future__ import annotations

import hashlib
import json
import re
import time
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO

from eviforge.core.custody import GENESIS_HASH, _canonical_json, compute_entry_hash
from eviforge.core.export import ABOUT, BLOCK, LOG, SUMS
from eviforge.core.models import AuditLog, Evidence, Job, JobStatus
from eviforge.core.workspace import Workspace
from eviforge.modules.base import count
from eviforge.modules.reports import WORDS, clock, custody_in_words

SUM_LINE = re.compile(r"(\\?)([0-9a-fA-F]{64}) [ *](.+)")
ESCAPED = {"\\\\": "\\", "\\n": "\n", "\\r": "\r"}
KEYS = ("ts", "actor", "action", "details", "prev_hash")
LARGEST_LIST = 256 << 20
LEFT_BY_COMPUTERS = {".DS_Store", "Thumbs.db", "desktop.ini"}
UNREADABLE = (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError, OSError)
# Whoever does one of these also writes it into the custody log. Older versions did not do that for downloads.
ALSO_IN_LOG = (WORDS.keys() | {"evidence.upload", "evidence.note", "event.remove"}) - {"evidence.download"}
A_MOMENT = timedelta(seconds=10)
Tell = Callable[[str], None]


class CannotCheck(Exception):
    """There is nothing here that could be checked. The text says why."""


@dataclass
class Check:
    """One thing that was looked at: what it says when everything fits, and otherwise every single problem."""

    what: str
    result: str = ""
    problems: list[str] = field(default_factory=list)


# The custody log

def read_log(data: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    """The entries of a custody log, and what is wrong with them. Every entry carries the hash of the one before."""
    entries, problems, before = [], [], GENESIS_HASH
    lines = data.split(b"\n")
    cut = lines.pop() if data.endswith(b"\n") or not data else lines[-1]
    for number, line in enumerate(lines, 1):
        try:
            entry = json.loads(line)
            body, known = {key: entry[key] for key in KEYS}, str(entry["entry_hash"])
            if not isinstance(body["details"], dict):
                raise TypeError
        except (KeyError, TypeError, ValueError):
            problems.append(f"Entry {number} is cut off in the middle" if cut and number == len(lines) else f"Entry {number} cannot be read")
            before = None
            continue
        action = str(body["action"])
        about = f"Entry {number} ({clock(body['ts'])}, {body['actor']}: {custody_in_words(action, body['details'], {}) if action in WORDS else action})"
        if compute_entry_hash(body) != known:
            problems.append(f"{about} was changed after it was written")
        elif len(entry) != len(KEYS) + 1 or _canonical_json(entry).encode("utf-8", "replace") != line.rstrip(b"\r"):
            problems.append(f"{about} contains something that its hash does not cover")
        if before is not None and body["prev_hash"] != before:
            problems.append(f"{about} does not follow the entry in front of it. Something was removed, added or moved there")
        before = known
        entries.append(body | {"entry_hash": known, "number": number})
    return entries, problems


def _chain(entries: list[dict[str, Any]], problems: list[str]) -> Check:
    if not entries and not problems:
        return Check("Custody log", problems=["The log is empty or missing"])
    span = f", from {clock(entries[0]['ts'])} to {clock(entries[-1]['ts'])}" if entries else ""
    return Check("Custody log", f"{count(len(entries), 'entry', 'entries')}{span}, none changed", problems)


def check_log(path: Path) -> Iterator[Check]:
    check = _chain(*read_log(path.read_bytes()))
    check.result += ". Whether more entries followed, only the export or the case can tell"
    yield check


def _added(entries: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(entry["details"].get("evidence_id")): entry["details"] for entry in entries if entry["action"] == "evidence.ingest"}


# An export

class Pack:
    """An export, zipped or unpacked."""

    def __init__(self, place: Path):
        self.zip, self.twice = None, []
        try:
            if place.is_dir():
                self.files: dict[str, Any] = {path.relative_to(place).as_posix(): path for path in sorted(place.rglob("*")) if path.is_file() and path.name not in LEFT_BY_COMPUTERS}
                return
            self.zip = zipfile.ZipFile(place)
        except zipfile.BadZipFile:
            raise CannotCheck(f"{place} cannot be read as a ZIP. It is damaged, incomplete or something else") from None
        except OSError as error:
            raise CannotCheck(f"{place} cannot be read: {error.strerror or error}") from None
        known = [entry for entry in self.zip.infolist() if not entry.is_dir()]
        if any(entry.flag_bits & 1 for entry in known):
            raise CannotCheck(f"{place} is locked with a password. Unpack it first and check the folder")
        self.files = {entry.filename: entry for entry in known}
        self.twice = [name for name, times in Counter(entry.filename for entry in known).items() if times > 1]

    def open(self, name: str) -> BinaryIO:
        return self.zip.open(self.files[name]) if self.zip else self.files[name].open("rb")

    def text(self, name: str) -> bytes:
        """A list or a log. Nothing when it is missing or too damaged to read."""
        try:
            with self.open(name) as file:
                data = file.read(LARGEST_LIST + 1)
        except (KeyError, *UNREADABLE):
            return b""
        return data if len(data) <= LARGEST_LIST else b""

    def digest(self, name: str) -> str | None:
        """The SHA-256 of a file, or None when it cannot be read to its end."""
        sha = hashlib.sha256()
        try:
            with self.open(name) as file:
                while block := file.read(BLOCK):
                    sha.update(block)
        except UNREADABLE:
            return None
        return sha.hexdigest()


def _sums(data: bytes) -> tuple[dict[str, str], list[str]]:
    listed, problems = {}, []
    for number, line in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
        match = SUM_LINE.fullmatch(line.rstrip("\r"))
        if match:
            name = re.sub(r"\\[\\nr]", lambda mark: ESCAPED[mark.group()], match[3]) if match[1] else match[3]
            if name in listed:
                problems.append(f"{SUMS} lists {name} twice")
            listed[name] = match[2].lower()
        elif line.strip():
            problems.append(f"Line {number} of {SUMS} is not a checksum")
    return listed, problems


def _escapes(name: str) -> bool:
    return name.startswith(("/", "\\")) or ".." in re.split(r"[\\/]", name) or name[1:2] == ":"


def check_export(place: Path, tell: Tell = lambda name: None) -> Iterator[Check]:
    pack = Pack(place)
    if SUMS not in pack.files and LOG not in pack.files:
        raise CannotCheck(f"{place} is not an export of EviForge. It has neither {SUMS} nor {LOG}")
    listed, problems = _sums(pack.text(SUMS))
    if not listed:
        problems.insert(0, f"{SUMS} is missing or damaged, so the files cannot be compared with anything")
    problems += [f"{name} is in the ZIP twice, and nobody can say which one counts" for name in pack.twice]
    problems += [f"{name} would land outside the folder when the ZIP is unpacked" for name in pack.files if pack.zip and _escapes(name)]
    digests: dict[str, str | None] = {}
    for name in sorted(listed.keys() | pack.files.keys() - {SUMS}):
        if name not in pack.files:
            problems.append(f"{name} is missing")
            continue
        tell(name)
        digests[name] = pack.digest(name)
        if digests[name] is None:
            problems.append(f"{name} is damaged and cannot be read to its end")
        elif name not in listed:
            problems += [f"{name} was not part of the export"] if listed else []
        elif digests[name] != listed[name]:
            problems.append(f"{name} was changed")
    yield Check("Files", f"{count(len(listed), 'file')}, none changed", problems)

    entries, broken = read_log(pack.text(LOG))
    try:
        about = json.loads(pack.text(ABOUT))
        exhibits = {str(item["id"]): item for item in about["exhibits"]}
    except (AttributeError, KeyError, TypeError, ValueError):
        about, exhibits = {}, None
    chain = _chain(entries, broken)
    if entries and about:
        chain.problems += _end_of_log(entries, about)
    yield chain
    yield _exhibits(exhibits, _added(entries), digests)


def _end_of_log(entries: list[dict[str, Any]], about: dict[str, Any]) -> list[str]:
    """A chain that was cut at its end is still a good chain. But the export knows how long it was."""
    known, there = about.get("custody"), entries[-1]["number"]
    if isinstance(known, dict) and known.get("last"):
        if entries[-1]["entry_hash"] == known["last"]:
            return []
        wanted = known.get("entries")
        return [f"The log ends after {count(there, 'entry', 'entries')}, but the export was made with {wanted}" if isinstance(wanted, int) and there < wanted else "The log does not end with the entry that the export was made with"]
    if any(entry["action"] == "case.export" and str(entry["ts"]) <= str(about.get("exported")) for entry in entries):
        return []
    return ["The log ends before the export was made, because the entry about the export itself is missing"]


def _exhibits(exhibits: dict[str, dict[str, Any]] | None, added: dict[str, dict[str, Any]], digests: dict[str, str | None]) -> Check:
    if exhibits is None:
        return Check("Exhibits", problems=[f"{ABOUT} is missing or damaged, so the exhibits cannot be compared with the custody log"])
    problems, copies = [], {name.split("/")[1].split("-")[0].lstrip("0"): digest for name, digest in digests.items() if name.startswith("evidence/")}
    for number, item in exhibits.items():
        name, noted = f"Exhibit {item.get('number')}, {item.get('file')},", added.get(number)
        copy = copies.get(str(item.get("number")))
        if not noted:
            problems.append(f"{name} has no entry in the custody log")
            continue
        if noted.get("sha256") != item.get("sha256"):
            problems.append(f"{name} has another SHA-256 in the custody log than in {ABOUT}")
        if copy and copy != noted.get("sha256"):
            problems.append(f"{name} is not the file that was added to the case")
    problems += [f"The custody log knows {noted.get('filename')}, but {ABOUT} does not" for number, noted in added.items() if number not in exhibits]
    return Check("Exhibits", f"{count(len(exhibits), 'exhibit')}, as noted in the custody log, " + (f"with {count(len(copies), 'copy', 'copies')} of the evidence" if copies else "without copies of the evidence"), problems)


# A case

def _settled(log: Path) -> bytes:
    """The log as it is once nobody is in the middle of writing a line."""
    data = b""
    for _ in range(10):
        data = log.read_bytes() if log.is_file() else b""
        if not data or data.endswith(b"\n"):
            break
        time.sleep(0.1)
    return data


def _when(text: Any) -> datetime | None:
    try:
        date = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return date if date.tzinfo else None


def check_case(workspace: Workspace, case_id: str, tell: Tell = lambda name: None) -> Iterator[Check]:
    """Hash every stored copy again and hold the custody log against the database."""
    entries, broken = read_log(_settled(workspace.folder(case_id) / LOG))
    with workspace.session() as db:
        exhibits = [(number, row.id, workspace.settings.vault_dir / row.path, row.sha256) for number, row in enumerate(db.query(Evidence).filter_by(case_id=case_id).order_by(Evidence.ingested_at, Evidence.id), 1)]
        known = [at for (at,) in db.query(Job.completed_at).filter(Job.case_id == case_id, Job.status == JobStatus.COMPLETED) if at]
        known += [at for (at,) in db.query(AuditLog.ts).filter(AuditLog.case_id == case_id, AuditLog.action.in_(ALSO_IN_LOG))]
    added, copies, notes = _added(entries), [], []
    for number, evidence_id, path, sha256 in exhibits:
        name, noted = f"Exhibit {number}, {path.name},", added.pop(evidence_id, None)
        if not noted:
            notes.append(f"{name} has no entry in the custody log")
        elif noted.get("sha256") != sha256:
            notes.append(f"{name} has another SHA-256 in the database than in the custody log")
        tell(path.name)
        try:
            with path.open("rb") as file:
                now = hashlib.file_digest(file, "sha256").hexdigest()
        except FileNotFoundError:
            copies.append(f"{name} is missing: {path}")
        except OSError as error:
            copies.append(f"{name} cannot be read: {error.strerror or error}")
        else:
            if now != (noted or {}).get("sha256", sha256):
                copies.append(f"{name} is not the file that was added any more")
    yield Check("Copies", f"{count(len(exhibits), 'copy', 'copies')} hashed again, none changed", copies)

    chain, last = _chain(entries, broken), _when(entries[-1]["ts"]) if entries else None
    if last and known and max(known) > last + A_MOMENT:
        chain.problems.append(f"The log ends at {clock(last)}, but the case went on until {clock(max(known))}. The entries after that are missing")
    chain.problems += notes + [f"The custody log knows {noted.get('filename')}, but the case does not" for noted in added.values()]
    yield chain
