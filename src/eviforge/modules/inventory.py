from __future__ import annotations

import gzip
import struct
import tarfile
import zipfile
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, count, event, finding, moment
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.names import runs_when_opened, trick, visible

BOMB = 200


def zip_time(entry: zipfile.ZipInfo) -> tuple[str | None, bool]:
    """When a file in a ZIP was changed, and whether the time zone is known."""
    extra, at = entry.extra, 0
    while at + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, at)
        if tag == 0x5455 and size >= 5 and extra[at + 4] & 1:
            return moment(struct.unpack_from("<i", extra, at + 5)[0]), True
        at += 4 + size
    try:
        return moment(datetime(*entry.date_time, tzinfo=timezone.utc)), False
    except ValueError:
        return None, False


def members(path: Path, kind: Kind) -> Iterator[dict[str, Any]]:
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as pack:
            for entry in pack.infolist():
                changed, sure = zip_time(entry)
                yield {"path": entry.filename, "size": entry.file_size, "packed": entry.compress_size, "modified": changed,
                       "zone_known": sure, "is_dir": entry.is_dir(), "locked": bool(entry.flag_bits & 1)}
    elif kind.name in {"TAR archive", "Gzip archive", "Bzip2 archive", "XZ archive"}:
        try:
            with tarfile.open(path) as pack:
                for entry in pack:
                    yield {"path": entry.name, "size": entry.size, "modified": moment(entry.mtime), "zone_known": True, "is_dir": entry.isdir(),
                           "owner": entry.uname or str(entry.uid), "link_to": entry.linkname or None, "locked": False}
        except tarfile.ReadError:
            if kind.name == "Gzip archive":
                yield single_gzip(path)


def single_gzip(path: Path) -> dict[str, Any]:
    with path.open("rb") as file:
        head = file.read(1024)
        file.seek(-4, 2)
        size = struct.unpack("<I", file.read(4))[0]
    name = path.stem
    if head[3] & 8 and not head[3] & 4:
        name = head[10:].split(b"\0", 1)[0].decode("latin-1")
    changed = struct.unpack_from("<I", head, 4)[0]
    return {"path": name, "size": size, "modified": moment(changed) if changed else None, "zone_known": True, "is_dir": False, "locked": False}


class InventoryModule(FileModule):
    name = "inventory"
    description = "What the file is, and every file inside an archive"

    def look(self, path: Path, out: Path, limit: int = 20_000, **options) -> dict[str, Any]:
        kind, stat = recognise(path), path.stat()
        changed = moment(stat.st_mtime) if stat.st_mtime > 0 else None
        files = [{"path": path.name, "size": stat.st_size, "modified": changed, "is_dir": False, "kind": kind.name}]
        findings: list[dict[str, Any]] = []
        inside: list[dict[str, Any]] = []
        damaged = None
        if kind.family == "archive":
            try:
                for entry in members(path, kind):
                    if len(inside) >= limit:
                        break
                    inside.append(entry)
            except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, gzip.BadGzipFile, struct.error) as error:
                damaged = str(error)
            findings = self.judge(path, inside)
        events = [event(changed, f"{path.name} was last changed", "file")]
        events += [event(entry["modified"], f"{visible(entry['path'])} was last changed (in {path.name})", "file")
                   for entry in inside[:500] if entry["modified"] and not entry["is_dir"]]
        real = [entry for entry in inside if not entry["is_dir"]]
        summary = f"{kind.name}, {count(stat.st_size, 'byte')}"
        if kind.family == "archive":
            summary += f", with {count(len(real), 'file')} inside" if inside else ", but its contents cannot be listed"
        return {"summary": summary, "kind": kind.name, "file_count": 1 + len(real), "files": files + inside, "damaged": damaged,
                "findings": findings, "events": events}

    @staticmethod
    def judge(path: Path, inside: list[dict[str, Any]]) -> list[dict[str, Any]]:
        found = []
        escaping = [e["path"] for e in inside if ".." in e["path"].replace("\\", "/").split("/") or e["path"].startswith(("/", "\\")) or e["path"][1:3] == ":\\"]
        if escaping:
            found.append(finding(
                f"{path.name} tries to write outside its own folder", "high",
                f"The entry {visible(escaping[0])} would land somewhere else on the disk when a careless program unpacks it.", where=escaping[0]))
        for entry in inside:
            why = trick(entry["path"])
            if why:
                found.append(finding(f"{visible(entry['path'])} hides what it is", "high", f"Inside {path.name}, {why}.", where=entry["path"]))
        programs = [e["path"] for e in inside if runs_when_opened(e["path"]) and not trick(e["path"])]
        if programs:
            shown = ", ".join(visible(name) for name in programs[:5])
            found.append(finding(f"{path.name} carries {count(len(programs), 'file')} that can run", "medium", f"Opening one starts it: {shown}.", where=programs[0]))
        locked = sum(entry["locked"] for entry in inside)
        if locked:
            found.append(finding(
                f"{path.name} is locked with a password", "medium",
                "Mail filters cannot look into a locked archive, which is why malware is often sent in one. The names inside are still readable.", where=path.name))
        size, packed = sum(e["size"] for e in inside), path.stat().st_size
        if size > 1 << 30 and size > packed * BOMB:
            found.append(finding(
                f"{path.name} would grow {size // max(packed, 1):,} times when unpacked", "high",
                f"It holds {count(size, 'byte')} in {count(packed, 'byte')}. An archive like this is built to fill up a disk.", where=path.name))
        return found
