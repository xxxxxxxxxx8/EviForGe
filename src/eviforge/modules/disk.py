from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, event, finding, short
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.names import runs_when_opened, trick, visible
from eviforge.modules.volumes import LOCKED, Damaged, Entry, Volume, Window, open_image, open_volume, partitions, volume_name

MOST_LISTED = 20_000
MOST_EVENTS = 2_000
BIGGEST = 64 << 20
ROOM = 512 << 20
HASHED = 1 << 30


class DiskModule(FileModule):
    name = "disk"
    description = "Files on a disk image or USB stick, including deleted ones"

    def fits(self, kind: Kind) -> bool:
        return kind.family == "disk" or kind.name == "EnCase disk image"

    def look(self, path: Path, out: Path, take: list[str] | None = None, **options) -> dict[str, Any]:
        if not self.fits(kind := recognise(path)):
            raise Skip(f"Not a disk image that this module can read: {kind.name}")
        image = open_image(path)
        try:
            return self.walk(image, path, out, set(take or []))
        finally:
            image.close()

    def walk(self, image, path: Path, out: Path, take: set[str]) -> dict[str, Any]:
        table = partitions(image)
        volumes, files, saved, findings, events = [], [], [], [], []
        hashed = room = 0
        for number, part in enumerate(table or [{"type": "", "start": 0, "size": image.size, "name": ""}], 1):
            disk = Window(image, part["start"], part["size"])
            about = {"number": number, **part, "file_system": volume_name(disk), "files": 0, "deleted": 0}
            volumes.append(about)
            if about["file_system"] in [name for _, _, name in LOCKED]:
                findings.append(finding(f"Partition {number} of {path.name} is {about['file_system']}", "medium", "Nobody can read it without the password or the recovery key.", where=f"byte {part['start']:,}"))
            try:
                volume = open_volume(disk)
                if not volume:
                    continue
                for entry in volume.files():
                    about["deleted" if entry.deleted else "files"] += 1
                    known = {"partition": number, "path": entry.path, "size": entry.size, "folder": entry.folder, "deleted": entry.deleted, "made": entry.made, "changed": entry.changed, "opened": entry.opened}
                    known |= {key: value for key, value in (("state", entry.state), ("origin", entry.origin)) if value}
                    if not entry.folder and entry.size:
                        wanted = entry.path in take
                        if (wanted or entry.deleted and (entry.pieces or entry.data) and entry.state != "overwritten" and entry.size <= BIGGEST and len(saved) < 500) and room + entry.size <= ROOM:
                            room += entry.size
                            saved.append(self.save(volume, entry, out, len(saved) + 1))
                            known |= {"sha256": saved[-1]["sha256"], "saved_as": saved[-1]["saved_as"]}
                        elif not entry.deleted and entry.size <= BIGGEST and hashed + entry.size <= HASHED:
                            hashed += entry.size
                            known["sha256"] = self.digest(volume, entry)
                    if len(files) < MOST_LISTED or entry.deleted:
                        files.append(known)
                    if not entry.deleted:
                        findings += self.strange(entry)
                    events += self.dates(entry, volume)
                about |= {"file_system": volume.name, "label": volume.label}
            except Damaged as error:
                about["error"] = str(error)
                findings.append(finding(f"Partition {number} of {path.name} is damaged", "medium", f"{error}. Reading stopped there, so files may be missing.", where=f"byte {part['start']:,}"))
        found_again = [item for item in saved if item["deleted"]]
        if found_again:
            names = ", ".join(item["path"].rsplit("/", 1)[-1] for item in found_again[:5])
            findings.insert(0, finding(f"{count(len(found_again), 'deleted file')} came back from {path.name}", "medium", f"Somebody deleted {names}{' and more' if len(found_again) > 5 else ''}. The contents were still on the disk and are saved with the result.", where=found_again[0]["path"]))
        for start, size in self.gaps(image, table):
            findings.append(finding(f"{path.name} holds data outside its partitions", "low", f"{size / 1e6:,.1f} MB lie where no file system looks. Things can be hidden there.", where=f"byte {start:,}"))
        checksum = self.checksum(image)
        if checksum and not checksum["fits"]:
            findings.insert(0, finding(f"{path.name} was changed after it was made", "critical", f"The image says its MD5 is {checksum['written']}, but the data give {checksum['counted']}.", where=path.name))
        total, gone = sum(volume["files"] for volume in volumes), sum(volume["deleted"] for volume in volumes)
        systems = ", ".join(dict.fromkeys(volume["file_system"] or volume["type"] or "unknown" for volume in volumes))
        return {"summary": f"{count(len(volumes), 'partition')} ({systems}), {count(total, 'file')}, {gone:,} deleted, {len(found_again)} recovered", "volumes": volumes, "checksum": checksum, "files_count": total + gone,
                "limit_reached": total + gone > len(files), "files": files, "recovered": saved, "findings": findings,
                "events": sorted(sorted(events, key=lambda item: (item.pop("rank"), item["time"]), reverse=True)[:MOST_EVENTS], key=lambda item: item["time"])}

    @staticmethod
    def save(volume: Volume, entry: Entry, out: Path, number: int) -> dict[str, Any]:
        out.mkdir(parents=True, exist_ok=True)
        name = f"{number:03d}-" + (re.sub(r"[^\w.+-]+", "_", entry.name)[-80:].lstrip(".") or "file")
        sha, size = hashlib.sha256(), 0
        with (out / name).open("wb") as file:
            for block in volume.content(entry):
                file.write(block)
                sha.update(block)
                size += len(block)
        return {"path": entry.path, "saved_as": f"{out.name}/{name}", "size": size, "sha256": sha.hexdigest(), "deleted": entry.deleted, "state": entry.state or "whole"}

    @staticmethod
    def digest(volume: Volume, entry: Entry) -> str:
        sha = hashlib.sha256()
        for block in volume.content(entry):
            sha.update(block)
        return sha.hexdigest()

    @staticmethod
    def strange(entry: Entry) -> list[dict[str, Any]]:
        found, why = [], trick(entry.name)
        if why and not entry.folder:
            found.append(finding(f"{visible(entry.name)} is not what it seems", "high", f"{why[0].upper()}{why[1:]}. It lies on the disk as {short(visible(entry.path), 200)}.", time=entry.made, where=entry.path))
        if entry.path.lower() == "autorun.inf":
            found.append(finding("The disk starts a program by itself", "medium", "autorun.inf tells old versions of Windows what to run when the disk is plugged in.", time=entry.changed, where=entry.path))
        if entry.origin and runs_when_opened(entry.name):
            found.append(finding(f"{entry.name} came from the internet", "medium", f"Windows noted where it was downloaded: {short(entry.origin, 200)}", time=entry.made, where=entry.path))
        return found

    @staticmethod
    def dates(entry: Entry, volume: Volume) -> list[dict[str, Any]]:
        more = {} if volume.zone_known else {"zone_known": False}
        rank = 2 if entry.deleted else 0 if entry.folder else 1
        found = []
        if entry.made:
            found.append({**event(entry.made, f"{entry.name} was made on the disk" + (" and later deleted" if entry.deleted else ""), "file", detail=entry.path, **more), "rank": rank})
        if entry.changed and entry.changed != entry.made and not entry.folder:
            found.append({**event(entry.changed, f"{entry.name} was {'deleted' if entry.state == 'only the name is left' else 'changed'}", "file", detail=entry.path, **more), "rank": rank})
        now = datetime.now(timezone.utc).isoformat()
        return [item for item in found if "1990" < item["time"] < now]

    @staticmethod
    def gaps(image, table: list[dict[str, Any]]) -> list[tuple[int, int]]:
        """Stretches of at least a megabyte between and behind the partitions that are not empty."""
        found, at = [], 1 << 20
        for start, end in [(part["start"], part["start"] + part["size"]) for part in table] + ([(image.size - 34 * 512, image.size)] if table else []):
            if start - at >= 1 << 20 and any(any(image.read(place, 4096)) for place in range(at, start, max(4096, (start - at) // 256))):
                found.append((at, start - at))
            at = max(at, end)
        return found

    @staticmethod
    def checksum(image) -> dict[str, Any] | None:
        if not image.checksum:
            return None
        md5 = hashlib.md5(usedforsecurity=False)
        for at in range(0, image.size, 1 << 20):
            md5.update(image.read(at, 1 << 20))
        return {"written": image.checksum, "counted": md5.hexdigest(), "fits": md5.hexdigest() == image.checksum}
