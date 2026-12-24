from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, event, evidence_file, finding, short
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.names import runs_when_opened, safe_name, trick, visible
from eviforge.modules.volumes import IN_ONE_PIECE, LOCKED, Damaged, Entry, Volume, Window, open_image, open_volume, partitions, volume_name

MOST_LISTED = 20_000
MOST_EVENTS = 2_000
MOST_SAVED = 500
BIGGEST = 64 << 20
ROOM = 512 << 20
ROOM_FOR_WANTED = 4 << 30
HASHED = 1 << 30
# Unpacking a compressed file takes about this much longer than reading a plain one.
SLOWER = 20


class DiskModule(FileModule):
    name = "disk"
    description = "Files on a disk image or USB stick, including deleted ones"

    def fits(self, kind: Kind) -> bool:
        return kind.family in ("disk", "image")

    def run(self, case_id: str, evidence_id: str | None, take: list[str] | str | None = None, **options) -> dict[str, Any]:
        """Files that somebody asked for once stay with the result when the disk is examined again."""
        wanted = [take] if isinstance(take, str) else [str(name) for name in take or []]
        if evidence_id:
            earlier = evidence_file(evidence_id)[1] / "artifacts" / self.name / f"{evidence_id}.json"
            try:
                wanted += json.loads(earlier.read_text(encoding="utf-8"))["asked_for"]
            except (OSError, ValueError, KeyError, TypeError):
                pass
        return super().run(case_id, evidence_id, take=wanted, **options)

    def look(self, path: Path, out: Path, take: list[str] | str | None = None, **options) -> dict[str, Any]:
        """With take, the named files are saved as well, although nobody deleted them. A folder brings everything in it."""
        if not self.fits(kind := recognise(path)):
            raise Skip(f"Not a disk image that this module can read: {kind.name}")
        if kind.family == "image" and kind.name != "EnCase disk image":
            return self.foreign(kind, path)
        image = open_image(path)
        try:
            return self.walk(image, path, out, {name.strip("/") for name in ([take] if isinstance(take, str) else map(str, take or []))} - {""})
        finally:
            image.close()

    def walk(self, image, path: Path, out: Path, take: set[str]) -> dict[str, Any]:
        table = partitions(image)
        volumes, files, saved, findings, events, sums, came = [], [], [], [], [], {}, []
        hashed = room = taken = listed = lost = unhashed = 0
        # Recovered files must never fill up the disk of whoever examines them.
        free = shutil.disk_usage(path.parent).free // 2
        missing = set(take)
        for number, part in enumerate(table or [{"type": "", "start": 0, "size": image.size, "name": ""}], 1):
            disk = Window(image, part["start"], part["size"])
            mended = not volume_name(disk) and disk.mend()
            about = {"number": number, **part, "file_system": volume_name(disk), "files": 0, "folders": 0, "deleted": 0}
            volumes.append(about)
            where = f"byte {part['start']:,}"
            behind = part["start"] + part["size"] - image.size
            if behind > 0:
                missing_part = "lies behind the end of the image" if behind >= part["size"] else f"should go on for {behind / 1e6:,.1f} MB behind the end of the image"
                findings.append(finding(f"Partition {number} of {path.name} is cut off", "medium", f"The image is not complete. This partition {missing_part}. Files that lie there cannot be read.", where=where))
            if mended:
                findings.append(finding(f"The first sector of partition {number} of {path.name} is destroyed", "medium", "Windows cannot open it any more. Its files were read with the copy of that sector. Somebody may have wanted to hide them.", where=where))
            if about["file_system"] in [name for _, _, name in LOCKED]:
                findings.append(finding(f"Partition {number} of {path.name} is {about['file_system']}", "medium", "Nobody can read it without the password or the recovery key.", where=where))
                continue
            try:
                volume = open_volume(disk)
            except Damaged as error:
                about["error"] = str(error)
                findings.append(finding(f"Partition {number} of {path.name} is damaged", "medium", f"{error}. Its files could not be listed.", where=where))
                continue
            if not volume:
                self.not_read(about, disk, path, findings, where)
                continue
            for entry in volume.files():
                known = {"partition": number, "path": entry.path, "size": entry.size, "folder": entry.folder, "deleted": entry.deleted, "made": entry.made, "changed": entry.changed, "opened": entry.opened}
                known |= {key: value for key, value in (("state", entry.state), ("origin", entry.origin), ("link_to", entry.link), ("closed", entry.sealed)) if value}
                about["deleted" if entry.deleted and not entry.folder else "folders" if entry.folder else "files"] += 1
                chosen = self.chosen(entry.path, take)
                missing -= chosen
                if not entry.folder and entry.size and not entry.sealed:
                    wanted = bool(chosen) and taken + entry.size <= min(ROOM_FOR_WANTED, free)
                    if entry.same in sums:
                        known |= sums[entry.same]
                    elif wanted or entry.deleted and entry.state != "overwritten" and (entry.pieces or entry.data) and entry.size <= BIGGEST and room + entry.size <= min(ROOM, free) and len(saved) < MOST_SAVED:
                        if wanted:
                            taken += entry.size
                        else:
                            room += entry.size
                        copy = self.save(volume, entry, out, len(saved) + 1)
                        if copy["size"]:
                            saved.append(copy)
                            known |= {key: copy[key] for key in ("sha256", "saved_as", "state")}
                    elif not entry.deleted and entry.size <= BIGGEST and hashed < HASHED:
                        hashed += entry.size * (SLOWER if entry.portion else 1)
                        sha256, size = self.digest(volume, entry)
                        known |= {"sha256": sha256} if size == entry.size else {"state": "not all of it can be read"}
                    elif not entry.deleted:
                        unhashed += 1
                    if entry.same and "sha256" in known:
                        sums[entry.same] = {key: known[key] for key in ("sha256", "saved_as", "state") if key in known}
                if entry.deleted and lost < MOST_LISTED or not entry.deleted and listed < MOST_LISTED:
                    files.append(known)
                    lost, listed = lost + entry.deleted, listed + (not entry.deleted)
                findings += self.strange(entry)
                if entry.origin and not entry.deleted and runs_when_opened(entry.name):
                    came.append(entry)
                events += self.dates(entry)
            about |= {"file_system": volume.name, "label": volume.label}
            if volume.problem:
                about["error"] = volume.problem
                findings.append(finding(f"Partition {number} of {path.name} is damaged", "medium", f"{volume.problem}. Reading stopped there, so files may be missing.", where=where))
            if volume.cut_off:
                about["cut_off"] = True
        findings += self.from_the_internet(came, path)
        found_again = [item for item in saved if item["deleted"]]
        if found_again:
            findings.insert(0, self.came_back(found_again, path))
        for start, size in self.gaps(image, table):
            findings.append(finding(f"{path.name} holds data outside its partitions", "low", f"{size / 1e6:,.1f} MB lie where no file system looks. Things can be hidden there.", where=f"byte {start:,}"))
        checksum = self.checksum(image)
        if image.unreadable:
            findings.insert(0, finding(f"Parts of {path.name} cannot be unpacked", "medium", f"{count(image.unreadable, 'read')} hit a damaged piece. Such pieces count as empty here, so files may be wrong or missing.", where=path.name))
        if checksum and not checksum["fits"]:
            findings.insert(0, finding(f"{path.name} does not match its own checksum", "critical", f"The image says its MD5 is {checksum['written']}, but the data give {checksum['counted']}. It was changed or damaged after it was made.", where=path.name))
        total, gone = sum(volume["files"] for volume in volumes), sum(volume["deleted"] for volume in volumes)
        systems = ", ".join(dict.fromkeys(volume["file_system"] or volume["type"] or "unknown" for volume in volumes))
        summary = f"{count(len(volumes), 'partition')} ({systems}), {count(total, 'file')}, {gone:,} deleted, {len(found_again):,} recovered"
        if take:
            summary += f", {len(saved) - len(found_again):,} taken" + (f", {count(len(missing), 'name')} not found" if missing else "")
        return {"summary": summary, "volumes": volumes, "checksum": checksum, "files_count": total + gone, "limit_reached": listed >= MOST_LISTED or lost >= MOST_LISTED or any(volume.get("cut_off") for volume in volumes),
                "not_hashed": unhashed, "asked_for": sorted(take), "not_found": sorted(missing), "files": files, "recovered": saved, "findings": findings,
                "events": sorted(sorted(events, key=lambda item: (item.pop("rank"), item["time"]), reverse=True)[:MOST_EVENTS], key=lambda item: item["time"])}

    @staticmethod
    def foreign(kind: Kind, path: Path) -> dict[str, Any]:
        """Says that nobody looked inside, because silence would read like an all-clear."""
        how = f"qemu-img convert -O raw {path.name} disk.raw" if kind.name in {"VMware disk", "QEMU disk", "Hyper-V disk", "VirtualBox disk"} else ""
        advice = f"Turn it into a raw image first, for example with {how}, and add that one." if how else "Open it with a program for this format, or copy its files out and add them."
        return {"summary": f"{kind.name}, was not examined", "volumes": [], "files": [], "recovered": [], "events": [],
                "findings": [finding(f"The files in {path.name} were not examined", "low", f"EviForge does not read this format ({kind.name}). {advice}", where=path.name)]}

    @staticmethod
    def chosen(path: str, take: set[str]) -> set[str]:
        """The names from the wish list that this path fulfils, its own or that of a folder above it."""
        if not take:
            return set()
        parts = path.split("/")
        return take & {"/".join(parts[:end]) for end in range(1, len(parts) + 1)}

    @staticmethod
    def not_read(about: dict[str, Any], disk: Window, path: Path, findings: list[dict[str, Any]], where: str) -> None:
        """A partition that nobody looked into must not pass for an empty one."""
        system, kind = about["file_system"], about["type"]
        if "Linux swap" in (system, kind) or kind == "Microsoft reserved" or not any(any(disk.read(at, 4096)) for at in range(0, disk.size, max(4096, disk.size // 256))):
            return
        about["error"] = "EviForge cannot list the files in it"
        why = f"It holds {system}, and EviForge cannot list the files in it. Open it with another tool." if system else f"{f'The partition table calls it {kind}, but' if kind else 'There is data, but'} no file system that EviForge knows begins there. The carve module may still find files in it."
        findings.append(finding(f"Partition {about['number']} of {path.name} was not examined", "low", why, where=where))

    @staticmethod
    def came_back(items: list[dict[str, Any]], path: Path) -> dict[str, Any]:
        whole = [item for item in items if item["state"] in ("whole", IN_ONE_PIECE)]
        names = ", ".join(visible(item["path"].rsplit("/", 1)[-1]) for item in (whole or items)[:5])
        why = f"Somebody deleted {names}{' and more' if len(items) > 5 else ''}. What was still on the disk is saved with the result."
        if len(whole) < len(items):
            why += f" {len(items) - len(whole):,} of them {'is' if len(items) - len(whole) == 1 else 'are'} not complete or may hold parts of other files. The list says which."
        if any(item["state"] == IN_ONE_PIECE for item in items):
            why += " This file system forgets in how many pieces a file lay, so open each one before you rely on it."
        return finding(f"{count(len(items), 'deleted file')} came back from {path.name}", "medium", why, where=(whole or items)[0]["path"])

    @staticmethod
    def from_the_internet(entries: list[Entry], path: Path) -> list[dict[str, Any]]:
        if len(entries) <= 5:
            return [finding(f"{visible(entry.name)} came from the internet", "medium", f"Windows noted where it was downloaded: {short(visible(entry.origin), 200)}", time=entry.made, where=entry.path) for entry in entries]
        names = ", ".join(f"{visible(entry.name)} from {short(visible(entry.origin), 100)}" for entry in entries[:5])
        return [finding(f"{count(len(entries), 'program')} on {path.name} came from the internet", "medium", f"Windows noted where they were downloaded: {names} and more. The list of files names them all.", where=entries[0].path)]

    @staticmethod
    def save(volume: Volume, entry: Entry, out: Path, number: int) -> dict[str, Any]:
        out.mkdir(parents=True, exist_ok=True)
        name = f"{number:03d}-{safe_name(entry.name)}"
        sha, size = hashlib.sha256(), 0
        with (out / name).open("wb") as file:
            for block in volume.content(entry):
                file.write(block)
                sha.update(block)
                size += len(block)
        if not size:
            (out / name).unlink()
        state = entry.state or "whole"
        return {"path": entry.path, "saved_as": f"{out.name}/{name}", "size": size, "sha256": sha.hexdigest(), "deleted": entry.deleted, "state": "not all of it can be read" if state == "whole" and size < entry.size else state}

    @staticmethod
    def digest(volume: Volume, entry: Entry) -> tuple[str, int]:
        sha, size = hashlib.sha256(), 0
        for block in volume.content(entry):
            sha.update(block)
            size += len(block)
        return sha.hexdigest(), size

    @staticmethod
    def strange(entry: Entry) -> list[dict[str, Any]]:
        found, why = [], trick(entry.name)
        if why and not entry.folder:
            found.append(finding(f"{visible(entry.name)} is not what it seems", "high", f"{why[0].upper()}{why[1:]}. It lies on the disk as {short(visible(entry.path), 200)}.", time=entry.made, where=entry.path))
        if entry.path.lower() == "autorun.inf" and not entry.folder:
            found.append(finding("The disk starts a program by itself", "medium", "autorun.inf tells old versions of Windows what to run when the disk is plugged in.", time=entry.changed, where=entry.path))
        return found

    @staticmethod
    def dates(entry: Entry) -> list[dict[str, Any]]:
        rank = 2 if entry.deleted else 0 if entry.folder else 1
        found, name = [], visible(entry.name)
        if entry.made:
            found.append((entry.made, f"{name} was made on the disk" + (" and later deleted" if entry.deleted else "")))
        if entry.changed and entry.changed != entry.made and not entry.folder:
            found.append((entry.changed, f"{name} was {'deleted' if entry.state == 'only the name is left' else 'changed'}"))
        now = datetime.now(timezone.utc).isoformat()
        # FAT and some cameras write local time without a zone.
        return [{**event(time, what, "file", detail=entry.path, zone_known=time.endswith("+00:00")), "rank": rank} for time, what in found if "1990" < time < now]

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
