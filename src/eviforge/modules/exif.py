from __future__ import annotations

import json
import logging
import shutil
import struct
import subprocess
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, event, finding, moment, short
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.office import properties_of

NOISE = ("MakerNote", "Thumbnail", "JPEGInterchange", "Filename", "PrintIM", "InteroperabilityOffset", "ExifOffset", "UserComment")
CLOCKS = ("EXIF DateTimeOriginal", "EXIF DateTimeDigitized", "Image DateTime")


def picture_date(text: str) -> str | None:
    """Cameras write 2026:03:14 02:11:00, in local time and without saying which."""
    try:
        return datetime.strptime(text.strip()[:19], "%Y:%m:%d %H:%M:%S").isoformat()
    except ValueError:
        return None


def pdf_date(text: str) -> str | None:
    text = text.removeprefix("D:").replace("'", "")
    for size, pattern in ((19, "%Y%m%d%H%M%S%z"), (14, "%Y%m%d%H%M%S"), (12, "%Y%m%d%H%M"), (8, "%Y%m%d")):
        try:
            return moment(datetime.strptime(text[:size].replace("Z0000", "+0000").replace("Z", "+0000"), pattern))
        except ValueError:
            continue
    return None


def degrees(tag, reference) -> float | None:
    try:
        whole, minutes, seconds = (float(value.num) / float(value.den or 1) for value in tag.values)
    except (AttributeError, TypeError, ValueError, ZeroDivisionError):
        return None
    value = whole + minutes / 60 + seconds / 3600
    return round(-value if str(reference).strip().upper() in ("S", "W") else value, 6)


def png_texts(path: Path) -> dict[str, str]:
    found = {}
    with path.open("rb") as file:
        file.seek(8)
        while len(head := file.read(8)) == 8:
            size, tag = struct.unpack(">I4s", head)
            if tag in (b"tEXt", b"zTXt", b"iTXt") and size < 1 << 20:
                key, _, value = file.read(size).partition(b"\0")
                try:
                    if tag == b"zTXt":
                        value = zlib.decompressobj().decompress(value[1:], 1 << 20)
                    elif tag == b"iTXt":
                        packed, value = value[0], value[2:].split(b"\0", 2)[-1]
                        value = zlib.decompressobj().decompress(value, 1 << 20) if packed else value
                except (zlib.error, IndexError):
                    continue
                found[key.decode("latin-1")] = short(value.decode("utf-8", "replace"), 2000)
                file.seek(4, 1)
            else:
                file.seek(size + 4, 1)
    return found


class ExifModule(FileModule):
    name = "exif"
    description = "What a picture or document says about its author, device, place and date"

    def fits(self, kind: Kind) -> bool:
        return kind.family in {"picture", "pdf", "office", "media"}

    def look(self, path: Path, out: Path, **options) -> dict[str, Any]:
        kind = recognise(path)
        tags: dict[str, str] = {}
        findings, events, place = [], [], None
        if kind.family == "picture":
            place = self.picture(path, kind, tags, findings, events)
        elif kind.family == "pdf":
            self.pdf(path, tags, events)
        elif kind.family == "office":
            self.office(path, kind, tags, events)
        extra = self.exiftool(path)
        if not tags and not extra:
            raise Skip(f"A {kind.name} without any details in it" if kind.family in {"picture", "pdf", "office"} else "Not a picture or a document")
        parts = [tags[name] for name in ("Image Make", "Image Model", "creator", "Author", "Producer", "Application") if tags.get(name)]
        summary = f"{count(len(tags) or len(extra), 'detail')}" + (f": {short(', '.join(dict.fromkeys(parts)), 80)}" if parts else "") + (", with the place" if place else "")
        return {"summary": summary, "tags": tags, "place": place, "exiftool": extra, "findings": findings, "events": events}

    @staticmethod
    def picture(path, kind, tags, findings, events) -> dict[str, float] | None:
        try:
            import exifread
        except ImportError:
            raise Skip("The reader for picture details is missing. Install it with: pip install ExifRead") from None
        logging.getLogger("exifread").setLevel(logging.CRITICAL)
        with path.open("rb") as file:
            try:
                raw = exifread.process_file(file, details=False)
            except Exception:
                raw = {}
        tags.update({name: short(value, 500) for name, value in raw.items() if not any(noise in name for noise in NOISE) and str(value).strip()})
        if kind.name == "PNG picture":
            tags.update(png_texts(path))
        taken = next((date for name in CLOCKS if (date := picture_date(tags.get(name, "")))), None)
        camera = " ".join(dict.fromkeys(tags.get(name, "") for name in ("Image Make", "Image Model") if tags.get(name)))
        if taken:
            events.append(event(taken, f"{path.name} was taken" + (f" with a {camera}" if camera else ""), "picture", zone_known=False))
        north, east = (degrees(raw.get(f"GPS GPS{name}"), raw.get(f"GPS GPS{name}Ref")) for name in ("Latitude", "Longitude"))
        if north is None or east is None or (north, east) == (0, 0):
            return None
        findings.append(finding(
            f"{path.name} says where it was taken", "low",
            f"The place is {abs(north)}° {'north' if north >= 0 else 'south'}, {abs(east)}° {'east' if east >= 0 else 'west'}" + (f", on {taken[:10]}." if taken else "."), time=taken, where=f"{north}, {east}"))
        return {"latitude": north, "longitude": east}

    @staticmethod
    def pdf(path, tags, events) -> None:
        try:
            from pypdf import PdfReader
        except ImportError:
            raise Skip("The reader for PDF files is missing. Install it with: pip install pypdf") from None
        try:
            reader = PdfReader(str(path), strict=False)
            tags.update({key.lstrip("/"): short(value, 500) for key, value in (reader.metadata or {}).items() if value})
            tags["Pages"] = str(len(reader.pages))
        except Exception:
            return
        for name, what in (("CreationDate", "was made"), ("ModDate", "was changed")):
            if date := pdf_date(tags.get(name, "")):
                tags[name] = date
                events.append(event(date, f"{path.name} {what}" + (f" by {tags['Author']}" if tags.get("Author") else ""), "document"))

    @staticmethod
    def office(path, kind, tags, events) -> None:
        if kind.name == "Old Office document":
            try:
                import olefile

                with olefile.OleFileIO(str(path)) as box:
                    info = box.get_metadata()
                for name in ("title", "subject", "author", "last_saved_by", "company", "creating_application", "create_time", "last_saved_time", "last_printed", "num_pages", "template"):
                    value = getattr(info, name, None)
                    if value:
                        tags[name] = moment(value) if isinstance(value, datetime) else short(value.decode("cp1252", "replace") if isinstance(value, bytes) else value, 500)
            except (ImportError, OSError):
                return
            made, saved, who = tags.get("create_time"), tags.get("last_saved_time"), tags.get("last_saved_by") or tags.get("author")
        else:
            tags.update({name: short(value, 500) for name, value in properties_of(path).items()})
            made, saved, who = tags.get("created") or tags.get("creation-date"), tags.get("modified") or tags.get("date"), tags.get("lastModifiedBy") or tags.get("creator")
        for date, what in ((made, "was made"), (saved, "was saved")):
            if date and date[:1].isdigit():
                events.append(event(date.replace("Z", "+00:00"), f"{path.name} {what}" + (f" by {who}" if who else ""), "document"))

    @staticmethod
    def exiftool(path: Path) -> dict[str, Any]:
        """ExifTool knows many more formats. Its list is added when it is installed."""
        program = shutil.which("exiftool")
        if not program:
            return {}
        try:
            done = subprocess.run([program, "-j", "-n", str(path)], capture_output=True, text=True, timeout=60)
            found = json.loads(done.stdout or "[{}]")[0]
        except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
            return {}
        return {name: value for name, value in found.items() if not name.startswith(("File", "Directory", "SourceFile", "ExifTool"))}
