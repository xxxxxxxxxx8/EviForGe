from __future__ import annotations

import hashlib
import mmap
import re
import struct
import zlib
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, finding
from eviforge.modules.kinds import Kind, recognise

FOUND_AT = re.compile(
    rb"\xff\xd8\xff[\xc0-\xfe]|\x89PNG\r\n\x1a\n|GIF8[79]a|%PDF-1|%PDF-2|PK\x03\x04|SQLite format 3\0|MZ|\x7fELF[\x01\x02][\x01\x02]\x01|RIFF....(?:WAVE|WEBP|AVI )|7z\xbc\xaf\x27\x1c|ElfFile\0|regf|"
    rb"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1|\x30\x26\xb2\x75\x8e\x66\xcf\x11|ftyp|moov|mdat|wide", re.S)
BOXES = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"udta", b"uuid", b"pnot", b"PICT", b"moof", b"mfra", b"sidx", b"styp", b"meta"}


def jpeg(data, at: int, end: int) -> int | None:
    here = at + 2
    while here + 4 <= end:
        if data[here] != 0xFF:
            return None
        marker = data[here + 1]
        if marker == 0xD9:
            return here + 2
        if marker == 0xFF:
            here += 1
        elif marker == 0xDA:
            here += 2 + struct.unpack_from(">H", data, here + 2)[0]
            while True:
                here = data.find(b"\xff", here, end)
                if here < 0 or here + 1 >= end:
                    return None
                if data[here + 1] == 0 or 0xD0 <= data[here + 1] <= 0xD7:
                    here += 2
                else:
                    break
        elif marker in (0x01, *range(0xD0, 0xD8)):
            here += 2
        else:
            here += 2 + struct.unpack_from(">H", data, here + 2)[0]
    return None


def png(data, at: int, end: int) -> int | None:
    here = at + 8
    while here + 12 <= end:
        size, tag = struct.unpack_from(">I4s", data, here)
        if not tag.isalpha() or here + 12 + size > end:
            return None
        here += 12 + size
        if tag == b"IEND":
            return here
    return None


def gif(data, at: int, end: int) -> int | None:
    if at + 13 > end:
        return None
    flags = data[at + 10]
    here = at + 13 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
    while here < end:
        block = data[here]
        if block == 0x3B:
            return here + 1
        if block == 0x21:
            here += 2
        elif block == 0x2C and here + 10 <= end:
            flags = data[here + 9]
            here += 11 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
        else:
            return None
        while here < end and data[here]:
            here += 1 + data[here]
        here += 1
    return None


def pdf(data, at: int, end: int) -> int | None:
    stop = data.find(b"%PDF-", at + 5, end)
    last = data.rfind(b"%%EOF", at, stop if stop > 0 else min(end, at + (200 << 20)))
    if last < 0:
        return None
    last += 5
    while last < end and data[last] in b"\r\n":
        last += 1
    return last


def zipped(data, at: int, end: int) -> int | None:
    here = at
    while True:
        here = data.find(b"PK\x05\x06", here + 4, end)
        if here < 0 or here + 22 > end:
            return None
        size, start, comment = struct.unpack_from("<IIH", data, here + 12)
        if here - size - start == at:
            return min(end, here + 22 + comment)


def sqlite(data, at: int, end: int) -> int | None:
    page, pages = struct.unpack_from(">H", data, at + 16)[0], struct.unpack_from(">I", data, at + 28)[0]
    page = 65536 if page == 1 else page
    if page < 512 or page & (page - 1) or not pages:
        return None
    return at + page * pages


def windows(data, at: int, end: int) -> int | None:
    if at + 64 > end:
        return None
    header = at + struct.unpack_from("<I", data, at + 60)[0]
    if not at + 64 <= header < min(end - 300, at + 4096) or data[header:header + 4] != b"PE\0\0":
        return None
    sections, optional = struct.unpack_from("<H", data, header + 6)[0], struct.unpack_from("<H", data, header + 20)[0]
    table, size = header + 24 + optional, 0
    for number in range(min(sections, 96)):
        if table + 40 * number + 24 > end:
            break
        raw, start = struct.unpack_from("<II", data, table + 40 * number + 16)
        size = max(size, raw + start)
    return at + size if size else None


def linux(data, at: int, end: int) -> int | None:
    if at + 64 > end:
        return None
    order = "<" if data[at + 5] == 1 else ">"
    if data[at + 4] == 2:
        start, each, number = struct.unpack_from(order + "Q", data, at + 40)[0], *struct.unpack_from(order + "HH", data, at + 58)
    else:
        start, each, number = struct.unpack_from(order + "I", data, at + 32)[0], *struct.unpack_from(order + "HH", data, at + 46)
    return at + start + each * number if start and each in (40, 64) else None


def riff(data, at: int, end: int) -> int | None:
    return at + 8 + struct.unpack_from("<I", data, at + 4)[0]


def seven(data, at: int, end: int) -> int | None:
    if at + 32 > end or zlib.crc32(data[at + 12:at + 32]) != struct.unpack_from("<I", data, at + 8)[0]:
        return None
    start, size = struct.unpack_from("<QQ", data, at + 12)
    return at + 32 + start + size


def eventlog(data, at: int, end: int) -> int | None:
    chunks = struct.unpack_from("<H", data, at + 42)[0]
    return at + 4096 + 65536 * chunks if 0 < chunks < 65535 else None


def hive(data, at: int, end: int) -> int | None:
    if at + 4100 > end or data[at + 4096:at + 4100] != b"hbin":
        return None
    return at + 4096 + struct.unpack_from("<I", data, at + 40)[0]


def movie(data, at: int, end: int) -> int | None:
    here, seen = at, set()
    while here + 8 <= end:
        size, tag = struct.unpack_from(">I4s", data, here)
        if tag not in BOXES:
            break
        if size == 1:
            size = struct.unpack_from(">Q", data, here + 8)[0]
        if size < 8 or here + size > end:
            break
        seen.add(tag)
        here += size
    return here if b"moov" in seen else None


def windows_media(data, at: int, end: int) -> int | None:
    about = data.find(b"\xa1\xdc\xab\x8c\x47\xa9\xcf\x11", at, min(end, at + 65536))
    return at + struct.unpack_from("<Q", data, about + 40)[0] if about > 0 else None


def old_office(data, at: int, end: int) -> int | None:
    """The table of sectors says which ones are in use. The file ends behind the last of them."""
    shift, tables = struct.unpack_from("<H", data, at + 30)[0], struct.unpack_from("<I", data, at + 44)[0]
    if shift not in (9, 12) or not 0 < tables <= 109:
        return None
    sector, last = 1 << shift, 0
    for number, place in enumerate(struct.unpack_from(f"<{tables}I", data, at + 76)):
        start = at + (place + 1) * sector
        if start + sector > end:
            return None
        used = [index for index, value in enumerate(struct.unpack_from(f"<{sector // 4}I", data, start)) if value != 0xFFFFFFFF]
        last = number * sector // 4 + used[-1] if used else last
    return at + (last + 2) * sector


FORMATS = [
    (b"\xff\xd8", "jpg", "JPEG picture", jpeg), (b"\x89PNG", "png", "PNG picture", png), (b"GIF8", "gif", "GIF picture", gif),
    (b"%PDF", "pdf", "PDF document", pdf), (b"PK", "zip", "ZIP archive", zipped), (b"SQLi", "sqlite", "SQLite database", sqlite),
    (b"MZ", "exe", "Windows program", windows), (b"\x7fELF", "elf", "Linux program", linux), (b"RIFF", "riff", "Sound or picture", riff),
    (b"7z", "7z", "7z archive", seven), (b"ElfF", "evtx", "Windows event log", eventlog), (b"regf", "hive", "Windows registry hive", hive),
    (b"\xd0\xcf", "doc", "Old Office document", old_office), (b"\x30\x26", "wmv", "Windows Media file", windows_media),
    *((tag, "mov", "MP4 or MOV video", movie) for tag in (b"ftyp", b"moov", b"mdat", b"wide")),
]


class CarveModule(FileModule):
    name = "carve"
    description = "Files hidden or lost inside other data, cut out and saved"

    def fits(self, kind: Kind) -> bool:
        return kind.family not in {"text", "log", "mail", "empty", "script", "capture", "registry", "eventlog"}

    def look(self, path: Path, out: Path, max_files: int = 1_000, max_mb: int = 500, **options) -> dict[str, Any]:
        size, kind = path.stat().st_size, recognise(path)
        if size < 16:
            raise Skip("Too small to hide anything")
        found, saved, tail = [], 0, None
        with path.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
            at = 0
            while len(found) < max_files:
                match = FOUND_AT.search(data, at)
                if not match:
                    break
                start = match.start()
                at = start + 2
                if match.group() in BOXES:
                    start = max(0, start - 4)
                _, ending, name, measure = next(entry for entry in FORMATS if match.group().startswith(entry[0]))
                try:
                    stop = measure(data, start, size)
                except (struct.error, IndexError):
                    stop = None
                if not stop or stop - start < 32 or stop > size:
                    continue
                if start == 0:
                    tail = stop
                    if kind.family in {"archive", "office", "program", "database", "pdf"}:
                        at = stop
                    continue
                piece = data[start:stop]
                at = stop
                if saved + len(piece) > max_mb << 20:
                    continue
                saved += len(piece)
                out.mkdir(parents=True, exist_ok=True)
                file_name = f"{start:08x}.{ending}"
                (out / file_name).write_bytes(piece)
                found.append({"at": start, "size": len(piece), "kind": name, "saved_as": f"{out.name}/{file_name}", "sha256": hashlib.sha256(piece).hexdigest()})
            extra = data[tail:tail + 64] if tail else b""
        findings = []
        programs = [item for item in found if item["kind"].endswith("program")]
        if programs and kind.family not in {"program", "disk", "image", "memory"}:
            findings.append(finding(
                f"A {programs[0]['kind']} is hidden inside {path.name}", "high",
                f"It starts at byte {programs[0]['at']:,} and was saved so you can look at it on its own.", where=programs[0]["saved_as"]))
        elif tail and size - tail > 512 and extra.strip(b"\0") and kind.family == "picture":
            findings.append(finding(
                f"{path.name} goes on after the picture ends", "medium",
                f"The picture stops at byte {tail:,}, but {count(size - tail, 'more byte')} follow. Something may be tucked behind it.", where=f"byte {tail:,}"))
        kinds = {}
        for item in found:
            kinds[item["kind"]] = kinds.get(item["kind"], 0) + 1
        return {"summary": f"{count(len(found), 'file')} recovered" if found else "No other files inside",
                "recovered": len(found), "kinds": kinds, "files": found, "ends_at": tail, "limit_reached": len(found) >= max_files, "findings": findings}
