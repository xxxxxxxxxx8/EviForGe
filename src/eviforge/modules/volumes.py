"""Reads disk images: partition tables, the file systems FAT, exFAT, NTFS and ext, and what they still know about deleted files."""
from __future__ import annotations

import struct
import sys
import uuid
import zlib
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

MOST_FILES = 300_000
DEEPEST = 60
WINDOWS_ZERO = datetime(1601, 1, 1, tzinfo=timezone.utc)
MBR_TYPES = {
    0x01: "FAT12", 0x04: "FAT16", 0x06: "FAT16", 0x0E: "FAT16", 0x0B: "FAT32", 0x0C: "FAT32", 0x07: "NTFS or exFAT", 0x27: "Windows recovery",
    0x82: "Linux swap", 0x83: "Linux", 0x8E: "Linux LVM", 0xA5: "FreeBSD", 0xAF: "Mac", 0xEF: "EFI", 0xFD: "Linux RAID",
}
GPT_TYPES = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI", "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft reserved", "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Windows data",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows recovery", "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux", "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
}
LOCKED = [(0, b"LUKS\xba\xbe", "encrypted with LUKS"), (3, b"-FVE-FS-", "encrypted with BitLocker")]
NOT_READ = [(4086, b"SWAPSPACE2", "Linux swap"), (0, b"XFSB", "XFS"), (0x10040, b"_BHRfS_M", "Btrfs"), (1024, b"H+", "HFS+"), (32, b"NXSB", "APFS"), (32769, b"CD001", "CD or DVD")]


class Damaged(ValueError):
    pass


@dataclass
class Entry:
    path: str
    size: int = 0
    folder: bool = False
    deleted: bool = False
    made: str | None = None
    changed: str | None = None
    opened: str | None = None
    state: str = ""
    origin: str | None = None
    pieces: list[tuple[int | None, int]] = field(default_factory=list, repr=False)
    data: bytes | None = field(default=None, repr=False)

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]


class RawImage:
    checksum = None

    def __init__(self, path: Path) -> None:
        self.file, self.size = path.open("rb"), path.stat().st_size

    def read(self, at: int, size: int) -> bytes:
        self.file.seek(at)
        return self.file.read(size)

    def close(self) -> None:
        self.file.close()


class EwfImage(RawImage):
    """An EnCase image (E01): the disk in pieces of 32 KB, each one packed, with a checksum of the whole at the end."""

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.chunks: list[tuple[int, int, int]] = []
        self.each = self.size = 0
        at, sectors_end = 13, 0
        while True:
            head = super().read(at, 76)
            if len(head) < 76 or head.startswith(b"next"):
                raise Damaged("This EnCase image goes on in another file (E02). Join the parts into one raw image first, for example with ewfexport")
            name, following, size, body = head[:16].rstrip(b"\0"), *struct.unpack_from("<QQ", head, 16), at + 76
            if name in (b"volume", b"disk"):
                _, _, sectors, sector, total = struct.unpack("<IIIIQ", super().read(body, 24))
                self.each, self.size = sectors * sector, sectors and total * sector
            elif name == b"sectors":
                sectors_end = at + size
            elif name == b"table":
                number, _, base = struct.unpack("<IIQ", super().read(body, 16))
                marks = struct.unpack(f"<{number}I", super().read(body + 24, number * 4))
                edges = [base + (mark & 0x7FFFFFFF) for mark in marks] + [sectors_end]
                self.chunks += [(edges[index], edges[index + 1], mark >> 31) for index, mark in enumerate(marks)]
            elif name == b"hash":
                self.checksum = super().read(body, 16).hex()
            if name == b"done" or following <= at:
                break
            at = following
        if not self.each or not self.chunks:
            raise Damaged("The EnCase image has no data in it")
        self.chunk = lru_cache(maxsize=64)(self._chunk)

    def _chunk(self, number: int) -> bytes:
        if number >= len(self.chunks):
            return b""
        start, end, packed = self.chunks[number]
        raw = super().read(start, max(0, end - start))
        try:
            return zlib.decompressobj().decompress(raw, self.each) if packed else raw[: self.each]
        except zlib.error:
            return bytes(self.each)

    def read(self, at: int, size: int) -> bytes:
        size = max(0, min(size, self.size - at))
        if not size:
            return b""
        first = at // self.each
        data = b"".join(self.chunk(number) for number in range(first, (at + size - 1) // self.each + 1))
        return data[at - first * self.each:][:size]


class Window:
    """One partition, numbered from its own start."""

    def __init__(self, image: RawImage, start: int = 0, size: int | None = None) -> None:
        self.image, self.start = image, start
        self.size = max(0, min(image.size - start, image.size if size is None else size))

    def read(self, at: int, size: int) -> bytes:
        return self.image.read(self.start + at, min(size, self.size - at)) if 0 <= at < self.size and size > 0 else b""


def open_image(path: Path) -> RawImage:
    with path.open("rb") as file:
        return EwfImage(path) if file.read(8) == b"EVF\x09\x0d\x0a\xff\0" else RawImage(path)


def partitions(image: RawImage) -> list[dict]:
    """The partition table as a list with start and size in bytes. Empty when the file system fills the whole disk."""
    first = image.read(0, 512)
    for sector in (512, 4096):
        head = image.read(sector, 92)
        if head.startswith(b"EFI PART"):
            return _gpt(image, head, sector)
    if first[510:512] != b"\x55\xaa" or volume_name(Window(image)):
        return []
    found, base = [], 0
    for at in range(446, 510, 16):
        kind, start, size = first[at + 4], *struct.unpack_from("<II", first, at + 8)
        if kind in (0x05, 0x0F, 0x85):
            base, link, seen = start, start, set()
            while link and link not in seen and len(found) < 100:
                seen.add(link)
                table = image.read(link * 512, 512)
                if table[510:512] != b"\x55\xaa":
                    break
                inner, where, length = table[450], *struct.unpack_from("<II", table, 454)
                if inner and length:
                    found.append({"type": MBR_TYPES.get(inner, f"type {inner:02x}"), "start": (link + where) * 512, "size": length * 512, "name": ""})
                following = struct.unpack_from("<I", table, 470)[0]
                link = base + following if following else 0
        elif kind and size:
            found.append({"type": MBR_TYPES.get(kind, f"type {kind:02x}"), "start": start * 512, "size": size * 512, "name": ""})
    return sorted((part for part in found if part["start"] < image.size), key=lambda part: part["start"])


def _gpt(image: RawImage, head: bytes, sector: int) -> list[dict]:
    table, number, each = struct.unpack_from("<QII", head, 72)
    found = []
    for index in range(min(number, 1024) if each >= 128 else 0):
        row = image.read(table * sector + index * each, 128)
        if len(row) == 128 and any(row[:16]):
            start, end = struct.unpack_from("<QQ", row, 32)
            kind = str(uuid.UUID(bytes_le=row[:16]))
            found.append({"type": GPT_TYPES.get(kind, kind), "start": start * sector, "size": (end - start + 1) * sector, "name": row[56:].decode("utf-16-le", "replace").split("\0")[0]})
    return sorted((part for part in found if part["start"] < image.size), key=lambda part: part["start"])


def volume_name(disk: Window) -> str | None:
    """The file system in a partition, or None."""
    boot = disk.read(0, 512)
    if boot[3:11] == b"NTFS    ":
        return "NTFS"
    if boot[3:11] == b"EXFAT   ":
        return "exFAT"
    if boot[510:512] == b"\x55\xaa" and (boot[54:57] == b"FAT" or boot[82:85] == b"FAT"):
        return "FAT"
    if disk.read(1080, 2) == b"\x53\xef":
        return "ext"
    return next((name for at, mark, name in LOCKED + NOT_READ if disk.read(at, len(mark)) == mark), None)


def open_volume(disk: Window) -> Volume | None:
    readers = {"FAT": Fat, "exFAT": ExFat, "NTFS": Ntfs, "ext": Ext}
    name = volume_name(disk)
    try:
        return readers[name](disk) if name in readers else None
    except (struct.error, IndexError, ZeroDivisionError, OverflowError) as error:
        raise Damaged(f"The {name} file system is damaged") from error


class Volume:
    name = ""
    label = ""
    zone_known = True

    def __init__(self, disk: Window) -> None:
        self.disk = disk
        self.seen: set[int] = set()

    def files(self) -> Iterator[Entry]:
        raise NotImplementedError

    def content(self, entry: Entry, limit: int | None = None) -> Iterator[bytes]:
        left = entry.size if limit is None else min(entry.size, limit)
        if entry.data is not None:
            yield entry.data[:left]
            return
        for at, size in entry.pieces:
            while size > 0 and left > 0:
                step = min(size, left, 1 << 20)
                data = bytes(step) if at is None else self.disk.read(at, step)
                if not data:
                    return
                yield data
                at = None if at is None else at + step
                size, left = size - step, left - step


def dos_time(date: int, time: int = 0, tenths: int = 0) -> str | None:
    try:
        return (datetime((date >> 9) + 1980, date >> 5 & 15, date & 31, time >> 11, time >> 5 & 63, (time & 31) * 2) + timedelta(milliseconds=tenths * 10)).isoformat(timespec="seconds")
    except ValueError:
        return None


def windows_time(value: int) -> str | None:
    return (WINDOWS_ZERO + timedelta(microseconds=value // 10)).isoformat(timespec="seconds") if 0 < value < 1 << 60 else None


def unix_time(value: int) -> str | None:
    return datetime.fromtimestamp(value, timezone.utc).isoformat() if value > 0 else None


def join(pieces: Iterator[int], size: int) -> list[tuple[int | None, int]]:
    """Neighbours in a list of blocks become one longer piece."""
    found: list[tuple[int | None, int]] = []
    for at in pieces:
        if found and found[-1][0] is not None and found[-1][0] + found[-1][1] == at:
            found[-1] = (found[-1][0], found[-1][1] + size)
        else:
            found.append((at, size))
    return found


class Fat(Volume):
    zone_known = False

    def __init__(self, disk: Window) -> None:
        super().__init__(disk)
        boot = disk.read(0, 512)
        sector, per, reserved, copies, roots, few, _, short = struct.unpack_from("<HBHBHHBH", boot, 11)
        many, long = struct.unpack_from("<II", boot, 32)
        length = short or long
        self.root = reserved * sector + copies * length * sector
        self.first = self.root + (roots * 32 + sector - 1) // sector * sector
        self.root_size, self.cluster = roots * 32, per * sector
        self.top = min(((few or many) * sector - self.first) // self.cluster + 2, 1 << 28)
        bits = 12 if self.top < 4087 else 16 if self.top < 65527 else 32
        self.name, self.wide, self.start = f"FAT{bits}", bits == 32, struct.unpack_from("<I", boot, 44)[0] if bits == 32 else 0
        self.table = self._table(disk.read(reserved * sector, length * sector), bits)
        self.top = min(self.top, len(self.table))

    @staticmethod
    def _table(raw: bytes, bits: int) -> array:
        if bits == 12:
            raw += b"\0\0"
            pairs = (raw[at] | raw[at + 1] << 8 | raw[at + 2] << 16 for at in range(0, len(raw) - 4, 3))
            return array("H", (half for pair in pairs for half in (pair & 0xFFF, pair >> 12)))
        table = array("H" if bits == 16 else "I")
        table.frombytes(raw[: len(raw) // table.itemsize * table.itemsize])
        if sys.byteorder == "big":
            table.byteswap()
        return table

    def place(self, cluster: int) -> int:
        return self.first + (cluster - 2) * self.cluster

    def chain(self, cluster: int) -> Iterator[int]:
        for _ in range(self.top):
            if not 2 <= cluster < self.top:
                return
            yield cluster
            cluster = self.table[cluster] & 0x0FFFFFFF

    def is_free(self, cluster: int) -> bool:
        return 2 <= cluster < self.top and not self.table[cluster] & 0x0FFFFFFF

    def left(self, cluster: int, size: int) -> tuple[list[tuple[int | None, int]], str]:
        """Where a deleted file lay, if it lay in one piece, and how much of that nobody has used since."""
        needed = range(cluster, cluster + (size + self.cluster - 1) // self.cluster)
        free = 0
        for free, number in enumerate(needed, 1):
            if not self.is_free(number):
                free -= 1
                break
        state = "whole" if free == len(needed) else "partly overwritten" if free else "overwritten"
        return [(self.place(cluster), free * self.cluster)] if free else [], state

    def files(self) -> Iterator[Entry]:
        if self.wide:
            data = b"".join(self.disk.read(self.place(cluster), self.cluster) for cluster in self.chain(self.start))
        else:
            data = self.disk.read(self.root, self.root_size)
        yield from self.judged(self.folder(data, "", False, 0))

    @staticmethod
    def judged(entries: Iterator[Entry]) -> Iterator[Entry]:
        """A deleted file is taken from one stretch of the disk. If another deleted file starts inside that stretch, the two may be mixed."""
        found = list(entries)
        starts = sorted({entry.pieces[0][0] for entry in found if entry.deleted and entry.pieces})
        for entry in found:
            if entry.deleted and entry.state == "whole":
                at, size = entry.pieces[0]
                if bisect_left(starts, at + size) - bisect_right(starts, at):
                    entry.state = "maybe mixed with another file"
            yield entry

    def folder(self, data: bytes, parent: str, lost: bool, depth: int) -> Iterator[Entry]:
        long: list[bytes] = []
        for at in range(0, len(data) - 31, 32):
            row = data[at:at + 32]
            if not row[0]:
                return
            if row[11] & 0x3F == 0x0F:
                long.insert(0, row[1:11] + row[14:26] + row[28:32])
                continue
            name, long = self.title(row, b"".join(long)), []
            deleted = row[0] == 0xE5
            if row[11] & 8:
                if not parent and not deleted:
                    self.label = self.label or row[:11].decode("cp437").strip()
                continue
            if name in (".", "..") or row[0] < 32 and row[0] != 5:
                continue
            tenths, time, date, read, high, clock, day, low, size = struct.unpack_from("<BHHHHHHHI", row, 13)
            cluster = low | (high << 16 if self.wide else 0)
            entry = Entry(parent + name, size, bool(row[11] & 16), deleted or lost, dos_time(date, time, tenths), dos_time(day, clock), dos_time(read))
            if entry.deleted:
                entry.pieces, entry.state = self.left(cluster, size or (self.cluster if entry.folder else 0)) if cluster else ([], "empty")
            elif not entry.folder:
                entry.pieces = join((self.place(number) for number in self.chain(cluster)), self.cluster)
            yield entry
            if entry.folder and cluster not in self.seen and depth < DEEPEST:
                self.seen.add(cluster)
                if entry.deleted:
                    inside = self.disk.read(self.place(cluster), self.cluster) if entry.pieces else b""
                    if not inside.startswith(b".          "):
                        continue
                else:
                    inside = b"".join(self.disk.read(self.place(number), self.cluster) for number in self.chain(cluster))
                yield from self.folder(inside, entry.path + "/", entry.deleted, depth + 1)

    @staticmethod
    def title(row: bytes, long: bytes) -> str:
        if long:
            text = long.decode("utf-16-le", "replace").split("\0")[0].rstrip("\uffff")
            if text:
                return text
        first = b"_" if row[0] == 0xE5 else b"\xe5" if row[0] == 5 else row[:1]
        name, suffix = (first + row[1:8]).decode("cp437").rstrip(), row[8:11].decode("cp437").rstrip()
        name, suffix = name.lower() if row[12] & 8 else name, suffix.lower() if row[12] & 16 else suffix
        return f"{name}.{suffix}" if suffix else name


class ExFat(Fat):
    name = "exFAT"
    zone_known = True

    def __init__(self, disk: Window) -> None:
        Volume.__init__(self, disk)
        boot = disk.read(0, 512)
        table, length, heap, clusters, self.start = struct.unpack_from("<IIIII", boot, 80)
        sector = 1 << boot[108]
        self.cluster, self.first, self.top = sector << boot[109], heap * sector, clusters + 2
        self.table = self._table(disk.read(table * sector, length * sector), 32)
        self.top = min(self.top, len(self.table))
        self.used = b""

    def chain(self, cluster: int) -> Iterator[int]:
        for _ in range(self.top):
            if not 2 <= cluster < self.top:
                return
            yield cluster
            cluster = self.table[cluster]

    def is_free(self, cluster: int) -> bool:
        at = cluster - 2
        return 2 <= cluster < self.top and at // 8 < len(self.used) and not self.used[at // 8] >> at % 8 & 1

    @staticmethod
    def clock(value: int, zone: int) -> str | None:
        text = dos_time(value >> 16, value & 0xFFFF)
        if not text or not zone & 128:
            return text
        quarters = (zone & 127) - (128 if zone & 64 else 0)
        return (datetime.fromisoformat(text) - timedelta(minutes=15 * quarters)).replace(tzinfo=timezone.utc).isoformat()

    def files(self) -> Iterator[Entry]:
        data = b"".join(self.disk.read(self.place(cluster), self.cluster) for cluster in self.chain(self.start))
        for at in range(0, len(data) - 31, 32):
            if data[at] == 0x81:
                cluster, size = struct.unpack_from("<IQ", data, at + 20)
                self.used = b"".join(self.disk.read(self.place(number), self.cluster) for number in self.chain(cluster))[:size]
            elif data[at] == 0x83:
                self.label = data[at + 2:at + 2 + data[at + 1] * 2].decode("utf-16-le", "replace")
        yield from self.judged(self.folder(data, "", False, 0))

    def folder(self, data: bytes, parent: str, lost: bool, depth: int) -> Iterator[Entry]:
        at = 0
        while at + 32 <= len(data) and data[at]:
            kind, more = data[at], data[at + 1]
            rows = [data[at + 32 * index:][:32] for index in range(more + 1)]
            if kind not in (0x85, 0x05) or more < 2 or len(rows[-1]) < 32 or rows[1][0] & 0x7F != 0x40:
                at += 32
                continue
            at += 32 * (more + 1)
            attributes, made, changed, read = struct.unpack_from("<H2xIII", rows[0], 4)
            flags, letters = rows[1][1], rows[1][3]
            cluster, size = struct.unpack_from("<IQ", rows[1], 20)
            name = b"".join(row[2:] for row in rows[2:]).decode("utf-16-le", "replace")[:letters]
            entry = Entry(parent + name, size, bool(attributes & 16), kind == 0x05 or lost, self.clock(made, rows[0][22]), self.clock(changed, rows[0][23]), self.clock(read, rows[0][24]))
            if entry.deleted:
                entry.pieces, entry.state = self.left(cluster, size) if cluster else ([], "empty")
            elif flags & 2:
                entry.pieces = [(self.place(cluster), size)]
            else:
                entry.pieces = join((self.place(number) for number in self.chain(cluster)), self.cluster)
            yield entry
            if entry.folder and cluster not in self.seen and depth < DEEPEST:
                self.seen.add(cluster)
                yield from self.folder(b"".join(self.content(entry, 64 << 20)), entry.path + "/", entry.deleted, depth + 1)


class Ntfs(Volume):
    name = "NTFS"

    def __init__(self, disk: Window) -> None:
        super().__init__(disk)
        boot = disk.read(0, 512)
        self.sector = struct.unpack_from("<H", boot, 11)[0]
        per = boot[13] if boot[13] <= 128 else 1 << 256 - boot[13]
        self.cluster = self.sector * per
        start, size = struct.unpack_from("<Q", boot, 48)[0], struct.unpack_from("<b", boot, 64)[0]
        self.record = 1 << -size if size < 0 else size * self.cluster
        if not 256 <= self.record <= 65536:
            raise Damaged("The NTFS file system is damaged")
        self.table = [(start * self.cluster, self.record * 16)]
        first = self.parts(0)
        if not first or not first[1].get(""):
            raise Damaged("The file table of the NTFS file system is damaged")
        self.table, size, _ = first[1][""]
        self.records = min(size // self.record, MOST_FILES)
        bitmap, title = self.parts(6), self.parts(3)
        self.used = b"".join(self.content(self.entry("", bitmap[1][""]))) if bitmap and bitmap[1].get("") else b""
        self.label = title[3] if title else ""

    @staticmethod
    def entry(path: str, stream) -> Entry:
        pieces, size, data = stream
        return Entry(path, size, pieces=pieces, data=data)

    def raw(self, number: int) -> bytearray:
        at = number * self.record
        for start, size in self.table:
            if at < size:
                return bytearray(b"" if start is None else self.disk.read(start + at, self.record))
            at -= size
        return bytearray()

    def parts(self, number: int):
        """One row of the file table: header, contents by stream name, names and dates, label."""
        raw = self.raw(number)
        if len(raw) < self.record or raw[:4] != b"FILE":
            return None
        at, times = struct.unpack_from("<HH", raw, 4)
        for index in range(1, times):
            end = index * 512
            if end <= len(raw) and at + index * 2 + 2 <= len(raw):
                raw[end - 2:end] = raw[at + index * 2:at + index * 2 + 2]
        sequence, _, at, flags = struct.unpack_from("<HHHH", raw, 16)
        base = int.from_bytes(raw[32:38], "little")
        streams, names, dates, label = {}, [], None, ""
        while at + 16 <= len(raw):
            kind, length = struct.unpack_from("<II", raw, at)
            if kind == 0xFFFFFFFF or length < 16 or at + length > len(raw):
                break
            outside, letters, title = raw[at + 8], raw[at + 9], struct.unpack_from("<H", raw, at + 10)[0]
            stream = raw[at + title:at + title + letters * 2].decode("utf-16-le", "replace")
            value = b""
            if not outside:
                size, where = struct.unpack_from("<IH", raw, at + 16)
                value = bytes(raw[at + where:at + where + size])
            if kind == 0x10 and len(value) >= 32:
                dates = struct.unpack_from("<QQQQ", value)
            elif kind == 0x30 and len(value) >= 66:
                names.append((value[65], int.from_bytes(value[:6], "little"), value[66:66 + value[64] * 2].decode("utf-16-le", "replace"), struct.unpack_from("<Q", value, 8)[0]))
            elif kind == 0x60:
                label = value.decode("utf-16-le", "replace")
            elif kind == 0x80 and not outside:
                streams[stream] = ([], len(value), value)
            elif kind == 0x80:
                first, where, size = struct.unpack_from("<Q8xH14xQ", raw, at + 16)
                pieces = self.runs(raw[at + where:at + length])
                if first and stream in streams:
                    streams[stream] = (streams[stream][0] + pieces, streams[stream][1], None)
                elif not first:
                    streams[stream] = (pieces, size, None)
            at += length
        return (flags, base, sequence), streams, (names, dates), label

    def runs(self, raw: bytes) -> list[tuple[int | None, int]]:
        found, at, cluster = [], 0, 0
        while at < len(raw) and raw[at]:
            long, far = raw[at] & 15, raw[at] >> 4
            length = int.from_bytes(raw[at + 1:at + 1 + long], "little")
            step = int.from_bytes(raw[at + 1 + long:at + 1 + long + far], "little", signed=True)
            cluster += step
            found.append((cluster * self.cluster if far else None, length * self.cluster))
            at += 1 + long + far
        return found

    def files(self) -> Iterator[Entry]:
        rows, folders = [], {}
        for number in range(self.records):
            parts = self.parts(number)
            if not parts or parts[0][1]:
                continue
            (flags, _, _), streams, (names, dates), _ = parts
            if not names:
                continue
            _, parent, name, made = min(names, key=lambda item: item[0] == 2)
            if flags & 2:
                folders[number] = (parent, name)
            if number >= 24 and parent != 11:
                rows.append((flags, streams, parent, name, dates or (made, 0, 0, 0), made))
        for flags, streams, parent, name, dates, first in rows:
            entry = self.entry(self.where(parent, folders) + name, streams.get("", ([], 0, None)))
            entry.folder, entry.deleted = bool(flags & 2), not flags & 1
            entry.made, entry.changed, entry.opened = windows_time(dates[0]), windows_time(dates[1]), windows_time(dates[3])
            if entry.deleted and not entry.folder:
                entry.state = "whole" if entry.data is not None else self.state(entry.pieces)
            mark = streams.get("Zone.Identifier")
            if mark:
                text = b"".join(self.content(self.entry("", mark), 4096)).decode("utf-8", "replace")
                entry.origin = next((line.split("=", 1)[1].strip() for key in ("HostUrl=", "ReferrerUrl=") for line in text.splitlines() if line.startswith(key)), "the internet" if "ZoneId=3" in text else None)
            yield entry
            for stream, content in streams.items():
                if stream and stream != "Zone.Identifier" and content[1]:
                    hidden = self.entry(f"{entry.path}:{stream}", content)
                    hidden.deleted, hidden.state, hidden.made, hidden.changed = entry.deleted, entry.state, entry.made, entry.changed
                    yield hidden

    @staticmethod
    def where(parent: int, folders: dict[int, tuple[int, str]]) -> str:
        names: list[str] = []
        while parent != 5 and len(names) < DEEPEST:
            if parent not in folders:
                names.append("(lost)")
                break
            parent, name = folders[parent]
            names.append(name)
        return "".join(name + "/" for name in reversed(names))

    def state(self, pieces: list[tuple[int | None, int]]) -> str:
        used = total = 0
        for at, size in pieces:
            if at is None:
                continue
            for cluster in range(at // self.cluster, (at + size) // self.cluster):
                total += 1
                used += cluster // 8 >= len(self.used) or self.used[cluster // 8] >> cluster % 8 & 1
        return "empty" if not total else "whole" if not used else "overwritten" if used == total else "partly overwritten"


class Ext(Volume):
    def __init__(self, disk: Window) -> None:
        super().__init__(disk)
        block = disk.read(1024, 1024)
        self.inodes, _, _, _, _, first, size = struct.unpack_from("<IIIIIII", block)
        self.block = 1024 << size
        self.per = struct.unpack_from("<I", block, 40)[0]
        self.size, compatible, needed = struct.unpack_from("<H2xII", block, 88)
        self.size = self.size if struct.unpack_from("<I", block, 76)[0] else 128
        self.name = "ext4" if needed & 0x40 else "ext3" if compatible & 4 else "ext2"
        self.label = block[120:136].split(b"\0")[0].decode("utf-8", "replace")
        self.last_mounted = block[136:200].split(b"\0")[0].decode("utf-8", "replace")
        each = struct.unpack_from("<H", block, 254)[0] if needed & 0x80 else 32
        groups = (self.inodes + self.per - 1) // self.per
        raw = disk.read((first + 1) * self.block, groups * each)
        self.tables = [struct.unpack_from("<I", raw, at + 8)[0] | (struct.unpack_from("<I", raw, at + 40)[0] << 32 if each >= 64 else 0) for at in range(0, len(raw) - each + 1, each)]
        self.names = "utf-8"

    def inode(self, number: int) -> bytes:
        group, index = divmod(number - 1, self.per)
        return self.disk.read(self.tables[group] * self.block + index * self.size, self.size) if 0 <= group < len(self.tables) else b""

    def extents(self, node: bytes, depth: int = 0) -> Iterator[tuple[int, int, int | None]]:
        mark, entries, _, level = struct.unpack_from("<HHHH", node)
        if mark != 0xF30A or depth > 5:
            return
        for at in range(12, 12 + min(entries, (len(node) - 12) // 12) * 12, 12):
            if level:
                low, high = struct.unpack_from("<4xIH", node, at)
                yield from self.extents(self.disk.read((low | high << 32) * self.block, self.block), depth + 1)
            else:
                logical, length, high, low = struct.unpack_from("<IHHI", node, at)
                yield logical, length if length <= 32768 else length - 32768, None if length > 32768 else low | high << 32

    def blocks(self, inode: bytes, size: int) -> list[tuple[int | None, int]]:
        if struct.unpack_from("<I", inode, 32)[0] & 0x80000:
            found, at = [], 0
            for logical, length, start in sorted(self.extents(inode[40:100]), key=lambda item: item[0]):
                if logical > at:
                    found.append((None, (logical - at) * self.block))
                found.append((None if start is None else start * self.block, length * self.block))
                at = logical + length
            return found
        needed, numbers = (size + self.block - 1) // self.block, []
        roots = struct.unpack_from("<15I", inode, 40)
        numbers += roots[:12]
        for level, root in enumerate(roots[12:], 1):
            if len(numbers) >= needed:
                break
            numbers += self.table(root, level, needed - len(numbers))
        return [(at * self.block if at else None, self.block) for at in numbers[:needed]]

    def table(self, block: int, level: int, needed: int) -> list[int]:
        width = (self.block // 4) ** level
        if not block:
            return [0] * min(width, needed)
        raw = self.disk.read(block * self.block, self.block)
        numbers = list(struct.unpack(f"<{len(raw) // 4}I", raw[: len(raw) // 4 * 4]))
        if level == 1:
            return numbers[:needed]
        found: list[int] = []
        for number in numbers:
            if len(found) >= needed:
                break
            found += self.table(number, level - 1, needed - len(found))
        return found

    def entry(self, path: str, inode: bytes) -> Entry:
        mode, low, opened, _, changed = struct.unpack_from("<H2xIIII", inode)
        size = low | struct.unpack_from("<I", inode, 108)[0] << 32
        made = struct.unpack_from("<I", inode, 144)[0] if len(inode) >= 148 else 0
        entry = Entry(path, size, mode >> 12 == 4, False, unix_time(made), unix_time(changed), unix_time(opened))
        if mode >> 12 == 10 and size < 60:
            entry.data = inode[40:40 + size]
        elif mode >> 12 in (4, 8, 10):
            entry.pieces = self.blocks(inode, size)
        return entry

    def files(self) -> Iterator[Entry]:
        yield from self.folder(2, "", 0)

    def folder(self, number: int, parent: str, depth: int) -> Iterator[Entry]:
        self.seen.add(number)
        inode = self.inode(number)
        if len(inode) < 128:
            return
        data = b"".join(self.content(self.entry("", inode), 64 << 20))
        for start in range(0, len(data), self.block):
            block, at = data[start:start + self.block], 0
            while at + 8 <= len(block):
                child, length, letters = struct.unpack_from("<IHB", block, at)
                if length < 8:
                    break
                name = block[at + 8:at + 8 + letters]
                if child and name not in (b".", b"..") and name:
                    raw = self.inode(child)
                    if len(raw) >= 128:
                        entry = self.entry(parent + name.decode("utf-8", "replace"), raw)
                        yield entry
                        if entry.folder and child not in self.seen and depth < DEEPEST:
                            yield from self.folder(child, entry.path + "/", depth + 1)
                yield from self.erased(block[at + (8 + letters + 3) // 4 * 4:at + length], parent)
                at += length

    def erased(self, slack: bytes, parent: str) -> Iterator[Entry]:
        """Names of deleted files stay in the space behind their neighbours. The contents of the file are gone in ext4, only the name and the date are left."""
        at = 0
        while at + 12 <= len(slack):
            child, length, letters, kind = struct.unpack_from("<IHBB", slack, at)
            name = slack[at + 8:at + 8 + letters]
            if 0 < child <= self.inodes and letters and kind in (1, 2) and length >= 8 + letters and len(name) == letters and b"\0" not in name and b"/" not in name:
                raw = self.inode(child)
                gone = struct.unpack_from("<I", raw, 20)[0] if len(raw) >= 128 else 0
                entry = Entry(parent + name.decode("utf-8", "replace"), folder=kind == 2, deleted=True, state="only the name is left", changed=unix_time(gone))
                if gone and not struct.unpack_from("<I", raw, 32)[0] & 0x80000:
                    known = self.entry(entry.path, raw)
                    entry.size, entry.pieces, entry.state = known.size, known.pieces, "whole" if known.size and any(at for at, _ in known.pieces) else entry.state
                yield entry
                at += (8 + letters + 3) // 4 * 4
            else:
                at += 4
