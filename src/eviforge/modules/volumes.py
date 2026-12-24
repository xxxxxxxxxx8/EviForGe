"""Reads disk images: partition tables, the file systems FAT, exFAT, NTFS and ext, and what they still know about deleted files."""
from __future__ import annotations

import struct
import sys
import uuid
import zlib
from array import array
from bisect import bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache, partial
from heapq import heappop, heappush
from itertools import accumulate, islice, takewhile
from pathlib import Path

from eviforge.modules.kinds import OFFICE, PROGRAM, STARTS, has_ext_numbers, has_fat_numbers
from eviforge.modules.packing import unpack_chunks

MOST_FILES = 300_000
DEEPEST = 60
LARGEST_FOLDER = 64 << 20
BROKEN = (struct.error, IndexError, ValueError, ZeroDivisionError, OverflowError)
WINDOWS_ZERO = datetime(1601, 1, 1, tzinfo=timezone.utc)
MBR_TYPES = {
    0x01: "FAT12", 0x04: "FAT16", 0x06: "FAT16", 0x0E: "FAT16", 0x0B: "FAT32", 0x0C: "FAT32", 0x07: "NTFS or exFAT", 0x27: "Windows recovery",
    0x82: "Linux swap", 0x83: "Linux", 0x8E: "Linux LVM", 0xA5: "FreeBSD", 0xAF: "Mac", 0xEF: "EFI", 0xFD: "Linux RAID",
}
GPT_TYPES = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI", "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft reserved", "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Windows data",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows recovery", "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux", "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM", "48465300-0000-11aa-aa11-00306543ecac": "Mac", "7c3457ef-0000-11aa-aa11-00306543ecac": "Mac",
}
# A stick with BitLocker looks like a FAT volume, only its number at byte 424 gives it away.
LOCKED = [(0, b"LUKS\xba\xbe", "encrypted with LUKS"), (3, b"-FVE-FS-", "encrypted with BitLocker"), (424, uuid.UUID("4967d63b-2e29-4ad8-8399-f6a339e3d001").bytes_le, "encrypted with BitLocker")]
NOT_READ = [(4086, b"SWAPSPACE2", "Linux swap"), (0, b"XFSB", "XFS"), (0x10040, b"_BHRfS_M", "Btrfs"), (1024, b"H+\0\4", "HFS+"), (1024, b"HX\0\5", "HFS+"), (32, b"NXSB", "APFS"), (32769, b"CD001", "CD or DVD"),
            (512, b"LABELONE", "Linux LVM"), (3, b"ReFS\0", "ReFS"), (1024, b"\x10\x20\xf5\xf2", "F2FS")]

Pieces = list[tuple[int | None, int]]


class Damaged(ValueError):
    pass


@dataclass(slots=True)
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
    link: str | None = None
    # Why the contents cannot be given back although they are there.
    sealed: str = ""
    # Names that share this mark share their contents.
    same: tuple | None = None
    # When the file was made and last changed, in steps that only this file system has to understand.
    born: int = 0
    last: int = 0
    pieces: Pieces | Callable[[], Pieces] = field(default_factory=list, repr=False)
    data: bytes | None = field(default=None, repr=False)
    # Files that NTFS keeps compressed are packed in portions of this many bytes.
    portion: int = 0

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    def places(self) -> Pieces:
        if callable(self.pieces):
            self.pieces = self.pieces()
        return self.pieces


class RawImage:
    checksum = None
    unreadable = 0

    def __init__(self, path: Path) -> None:
        self.file, self.size = path.open("rb"), path.stat().st_size

    def read(self, at: int, size: int) -> bytes:
        if not 0 <= at < self.size:
            return b""
        self.file.seek(at)
        return self.file.read(size)

    def close(self) -> None:
        self.file.close()


class EwfImage(RawImage):
    """An EnCase image (E01): the disk in pieces of 32 KB, each one packed, with a checksum of the whole at the end."""

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.chunks: list[tuple[int, int, int]] = []
        self.each = total = sectors_end = 0
        end, at = self.size, 13
        while True:
            head = super().read(at, 76)
            if head.startswith(b"next"):
                raise Damaged("This EnCase image goes on in another file (E02). Join the parts into one raw image first, for example with ewfexport")
            if len(head) < 76:
                raise Damaged("This EnCase image is cut off, its last part is missing. Copy it again from where it came from")
            name, following, size, body = head[:16].rstrip(b"\0"), *struct.unpack_from("<QQ", head, 16), at + 76
            if name in (b"volume", b"disk"):
                _, _, sectors, sector, number = struct.unpack("<IIIIQ", super().read(body, 24))
                self.each, total = sectors * sector, number * sector
            elif name == b"sectors":
                sectors_end = at + size
            elif name == b"table":
                number, _, base = struct.unpack("<IIQ", super().read(body, 16))
                if number * 4 > end:
                    raise Damaged("The EnCase image is damaged")
                marks = struct.unpack(f"<{number}I", super().read(body + 24, number * 4))
                edges = [base + (mark & 0x7FFFFFFF) for mark in marks] + [sectors_end]
                self.chunks += [(edges[index], edges[index + 1], mark >> 31) for index, mark in enumerate(marks)]
            elif name == b"hash":
                self.checksum = super().read(body, 16).hex()
            if name == b"done" or following <= at:
                break
            at = following
        if not 512 <= self.each <= 1 << 26 or not self.chunks:
            raise Damaged("The EnCase image has no data in it")
        self.size = min(total, len(self.chunks) * self.each)
        self.chunk = lru_cache(maxsize=max(1, min(64, (32 << 20) // self.each)))(self._chunk)

    def _chunk(self, number: int) -> bytes:
        if number >= len(self.chunks):
            return b""
        start, end, packed = self.chunks[number]
        raw = super().read(start, max(0, min(end - start, 2 * self.each)))
        try:
            return zlib.decompressobj().decompress(raw, self.each) if packed else raw[: self.each]
        except zlib.error:
            self.unreadable += 1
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
        self.image, self.start, self.boot = image, start, b""
        self.size = max(0, min(image.size - start, image.size if size is None else size))

    def read(self, at: int, size: int) -> bytes:
        data = self.image.read(self.start + at, min(size, self.size - at)) if 0 <= at < self.size and size > 0 else b""
        return (self.boot[at:] + data[512 - at:])[: len(data)] if self.boot and at < 512 else data

    def mend(self) -> bool:
        """Windows keeps a copy of the first sector for the day when somebody destroys it."""
        copies = (self.read(at, 512) for at in (6 * 512, 12 * 512, self.size - 512))
        self.boot = next((boot for boot in copies if boot[3:11] in (b"NTFS    ", b"EXFAT   ") or boot[82:87] == b"FAT32"), b"")
        return bool(self.boot)


def open_image(path: Path) -> RawImage:
    with path.open("rb") as file:
        start = file.read(8)
    try:
        return EwfImage(path) if start == b"EVF\x09\x0d\x0a\xff\0" else RawImage(path)
    except struct.error:
        raise Damaged("The EnCase image is damaged") from None


def partitions(image: RawImage) -> list[dict]:
    """The partition table as a list with start and size in bytes. Empty when the file system fills the whole disk."""
    first = image.read(0, 512)
    # A GPT disk keeps a copy of its table at the very end, for the day when the start is gone.
    copies = [(image.size - sector, sector) for sector in (512, 4096)] if first[450:451] == b"\xee" or not any(first) else []
    for at, sector in [(512, 512), (4096, 4096), *copies]:
        head = image.read(at, 92)
        if head.startswith(b"EFI PART") and len(head) == 92 and (table := _gpt(image, head, sector)):
            return table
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
    return sorted(found, key=lambda part: part["start"])


def _gpt(image: RawImage, head: bytes, sector: int) -> list[dict]:
    table, number, each = struct.unpack_from("<QII", head, 72)
    found = []
    for index in range(min(number, 1024) if 128 <= each <= 4096 else 0):
        row = image.read(table * sector + index * each, 128)
        if len(row) == 128 and any(row[:16]):
            start, end = struct.unpack_from("<QQ", row, 32)
            kind = str(uuid.UUID(bytes_le=row[:16]))
            if start <= end:
                found.append({"type": GPT_TYPES.get(kind, kind), "start": start * sector, "size": (end - start + 1) * sector, "name": row[56:].decode("utf-16-le", "replace").split("\0")[0]})
    return sorted(found, key=lambda part: part["start"])


def volume_name(disk: Window) -> str | None:
    """The file system in a partition, or None."""
    boot = disk.read(0, 512)
    locked = next((name for at, mark, name in LOCKED if boot[at:at + len(mark)] == mark), None)
    if locked:
        return locked
    if boot[3:11] == b"NTFS    ":
        return "NTFS"
    if boot[3:11] == b"EXFAT   ":
        return "exFAT"
    if boot[510:512] == b"\x55\xaa" and (boot[54:57] == b"FAT" or boot[82:85] == b"FAT" or has_fat_numbers(boot)):
        return "FAT"
    if has_ext_numbers(disk.read(1024, 100)):
        return "ext"
    return next((name for at, mark, name in NOT_READ if disk.read(at, len(mark)) == mark), None)


def open_volume(disk: Window) -> Volume | None:
    readers = {"FAT": Fat, "exFAT": ExFat, "NTFS": Ntfs, "ext": Ext}
    name = volume_name(disk)
    try:
        return readers[name](disk) if name in readers else None
    except Damaged:
        raise
    except BROKEN as error:
        raise Damaged(f"The {name} file system is damaged") from error


class Volume:
    name = ""
    label = ""
    # Set while the files are read: whether there were too many, and what went wrong.
    cut_off = False
    problem = ""

    def __init__(self, disk: Window) -> None:
        self.disk = disk
        self.seen: set[int] = set()
        # An honest disk needs about one step for each of its blocks. A table that runs in circles would never end.
        self.steps = 1_000_000 + disk.size // 128

    def entries(self) -> Iterator[Entry]:
        raise NotImplementedError

    def files(self) -> list[Entry]:
        found: list[Entry] = []
        try:
            found.extend(islice(self.entries(), MOST_FILES))
        except BROKEN:
            self.problem = f"The {self.name} file system is damaged"
        self.cut_off |= len(found) >= MOST_FILES
        mark_covered(found)
        return found

    def content(self, entry: Entry, limit: int | None = None) -> Iterator[bytes]:
        """The bytes of a file the way its own system would hand them out."""
        left = entry.size if limit is None else min(entry.size, limit)
        if entry.data is not None:
            yield entry.data[:left]
            return
        for data in self.unpacked(entry) if entry.portion else self.stored(entry.places()):
            yield data[:left]
            left -= len(data)
            if left <= 0:
                return

    def stored(self, pieces: Pieces) -> Iterator[bytes]:
        for at, size in pieces:
            while size > 0:
                step = min(size, 1 << 20)
                data = bytes(step) if at is None else self.disk.read(at, step)
                if data:
                    yield data
                if len(data) < step:
                    return
                at = None if at is None else at + step
                size -= step

    def unpacked(self, entry: Entry) -> Iterator[bytes]:
        """NTFS packs a file in portions. A portion that ends in a gap is packed, one without a gap is not."""
        todo = list(reversed(entry.places()))
        while todo:
            portion, room = [], entry.portion
            while todo and room:
                at, size = todo.pop()
                portion.append((at, min(size, room)))
                if size > room:
                    todo.append((None if at is None else at + room, size - room))
                room -= min(size, room)
            gap = sum(size for at, size in portion if at is None)
            data = b"".join(self.stored([piece for piece in portion if piece[0] is not None]))
            whole = sum(size for _, size in portion)
            if len(data) < whole - gap:
                return
            yield data if not gap else unpack_chunks(data, most=whole).ljust(whole, b"\0") if data else bytes(whole)


def mark_covered(entries: list[Entry]) -> None:
    """Free space says nothing about files that came and went in between. Where deleted files overlap, one is only whole if it was made after the last change to all the others."""
    spans = [(at, at + size, number) for number, entry in enumerate(entries) if entry.deleted and entry.pieces and not callable(entry.pieces) for at, size in entry.pieces if at is not None and size]
    if len(spans) < 2:
        return
    edges = sorted({edge for start, end, _ in spans for edge in (start, end)})
    place = {edge: index for index, edge in enumerate(edges)}
    starting, own, total = defaultdict(list), Counter(), Counter()
    for start, end, number in spans:
        starting[start].append((number, end))
        total[number] += place[end] - place[start]
    by_birth: list[tuple[int, int, int]] = []
    by_change: list[tuple[int, int, int]] = []

    def top(heap: list[tuple[int, int, int]], at: int) -> tuple[int, int, int] | None:
        while heap and heap[0][2] <= at:
            heappop(heap)
        return heap[0] if heap else None

    for edge in edges:
        for number, end in starting.get(edge, ()):
            heappush(by_birth, (-entries[number].born, number, end))
            heappush(by_change, (-max(entries[number].born, entries[number].last), number, end))
        youngest, other = top(by_birth, edge), top(by_change, edge)
        if not youngest:
            continue
        if other[1] == youngest[1]:
            itself = heappop(by_change)
            other = top(by_change, edge)
            heappush(by_change, itself)
        own[youngest[1]] += not other or other[1] == youngest[1] or other[0] > youngest[0]
    for number, parts in total.items():
        if entries[number].state in ("whole", IN_ONE_PIECE) and own[number] < parts:
            entries[number].state = "maybe mixed with another file"


def dos_time(date: int, time: int = 0, hundredths: int = 0) -> str | None:
    try:
        return (datetime((date >> 9) + 1980, date >> 5 & 15, date & 31, time >> 11, time >> 5 & 63, (time & 31) * 2) + timedelta(milliseconds=hundredths * 10)).isoformat(timespec="seconds")
    except ValueError:
        return None


def windows_time(value: int) -> str | None:
    return (WINDOWS_ZERO + timedelta(microseconds=value // 10)).isoformat(timespec="seconds") if 0 < value < 1 << 60 else None


def unix_time(value: int) -> str | None:
    return datetime.fromtimestamp(value, timezone.utc).isoformat() if 0 < value < 1 << 36 else None


def joined(pieces: Iterable[tuple[int | None, int]]) -> Pieces:
    """Neighbours become one longer piece. None stands for a gap."""
    found: Pieces = []
    for at, size in pieces:
        if found and (at is None if found[-1][0] is None else found[-1][0] + found[-1][1] == at):
            found[-1] = (found[-1][0], found[-1][1] + size)
        else:
            found.append((at, size))
    return found


def written_part(pieces: Pieces, written: int, size: int) -> Pieces:
    """Space can belong to a file before anything was written into it. A system reads zeros there, not what lay on the disk before."""
    if written >= size:
        return pieces
    found = []
    for at, length in pieces:
        if written <= 0:
            break
        found.append((at, min(length, written)))
        size, written = size - min(length, written), written - length
    return found + [(None, size)] if written <= 0 else found


# What FAT cannot tell: a deleted file is read from one stretch of the disk, and nothing proves that it lay in one.
IN_ONE_PIECE = "whole if it lay in one piece"
# One byte for each cluster is quicker to search than one bit.
BITS = [bytes(byte >> bit & 1 for bit in range(8)) for byte in range(256)]


class Fat(Volume):
    mask = 0x0FFFFFFF

    def __init__(self, disk: Window) -> None:
        super().__init__(disk)
        boot = disk.read(0, 512)
        sector, per, reserved, copies, roots, few, _, short = struct.unpack_from("<HBHBHHBH", boot, 11)
        many, long = struct.unpack_from("<II", boot, 32)
        length = short or long
        self.root = reserved * sector + copies * length * sector
        self.first = self.root + (roots * 32 + sector - 1) // sector * sector
        self.root_size, self.cluster = roots * 32, per * sector
        self.top = max(0, min(((few or many) * sector - self.first) // self.cluster + 2, 0x0FFFFFF0))
        bits = 12 if self.top < 4087 else 16 if self.top < 65527 else 32
        self.name, self.wide, self.start = f"FAT{bits}", bits == 32, struct.unpack_from("<I", boot, 44)[0] if bits == 32 else 0
        self.table = self._table(disk.read(reserved * sector, min(length * sector, self.top * 4 + 4)), bits)
        self.top = min(self.top, len(self.table))
        self.used = bytes(value & self.mask != 0 for value in self.table)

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

    def chain(self, cluster: int, size: int) -> list[int]:
        """The clusters of a file, as many as its size needs. A chain that runs in circles ends where it comes back."""
        numbers: dict[int, None] = {}
        for _ in range(min(-(-size // self.cluster), self.steps)):
            if not 2 <= cluster < self.top or cluster in numbers:
                break
            numbers[cluster] = None
            cluster = self.table[cluster] & self.mask
        self.steps -= len(numbers)
        return list(numbers)

    def run(self, cluster: int, size: int) -> Pieces:
        return joined((self.place(number), self.cluster) for number in self.chain(cluster, size))

    def left(self, numbers: range | list[int]) -> tuple[Pieces, str]:
        """The clusters of a deleted file up to the first one that somebody has used since."""
        if isinstance(numbers, range):
            busy = self.used.find(1, numbers.start, numbers.stop)
            free = min(busy if busy >= 0 else numbers.stop, self.top) - numbers.start
            pieces = [(self.place(numbers.start), free * self.cluster)]
        else:
            free = next((index for index, number in enumerate(numbers) if self.used[number]), len(numbers))
            pieces = joined((self.place(number), self.cluster) for number in numbers[:free])
        return pieces if free > 0 else [], "whole" if free == len(numbers) else "partly overwritten" if free > 0 else "overwritten"

    def in_one_piece(self, cluster: int, size: int) -> range:
        return range(cluster, cluster - (-size // self.cluster))

    def entries(self) -> Iterator[Entry]:
        yield from self.folder(b"".join(self.stored(self.run(self.start, LARGEST_FOLDER))) if self.wide else self.disk.read(self.root, self.root_size), "", False, 0)

    def folder(self, data: bytes, parent: str, lost: bool, depth: int) -> Iterator[Entry]:
        long: list[tuple[bool, int, bytes]] = []
        for at in range(0, len(data) - 31, 32):
            row = data[at:at + 32]
            if not row[0]:
                return
            if row[11] & 0x3F == 0x0F:
                long = [(row[0] == 0xE5, row[13], row[1:11] + row[14:26] + row[28:32]), *long[:19]]
                continue
            name, long = self.title(row, long), []
            deleted = row[0] == 0xE5
            if row[11] & 8:
                if not parent and not deleted:
                    self.label = self.label or row[:11].decode("cp437").strip()
                continue
            if name in (".", "..") or row[0] < 32 and row[0] != 5:
                continue
            hundredths, time, date, read, high, clock, day, low, size = struct.unpack_from("<BHHHHHHHI", row, 13)
            cluster = low | (high << 16 if self.wide else 0)
            entry = Entry(parent + name, size, bool(row[11] & 16), deleted or lost, dos_time(date, time, hundredths), dos_time(day, clock), dos_time(read))
            entry.last = (day << 16 | clock) * 200
            entry.born = (date << 16 | time) * 200 + hundredths if date else entry.last
            if entry.deleted:
                self.look_for(entry, cluster, deleted)
            elif not entry.folder:
                entry.pieces = partial(self.run, cluster, size)
            yield entry
            if entry.folder and depth < DEEPEST:
                if entry.deleted:
                    cluster, inside = self.lost_folder(cluster)
                elif cluster not in self.seen:
                    inside = b"".join(self.stored(self.run(cluster, LARGEST_FOLDER)))
                if cluster and cluster not in self.seen:
                    self.seen.add(cluster)
                    yield from self.folder(inside, entry.path + "/", entry.deleted, depth + 1)

    def origins(self, cluster: int) -> list[int]:
        """Windows forgets the upper half of the first cluster when it deletes something on FAT32. On a large disk that leaves several places."""
        return [at for at in (range(cluster, self.top, 1 << 16) if self.wide and not cluster >> 16 else [cluster]) if 2 <= at < self.top]

    def look_for(self, entry: Entry, cluster: int, marked: bool) -> None:
        """Finds the contents of a deleted file. The table no longer knows them, so they are taken from one stretch of the disk."""
        places = [] if entry.folder or not entry.size else self.origins(cluster)
        if not places:
            entry.state = "" if entry.folder else "overwritten" if entry.size and cluster else "empty"
            return
        if not marked and self.used[places[0]]:
            entry.pieces, entry.state = self.run(places[0], entry.size), "maybe overwritten"
            return
        marks, fitting = marks_of(entry.name), places[:1]
        if len(places) > 1:
            starts = [(at, self.disk.read(self.place(at), 16)) for at in places if not self.used[at]]
            fitting = [at for at, start in starts if start.startswith(marks)] if marks else [at for at, start in starts if any(start)]
        entry.pieces, entry.state = self.guess((fitting or places)[0], entry.size)
        if len(places) > 1 and entry.pieces and not (marks and len(fitting) == 1):
            entry.state = "maybe from the wrong place"

    def guess(self, cluster: int, size: int) -> tuple[Pieces, str]:
        """Only the first cluster is known. The rest of the file lay behind it, or somewhere else."""
        pieces, state = self.left(self.in_one_piece(cluster, size))
        return pieces, "only the beginning was found" if state == "partly overwritten" else IN_ONE_PIECE if state == "whole" and size > self.cluster else state

    def lost_folder(self, cluster: int) -> tuple[int, bytes]:
        """A folder starts with a row for itself, which names its own cluster. It goes on as long as the space behind it still looks like one."""
        for start in self.origins(cluster):
            data = self.disk.read(self.place(start), self.cluster)
            if data.startswith(b".          ") and struct.unpack_from("<H", data, 26)[0] | (struct.unpack_from("<H", data, 20)[0] << 16 if self.wide else 0) == start:
                following = start + 1
                while data[-32] and len(data) < LARGEST_FOLDER and following < self.top and not self.used[following] and looks_like_rows(more := self.disk.read(self.place(following), self.cluster)):
                    data, following = data + more, following + 1
                return start, data
        return 0, b""

    @staticmethod
    def title(row: bytes, long: list[tuple[bool, int, bytes]]) -> str:
        """The long name if there is one that belongs to this row. Each part of it carries a sum of the short name."""
        deleted, total = row[0] == 0xE5, 0
        parts = list(takewhile(lambda part: part[:2] == long[0][:2], long))
        if parts and parts[0][0] == deleted:
            if deleted:
                # The first letter is lost, but only one letter leads to this sum.
                total = parts[0][1]
                for byte in reversed(row[1:11]):
                    total = total - byte & 0xFF
                    total = (total << 1 | total >> 7) & 0xFF
                fits = total > 32 and total not in b'"*+,./:;<=>?[\\]|' and not 97 <= total <= 122
            else:
                for byte in row[:11]:
                    total = ((total & 1) << 7) + (total >> 1) + byte & 0xFF
                fits = total == parts[0][1]
            text = b"".join(part for _, _, part in parts).decode("utf-16-le", "replace").split("\0")[0].rstrip("\uffff")
            if fits and text:
                return text
        first = b"_" if deleted else b"\xe5" if row[0] == 5 else row[:1]
        name, suffix = (first + row[1:8]).decode("cp437").rstrip(), row[8:11].decode("cp437").rstrip()
        name, suffix = name.lower() if row[12] & 8 else name, suffix.lower() if row[12] & 16 else suffix
        return f"{name}.{suffix}" if suffix else name


def looks_like_rows(data: bytes) -> bool:
    """Whether every row of a cluster could be a row of a FAT folder."""
    for at in range(0, len(data) - 31, 32):
        row = data[at:at + 32]
        if not row[0]:
            return at > 0
        if row[11] & 0xC0 or row[11] != 0x0F and (row[0] < 32 and row[0] != 5 or any(byte < 32 for byte in row[1:11]) or not dos_time(struct.unpack_from("<H", row, 24)[0])):
            return False
    return True


def marks_of(name: str) -> tuple[bytes, ...]:
    """The bytes a file with such a name should start with."""
    ending = "." + name.rsplit(".", 1)[-1].lower()
    packed = ending == ".zip" or any(ending in kind.suffixes for kind in OFFICE.values())
    return tuple(start for start, kind in STARTS if ending in kind.suffixes) + (b"PK\x03\x04",) * packed + (b"MZ",) * (ending in PROGRAM.suffixes)


class ExFat(Fat):
    name = "exFAT"
    mask = 0xFFFFFFFF
    wide = False

    def __init__(self, disk: Window) -> None:
        Volume.__init__(self, disk)
        boot = disk.read(0, 512)
        table, length, heap, clusters, self.start = struct.unpack_from("<IIIII", boot, 80)
        if not 9 <= boot[108] <= 12 or boot[109] > 25 - boot[108]:
            raise Damaged("The exFAT file system is damaged")
        sector = 1 << boot[108]
        self.cluster, self.first, self.top = sector << boot[109], heap * sector, clusters + 2
        self.table = self._table(disk.read(table * sector, min(length * sector, self.top * 4)), 32)
        self.top = min(self.top, len(self.table))
        self.used = b""

    @staticmethod
    def clock(value: int, zone: int, hundredths: int = 0) -> str | None:
        """Without a zone the date stays the way it was written, on whatever clock that was."""
        text = dos_time(value >> 16, value & 0xFFFF, hundredths)
        if not text or not zone & 128:
            return text
        quarters = (zone & 127) - (128 if zone & 64 else 0)
        return (datetime.fromisoformat(text) - timedelta(minutes=15 * quarters)).replace(tzinfo=timezone.utc).isoformat()

    def entries(self) -> Iterator[Entry]:
        data = b"".join(self.stored(self.run(self.start, LARGEST_FOLDER)))
        for at in range(0, len(data) - 31, 32):
            if data[at] == 0x81 and not data[at + 1] & 1:
                cluster, size = struct.unpack_from("<IQ", data, at + 20)
                self.used = b"\1\1" + b"".join(BITS[byte] for byte in b"".join(self.stored(self.run(cluster, min(size, self.top // 8 + 1)))))
            elif data[at] == 0x83:
                self.label = data[at + 2:at + 2 + min(data[at + 1], 11) * 2].decode("utf-16-le", "replace")
        self.used = self.used.ljust(self.top, b"\1")
        yield from self.folder(data, "", False, 0)

    @staticmethod
    def unharmed(rows: list[bytes]) -> bool:
        """Every set of rows carries a sum of itself. Deleting only clears the top bit of each row."""
        whole = b"".join(bytes([row[0] | 0x80]) + row[1:] for row in rows)
        total = 0
        for byte in whole[:2] + whole[4:]:
            total = ((total & 1) << 15) + (total >> 1) + byte & 0xFFFF
        return total == struct.unpack_from("<H", whole, 2)[0]

    def folder(self, data: bytes, parent: str, lost: bool, depth: int) -> Iterator[Entry]:
        at = 0
        while at + 32 <= len(data) and data[at]:
            kind, more = data[at], data[at + 1]
            rows = [data[at + 32 * index:][:32] for index in range(more + 1)] if kind in (0x85, 0x05) and 2 <= more <= 18 else []
            letters = rows[1][3] if rows and len(rows[-1]) == 32 else 0
            names = rows[2:2 + -(-letters // 15)]
            if not letters or rows[1][0] != kind & 0x80 | 0x40 or any(row[0] != kind & 0x80 | 0x41 for row in names) or len(names) * 15 < letters or lost and not self.unharmed(rows):
                at += 32
                continue
            at += 32 * (more + 1)
            attributes, made, changed, read = struct.unpack_from("<H2xIII", rows[0], 4)
            written, cluster, size = struct.unpack_from("<Q4xIQ", rows[1], 8)
            stretch = rows[1][1] & 2
            name = b"".join(row[2:] for row in names).decode("utf-16-le", "replace")[:letters]
            entry = Entry(parent + name, size, bool(attributes & 16), kind == 0x05 or lost, self.clock(made, rows[0][22], rows[0][20]), self.clock(changed, rows[0][23], rows[0][21]), self.clock(read, rows[0][24]))
            entry.born, entry.last = (int("".join(filter(str.isdigit, (text or "0")[:19]))) for text in (entry.made, entry.changed))
            if not size or not 2 <= cluster < self.top:
                entry.state = ("empty" if not size else "overwritten") if entry.deleted else ""
            elif entry.deleted and (kind == 0x05 or not self.used[cluster]):
                # The table keeps the way from cluster to cluster even after a file is gone.
                clusters = self.in_one_piece(cluster, size)
                followed = clusters if stretch else self.chain(cluster, size)
                entry.pieces, entry.state = self.left(followed) if len(followed) == len(clusters) else self.guess(cluster, size)
                if entry.state in ("whole", IN_ONE_PIECE):
                    entry.pieces = written_part(entry.pieces, written, size)
            else:
                entry.pieces = partial(self.placed, cluster, size, written, stretch)
                entry.state = "maybe overwritten" if entry.deleted else ""
            yield entry
            if entry.folder and cluster not in self.seen and depth < DEEPEST:
                self.seen.add(cluster)
                yield from self.folder(b"".join(self.content(entry, LARGEST_FOLDER)), entry.path + "/", entry.deleted, depth + 1)

    def placed(self, cluster: int, size: int, written: int, stretch: int) -> Pieces:
        return written_part([(self.place(cluster), size)] if stretch else self.run(cluster, size), written, size)


@dataclass(slots=True)
class Stream:
    """Contents in NTFS: either the bytes themselves or the places where they lie, sometimes spread over several rows of the file table."""
    size: int = 0
    written: int = 0
    flags: int = 0
    portion: int = 0
    data: bytes | None = None
    runs: list[tuple[int, Pieces]] = field(default_factory=list)

    def add(self, other: Stream) -> None:
        self.runs += other.runs
        if other.runs and not other.runs[0][0]:
            self.size, self.written, self.flags, self.portion = other.size, other.written, other.flags, other.portion


@dataclass(slots=True)
class Row:
    flags: int
    sequence: int
    base: int
    base_sequence: int
    names: list[tuple[int, int, int, str, int]] = field(default_factory=list)
    streams: dict[str, Stream] = field(default_factory=dict)
    others: Stream | None = None
    dates: tuple[int, ...] | None = None
    label: str = ""
    packed: bool = False

    def is_meant(self, sequence: int) -> bool:
        """A row gets a new number when it is given away, so an old reference to it means another file."""
        return sequence in (0, self.sequence) or not self.flags & 1 and sequence + 1 == self.sequence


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
        if not 256 <= self.record <= 65536 or not 256 <= self.cluster <= 1 << 21:
            raise Damaged("The NTFS file system is damaged")
        self.use_table([(start * self.cluster, self.record * 16)])
        self.records = self.whole_table()
        self.used = b""

    def use_table(self, pieces: Pieces) -> None:
        self.table, self.ends = pieces, list(accumulate(size for _, size in pieces))

    def whole_table(self) -> int:
        """Finds all parts of the file table and says how many rows it has. The first row describes the table itself, and in a large one it has to point to others."""
        first = self.row(0)
        if not first or "" not in first.streams:
            raise Damaged("The file table of the NTFS file system is damaged")
        table = first.streams[""]
        self.use_table(self.entry("", table).places())
        others = b"".join(self.content(self.entry("", first.others), 1 << 20)) if first.others else b""
        at, known = 0, {0}
        while at + 24 <= len(others):
            kind, length = struct.unpack_from("<IH", others, at)
            number = int.from_bytes(others[at + 16:at + 22], "little")
            if kind == 0x80 and number not in known:
                known.add(number)
                more = self.row(number)
                if more and "" in more.streams:
                    table.add(more.streams[""])
                    self.use_table(self.entry("", table).places())
            if length < 24:
                break
            at += length
        rows = table.size // self.record
        self.cut_off = rows > MOST_FILES
        return min(rows, MOST_FILES)

    def entry(self, path: str, stream: Stream) -> Entry:
        if stream.data is not None:
            return Entry(path, stream.size, data=stream.data)
        pieces, at = [], 0
        for first, run in sorted(stream.runs, key=lambda part: part[0]):
            if first != at:
                break
            pieces += run
            at += sum(size for _, size in run) // self.cluster
        if stream.flags & 1 and stream.portion:
            return Entry(path, stream.size, pieces=pieces, portion=stream.portion)
        return Entry(path, stream.size, pieces=written_part(pieces, stream.written, stream.size))

    def raw(self, number: int) -> bytearray:
        at = number * self.record
        index = bisect_right(self.ends, at)
        if index >= len(self.table) or self.table[index][0] is None:
            return bytearray()
        start, size = self.table[index]
        return bytearray(self.disk.read(start + at - self.ends[index] + size, self.record))

    def row(self, number: int) -> Row | None:
        """One row of the file table: names, dates, and the contents by stream name."""
        raw = self.raw(number)
        if len(raw) < self.record or raw[:4] != b"FILE":
            return None
        at, times = struct.unpack_from("<HH", raw, 4)
        for index in range(1, min(times, len(raw) // 512 + 1)):
            end = index * 512
            if at + index * 2 + 2 <= len(raw) and raw[end - 2:end] == raw[at:at + 2]:
                raw[end - 2:end] = raw[at + index * 2:at + index * 2 + 2]
        sequence, _, at, flags = struct.unpack_from("<HHHH", raw, 16)
        row = Row(flags, sequence, int.from_bytes(raw[32:38], "little"), int.from_bytes(raw[38:40], "little"))
        while at + 24 <= len(raw):
            kind, length = struct.unpack_from("<II", raw, at)
            if kind == 0xFFFFFFFF or length < 16 or at + length > len(raw):
                break
            outside, letters, title, special = struct.unpack_from("<BBHH", raw, at + 8)
            value = b""
            if not outside:
                size, where = struct.unpack_from("<IH", raw, at + 16)
                value = bytes(raw[at + where:at + where + size])
            if kind == 0x10 and len(value) >= 32:
                row.dates = struct.unpack_from("<QQQQ", value)
            elif kind == 0x30 and len(value) >= 66:
                row.names.append((value[65], int.from_bytes(value[:6], "little"), int.from_bytes(value[6:8], "little"), value[66:66 + value[64] * 2].decode("utf-16-le", "replace"), struct.unpack_from("<Q", value, 8)[0]))
            elif kind == 0x60:
                row.label = value.decode("utf-16-le", "replace")
            elif kind == 0xC0 and value[:4] == b"\x17\0\0\x80":
                row.packed = True
            elif kind in (0x20, 0x80):
                if outside and length >= 64:
                    first, where, unit, real, written = struct.unpack_from("<Q8xHH12xQQ", raw, at + 16)
                    stream = Stream(real, written, special, self.cluster << unit if 0 < unit < 9 else 0, runs=[(first, self.runs(raw[at + where:at + length]))])
                else:
                    stream = Stream(len(value), len(value), special, data=value)
                name = raw[at + title:at + title + letters * 2].decode("utf-16-le", "replace")
                if kind == 0x20:
                    row.others = stream
                elif name in row.streams:
                    row.streams[name].add(stream)
                else:
                    row.streams[name] = stream
            at += length
        return row

    def runs(self, raw: bytes) -> Pieces:
        found, at, cluster = [], 0, 0
        while at < len(raw) and raw[at]:
            long, far = raw[at] & 15, raw[at] >> 4
            length = int.from_bytes(raw[at + 1:at + 1 + long], "little")
            cluster += int.from_bytes(raw[at + 1 + long:at + 1 + long + far], "little", signed=True)
            if cluster < 0 or length >= 1 << 48:
                break
            found.append((cluster * self.cluster if far else None, length * self.cluster))
            at += 1 + long + far
        return found

    def entries(self) -> Iterator[Entry]:
        rows: dict[int, Row] = {}
        others: dict[int, list[Row]] = defaultdict(list)
        for number in range(self.records):
            row = self.row(number)
            if row and row.base:
                others[row.base].append(row)
            elif row:
                rows[number] = row
        for number, parts in others.items():
            for part in parts:
                if number in rows and rows[number].is_meant(part.base_sequence):
                    self.unite(rows[number], part)
        self.label = rows[3].label if 3 in rows else ""
        if 6 in rows and "" in rows[6].streams:
            self.used = b"".join(self.content(self.entry("", rows[6].streams[""])))
        folders = {number: (self.best(row.names), row) for number, row in rows.items() if row.flags & 2 and row.names}
        for number in list(rows):
            row = rows.pop(number)
            for name in self.names(row.names) if number >= 24 else ():
                if name[1] != 11:
                    yield from self.file(number, row, name, folders)

    @staticmethod
    def unite(row: Row, part: Row) -> None:
        row.names += part.names
        row.packed |= part.packed
        for name, stream in part.streams.items():
            if name in row.streams:
                row.streams[name].add(stream)
            else:
                row.streams[name] = stream

    @staticmethod
    def best(names: list[tuple]) -> tuple:
        return min(names, key=lambda item: item[0] == 2)

    def names(self, names: list[tuple]) -> list[tuple]:
        """A file can have several names in several folders. The short ones for MS-DOS do not count, unless there is no other."""
        return list({item[1:4]: item for item in names if item[0] != 2}.values()) or names[:1]

    def file(self, number: int, row: Row, name: tuple, folders: dict[int, tuple]) -> Iterator[Entry]:
        _, parent, sequence, title, made = name
        dates, deleted = row.dates or (made, 0, 0, 0), not row.flags & 1
        path = self.where(parent, sequence, folders) + title
        for stream, content in ({"": Stream()} | row.streams).items():
            if stream in ("Zone.Identifier", "WofCompressedData") or stream and not content.size:
                continue
            entry = self.entry(f"{path}:{stream}" if stream else path, content)
            entry.folder, entry.deleted, entry.same, entry.born, entry.last = bool(row.flags & 2) and not stream, deleted, (number, stream), made, dates[1]
            entry.made, entry.changed, entry.opened = windows_time(dates[0]), windows_time(dates[1]), windows_time(dates[3])
            if content.flags & 0x4000:
                entry.sealed = "encrypted by Windows (EFS)"
            elif row.packed and not stream and "WofCompressedData" in row.streams:
                entry.sealed = "packed by Windows (CompactOS)"
            if deleted and not entry.folder:
                entry.state = "empty" if not entry.size else "whole" if entry.data is not None else self.state(entry.places())
            if not stream and "Zone.Identifier" in row.streams:
                entry.origin = self.origin(row.streams["Zone.Identifier"])
            yield entry

    def origin(self, stream: Stream) -> str | None:
        text = b"".join(self.content(self.entry("", stream), 4096)).decode("utf-8", "replace")
        return next((line.split("=", 1)[1].strip() for key in ("HostUrl=", "ReferrerUrl=") for line in text.splitlines() if line.startswith(key)), "the internet" if "ZoneId=3" in text else None)

    @staticmethod
    def where(parent: int, sequence: int, folders: dict[int, tuple]) -> str:
        names: list[str] = []
        while parent != 5:
            if parent not in folders or not folders[parent][1].is_meant(sequence) or len(names) >= DEEPEST:
                names.append("(lost)")
                break
            _, parent, sequence, name, _ = folders[parent][0]
            names.append(name)
        return "".join(name + "/" for name in reversed(names))

    def state(self, pieces: Pieces) -> str:
        used = total = 0
        for at, size in pieces:
            if at is not None:
                number = -(-size // self.cluster)
                total += number
                used += taken(self.used, at // self.cluster, number)
        return "whole" if not used else "overwritten" if used == total else "partly overwritten"


def taken(bits: bytes, start: int, number: int) -> int:
    """How many of these clusters are in use. What the map does not cover counts as used."""
    end = max(start, min(start + number, len(bits) * 8))
    known = int.from_bytes(bits[start // 8:-(-end // 8)], "little") >> start % 8 & (1 << end - start) - 1
    return known.bit_count() + start + number - end


class Ext(Volume):
    def __init__(self, disk: Window) -> None:
        super().__init__(disk)
        block = disk.read(1024, 1024)
        self.inodes, self.blocks_total, _, _, _, self.first, size = struct.unpack_from("<IIIIIII", block)
        if size > 6:
            raise Damaged("The ext file system is damaged")
        self.block = 1024 << size
        self.in_group, self.per = struct.unpack_from("<I", block, 32)[0], struct.unpack_from("<I", block, 40)[0]
        self.size, compatible, needed = struct.unpack_from("<H2xII", block, 88)
        self.size = self.size if struct.unpack_from("<I", block, 76)[0] else 128
        self.name = "ext4" if needed & 0x40 else "ext3" if compatible & 4 else "ext2"
        self.label = block[120:136].split(b"\0")[0].decode("utf-8", "replace")
        self.each = max(32, struct.unpack_from("<H", block, 254)[0]) if needed & 0x80 else 32
        self.groups = -(-self.inodes // self.per)
        # Very large disks keep the list of groups in many places instead of one.
        self.meta = struct.unpack_from("<I", block, 260)[0] if needed & 0x10 else None
        self.sparse = struct.unpack_from("<I", block, 100)[0] & 1
        self.about_group = lru_cache(maxsize=4096)(self._about_group)
        self.used = lru_cache(maxsize=256)(self._used)

    def _about_group(self, group: int) -> tuple[int, int, int]:
        """Where a group keeps its map of blocks and its inodes, and its flags."""
        per = self.block // self.each
        row, at = divmod(group, per)
        block = self.first + 1 + row
        if self.meta is not None and row >= self.meta:
            home = row * per
            has_copy = not self.sparse or home in (0, 1) or any(home == base ** power for base in (3, 5, 7) for power in range(1, 21))
            block = self.first + home * self.in_group + has_copy
        raw = self.disk.read(block * self.block + at * self.each, self.each)
        high = struct.unpack_from("<I4xI", raw, 32) if self.each >= 64 else (0, 0)
        low = struct.unpack_from("<I4xI6xH", raw)
        return low[0] | high[0] << 32, low[1] | high[1] << 32, low[2]

    def _used(self, group: int) -> bytes:
        place, _, flags = self.about_group(group)
        return bytes(self.block) if flags & 2 else self.disk.read(place * self.block, self.block)

    def inode(self, number: int) -> bytes:
        group, index = divmod(number - 1, self.per)
        return self.disk.read(self.about_group(group)[1] * self.block + index * self.size, self.size) if 0 <= group < self.groups else b""

    def extents(self, node: bytes, needed: int, level: int | None = None) -> Iterator[tuple[int, int, int | None]]:
        mark, entries, _, depth = struct.unpack_from("<HHHH", node)
        self.steps -= 1
        if mark != 0xF30A or depth > 5 or level is not None and depth != level or self.steps < 0:
            return
        for at in range(12, 12 + min(entries, (len(node) - 12) // 12) * 12, 12):
            if struct.unpack_from("<I", node, at)[0] >= needed:
                return
            if depth:
                low, high = struct.unpack_from("<4xIH", node, at)
                yield from self.extents(self.disk.read((low | high << 32) * self.block, self.block), needed, depth - 1)
            else:
                logical, length, high, low = struct.unpack_from("<IHHI", node, at)
                yield logical, length if length <= 32768 else length - 32768, None if length > 32768 else low | high << 32

    def blocks(self, inode: bytes, size: int) -> Pieces:
        needed = -(-size // self.block)
        if struct.unpack_from("<I", inode, 32)[0] & 0x80000:
            found, at = [], 0
            for logical, length, start in self.extents(inode[40:100], needed):
                if logical < at or not length:
                    # Extents come in order. Anything else is damage.
                    return found
                if logical > at:
                    found.append((None, (logical - at) * self.block))
                found.append((None if start is None else start * self.block, length * self.block))
                at = logical + length
            return found + ([(None, (needed - at) * self.block)] if at < needed else [])
        return joined((start * self.block if start else None, count * self.block) for start, count in self.numbers(struct.unpack_from("<15I", inode, 40), needed))

    def numbers(self, roots: tuple[int, ...], needed: int) -> Iterator[tuple[int, int]]:
        """Block numbers of an old-style file with how many blocks each one stands for. Zero is a gap, and a gap can be large."""
        todo = [(root, level) for level, root in reversed([*((0, root) for root in roots[:12]), *enumerate(roots[12:], 1)])]
        while todo and needed > 0 and self.steps > 0:
            self.steps -= 1
            number, level = todo.pop()
            width = min(needed, (self.block // 4) ** level)
            if not number or not level:
                yield number, width
                needed -= width
            else:
                raw = self.disk.read(number * self.block, self.block)
                todo += [(child, level - 1) for child in reversed(struct.unpack(f"<{len(raw) // 4}I", raw[: len(raw) // 4 * 4]))]

    def entry(self, path: str, inode: bytes) -> Entry:
        mode, low, opened, _, changed = struct.unpack_from("<H2xIIII", inode)
        flags, kind = struct.unpack_from("<I", inode, 32)[0], mode >> 12
        size = low | (struct.unpack_from("<I", inode, 108)[0] << 32 if kind in (4, 8) else 0)
        extra = struct.unpack_from("<H", inode, 128)[0] + 128 if len(inode) >= 160 else 0

        def date(at: int, more: int) -> str | None:
            """Two more bits carry the seconds past the year 2038, where the inode has room for them."""
            seconds = struct.unpack_from("<i", inode, at)[0]
            return unix_time(seconds + ((struct.unpack_from("<I", inode, more)[0] & 3) << 32 if extra >= more + 4 else 0))

        entry = Entry(path, size, kind == 4, False, date(144, 148) if extra >= 148 else None, date(16, 136), date(8, 140))
        if flags & 0x800:
            entry.sealed = "encrypted by Linux (fscrypt)"
        if flags & 0x10000000:
            entry.data = (inode[40:100] + self.behind(inode, extra))[:size]
        elif kind == 10 and size < 60:
            entry.data = inode[40:40 + size]
        elif kind in (4, 8, 10):
            entry.pieces = partial(self.blocks, inode, size)
        if kind == 10 and size < 4096:
            entry.link = b"".join(self.content(entry)).decode("utf-8", "replace")
        return entry

    @staticmethod
    def behind(inode: bytes, extra: int) -> bytes:
        """The rest of a small file that lives in its inode. It is stored as an attribute with the name data."""
        if not extra or inode[extra:extra + 4] != b"\0\0\x02\xea":
            return b""
        at = start = extra + 4
        while at + 16 <= len(inode) and any(inode[at:at + 4]):
            letters, index, where, _, size = struct.unpack_from("<BBHII", inode, at)
            if index == 7 and inode[at + 16:at + 16 + letters] == b"data":
                return inode[start + where:start + where + size]
            at += 16 + (letters + 3) // 4 * 4
        return b""

    def entries(self) -> Iterator[Entry]:
        yield from self.folder(2, "", 0)

    def folder(self, number: int, parent: str, depth: int) -> Iterator[Entry]:
        self.seen.add(number)
        inode = self.inode(number)
        if len(inode) < 128:
            return
        home = self.entry("", inode)
        data = b"".join(self.content(home, LARGEST_FOLDER))
        if home.data is not None:
            # A folder that fits into its inode: four bytes for the parent, then the rows, in two separate parts.
            blocks = [data[4:60], data[60:]]
        else:
            blocks = [data[start:start + self.block] for start in range(0, len(data), self.block)]
        for block in blocks:
            at = 0
            while at + 8 <= len(block):
                child, length, letters = struct.unpack_from("<IHB", block, at)
                if length < 8:
                    break
                name = block[at + 8:at + 8 + letters]
                if child and name not in (b".", b"..") and name:
                    raw = self.inode(child)
                    if len(raw) >= 128:
                        entry = self.entry(parent + name.decode("utf-8", "replace").replace("/", "_"), raw)
                        entry.same = (child,)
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
                if gone and kind == 1 and not struct.unpack_from("<I", raw, 32)[0] & 0x80000:
                    known = self.entry(entry.path, raw)
                    if known.size and any(at for at, _ in known.places()):
                        entry.size, entry.pieces, entry.state, entry.same = known.size, known.places(), self.state(known.places()), (child,)
                yield entry
                at += (8 + letters + 3) // 4 * 4
            else:
                at += 4

    def state(self, pieces: Pieces) -> str:
        """Whether the blocks of a deleted file are still free."""
        used = total = 0
        for at, size in pieces:
            block, end = (at // self.block, (at + size) // self.block) if at is not None else (0, 0)
            total += end - block
            while block < end:
                group, index = divmod(block - self.first, self.in_group)
                step = min(self.in_group - index, end - block)
                used += taken(self.used(group), index, step) if 0 <= group < self.groups else step
                block += step
        return "whole" if not used else "overwritten" if used == total else "partly overwritten"
