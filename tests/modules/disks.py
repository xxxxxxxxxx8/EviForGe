"""Builds small disk images by hand, so that the right answer is known before a module looks at them."""
from __future__ import annotations

import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

NOON = datetime(2026, 3, 14, 10, 20, 31, 250000, tzinfo=timezone.utc)


@dataclass
class Item:
    name: str
    content: bytes = b""
    inside: list[Item] | None = None
    made: datetime = NOON
    changed: datetime | None = None
    deleted: bool = False
    # Leaves a gap after every cluster, so that only the table knows the way.
    split: bool = False
    # Where the first cluster lies, if that matters.
    at: int | None = None
    # How much of the file was ever written. The rest reads as zeros.
    written: int | None = None


class Disk:
    """A few pieces of data at their places, so that a large empty disk costs nothing."""

    def __init__(self, size: int) -> None:
        self.size, self.pieces = size, []

    def put(self, at: int, data: bytes) -> None:
        self.pieces.append((at, data))

    def save(self, path: Path) -> Path:
        with path.open("wb") as file:
            file.truncate(self.size)
            for at, data in self.pieces:
                file.seek(at)
                file.write(data)
        return path


class Clusters:
    """Hands out clusters and remembers the way from one to the next."""

    def __init__(self, size: int, last: int) -> None:
        self.size, self.last, self.here, self.following, self.free, self.data = size, last, 2, {}, set(), {}

    def store(self, data: bytes, split: bool = False, at: int | None = None) -> list[int]:
        start, step = at or self.here, 2 if split else 1
        mine = [start + number * step for number in range(-(-len(data) // self.size))]
        for number, cluster in enumerate(mine):
            self.data[cluster] = data[number * self.size:][:self.size]
            self.following[cluster] = mine[number + 1] if number + 1 < len(mine) else self.last
        if at is None and mine:
            self.here = mine[-1] + step
        return mine


def dos(date: datetime) -> tuple[int, int, int]:
    """Date, time and hundredths the way FAT and exFAT write them."""
    return (date.year - 1980) << 9 | date.month << 5 | date.day, date.hour << 11 | date.minute << 5 | date.second // 2, date.second % 2 * 100 + date.microsecond // 10000


def rolling(data: bytes, bits: int) -> int:
    total = 0
    for byte in data:
        total = ((total & 1) << bits - 1) + (total >> 1) + byte & (1 << bits) - 1
    return total


def fat(items: list[Item], *, clusters: int = 400, wide: bool = False, forget: bool = False, word: bool = True) -> Disk:
    """A FAT12, FAT16 or FAT32 volume. With forget, deleted files lose the upper half of their first cluster, as Windows does it."""
    store = Clusters(512, 0x0FFFFFFF)
    if wide:
        store.here = 3

    def rows(item: Item, number: int, home: int) -> bytes:
        stem, _, ending = item.name.rpartition(".") if "." in item.name else (item.name, "", "")
        short = ("".join(letter for letter in stem.upper() if letter.isascii() and letter.isalnum())[:6] + f"~{number % 10}").ljust(8).encode() + ending.upper()[:3].ljust(3).encode()
        if item.inside is None:
            mine = store.store(item.content, item.split, item.at)
        else:
            mine = store.store(bytes(512 * max(1, -(-(len(item.inside) * 160 + 64) // 512))), item.split, item.at)
            data = b"".join(row(name, 0x10, item, cluster, 0) for name, cluster in ((b".".ljust(11), mine[0]), (b"..".ljust(11), home))) + b"".join(rows(child, index, mine[0]) for index, child in enumerate(item.inside, 1))
            store.data.update({cluster: data[index * 512:][:512] for index, cluster in enumerate(mine)})
        if item.deleted:
            store.free |= set(mine)
        total = rolling(short, 8)
        letters = item.name.encode("utf-16-le")
        parts = [(letters[at:at + 26] + b"\0\0" * (len(letters) - at < 26)).ljust(26, b"\xff") for at in range(0, len(letters), 26)]
        long = [struct.pack("<B10sBBB12sH4s", index | 0x40 * (index == len(parts)), part[:10], 0x0F, 0, total, part[10:22], 0, part[22:]) for index, part in reversed(list(enumerate(parts, 1)))]
        first = mine[0] if mine else 0
        all_rows = [*long, row(short, 0x20 if item.inside is None else 0x10, item, first & 0xFFFF if forget and item.deleted else first, 0 if item.inside is not None else len(item.content))]
        return b"".join(b"\xe5" + each[1:] if item.deleted else each for each in all_rows)

    def row(short: bytes, kind: int, item: Item, first: int, size: int) -> bytes:
        (day, clock, hundredths), (day2, clock2, _) = dos(item.made), dos(item.changed or item.made)
        return struct.pack("<11sBBBHHHHHHHI", short, kind, 0, hundredths, clock, day, day2, first >> 16, clock2, day2, first & 0xFFFF, size)

    root = b"STICK      \x08" + bytes(20) + b"".join(rows(item, index, 0) for index, item in enumerate(items, 1))
    bits = 12 if clusters < 4085 else 16 if clusters < 65525 else 32
    assert wide == (bits == 32)
    length, rooms = -(-(clusters + 2) * bits // 8 // 512) + 1, 0 if wide else 512
    reserved = 32 if wide else 1
    first = reserved + 2 * length + rooms // 16
    disk = Disk((first + clusters) * 512)
    if wide:
        store.data[2], store.following[2] = root[:512], 0x0FFFFFFF
        assert len(root) <= 512
    else:
        disk.put((reserved + 2 * length) * 512, root)
    total = first + clusters
    boot = struct.pack("<3s8sHBHBHHBHHHII", b"\xeb\x3c\x90", b"MSDOS5.0", 512, 1, reserved, 2, rooms, total if total < 65536 else 0, 0xF8, 0 if wide else length, 63, 255, 0, 0 if total < 65536 else total)
    if wide:
        boot += struct.pack("<IHHIHH12xBBBI", length, 0, 0, 2, 1, 6, 0x80, 0, 0x29, 1)
    else:
        boot += struct.pack("<BBBI", 0x80, 0, 0x29, 1)
    boot += b"STICK      " + (f"FAT{bits}".ljust(8).encode() if word else bytes(8))
    boot = boot.ljust(510, b"\0") + b"\x55\xaa"
    disk.put(0, boot)
    if wide:
        disk.put(512, (b"RRaA" + bytes(480) + b"rrAa" + b"\xff" * 8 + bytes(14) + b"\x55\xaa"))
        disk.put(6 * 512, boot)
    table = {0: 0x0FFFFFF8, 1: 0x0FFFFFFF} | {cluster: following for cluster, following in store.following.items() if cluster not in store.free}
    if bits == 12:
        raw = bytearray(length * 512)
        for cluster, following in table.items():
            at, value = cluster * 3 // 2, (following & 0xFFF) << cluster % 2 * 4
            raw[at] |= value & 255
            raw[at + 1] |= value >> 8
        pieces = [(0, bytes(raw))]
    else:
        pieces = [(cluster * bits // 8, (following & (1 << min(bits, 28)) - 1).to_bytes(bits // 8, "little")) for cluster, following in table.items()]
    for copy in range(2):
        for at, data in pieces:
            disk.put((reserved + copy * length) * 512 + at, data)
    for cluster, data in store.data.items():
        disk.put((first + cluster - 2) * 512, data)
    return disk


def exfat(items: list[Item], *, clusters: int = 400) -> Disk:
    """An exFAT volume with 2 KB clusters. Times without a zone stay without one."""
    size, table_at = 2048, 24
    length = -(-(clusters + 2) * 4 // 512)
    heap = -(-(table_at + length) // 4) * 4
    store = Clusters(size, 0xFFFFFFFF)

    def stamp(date: datetime) -> tuple[int, int, int]:
        day, clock, hundredths = dos(date)
        offset = date.utcoffset()
        return day << 16 | clock, hundredths, 0 if offset is None else 0x80 | int(offset.total_seconds() // 900) & 0x7F

    def rows(item: Item) -> bytes:
        data = item.content if item.inside is None else b"".join(map(rows, item.inside)).ljust(size, b"\0")
        mine = store.store(data, item.split, item.at)
        if item.deleted:
            store.free |= set(mine)
        name = item.name.encode("utf-16-le")
        parts = [name[at:at + 30].ljust(30, b"\0") for at in range(0, len(name), 30)]
        (made, more, zone), (changed, more2, zone2) = stamp(item.made), stamp(item.changed or item.made)
        upper = "".join(letter.upper() if letter < "\x7f" else letter for letter in item.name).encode("utf-16-le")
        head = struct.pack("<BBHHHIIIBBBBB7x", 0x85, 1 + len(parts), 0, 0x20 if item.inside is None else 0x10, 0, made, changed, changed, more, more2, zone, zone2, zone2)
        stream = struct.pack("<BBBBHHQIIQ", 0xC0, 1 if item.split or not data else 3, 0, len(name) // 2, rolling(upper, 16), 0, len(data) if item.written is None else item.written, 0, mine[0] if mine else 0, len(data))
        whole = head + stream + b"".join(b"\xc1\0" + part for part in parts)
        whole = whole[:2] + struct.pack("<H", rolling(whole[:2] + whole[4:], 16)) + whole[4:]
        if not item.deleted:
            return whole
        return b"".join(bytes([whole[at] & 0x7F]) + whole[at + 1:at + 32] for at in range(0, len(whole), 32))

    small = struct.pack("<30H", 0xFFFF, 0x61, *range(0x41, 0x5B), 0xFFFF, 0x10000 - 0x7B)
    bitmap = store.store(bytes(-(-clusters // 8)))[0]
    letters = store.store(small)[0]
    body = b"".join(map(rows, items))
    root = struct.pack("<BB22s8x", 0x83, 5, "STICK".encode("utf-16-le")) + struct.pack("<BB18xIQ", 0x81, 0, bitmap, -(-clusters // 8)) + struct.pack("<B3xI12xIQ", 0x82, rolling(small, 32), letters, len(small)) + body
    top = store.store(root.ljust(-(-(len(root) + 32) // size) * size, b"\0"))[0]
    bits = bytearray(-(-clusters // 8))
    for cluster in set(store.data) - store.free:
        bits[(cluster - 2) // 8] |= 1 << (cluster - 2) % 8
    store.data[bitmap] = bytes(bits)
    disk = Disk((heap + clusters * 4) * 512)
    boot = struct.pack("<3s8s53xQQIIIIIIHHBBBBB7x", b"\xeb\x76\x90", b"EXFAT   ", 0, heap + clusters * 4, table_at, length, heap, clusters, top, 1, 0x100, 0, 9, 2, 1, 0x80, 0xFF).ljust(510, b"\xf4") + b"\x55\xaa"
    region = boot + (bytes(508) + b"\0\0\x55\xaa") * 8 + bytes(1024)
    region += struct.pack("<I", rolling(region[:106] + region[108:112] + region[113:], 32)) * 128
    disk.put(0, region * 2)
    disk.put(table_at * 512, struct.pack("<II", 0xFFFFFFF8, 0xFFFFFFFF))
    # Unlike FAT, deleting leaves the table as it was.
    for cluster, following in store.following.items():
        disk.put(table_at * 512 + cluster * 4, struct.pack("<I", following))
    for cluster, data in store.data.items():
        disk.put(heap * 512 + (cluster - 2) * size, data)
    return disk


def ntfs() -> tuple[Disk, dict[str, bytes]]:
    """An NTFS volume with the odd cases in it, and what the files in it should contain. Rows of the file table are 1 KB, clusters 512 bytes."""
    clusters, rows, data, busy = 2000, {}, {}, set(range(0, 200))
    here = 200
    ticks = int((NOON - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10_000_000
    known: dict[str, bytes] = {}

    def attribute(kind: int, value: bytes, name: str = "", flags: int = 0) -> bytes:
        title = name.encode("utf-16-le")
        start = 24 + -(-len(title) // 8) * 8
        size = start + -(-len(value) // 8) * 8
        return (struct.pack("<IIBBHHHIHH", kind, size, 0, len(name), 24, flags, 0, len(value), start, 0) + title).ljust(start, b"\0") + value.ljust(size - start, b"\0")

    def outside(kind: int, runs: list[tuple[int | None, int]], size: int, name: str = "", flags: int = 0, first: int = 0, written: int | None = None, unit: int = 0) -> bytes:
        """An attribute whose contents lie elsewhere, as pairs of first cluster and length. None stands for a gap."""
        title, places, before = name.encode("utf-16-le"), b"", 0
        for cluster, length in runs:
            if cluster is None:
                places += b"\x02" + struct.pack("<H", length)
            else:
                places += b"\x42" + struct.pack("<Hi", length, cluster - before)
                before = cluster
        table = 64 + -(-len(title) // 8) * 8
        whole = table + -(-(len(places) + 1) // 8) * 8
        head = struct.pack("<IIBBHHHQQHHIQQQ", kind, whole, 1, len(name), 64, flags, 0, first, first + sum(length for _, length in runs) - 1, table, unit, 0, sum(length for _, length in runs) * 512, size, size if written is None else written)
        return ((head + title).ljust(table, b"\0") + places).ljust(whole, b"\0")

    def title(name: str, parent: int = 5, sequence: int = 0, space: int = 1) -> bytes:
        return attribute(0x30, struct.pack("<Q4QQQII", parent | (sequence or (5 if parent == 5 else 1)) << 48, *[ticks] * 4, 0, 0, 0, 0) + bytes([len(name), space]) + name.encode("utf-16-le"))

    def row(number: int, parts: list[bytes], flags: int = 1, base: int = 0, sequence: int = 1) -> None:
        dates = [] if base else [attribute(0x10, struct.pack("<4QIIII", *[ticks] * 4, 0, 0, 0, 0))]
        body = b"".join([*dates, *parts]) + b"\xff\xff\xff\xff\0\0\0\0"
        raw = bytearray((struct.pack("<4sHHQHHHHIIQHHI", b"FILE", 48, 3, 0, 5 if number == 5 else sequence, 1, 56, flags, 56 + len(body), 1024, base | (1 << 48 if base else 0), 0, 0, number).ljust(56, b"\0") + body).ljust(1024, b"\0"))
        assert len(raw) == 1024, (number, len(raw))
        raw[48:50] = b"\x07\x07"
        for index in (1, 2):
            raw[48 + index * 2:50 + index * 2], raw[index * 512 - 2:index * 512] = raw[index * 512 - 2:index * 512], b"\x07\x07"
        rows[number] = bytes(raw)

    def store(content: bytes, pieces: int = 1, used: bool = True) -> list[tuple[int, int]]:
        nonlocal here
        length, runs = -(-len(content) // 512), []
        each = -(-length // pieces)
        for start in range(0, length, each):
            size = min(each, length - start)
            runs.append((here, size))
            data[here] = content[start * 512:(start + size) * 512]
            if used:
                busy.update(range(here, here + size))
            here += size + 3
        return runs

    story = b"".join(b"line %05d of the story\n" % number for number in range(400))
    row(3, [title("$Volume"), attribute(0x60, "Laptop".encode("utf-16-le")), attribute(0x70, bytes(8) + b"\3\1\0\0")])
    row(5, [title(".")], flags=3)
    row(24, [title("papers")], flags=3)
    row(25, [title("a small one.txt", 24), attribute(0x80, b"fits into its row")])
    row(26, [title("two names.txt"), title("the other name.txt", 24), title("TWONAM~1.TXT", space=2), outside(0x80, store(story, 3), len(story))])
    known |= {"papers/a small one.txt": b"fits into its row", "two names.txt": story, "papers/the other name.txt": story}
    packed = b"\x03\xb0\x02A\xfc\x0f" * 2
    row(27, [title("packed.txt"), outside(0x80, [*store(packed), (None, 15), *store(b"B" * 8192), (None, 16)], 20_000, flags=1, unit=4)])
    known["packed.txt"] = b"A" * 8192 + b"B" * 8192 + bytes(20_000 - 16384)
    row(28, [title("half.bin"), outside(0x80, store(b"C" * 4096), 4096, written=1000)])
    known["half.bin"] = b"C" * 1000 + bytes(3096)
    first, second = store(story[:5120]), store(story[5120:])
    row(29, [title("spread.txt"), attribute(0x20, bytes(32)), outside(0x80, first, len(story))])
    row(30, [outside(0x80, second, 0, first=10)], base=29)
    known["spread.txt"] = story
    row(31, [title("setup.exe"), attribute(0x80, b"MZ and more"), attribute(0x80, b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://files.example.net/setup.exe\r\n", "Zone.Identifier"), attribute(0x80, b"behind the scenes", "secret")])
    known |= {"setup.exe": b"MZ and more", "setup.exe:secret": b"behind the scenes"}
    row(32, [title("locked.txt"), outside(0x80, store(b"D" * 600), 600, flags=0x4000)])
    row(33, [title("notepad.exe"), attribute(0x80, b""), attribute(0xC0, b"\x17\0\0\x80\x10\0\0\0" + bytes(16)), outside(0x80, store(b"E" * 700), 700, "WofCompressedData")])
    row(34, [title("gone.txt"), outside(0x80, store(story, 2, used=False), len(story))], flags=0, sequence=2)
    known["gone.txt"] = story
    row(35, [title("old folder")], flags=2, sequence=2)
    row(36, [title("inside.txt", 35), attribute(0x80, b"deleted with its folder")], flags=0, sequence=2)
    row(37, [title("orphan.txt", 24, sequence=9), attribute(0x80, b"its folder is gone")], flags=0, sequence=2)
    known |= {"old folder/inside.txt": b"deleted with its folder", "(lost)/orphan.txt": b"its folder is gone"}
    lost, here = here, here + 1
    row(38, [title("overwritten.txt"), outside(0x80, [(26, 2)], 900)], flags=0, sequence=2)
    row(39, [title("half gone.txt"), outside(0x80, [(199, 1), (lost, 1)], 1000)], flags=0, sequence=2)
    bits, bitmap = bytearray(clusters // 8), store(bytes(clusters // 8))
    for cluster in busy:
        bits[cluster // 8] |= 1 << cluster % 8
    # The file table itself lies in two pieces.
    row(0, [title("$MFT"), outside(0x80, [(16, 60), (100, 20)], 40 * 1024)])
    data[bitmap[0][0]] = bytes(bits)
    row(6, [title("$Bitmap"), outside(0x80, bitmap, len(bits))])
    disk = Disk(clusters * 512)
    disk.put(0, struct.pack("<3s8sHBHBHHBHHHIIIQQQbxxxbxxxQI", b"\xeb\x52\x90", b"NTFS    ", 512, 1, 0, 0, 0, 0, 0xF8, 0, 63, 255, 0, 0, 0x800080, clusters - 1, 16, 1000, -10, 1, 1, 0).ljust(510, b"\0") + b"\x55\xaa")
    for number, raw in rows.items():
        disk.put(((16 if number < 30 else 100 - 60) + number * 2) * 512, raw)
    for cluster, content in data.items():
        disk.put(cluster * 512, content)
    return disk, known
