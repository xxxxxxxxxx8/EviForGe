"""Builds shortcuts of Windows with a known target."""
from __future__ import annotations

import struct
import uuid

THIS_PC = "20d04fe0-3aea-1069-a2d8-08002b30309d"
CONTROL_PANEL = "21ec2020-3aea-1069-a2dd-08002b30309d"
DAY = 133_444_692_000_000_000  # 2023-11-14 21:00:00


def item(data: bytes) -> bytes:
    return struct.pack("<H", len(data) + 2) + data


def step(name: str, short: str, version: int = 9) -> bytes:
    """A folder or a file on the way to the target. Its long name stands behind numbers that grew with every version of Windows."""
    head = b"\x32\0" + bytes(10) + short.encode() + b"\0"
    head += bytes(len(head) % 2)
    more = bytes(18) * (version >= 7) + bytes(4) * (version >= 8) + bytes(4) * (version >= 9)
    block = struct.pack("<HI", version, 0xBEEF0004) + bytes(10) + bytes(2) + more + name.encode("utf-16-le") + b"\0\0"
    return item(head + struct.pack("<H", len(block) + 4) + block + struct.pack("<H", len(head)))


def way(*names: str, version: int = 9) -> bytes:
    return item(b"\x1f\x50" + uuid.UUID(THIS_PC).bytes_le) + item(b"\x2f" + names[0].encode() + bytes(20)) + b"".join(step(name, "SHORT~1", version) for name in names[1:])


def panel(path: str) -> bytes:
    """An item of the Control Panel, which Windows opens to draw its picture."""
    return item(b"\x1f\x80" + uuid.UUID(CONTROL_PANEL).bytes_le) + item(bytes(18) + struct.pack("<HH", len(path) + 1, 2) + (path + "\0x\0").encode("utf-16-le"))


def place(target: str, drive: tuple[int, int, str]) -> bytes:
    kind, serial, label = drive
    if target.startswith("\\\\"):
        share, rest = target.rsplit("\\", 1)
        net = struct.pack("<5I", 21 + len(share), 0, 20, 0, 0) + share.encode("cp1252") + b"\0"
        return struct.pack("<7I", 28 + len(net) + len(rest) + 1, 28, 2, 0, 0, 28, 28 + len(net)) + net + rest.encode("cp1252") + b"\0"
    volume = struct.pack("<4I", 17 + len(label), kind, serial, 16) + label.encode("cp1252") + b"\0"
    old, new = target.encode("cp1252", "replace") + b"\0", target.encode("utf-16-le") + b"\0\0"
    at = 36 + len(volume)
    end = at + len(old) + 1
    return struct.pack("<9I", end + len(new) + 2, 36, 1, 36, at, 0, at + len(old), end, end + len(new)) + volume + old + b"\0" + new + b"\0\0"


def lnk(target: str = "", arguments: str = "", *, steps: bytes = b"", icon: str = "", environment: str = "", computer: str = "", drive: tuple[int, int, str] = (3, 0x70ECFA33, "OS")) -> bytes:
    flags, body = 0x80, b""
    if steps:
        flags, body = flags | 1, struct.pack("<H", len(steps) + 2) + steps + b"\0\0"
    if target:
        flags, body = flags | 2, body + place(target, drive)
    for bit, text in ((32, arguments), (64, icon)):
        if text:
            flags, body = flags | bit, body + struct.pack("<H", len(text)) + text.encode("utf-16-le")
    if environment:
        flags |= 0x200
        body += struct.pack("<II", 788, 0xA0000001) + environment.encode("cp1252").ljust(260, b"\0") + environment.encode("utf-16-le").ljust(520, b"\0")
    if computer:
        ident = uuid.uuid1(node=0x000C29AABBCC, clock_seq=5).bytes_le
        body += struct.pack("<4I", 96, 0xA0000003, 88, 0) + computer.encode().ljust(16, b"\0") + (bytes(16) + ident) * 2
    return struct.pack("<I", 76) + uuid.UUID("00021401-0000-0000-c000-000000000046").bytes_le + struct.pack("<IIQQQ", flags, 32, DAY, 0, DAY + 600_000_000).ljust(56, b"\0") + body + bytes(4)
