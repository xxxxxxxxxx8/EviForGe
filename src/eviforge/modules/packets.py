"""Reads packet captures: files of tcpdump and Wireshark, down to the conversations in them."""
from __future__ import annotations

import socket
import struct
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

ETHERNET, LINUX, LINUX_2 = 1, 113, 276
RAW, LOOPBACK = {12, 14, 101, 228, 229}, {0, 108}
IP4, IP6, ARP = 0x0800, 0x86DD, 0x0806
TCP, UDP = 6, 17
FIN, SYN, RST, ACK = 1, 2, 4, 16
STREAM_LIMIT, TOTAL_LIMIT = 32 << 20, 256 << 20


class NotACapture(Exception):
    pass


def packets(path: Path) -> Iterator[tuple[float, int, bytes]]:
    """Every packet as (time, kind of network, bytes)."""
    with path.open("rb") as file:
        start = file.read(4)
        file.seek(0)
        yield from _new_format(file) if start == b"\x0a\x0d\x0d\x0a" else _old_format(file)


def _old_format(file) -> Iterator[tuple[float, int, bytes]]:
    head = file.read(24)
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}.get(head[:4])
    if not order or len(head) < 24:
        raise NotACapture("This is not a packet capture")
    fraction = 1e-9 if head[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e-6
    link = struct.unpack_from(order + "I", head, 20)[0] & 0xFFFF
    record = struct.Struct(order + "IIII")
    while len(head := file.read(16)) == 16:
        seconds, parts, size, _ = record.unpack(head)
        if size > 1 << 24:
            return
        yield seconds + parts * fraction, link, file.read(size)


def _new_format(file) -> Iterator[tuple[float, int, bytes]]:
    order, networks = "<", []
    while len(head := file.read(8)) == 8:
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            mark = file.read(4)
            order, networks = "<" if mark == b"\x4d\x3c\x2b\x1a" else ">", []
            size = struct.unpack(order + "I", head[4:])[0]
            file.seek(size - 12, 1)
            continue
        kind, size = struct.unpack(order + "II", head)
        if size < 12 or size > 1 << 26:
            return
        body = file.read(size - 8)[:-4]
        if kind == 1:
            networks.append((struct.unpack_from(order + "H", body)[0], _resolution(body, order)))
        elif kind == 6 and len(body) >= 20:
            number, high, low, kept, _ = struct.unpack_from(order + "IIIII", body)
            if number < len(networks):
                link, unit = networks[number]
                yield ((high << 32) + low) * unit, link, body[20:20 + kept]
        elif kind == 3 and networks:
            yield 0.0, networks[0][0], body[4:]


def _resolution(body: bytes, order: str) -> float:
    at = 8
    while at + 4 <= len(body):
        code, size = struct.unpack_from(order + "HH", body, at)
        if code == 9 and size == 1:
            value = body[at + 4]
            return 2.0 ** -(value & 0x7F) if value & 0x80 else 10.0 ** -value
        if code == 0:
            break
        at += 4 + (size + 3) // 4 * 4
    return 1e-6


def network_part(link: int, data: bytes) -> tuple[int, int]:
    """The protocol above the wire and where it starts."""
    if link == ETHERNET:
        kind, at = int.from_bytes(data[12:14]), 14
        while kind in (0x8100, 0x88A8, 0x9100):
            kind, at = int.from_bytes(data[at + 2:at + 4]), at + 4
        return kind, at
    if link == LINUX:
        return int.from_bytes(data[14:16]), 16
    if link == LINUX_2:
        return int.from_bytes(data[:2]), 20
    if link in RAW or link in LOOPBACK:
        at = 4 if link in LOOPBACK else 0
        return {4: IP4, 6: IP6}.get(data[at] >> 4 if len(data) > at else 0, 0), at
    raise NotACapture(f"Captures of this kind of network (type {link}) are not supported. Wi-Fi has to be decrypted first")


def ip_part(kind: int, data: bytes, at: int) -> tuple[str, str, int, bytes] | None:
    """Sender, receiver, protocol and content of an IP packet. Later fragments give None."""
    if kind == IP4 and len(data) >= at + 20:
        size = (data[at] & 15) * 4
        total = int.from_bytes(data[at + 2:at + 4]) or len(data) - at
        if int.from_bytes(data[at + 6:at + 8]) & 0x1FFF:
            return None
        return socket.inet_ntoa(data[at + 12:at + 16]), socket.inet_ntoa(data[at + 16:at + 20]), data[at + 9], data[at + size:at + total]
    if kind == IP6 and len(data) >= at + 40:
        following, end, here = data[at + 6], at + 40 + int.from_bytes(data[at + 4:at + 6]), at + 40
        while following in (0, 43, 44, 60) and here + 8 <= len(data):
            if following == 44 and int.from_bytes(data[here + 2:here + 4]) & 0xFFF8:
                return None
            following, here = data[here], here + (8 if following == 44 else 8 + data[here + 1] * 8)
        return socket.inet_ntop(socket.AF_INET6, data[at + 8:at + 24]), socket.inet_ntop(socket.AF_INET6, data[at + 24:at + 40]), following, data[here:end]
    return None


@dataclass(slots=True)
class Stream:
    """One direction of a conversation, put back in order."""
    pieces: list[tuple[int, float, bytes]] = field(default_factory=list)
    size: int = 0
    start: int | None = None

    def add(self, number: int, time: float, data: bytes) -> None:
        if self.start is None:
            self.start = number
        if self.size < STREAM_LIMIT:
            self.pieces.append((number, time, data))
            self.size += len(data)

    def joined(self) -> tuple[bytes, list[int], list[float]]:
        """The bytes, plus which byte arrived when."""
        text, places, times = bytearray(), [], []
        if not self.pieces:
            return b"", places, times
        first = self.start
        order = sorted(((number - first + (1 << 31)) % (1 << 32) - (1 << 31), time, data) for number, time, data in self.pieces)
        offset = order[0][0]
        for at, time, data in order:
            at -= offset
            if at + len(data) <= len(text):
                continue
            if at > len(text):
                if at - len(text) > 1 << 20:
                    break
                text += b"\0" * (at - len(text))
            places.append(len(text))
            times.append(time)
            text += data[len(text) - at:]
        return bytes(text), places, times


@dataclass(slots=True)
class Talk:
    """A conversation between two programs."""
    protocol: str
    client: str
    client_port: int
    server: str
    server_port: int
    first: float
    last: float = 0.0
    sent: int = 0
    received: int = 0
    packets: int = 0
    asked: bool = False
    answered: bool = False
    refused: bool = False
    out: Stream = field(default_factory=Stream)
    back: Stream = field(default_factory=Stream)


def arrived(places: list[int], times: list[float], at: int) -> float:
    return times[max(0, bisect_right(places, at) - 1)] if times else 0.0


def dns(data: bytes) -> dict | None:
    """A DNS message: the question and what was answered."""
    if len(data) < 12:
        return None
    number, flags, questions, answers = struct.unpack_from("!HHHH", data)
    if not 0 < questions < 5 or flags & 0x7800:
        return None
    try:
        name, at = _name(data, 12)
        kind = struct.unpack_from("!H", data, at)[0]
        at += 4
        found = []
        for _ in range(min(answers, 60)):
            _, at = _name(data, at)
            what, _, _, size = struct.unpack_from("!HHIH", data, at)
            at += 10
            if what == 1 and size == 4:
                found.append(socket.inet_ntoa(data[at:at + 4]))
            elif what == 28 and size == 16:
                found.append(socket.inet_ntop(socket.AF_INET6, data[at:at + 16]))
            elif what in (2, 5, 12):
                found.append(_name(data, at)[0])
            elif what == 16:
                found.append(data[at + 1:at + size].decode("latin-1"))
            at += size
    except (IndexError, struct.error, ValueError):
        return None
    return {"id": number, "answer": bool(flags & 0x8000), "missing": flags & 15 == 3, "name": name.lower(), "kind": kind, "found": found}


def _name(data: bytes, at: int) -> tuple[str, int]:
    parts, after, jumps = [], None, 0
    while True:
        size = data[at]
        if size & 0xC0 == 0xC0:
            after = after or at + 2
            at = (size & 0x3F) << 8 | data[at + 1]
            jumps += 1
            if jumps > 20:
                raise ValueError("a name that never ends")
        elif size == 0:
            return ".".join(parts), after or at + 1
        elif size > 63 or at + 1 + size > len(data):
            raise ValueError("a broken name")
        else:
            parts.append(data[at + 1:at + 1 + size].decode("latin-1"))
            at += 1 + size


def client_hello(data: bytes) -> dict | None:
    """What a program says when it starts an encrypted connection: the server's name and its own fingerprint."""
    if len(data) < 44 or data[0] != 22 or data[5] != 1:
        return None
    try:
        body = data[9:9 + int.from_bytes(data[6:9])]
        version, at = struct.unpack_from("!H", body)[0], 34
        at += 1 + body[at]
        size = struct.unpack_from("!H", body, at)[0]
        ciphers = [c for (c,) in struct.iter_unpack("!H", body[at + 2:at + 2 + size])]
        at += 2 + size
        at += 1 + body[at]
        end = at + 2 + struct.unpack_from("!H", body, at)[0]
        at += 2
        kinds, curves, points, name = [], [], [], None
        while at + 4 <= min(end, len(body)):
            kind, size = struct.unpack_from("!HH", body, at)
            value = body[at + 4:at + 4 + size]
            kinds.append(kind)
            if kind == 0 and size > 5:
                name = value[5:5 + int.from_bytes(value[3:5])].decode("ascii", "replace").lower()
            elif kind == 10:
                curves = [c for (c,) in struct.iter_unpack("!H", value[2:2 + (len(value) - 2) // 2 * 2])]
            elif kind == 11:
                points = list(value[1:])
            at += 4 + size
    except (IndexError, struct.error):
        return None

    def list_of(values: list[int]) -> str:
        return "-".join(str(v) for v in values if v & 0x0F0F != 0x0A0A or v >> 8 != v & 0xFF)

    return {"name": name, "ja3": f"{version},{list_of(ciphers)},{list_of(kinds)},{list_of(curves)},{'-'.join(map(str, points))}"}
