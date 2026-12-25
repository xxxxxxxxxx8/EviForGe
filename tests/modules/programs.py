"""Builds the smallest programs that have a given date, given functions and given sections."""
from __future__ import annotations

import struct


def pe(*, date: int = 1_700_000_000, reproducible: bool = False, net: bool = False, functions: dict[str, list[str]] | None = None, machine: int = 0x8664, sections: dict[str, bytes] | None = None) -> bytes:
    """A 64-bit Windows program with one section for its tables and further ones as wanted. Long section names go where compilers from the Unix world put them."""
    base, body = 0x1000, bytearray()

    def add(data: bytes) -> int:
        body.extend(bytes(-len(body) % 8))
        body.extend(data)
        return base + len(body) - len(data)

    rows = b""
    for library, names in (functions or {"KERNEL32.dll": ["ExitProcess"]}).items():
        hints = [add(b"\0\0" + name.encode() + b"\0") for name in names]
        table = struct.pack(f"<{len(hints) + 1}Q", *hints, 0)
        rows += struct.pack("<5I", add(table), 0, 0, add(library.encode() + b"\0"), add(table))
    imports = add(rows + bytes(20)), len(rows) + 20
    kinds = [2] + [16] * reproducible
    debug = add(b"".join(struct.pack("<IIHHIIII", 0, date, 0, 0, kind, 0, 0, 0) for kind in kinds)), 28 * len(kinds)
    runtime = (add(struct.pack("<I", 72) + bytes(68)), 72) if net else (0, 0)
    parts, texts, at, place = [], b"", 0x400, base
    for name, data in {".text": bytes(body), **(sections or {})}.items():
        title = name.encode()
        if len(title) > 8:
            title, texts = f"/{len(texts) + 4}".encode(), texts + title + b"\0"
        raw = data.ljust(-(-len(data) // 512) * 512, b"\0")
        parts.append((title, len(data), place, raw, at))
        at, place = at + len(raw), place + -(-max(len(data), 1) // 4096) * 4096
    folders = [(0, 0)] * 16
    folders[1], folders[6], folders[14] = imports, debug, runtime
    head = b"MZ" + bytes(58) + struct.pack("<I", 64)
    head += b"PE\0\0" + struct.pack("<HHIIIHH", machine, len(parts), date, at if texts else 0, 0, 240, 0x22)
    head += struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, 512, 0, 0, base, base, 0x140000000, 4096, 512, 6, 0, 0, 0, 6, 0, 0, place, 0x400, 0, 3, 0, 1 << 20, 4096, 1 << 20, 4096, 0, 16)
    head += b"".join(struct.pack("<II", *folder) for folder in folders)
    head += b"".join(struct.pack("<8sIIIIIIHHI", title, size, where, len(raw), start, 0, 0, 0, 0, 0x40000040 if title in (b".rsrc", b".data") else 0x60000020) for title, size, where, raw, start in parts)
    return head.ljust(0x400, b"\0") + b"".join(raw for _, _, _, raw, _ in parts) + (struct.pack("<I", len(texts) + 4) + texts if texts else b"")


def elf(*, libraries: tuple[str, ...] = ("libc.so.6",), functions: tuple[str, ...] = ("puts",), wide: bool = True, order: str = "<", machine: int = 62) -> bytes:
    """A Linux program with nothing but what the system needs to start it. It has no table of sections, just like packed programs."""
    home, size = 0x400000, 64 + 3 * 56 if wide else 52 + 3 * 32
    texts, body = b"\0", b"/lib/ld.so\0\0"
    places = {}
    for name in (*libraries, *functions):
        places[name], texts = len(texts), texts + name.encode() + b"\0"
    symbols = b"".join(struct.pack(order + "IBBHQQ", at, 18, 0, 0, 0, 0) if wide else struct.pack(order + "IIIBBH", at, 0, 0, 18, 0, 0) for at in (0, *(places[name] for name in functions)))
    symbols_at = size + len(body)
    texts_at = symbols_at + len(symbols)
    rows = [*((1, places[name]) for name in libraries), (5, home + texts_at), (6, home + symbols_at), (0, 0)]
    dynamic, dynamic_at = b"".join(struct.pack(order + ("qQ" if wide else "iI"), *row) for row in rows), texts_at + len(texts)
    whole = dynamic_at + len(dynamic)
    head = b"\x7fELF" + bytes([2 if wide else 1, 1 if order == "<" else 2, 1]) + bytes(9)
    head += struct.pack(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), 3, machine, 1, home, 64 if wide else 52, 0, 0, 64 if wide else 52, 56 if wide else 32, 3, 0, 0, 0)
    for kind, start, length in ((3, size, len(body)), (1, 0, whole), (2, dynamic_at, len(dynamic))):
        head += struct.pack(order + "IIQQQQQQ", kind, 5, start, home + start, 0, length, length, 1) if wide else struct.pack(order + "8I", kind, start, home + start, 0, length, length, 5, 1)
    return head + body + symbols + texts + dynamic
