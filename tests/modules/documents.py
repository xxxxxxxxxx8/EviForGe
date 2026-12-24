"""Builds small Office documents and what hides in them: old containers, macro projects, packed files."""
from __future__ import annotations

import io
import struct
import uuid
import zipfile

NONE = 0xFFFFFFFF


def ole(streams: dict[str, bytes], home: str = "") -> bytes:
    """An old Office container. Paths are written with slashes, home is the class of its root."""
    names = sorted({"/".join(path.split("/")[:end]) for path in streams for end in range(1, path.count("/") + 2)})
    numbers = {name: index for index, name in enumerate(names, 1)}
    children: dict[str, list[str]] = {}
    for name in names:
        children.setdefault(name.rpartition("/")[0], []).append(name)
    small, chain, big = b"", [], []
    starts = {}
    for name, data in streams.items():
        if len(data) < 4096:
            starts[name], length = len(small) // 64 if data else NONE - 1, -(-len(data) // 64)
            chain += [len(chain) + step + 1 for step in range(length - 1)] + [NONE - 1] * (length > 0)
            small += data.ljust(length * 64, b"\0")
        else:
            big.append(name)

    def sectors(data: bytes) -> list[bytes]:
        return [data[at:at + 512].ljust(512, b"\0") for at in range(0, len(data), 512)]

    parts: list[bytes] = []
    fat: list[int] = []

    def place(blocks: list[bytes]) -> int:
        if not blocks:
            return NONE - 1
        first = len(parts)
        fat.extend([first + index + 1 for index in range(len(blocks) - 1)] + [NONE - 1])
        parts.extend(blocks)
        return first

    small_table, small_at = place(sectors(struct.pack(f"<{len(chain)}I", *chain).ljust(-(-len(chain) // 128) * 512, b"\xff"))), place(sectors(small))
    starts |= {name: place(sectors(streams[name])) for name in big}

    def entry(name: str, kind: int, start: int, size: int, following: int = NONE, child: int = NONE, number: bytes = bytes(16)) -> bytes:
        text = name.encode("utf-16-le")
        return struct.pack("<64sHBBIII16sI8s8sIQ", text, len(text) + 2, kind, 1, NONE, following, child, number, 0, bytes(8), bytes(8), start & NONE, size)

    # Brothers stand in the order of length and letters, each one to the right of the one before.
    for group in children.values():
        group.sort(key=lambda name: (len(name), name.upper()))
    after = {left: numbers[right] for group in children.values() for left, right in zip(group, group[1:])}
    first = {parent: numbers[group[0]] for parent, group in children.items()}
    rows = [entry("Root Entry", 5, small_at, len(small), child=first.get("", NONE), number=uuid.UUID(home).bytes_le if home else bytes(16))]
    for name in names:
        short = name.rpartition("/")[2]
        rows.append(entry(short, 2, starts[name], len(streams[name]), after.get(name, NONE)) if name in streams else entry(short, 1, 0, 0, after.get(name, NONE), first[name]))
    rows += [bytes(68) + b"\xff" * 12 + bytes(48)] * (-len(rows) % 4)
    folder = place(sectors(b"".join(rows)))
    length = 1
    while -(-(len(fat) + length) // 128) > length:
        length += 1
    table_at = len(fat)
    fat += [NONE - 2] * length
    table = struct.pack(f"<{len(fat)}I", *fat).ljust(length * 512, b"\xff")
    head = struct.pack("<8s16xHHHHH6xIIIIIIIII", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0x3E, 3, 0xFFFE, 9, 6, 0, length, folder, 0, 4096, small_table, -(-len(chain) // 128), NONE - 1, 0)
    head += struct.pack("<109I", *(list(range(table_at, table_at + length)) + [NONE] * (109 - length)))
    return head + b"".join(parts) + table


def pack(data: bytes) -> bytes:
    """The compression of macro code, as described in MS-OVBA 2.4.1."""
    out = bytearray(b"\1")
    for base in range(0, len(data), 4096):
        chunk, body, at = data[base:base + 4096], bytearray(), 0
        while at < len(chunk):
            flags, group = 0, b""
            for bit in range(8):
                if at >= len(chunk):
                    break
                bits = max((at - 1).bit_length(), 4) if at else 4
                length, back = 0, 0
                while at + length < len(chunk) and length < (0xFFFF >> bits) + 3 and (found := chunk.rfind(chunk[at:at + length + 1], 0, at + length)) >= 0:
                    length, back = length + 1, at - found
                if length >= 3:
                    flags |= 1 << bit
                    group += struct.pack("<H", back - 1 << 16 - bits | length - 3)
                    at += length
                else:
                    group += chunk[at:at + 1]
                    at += 1
            body += bytes([flags]) + group
        out += struct.pack("<H", 0xB000 | len(body) - 1) + body
    return bytes(out)


def macros(modules: dict[str, str], home: str = "Macros", page: str = "cp1252") -> dict[str, bytes]:
    """The streams of a macro project. Every module begins with some translated code that nobody needs to read."""
    def record(kind: int, value: bytes) -> bytes:
        return struct.pack("<HI", kind, len(value)) + value

    folder = record(1, struct.pack("<I", 3)) + record(3, struct.pack("<H", int(page[2:]))) + record(9, bytes(4)) + bytes(2) + record(15, struct.pack("<H", len(modules)))
    streams = {}
    for name, code in modules.items():
        folder += record(0x19, name.encode(page)) + record(0x1A, name.encode(page)) + record(0x32, name.encode("utf-16-le")) + record(0x31, struct.pack("<I", 40)) + record(0x2B, b"")
        streams[f"{home}/VBA/{name}"] = bytes(range(40)) + pack(f'Attribute VB_Name = "{name}"\r\n{code}'.replace("\r\n", "\n").replace("\n", "\r\n").encode(page))
    return streams | {f"{home}/VBA/dir": pack(folder + record(16, b"")), f"{home}/VBA/_VBA_PROJECT": b"\xcc\x61\xff\xff\0\0\0"}


def package(name: str, content: bytes) -> bytes:
    """A file that was dropped into a document, without the length in front of it."""
    path = name.encode("cp1252")
    return b"\2\0" + path + b"\0C:\\old\\" + path + b"\0\0\0\3\0" + struct.pack("<I", len(path) + 1) + path + b"\0" + struct.pack("<I", len(content)) + content


def dropped(name: str, content: bytes) -> bytes:
    inside = package(name, content)
    return struct.pack("<I", len(inside)) + inside


def zipped(parts: dict[str, bytes | str]) -> bytes:
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w", zipfile.ZIP_DEFLATED) as pack_:
        for name, content in parts.items():
            pack_.writestr(name, content)
    return box.getvalue()


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def word(body: str = "<w:p><w:r><w:t>Hello</w:t></w:r></w:p>", links: dict[str, str] | None = None, **parts: bytes | str) -> bytes:
    """A Word document. Links are pairs of kind and address, further parts are named with __ for a slash."""
    rels = "".join(f'<Relationship Id="r{number}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{kind}" Target="{address}" TargetMode="External"/>' for number, (kind, address) in enumerate((links or {}).items(), 1))
    return zipped({"[Content_Types].xml": "<Types/>", "word/document.xml": f"<w:document {W}><w:body>{body}</w:body></w:document>", "word/_rels/document.xml.rels": f"<Relationships>{rels}</Relationships>"} | {name.replace("__", "/").replace("_xml", ".xml").replace("_bin", ".bin"): content for name, content in parts.items()})


def rtf_object(kind: str, content: bytes, *, update: bool = True, noise: bool = False) -> str:
    raw = struct.pack("<II", 0x501, 2) + struct.pack("<I", len(kind) + 1) + kind.encode() + b"\0" + bytes(8) + struct.pack("<I", len(content)) + content
    digits = raw.hex()
    if noise:
        # Word ignores all this between the digits.
        digits = "\r\n".join(digits[at:at + 40] + (r"{\*\nothing abc}" if at % 80 else r"\par ") for at in range(0, len(digits), 40))
    return r"{\object\objautlink" + (r"\objupdate" if update else "") + r"{\*\objclass " + kind + r"}{\*\objdata " + digits + "}}"


def pdf(objects: dict[int, str | tuple[str, bytes]], root: int = 1) -> bytes:
    """A PDF from numbered objects. A pair is a stream with its dictionary."""
    out, places = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), {}
    for number, item in objects.items():
        places[number] = len(out)
        text = item.encode("latin-1") if isinstance(item, str) else f"<<{item[0]} /Length {len(item[1])}>>\nstream\n".encode() + item[1] + b"\nendstream"
        out += b"%d 0 obj\n" % number + text + b"\nendobj\n"
    table = len(out)
    out += b"xref\n0 1\n0000000000 65535 f \n" + b"".join(b"%d 1\n%010d 00000 n \n" % (number, at) for number, at in sorted(places.items()))
    return bytes(out + b"trailer\n<</Size %d /Root %d 0 R>>\nstartxref\n%d\n%%%%EOF\n" % (max(objects) + 1, root, table))
