"""Opens Office documents, new and old, far enough to read their text, their properties and their macros."""
from __future__ import annotations

import re
import struct
import zipfile
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path

LIMIT = 64 << 20
WORDS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
CELLS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
DRAWN = "{http://schemas.openxmlformats.org/drawingml/2006/main}"


def part(pack: zipfile.ZipFile, name: str) -> bytes:
    """One file of a document, cut off at a size that no honest document reaches."""
    with pack.open(name) as file:
        return file.read(LIMIT)


def tree(pack: zipfile.ZipFile, name: str) -> ElementTree.Element | None:
    try:
        return ElementTree.fromstring(part(pack, name))
    except (KeyError, ElementTree.ParseError, zipfile.BadZipFile, RuntimeError):
        return None


def text_of(path: Path) -> str:
    with zipfile.ZipFile(path) as pack:
        names = pack.namelist()
        if "word/document.xml" in names:
            pages = [name for name in names if re.fullmatch(r"word/(document|header\d*|footer\d*|footnotes|comments)\.xml", name)]
            return "\n".join(_paragraphs(tree(pack, name), WORDS + "p", (WORDS + "t", WORDS + "instrText")) for name in pages)
        if "xl/workbook.xml" in names:
            return "\n".join(_sheets(pack, names))
        if "ppt/presentation.xml" in names:
            slides = sorted((name for name in names if re.fullmatch(r"ppt/(slides|notesSlides)/\w+\.xml", name)), key=lambda name: [int(n) for n in re.findall(r"\d+", name)])
            return "\n\n".join(_paragraphs(tree(pack, name), DRAWN + "p", (DRAWN + "t",)) for name in slides)
        if "content.xml" in names:
            root = tree(pack, "content.xml")
            blocks = (node for node in root.iter() if node.tag.endswith(("}p", "}h"))) if root is not None else ()
            return "\n".join("".join(block.itertext()) for block in blocks)
    return ""


def _paragraphs(root, block: str, pieces: tuple[str, ...]) -> str:
    if root is None:
        return ""
    return "\n".join(line for line in ("".join(node.text or "" for node in paragraph.iter() if node.tag in pieces) for paragraph in root.iter(block)) if line)


def _sheets(pack: zipfile.ZipFile, names: list[str]) -> Iterator[str]:
    root = tree(pack, "xl/sharedStrings.xml") if "xl/sharedStrings.xml" in names else None
    shared = ["".join(node.text or "" for node in item.iter(CELLS + "t")) for item in root.iter(CELLS + "si")] if root is not None else []
    for name in sorted(name for name in names if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", name)):
        sheet = tree(pack, name)
        for row in sheet.iter(CELLS + "row") if sheet is not None else ():
            values = []
            for cell in row.iter(CELLS + "c"):
                value = cell.findtext(CELLS + "v") or "".join(node.text or "" for node in cell.iter(CELLS + "t"))
                if cell.get("t") == "s" and value.isdigit() and int(value) < len(shared):
                    value = shared[int(value)]
                formula = cell.findtext(CELLS + "f")
                values.append(f"{value} (={formula})" if formula else value)
            if any(values):
                yield "\t".join(values)


def properties_of(path: Path) -> dict[str, str]:
    found = {}
    with zipfile.ZipFile(path) as pack:
        for name in ("docProps/core.xml", "docProps/app.xml", "meta.xml"):
            root = tree(pack, name) if name in pack.namelist() else None
            for node in root.iter() if root is not None else ():
                if node.text and node.text.strip() and not len(node):
                    found[node.tag.split("}")[-1]] = node.text.strip()
    return found


def links_outside(path: Path) -> list[tuple[str, str]]:
    """Things a document loads from somewhere else, as (what, address)."""
    found = []
    with zipfile.ZipFile(path) as pack:
        for name in pack.namelist():
            if name.endswith(".rels") and (root := tree(pack, name)) is not None:
                for link in root:
                    if link.get("TargetMode") == "External":
                        found.append(((link.get("Type") or "").rsplit("/", 1)[-1], link.get("Target") or ""))
    return found


def vba_storages(path: Path) -> Iterator[bytes]:
    """Every old-style container that may hold macros: the file itself, or vbaProject.bin inside a new document."""
    with path.open("rb") as file:
        start = file.read(8)
    if start == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        yield path.read_bytes()
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as pack:
            for name in pack.namelist():
                if name.lower().endswith("vbaproject.bin"):
                    yield part(pack, name)


def macros_of(path: Path) -> list[tuple[str, str]]:
    """The source code of all macros as (name, code)."""
    import olefile

    found = []
    for data in vba_storages(path):
        try:
            box = olefile.OleFileIO(BytesIO(data))
        except OSError:
            continue
        with box:
            for name in box.listdir():
                if len(name) < 2 or name[-2].upper() != "VBA":
                    continue
                stream = box.openstream(name).read()
                at = stream.find(b"\0Attribut")
                if at >= 3 and stream[at - 3] == 1:
                    code = unpack_vba(stream[at - 3:]).decode("cp1252", "replace").replace("\r\n", "\n")
                    lines = [line for line in code.splitlines() if not line.startswith("Attribute ")]
                    if any(line.strip() for line in lines):
                        found.append((name[-1], "\n".join(lines).strip()))
    return found


def unpack_vba(data: bytes) -> bytes:
    """Undoes the compression of macro code, as described in MS-OVBA 2.4.1."""
    out, at = bytearray(), 1
    while at + 2 <= len(data):
        head = struct.unpack_from("<H", data, at)[0]
        end, start = min(len(data), at + (head & 0xFFF) + 3), len(out)
        at += 2
        if not head & 0x8000:
            out += data[at:at + 4096]
            at += 4096
            continue
        while at < end:
            flags = data[at]
            at += 1
            for bit in range(8):
                if at >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[at])
                    at += 1
                    continue
                token = struct.unpack_from("<H", data, at)[0] if at + 2 <= len(data) else 0
                at += 2
                bits = max((len(out) - start - 1).bit_length(), 4)
                length, back = (token & (0xFFFF >> bits)) + 3, (token >> (16 - bits)) + 1
                if back > len(out):
                    return bytes(out)
                for _ in range(length):
                    out.append(out[-back])
    return bytes(out)
