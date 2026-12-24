"""Opens Office documents, new and old, far enough to read their text, their properties, their macros and what is packed inside."""
from __future__ import annotations

import codecs
import re
import struct
import zipfile
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path

from eviforge.modules.names import leaf
from eviforge.modules.packing import unpack_chunks

LIMIT = 64 << 20
WORDS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
CELLS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
DRAWN = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
OLD_START = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
DAMAGED_ZIP = (KeyError, zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError, ValueError)


def part(pack: zipfile.ZipFile, name: str) -> bytes:
    """One file of a document, cut off at a size that no honest document reaches."""
    with pack.open(name) as file:
        return file.read(LIMIT)


def tree(pack: zipfile.ZipFile, name: str) -> ElementTree.Element | None:
    try:
        return ElementTree.fromstring(part(pack, name))
    except (ElementTree.ParseError, *DAMAGED_ZIP):
        return None


def number_in(name: str) -> list[int]:
    return [int(digits) for digits in re.findall(r"\d+", name)]


def text_of(path: Path) -> str:
    with zipfile.ZipFile(path) as pack:
        names = pack.namelist()
        if "word/document.xml" in names:
            # The body first, then what hangs around it.
            pages = ["word/document.xml", *sorted((name for name in names if re.fullmatch(r"word/(header\d*|footer\d*|footnotes|endnotes|comments)\.xml", name)), key=lambda name: (re.sub(r"\d*\.xml", "", name), number_in(name)))]
            return "\n".join(filter(None, (_paragraphs(tree(pack, name), WORDS) for name in pages)))
        if "xl/workbook.xml" in names:
            return "\n".join(_sheets(pack, names))
        if "ppt/presentation.xml" in names:
            slides = sorted((name for name in names if re.fullmatch(r"ppt/(slides|notesSlides)/\w+\.xml", name)), key=lambda name: (number_in(name), "notes" in name))
            return "\n\n".join(filter(None, (_paragraphs(tree(pack, name), DRAWN) for name in slides)))
        if "content.xml" in names:
            root = tree(pack, "content.xml")
            return "\n".join(_open_document(root)) if root is not None else ""
    return ""


def _paragraphs(root, space: str) -> str:
    """The text of Word and PowerPoint, line by line. A text box sits inside a paragraph and is stored twice, once for old programs."""
    lines: list[str] = []
    open_lines: list[list[str]] = [[]]
    todo = [(iter(root), False)] if root is not None else []
    while todo:
        child = next(todo[-1][0], None)
        if child is None:
            if todo.pop()[1]:
                lines.append("".join(open_lines.pop()))
            continue
        tag, line = child.tag, open_lines[-1]
        if tag == space + "p":
            open_lines.append([])
            todo.append((iter(child), True))
        elif tag == space + "t":
            line.append(child.text or "")
        elif tag == space + "delText":
            line.append(f"[deleted: {child.text}]")
        elif tag == space + "instrText":
            line.append(f" {child.text} ")
        elif tag in (space + "tab", space + "br", space + "cr"):
            line.append("\t" if tag.endswith("tab") else "\n")
        elif len(child) and not str(tag).endswith("}Fallback"):
            todo.append((iter(child), False))
    return "\n".join(line for line in lines if line.strip())


def _open_document(root) -> Iterator[str]:
    """The paragraphs of an OpenDocument file. Those of one table row share a line."""
    rows = {cell: row for row in root.iter() if row.tag.endswith("}table-row") for cell in row.iter() if cell.tag.endswith(("}p", "}h"))}
    line, last = [], None
    for block in root.iter():
        if block.tag.endswith(("}p", "}h")):
            row = rows.get(block)
            if line and (row is None or row is not last):
                yield "\t".join(line)
                line = []
            line.append(_open_text(block))
            last = row
    yield "\t".join(line)


def _open_text(block) -> str:
    found, todo = [], [block]
    while todo:
        item = todo.pop()
        if isinstance(item, str):
            found.append(item)
            continue
        tag = str(item.tag).rsplit("}", 1)[-1]
        if tag in ("p", "h") and item is not block:
            continue
        if tag == "s":
            number = next((value for key, value in item.attrib.items() if key.endswith("}c")), "1")
            found.append(" " * min(1000, int(number) if number.isdecimal() else 1))
        elif tag in ("tab", "line-break"):
            found.append("\t" if tag == "tab" else "\n")
        found.append(item.text or "")
        for child in reversed(item):
            todo += [child.tail or "", child]
    return "".join(found)


def _sheets(pack: zipfile.ZipFile, names: list[str]) -> Iterator[str]:
    root = tree(pack, "xl/sharedStrings.xml") if "xl/sharedStrings.xml" in names else None
    # Reading aids for Japanese stand next to the text and are not part of it.
    shared = ["".join(node.text or "" for run in item for node in ([run] if run.tag == CELLS + "t" else run.iter(CELLS + "t") if run.tag == CELLS + "r" else ())) for item in root.iter(CELLS + "si")] if root is not None else []
    for name in sorted((name for name in names if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", name)), key=number_in):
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


def libre_macros_of(path: Path) -> tuple[list[tuple[str, str]], bool]:
    """The macros of an OpenDocument file as (name, code), and whether one of them starts with the document."""
    found = []
    with zipfile.ZipFile(path) as pack:
        names = pack.namelist()
        for name in names:
            if re.fullmatch(r"Basic/.+\.xml", name) and not name.endswith(("/script-lb.xml", "/script-lc.xml")) and (root := tree(pack, name)) is not None:
                code = "".join(root.itertext()).strip()
                if code and root.tag.endswith("}module"):
                    found.append((name.removesuffix(".xml").rsplit("/", 1)[-1], code))
            elif name.startswith("Scripts/") and not name.endswith(("/", "parcel-descriptor.xml")):
                found.append((name, part(pack, name).decode("utf-8", "replace")))
        root = tree(pack, "content.xml") if "content.xml" in names else None
        events = {value for node in root.iter() if node.tag.endswith("}event-listener") for key, value in node.attrib.items() if key.endswith("}event-name")} if root is not None else set()
    return found, bool(events & {"dom:load", "office:new", "office:view-created", "office:layout-finished"})


def libre_links_of(path: Path) -> list[tuple[str, str]]:
    """What an OpenDocument file fetches from another place when it opens, as (what, address)."""
    found = []
    with zipfile.ZipFile(path) as pack:
        for name in ("content.xml", "styles.xml"):
            root = tree(pack, name) if name in pack.namelist() else None
            for node in root.iter() if root is not None else ():
                address = next((value for key, value in node.attrib.items() if key == "{http://www.w3.org/1999/xlink}href"), "")
                kind = node.tag.rsplit("}", 1)[-1]
                if elsewhere(address) and kind in {"object", "object-ole", "image", "fill-image", "background-image", "floating-frame", "plugin", "section-source", "table-source"}:
                    found.append(("image" if "image" in kind else "oleObject" if "object" in kind or kind == "plugin" else "subDocument", address))
    return found


def fields_of(path: Path) -> Iterator[tuple[str, str]]:
    """The commands behind the fields of a Word document and the program links of a workbook, as (place, command)."""
    with zipfile.ZipFile(path) as pack:
        for name in pack.namelist():
            if re.fullmatch(r"word/[\w/]+\.xml", name) and (root := tree(pack, name)) is not None:
                yield from ((name, command) for command in _commands(root))
            elif re.fullmatch(r"xl/externalLinks/\w+\.xml", name) and (root := tree(pack, name)) is not None:
                for node in root.iter(CELLS + "ddeLink"):
                    yield name, f"DDE {node.get('ddeService', '')} {node.get('ddeTopic', '')}"


def _commands(root) -> Iterator[str]:
    """Word cuts a command into many small pieces and may put one field into another."""
    fields: list[list[str] | None] = []
    for node in root.iter():
        if node.tag == WORDS + "fldSimple":
            yield spelled_out(node.get(WORDS + "instr") or "")
        elif node.tag == WORDS + "instrText":
            if fields and fields[-1] is not None:
                fields[-1].append(node.text or "")
        elif node.tag == WORDS + "fldChar":
            step = node.get(WORDS + "fldCharType")
            if step == "begin":
                fields.append([])
            elif fields:
                if fields[-1] is not None:
                    command = spelled_out("".join(fields[-1]))
                    yield command
                    if len(fields) > 1 and fields[-2] is not None:
                        fields[-2].append(command)
                    fields[-1] = None
                if step == "end":
                    fields.pop()


def spelled_out(command: str) -> str:
    """Letters written as numbers, which is a way to hide a command from a search."""
    numbers = re.fullmatch(r"\s*QUOTE((\s+(\d{1,5}|0x[0-9a-fA-F]{1,4}))+)\s*", command)
    return "".join(chr(int(number, 0) % 65536) for number in numbers[1].split()) if numbers else command


def elsewhere(address: str) -> str:
    """Whether an address leads to the web, to a server in the network, or nowhere outside this computer."""
    plain = address.strip().replace("\\", "/").lower()
    if re.match(r"(mhtml:)?(https?|ftp):", plain):
        return "web"
    if re.match(r"(file:)?//[^/?.]", plain) and not re.match(r"file://(localhost/|[a-z]:)", plain) or re.match(r"file:/{4,}[^/]", plain):
        return "network"
    return ""


def boxes_in(path: Path) -> Iterator[tuple[str, object]]:
    """Every old-style container of a document as (place, open container): the file itself, or the parts of a new document that are one."""
    with path.open("rb") as file:
        start = file.read(8)
    if start == OLD_START:
        if box := open_box(path):
            yield "", box
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as pack:
            for name in pack.namelist():
                if name.lower().endswith((".bin", ".ole", ".doc", ".xls", ".ppt")):
                    try:
                        data = part(pack, name)
                    except DAMAGED_ZIP:
                        continue
                    if data.startswith(OLD_START) and (box := open_box(data)):
                        yield name, box


def open_box(source: Path | bytes):
    """An old-style container, or None if it is too damaged to be opened."""
    import olefile

    try:
        return olefile.OleFileIO(BytesIO(source) if isinstance(source, bytes) else str(source))
    except Exception:
        # The reader stumbles over damaged files in many ways.
        return None


def stream(box, name: list[str]) -> bytes:
    """One stream of a container, or nothing if it cannot be read."""
    try:
        return box.openstream(name).read(LIMIT)
    except Exception:
        return b""


def macros_of(box) -> tuple[list[tuple[str, str]], bool]:
    """The source code of all macros in a container as (name, code), and whether there is a project without any source."""
    found, modules, readable = [], 0, 0
    for home in {tuple(name[:-1]) for name in box.listdir() if len(name) > 1 and name[-2].upper() == "VBA" and name[-1].lower() == "dir"}:
        page, places = _project(unpack_chunks(stream(box, [*home, "dir"]), 1))
        for name in sorted(name for name in box.listdir() if tuple(name[:-1]) == home):
            if name[-1].lower() == "dir" or name[-1].startswith(("_VBA_PROJECT", "__SRP_")):
                continue
            modules += 1
            raw = stream(box, name)
            at = places.get(name[-1].lower(), -1)
            if not 0 <= at < len(raw) or raw[at] != 1:
                at = raw.find(b"\0Attribut") - 3
            if at < 0 or raw[at] != 1:
                continue
            code = unpack_chunks(raw, at + 1).decode(page, "replace").replace("\r\n", "\n").replace("\r", "\n")
            readable += bool(code.strip("\0 \n"))
            lines = [line for line in code.splitlines() if not line.startswith("Attribute ")]
            if any(line.strip() for line in lines):
                found.append((name[-1], "\n".join(lines).strip()))
    return found, modules > 0 and not readable


def _project(records: bytes) -> tuple[str, dict[str, int]]:
    """The code page of a macro project and where the source begins in each of its streams, from MS-OVBA 2.3.4.2."""
    page, places, name, at = "cp1252", {}, "", 0
    while at + 6 <= len(records):
        kind, size = struct.unpack_from("<HI", records, at)
        value = records[at + 6:at + 6 + size]
        if kind == 3 and size == 2:
            page = f"cp{struct.unpack('<H', value)[0]}"
            page = {"cp10000": "mac_roman", "cp10007": "mac_cyrillic", "cp65001": "utf-8"}.get(page, page)
            try:
                codecs.lookup(page)
            except LookupError:
                page = "cp1252"
        elif kind == 0x1A:
            name = value.decode(page, "replace").lower()
        elif kind == 0x31 and size == 4:
            places[name] = struct.unpack("<I", value)[0]
        # The version is the one record whose size does not count all of it.
        at += 6 + size + (2 if kind == 9 else 0)
    return page, places


def packages_in(box) -> Iterator[tuple[str, bytes]]:
    """Files that somebody dropped into a document, where they show up as an icon, as (name, contents)."""
    for name in box.listdir():
        if name[-1] == "\x01Ole10Native" and (found := unpack_package(stream(box, name)[4:])):
            yield found


def unpack_package(data: bytes) -> tuple[str, bytes] | None:
    if len(data) < 10 or data[:2] != b"\2\0":
        return None
    try:
        label, first, _ = data[2:].split(b"\0", 2)
        at = 4 + len(label) + len(first) + 4
        at += 4 + struct.unpack_from("<I", data, at)[0]
        size = struct.unpack_from("<I", data, at)[0]
    except (ValueError, struct.error):
        return None
    return leaf((first or label).decode("cp1252", "replace")) or "file", data[at + 4:at + 4 + size]


def old_sheets(book: bytes) -> tuple[list[str], bool, bool]:
    """The macro sheets of an old workbook by name, whether one starts by itself, and whether a password locks it."""
    sheets, starts, locked, at = [], False, False, 0
    while at + 4 <= len(book):
        kind, size = struct.unpack_from("<HH", book, at)
        value = book[at + 4:at + 4 + size]
        if kind == 0x2F:
            locked = True
        elif kind == 0x85 and size >= 8 and value[5] == 1:
            sheets.append(value[8:8 + value[6] * (1 + value[7] % 2)].decode("utf-16-le" if value[7] & 1 else "latin-1", "replace"))
        elif kind == 0x18 and size > 15 and value[0] & 0x20 and value[15:16] == b"\x01":
            starts = True
        at += 4 + size
        if kind == 0x0A:
            # What follows are the sheets themselves.
            break
    return sheets, starts, locked


ADDRESS = re.compile(rb"(?:https?|ftp|file|mhtml)://?[\x21-\x7e]{3,2000}|\\\\[\w.@-]{2,200}\\[\x21-\x7e]{2,500}", re.I)
WIDE_ADDRESS = re.compile(rb"(?:(?:h\0t\0t\0p\0(?:s\0)?|f\0t\0p\0|f\0i\0l\0e\0|m\0h\0t\0m\0l\0):\0/\0(?:[\x21-\x7e]\0){3,2000})|\\\0\\\0(?:[\w.@-]\0){2,200}\\\0(?:[\x21-\x7e]\0){2,500}", re.I)
KNOWN_NAMES = re.compile(r"https?://(schemas\.(microsoft|openxmlformats)\.(com|org)|www\.w3\.org|purl\.org|ns\.adobe\.com)/", re.I)


def addresses_in(data: bytes) -> list[str]:
    """Web and network addresses in raw data, without the names that every document carries."""
    found = [match.group().decode("latin-1") for match in ADDRESS.finditer(data)] + [match.group().decode("utf-16-le") for match in WIDE_ADDRESS.finditer(data)]
    return [address for address in dict.fromkeys(found) if not KNOWN_NAMES.match(address) and elsewhere(address)]
