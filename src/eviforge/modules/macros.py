from __future__ import annotations

import hashlib
import re
import zipfile
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, finding, short
from eviforge.modules.kinds import Kind, recognise_bytes, recognise
from eviforge.modules.names import runs_when_opened, safe_name, visible
from eviforge.modules.office import OLD_START, addresses_in, boxes_in, elsewhere, fields_of, libre_links_of, libre_macros_of, links_outside, macros_of, old_sheets, open_box, packages_in, part, spelled_out, stream, unpack_package

STARTS = re.compile(r"\b(Auto_?(?:Open|Exec|Close|New|Exit)|Document_?(?:Open|Close|New)|Workbook_?(?:Open|Activate|BeforeClose)|Presentation_?Open|\w+_Layout|\w+_(?:Mouse\w+|Click|GotFocus))\b", re.I)
AT_ONCE = re.compile(r"\b(Auto_?(?:Open|Exec)|Document_?Open|Workbook_?(?:Open|Activate)|Presentation_?Open|\w+_Layout)\b", re.I)
CAN = {
    "starts other programs": re.compile(r"\bShell\b *(\(|\"|[A-Za-z_]\w* *(,|&|$))|WScript\.Shell|Shell\.Application|ShellExecute|os\.system|subprocess|Win32_Process|\bCreateProcess|powershell|cmd(\.exe)? /c|mshta|rundll32|regsvr32", re.I | re.M),
    "downloads files": re.compile(r"URLDownloadToFile|XMLHTTP|WinHttp|InternetOpen|DownloadFile|DownloadString|Net\.WebClient", re.I),
    "writes files": re.compile(r"ADODB\.Stream|SaveToFile|CreateTextFile|\bOpen\b[^\n]{1,200}\bFor (Output|Binary|Append)", re.I),
    "calls Windows directly": re.compile(r"\bDeclare\b[^\n]{0,40}\b(Function|Sub)\b|VirtualAlloc|RtlMoveMemory|CreateThread", re.I),
    "hides its text": re.compile(r"(Chr[$W]?\(\d+\)[^\n]{0,8}){4,}|StrReverse|FromBase64|Xor \d|(\"[^\"\n]{1,4}\" ?[&+] ?){6,}", re.I),
}
FETCHED = {"attachedTemplate": "template", "oleObject": "an object", "frame": "a frame", "subDocument": "a part of its text", "image": "a picture"}
MOST_SAVED = 200
BRACE = re.compile(rb"[{}]")
# Forms count and format numbers with these, which harms nobody.
FORM_HELP = re.compile(r"^\s*(AF(Number|Percent|Date|Time|Special|Simple|Merge|Range|Extract|Make|Exact)\w*\s*\([^;]*\)\s*;?\s*)+$")
# Calls that reach outside the document or hide what the script does.
PDF_ABUSE = re.compile(r"\beval\b|unescape|fromCharCode|charCodeAt|exportDataObject|(launch|get)URL|submitForm|mailMsg|mailDoc|openDoc|Collab\.|util\.printf|getAnnot|newPlayer|SOAP\.|PDFWebPage|importDataObject|ActiveX", re.I)
PDF_TRAPS = {"/Launch": "starts a program", "/JavaScript": "contains JavaScript", "/JS": "contains JavaScript", "/SubmitForm": "sends what you type to an address", "/RichMedia": "contains Flash"}


class MacrosModule(FileModule):
    name = "macros"
    description = "Code and traps in Office documents and PDF files"

    def fits(self, kind: Kind) -> bool:
        return kind.family in {"office", "pdf"} or kind.name == "RTF document"

    def look(self, path: Path, out: Path, **options) -> dict[str, Any]:
        kind = recognise(path)
        if kind.family == "pdf":
            return self.pdf(path, out)
        if kind.name == "RTF document":
            return self.rtf(path, out)
        if kind.family != "office":
            raise Skip("Not an Office document or a PDF")
        try:
            return self.office(path, out, kind)
        except ImportError:
            raise Skip("The reader for old Office files is missing. Install it with: pip install olefile") from None
        except zipfile.BadZipFile:
            raise ValueError("The document is damaged and cannot be opened") from None

    def office(self, path: Path, out: Path, kind: Kind) -> dict[str, Any]:
        macros, packages, sheets, findings = [], [], [], []
        sourceless = starts = locked = False
        for place, box in boxes_in(path):
            with box:
                found, empty = macros_of(box)
                macros += found
                sourceless |= empty
                packages += packages_in(box)
                for book in ("Workbook", "Book") if not place else ():
                    if box.exists(book):
                        sheets, starts, locked = old_sheets(stream(box, [book]))
                if not place and box.exists("WordDocument"):
                    head = stream(box, ["WordDocument"])
                    locked |= bool(head[11:12] and head[11] & 1)
                    findings += self.commands(path, [("WordDocument", command) for command in old_fields(head)])
        if kind.name == "Locked Office document" or locked:
            findings.append(finding(f"{path.name} is locked with a password", "low", "Its contents cannot be checked without the password. Senders of malware lock documents too, so that no scanner looks inside.", where=path.name))
        starts_alone = False
        if kind.name.startswith("OpenDocument"):
            macros, starts_alone = libre_macros_of(path)
        abilities = [ability for ability, pattern in CAN.items() if any(pattern.search(text) for _, text in macros)]
        if macros:
            findings.append(self.macro(path, macros, abilities, starts_alone))
        elif sourceless:
            findings.append(finding(f"{path.name} has a macro without its source", "high", "Only the translated form of the macro is left. Ordinary programs never save it like that, so somebody removed the text to hide what it does.", where=path.name))
        if sheets:
            findings.append(self.cell_macros(path, sheets, starts))
        outside, embedded = [], []
        if zipfile.is_zipfile(path):
            outside = [{"what": what, "address": address} for what, address in links_outside(path) + libre_links_of(path)]
            findings += self.fetched(path, [(item["what"], item["address"]) for item in outside])
            findings += self.commands(path, list(fields_of(path)))
            with zipfile.ZipFile(path) as pack:
                names = pack.namelist()
                embedded = [name for name in names if "/embeddings/" in name or "/activeX/" in name or "/macrosheets/" in name]
                cells = [name for name in names if "/macrosheets/" in name and name.endswith(".xml")]
                if cells:
                    findings.append(self.cell_macros(path, cells, False))
                for name in names:
                    if re.fullmatch(r"ppt/slides/\w+\.xml", name) and b"ppaction://program" in part(pack, name):
                        findings.append(finding(f"{path.name} starts a program from a slide", "high", "A click on a shape, or only the mouse above it, starts another program.", where=name))
                        break
                for name in embedded:
                    if "/embeddings/" in name and not name.endswith(".bin"):
                        packages.append((name.rsplit("/", 1)[-1], part(pack, name)))
        saved, more = keep(path, packages, out)
        summary = f"{count(len(macros), 'macro')}" + (f": {', '.join(abilities)}" if abilities else "") if macros else "No macros"
        return {"summary": summary + (f", {count(len(saved), 'file')} inside" if saved else ""), "macros": [{"name": name, "code": text[:100_000]} for name, text in macros],
                "starts_with": sorted({match.group(1) for _, text in macros for match in STARTS.finditer(text)}), "abilities": abilities, "loaded_from_outside": outside, "embedded": embedded, "recovered": saved, "findings": findings + more}

    @staticmethod
    def macro(path: Path, macros: list[tuple[str, str]], abilities: list[str], starts_alone: bool) -> dict[str, Any]:
        named = next((match[1] for _, text in macros if (match := AT_ONCE.search(text))), "")
        automatic = starts_alone or bool(named)
        when = "runs as soon as the document opens" + (f" (through {named})" if named and not starts_alone else "") if automatic else "runs when something in the document is used"
        place, line = next(((name, line.strip()) for ability in abilities for name, text in macros for line in text.splitlines() if CAN[ability].search(line)), (macros[0][0], ""))
        return finding(f"{path.name} contains a macro" + (f" that {abilities[0]}" if abilities else ""), "high" if automatic and abilities or len(abilities) > 1 else "medium",
                       f"The code {when}." + (f" It {', '.join(abilities)}." if abilities else "") + (f" For example: {short(line, 160)}" if line else ""), where=place)

    @staticmethod
    def cell_macros(path: Path, sheets: list[str], starts: bool) -> dict[str, Any]:
        return finding(f"{path.name} uses macros in cells", "high", "Excel 4 macros from 1992 hide in ordinary cells. Today almost only malware uses them." + (" These start by themselves when the workbook opens." if starts else ""), where=sheets[0])

    @staticmethod
    def fetched(path: Path, links: list[tuple[str, str]]) -> list[dict[str, Any]]:
        """What a document loads as soon as it opens. Ordinary links wait for a click."""
        found = []
        for what, address in links:
            home = elsewhere(address)
            if what in FETCHED and home:
                picture = what == "image" and home == "web"
                why = "Whoever runs that server learns when and where the document is opened." if picture else "Macros and programs can arrive that way without being in the file."
                found.append(finding(f"{path.name} loads something from another computer", "medium" if picture else "high", f"When it opens, it fetches {'its ' if what == 'attachedTemplate' else ''}{FETCHED[what]} from {short(address, 200)}. {why}", where=address))
        return found

    def commands(self, path: Path, fields: list[tuple[str, str]]) -> list[dict[str, Any]]:
        found = []
        for place, command in fields:
            words = command.replace('"', " ").split()
            if len(words) > 1 and words[0].upper() in {"DDE", "DDEAUTO"}:
                found.append(finding(f"{path.name} starts a program through DDE", "high", f"A field in the text runs: {short(command, 200)}", where=place))
            elif words and words[0].upper() in {"INCLUDETEXT", "INCLUDEPICTURE", "IMPORT", "LINK", "RD"}:
                address = next((word.replace("\\\\", "\\") for word in words[1:] if elsewhere(word.replace("\\\\", "\\"))), None)
                if address:
                    found += self.fetched(path, [("image" if words[0].upper() in {"INCLUDEPICTURE", "IMPORT"} else "subDocument", address)])
        return found

    def rtf(self, path: Path, out: Path) -> dict[str, Any]:
        with path.open("rb") as file:
            data = file.read(64 << 20)
        findings, packages, links, kinds = [], [], [], []
        for template in re.findall(rb"\\\*\\template\b([^{}]{1,4000})", data):
            links.append(("attachedTemplate", plain_rtf(template)))
        for raw in rtf_objects(data):
            kind, content, address = old_object(raw)
            kinds.append(kind)
            if kind.lower() == "package" and (package := unpack_package(content)):
                packages.append(package)
            elif content.startswith(OLD_START) and (box := open_box(content)):
                with box:
                    packages += packages_in(box)
            # An object that is only a link says where it comes from. In others an address may be part of the contents.
            if address or re.search(r"link|htmlfile|script", kind, re.I):
                links += [("oleObject", found) for found in ([address] if address else addresses_in(content))[:20]]
        fields = [("the text", spelled_out(plain_rtf(command))) for command in re.findall(rb"\\fldinst\b((?:[^{}]|\{[^{}]*\}){1,4000})", data)]
        findings += self.fetched(path, links) + self.commands(path, fields)
        if not findings and kinds and re.search(rb"\\obj(update|autlink)\b", data):
            findings.append(finding(f"{path.name} refreshes an object as soon as it opens", "medium", "Word then fetches or starts that object without asking. Attacks on old holes in Word work this way.", where=kinds[0]))
        formulas = [kind for kind in kinds if kind.lower().startswith("equation.")]
        if formulas:
            findings.append(finding(f"{path.name} holds a formula for the old equation editor", "medium", "That editor had holes (CVE-2017-11882), and most documents that still use it want to break in through them.", where=formulas[0]))
        saved, more = keep(path, packages, out)
        return {"summary": (f"{count(len(kinds), 'object')} inside" if kinds else "No objects inside") + (f", {count(len(saved), 'file')} saved" if saved else ""), "objects": len(kinds), "object_kinds": sorted(set(kinds)),
                "loaded_from_outside": [{"what": what, "address": address} for what, address in links], "recovered": saved, "findings": findings + more}

    def pdf(self, path: Path, out: Path) -> dict[str, Any]:
        try:
            import pypdf
        except ImportError:
            raise Skip("The reader for PDF files is missing. Install it with: pip install pypdf") from None
        try:
            reader = pypdf.PdfReader(str(path), strict=False)
            if reader.is_encrypted and not reader.decrypt(""):
                return {"summary": "Locked with a password", "traps": {}, "scripts": [], "links": [], "recovered": [], "findings": [finding(
                    f"{path.name} is locked with a password", "low", "Its contents cannot be checked without the password.", where=path.name)]}
            seen = PdfWalk(reader)
        except Exception as error:
            raise ValueError(f"The PDF is damaged: {short(str(error), 200) or type(error).__name__}") from None
        findings, at_once = [], "It starts by itself when the document opens. "
        scripts = [text for text in seen.scripts if not FORM_HELP.match(text)]
        if seen.started:
            findings.append(finding(f"{path.name} starts a program", "high", (at_once if "/Launch" in seen.opens else "") + f"It runs {short(seen.started[0], 200)}. No ordinary document does that.", where=short(seen.started[0], 200)))
        if scripts:
            alone, bad = "/JavaScript" in seen.opens, next((text for text in scripts if PDF_ABUSE.search(text)), None)
            level = ("high" if alone else "medium") if bad else "medium" if alone else "low"
            findings.append(finding(f"{path.name} contains JavaScript", level, (at_once if alone else "") + f"The code says: {short(bad or scripts[0], 200)}", where=path.name))
        if seen.traps.get("/SubmitForm"):
            findings.append(finding(f"{path.name} sends what you type to an address", "low", f"The form in it goes to {short(seen.sent[0], 200) if seen.sent else 'an address that is not written down'}. Check who that is.", where=short(seen.sent[0], 200) if seen.sent else path.name))
        if "/URI" in seen.opens:
            findings.append(finding(f"{path.name} opens a web page by itself", "medium", f"As soon as the document opens, it calls {short(seen.links[0], 200) if seen.links else 'an address'}.", where=path.name))
        if seen.traps.get("/RichMedia"):
            findings.append(finding(f"{path.name} contains Flash", "medium", "Flash had many holes and is dead since 2021. An ordinary document does not need it.", where=path.name))
        saved, more = keep(path, seen.files, out)
        links = list(dict.fromkeys(seen.links))
        found = sorted({PDF_TRAPS[name] for name, number in seen.traps.items() if number})
        return {"summary": (", ".join(found) or "Nothing active") + f", {count(len(links), 'link')}" + (f", {count(len(saved), 'file')} inside" if saved else ""), "traps": seen.traps, "opens_by_itself": sorted(seen.opens),
                "scripts": [short(text, 5000) for text in seen.scripts[:200]], "links": links[:5000], "recovered": saved, "findings": findings + more}


class PdfWalk:
    """Goes through all objects of a PDF that can be reached from its start and collects what is active in them."""

    def __init__(self, reader) -> None:
        from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, StreamObject

        self.lists, self.tables, self.streams, self.pointer = ArrayObject, DictionaryObject, StreamObject, IndirectObject
        self.traps: dict[str, int] = {}
        self.scripts, self.links, self.started, self.sent = [], [], [], []
        self.opens: set[str] = set()
        self.files: list[tuple[str, bytes]] = []
        root = self.real(reader.trailer.get("/Root"))
        if isinstance(root, DictionaryObject):
            self.at_start(root.get("/OpenAction"))
            self.at_start(root.get("/AA"))
            names = self.real(root.get("/Names"))
            if isinstance(names, DictionaryObject) and "/JavaScript" in names:
                self.opens.add("/JavaScript")
        todo, known = [reader.trailer], set()
        while todo and len(known) < 200_000:
            item = todo.pop()
            if isinstance(item, IndirectObject):
                if (item.idnum, item.generation) in known:
                    continue
                known.add((item.idnum, item.generation))
                item = self.real(item)
            if isinstance(item, ArrayObject):
                todo += list(item)
            elif isinstance(item, DictionaryObject):
                self.table(item)
                todo += [value for key, value in item.items() if key != "/Parent"]

    def real(self, item):
        for _ in range(20):
            if not isinstance(item, self.pointer):
                return item
            try:
                item = item.get_object()
            except Exception:
                return None
        return None

    def at_start(self, action, depth: int = 0) -> None:
        """What happens without a click. Most documents only jump to their first page."""
        action = self.real(action)
        if isinstance(action, self.tables) and depth < 20:
            if kind := self.real(action.get("/S")):
                self.opens.add(str(kind))
                self.at_start(action.get("/Next"), depth + 1)
            else:
                for key in ("/O", "/WC", "/WS", "/DS", "/WP", "/DP"):
                    self.at_start(action.get(key), depth + 1)
        elif isinstance(action, self.lists) and depth < 20 and action and isinstance(self.real(action[0]), self.tables) and "/S" in self.real(action[0]):
            for item in action[:20]:
                self.at_start(item, depth + 1)

    def table(self, item) -> None:
        kind = str(self.real(item.get("/S")))
        names = {str(self.real(item.get(key))) for key in ("/S", "/Subtype")} | {name for name in ("/JS", "/JavaScript") if name in item}
        for name in PDF_TRAPS:
            if name in names:
                self.traps[name] = self.traps.get(name, 0) + 1
        if "/JS" in item and len(self.scripts) < 10_000:
            self.scripts.append(self.text(item.get("/JS")))
        if kind == "/URI" and "/URI" in item:
            self.links.append(self.text(item.get("/URI")))
        if kind == "/Launch":
            windows = self.real(item.get("/Win"))
            source = windows if isinstance(windows, self.tables) else item
            self.started.append(" ".join(filter(None, (self.address(source.get("/F")), self.text(source.get("/P"))))) or "something")
        if kind == "/SubmitForm":
            self.sent.append(self.address(item.get("/F")))
        inside = self.real(item.get("/EF"))
        if isinstance(inside, self.tables) and len(self.files) < MOST_SAVED:
            content = next((stream for key in ("/F", "/UF", "/DOS", "/Unix", "/Mac") if isinstance(stream := self.real(inside.get(key)), self.streams)), None)
            if content is not None:
                self.files.append((self.text(item.get("/UF")) or self.text(item.get("/F")) or "file", self.bytes(content)))

    def address(self, item) -> str:
        item = self.real(item)
        return self.text(item.get("/UF") or item.get("/F")) if isinstance(item, self.tables) else self.text(item)

    def text(self, item) -> str:
        item = self.real(item)
        if isinstance(item, self.streams):
            data = self.bytes(item)
            return data.decode("utf-16" if data.startswith((b"\xfe\xff", b"\xff\xfe")) else "latin-1", "replace")
        return "" if item is None else item.decode("latin-1") if isinstance(item, bytes) else str(item)

    @staticmethod
    def bytes(item) -> bytes:
        try:
            return item.get_data()
        except Exception:
            return b""


def keep(path: Path, packages: list[tuple[str, bytes]], out: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Saves the files from inside a document and says which of them are traps."""
    saved, findings, known = [], [], set()
    for name, content in packages[:MOST_SAVED]:
        sha256 = hashlib.sha256(content).hexdigest()
        if not content or (name, sha256) in known:
            continue
        known.add((name, sha256))
        kind = recognise_bytes(content, name)
        out.mkdir(parents=True, exist_ok=True)
        file = f"{len(saved) + 1:03d}-{safe_name(name)}"
        (out / file).write_bytes(content)
        saved.append({"name": visible(name), "size": len(content), "kind": kind.name, "sha256": sha256, "saved_as": f"{out.name}/{file}"})
        if kind.family in {"program", "shortcut", "script"} or runs_when_opened(name):
            findings.append(finding(f"{path.name} carries a program", "high", f"{visible(name)} ({kind.name}, {count(len(content), 'byte')}) sits inside the document and runs when somebody opens it from there.", where=visible(name)))
    return saved, findings


def old_fields(data: bytes) -> list[str]:
    """Field commands in an old Word document, which stand between two marks in the text."""
    found = [match[1].decode("cp1252", "replace") for match in re.finditer(rb"\x13([\x07-\x7f]{3,1000}?)[\x14\x15]", data)]
    return found + [match[1].decode("utf-16-le", "replace") for match in re.finditer(rb"\x13\0((?:[\x07-\x7f]\0){3,1000}?)[\x14\x15]\0", data)]


def plain_rtf(text: bytes) -> str:
    """A short piece of RTF without its control words."""
    text = re.sub(rb"\\\*|\\(?!u-?\d|')[a-zA-Z]+-?\d* ?|[{}\r\n]", b"", text)
    text = re.sub(rb"\\'([0-9a-fA-F]{2})", lambda match: bytes.fromhex(match[1].decode()), text).decode("cp1252", "replace")
    return re.sub(r"\\u(-?\d{1,6}) ?\??", lambda match: chr(int(match[1]) % 65536), text).replace("\\\\", "\\").strip()


def rtf_objects(data: bytes) -> list[bytes]:
    """The objects of an RTF file. Their bytes are written as hexadecimal digits, and attackers scatter control words between them."""
    found, at = [], 0
    while len(found) < 1000 and (at := data.find(b"\\objdata", at)) >= 0:
        at += 8
        depth, end = 1, len(data)
        for brace in BRACE.finditer(data, at):
            depth += 1 if brace.group() == b"{" else -1
            if not depth:
                end = brace.start()
                break
        text = re.sub(rb"\{\\\*[^{}]*\}", b"", data[at:end])
        digits = re.sub(rb"\\'..|\\[a-zA-Z]+-?\d* ?|[^0-9a-fA-F]", b"", text)
        found.append(bytes.fromhex(digits[: len(digits) // 2 * 2].decode()))
        at = end
    return found


def old_object(raw: bytes) -> tuple[str, bytes, str]:
    """An object in the oldest format as (class, contents, address if it is only a link)."""
    texts, at, form = [], 8, int.from_bytes(raw[4:8], "little")
    for _ in range(3):
        size = int.from_bytes(raw[at:at + 4], "little")
        texts.append(raw[at + 4:at + 4 + size].split(b"\0")[0].decode("cp1252", "replace"))
        at += 4 + size
    size = int.from_bytes(raw[at:at + 4], "little")
    return texts[0], raw[at + 4:at + 4 + size], texts[1] if form == 1 and elsewhere(texts[1]) else ""
