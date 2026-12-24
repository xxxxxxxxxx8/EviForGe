from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, finding, short
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.office import links_outside, macros_of, part

STARTS = re.compile(r"\b(Auto_?Open|Auto_?Exec|Auto_?Close|Document_?Open|Document_?Close|Workbook_?Open|Workbook_?Activate|\w+_Layout|\w+_(?:Mouse\w+|Click|GotFocus))\b", re.I)
AT_ONCE = re.compile(r"\b(Auto_?Open|Auto_?Exec|Document_?Open|Workbook_?Open|Workbook_?Activate|\w+_Layout)\b", re.I)
CAN = {
    "starts other programs": re.compile(r"\bShell\b|WScript\.Shell|ShellExecute|Win32_Process|\bCreateProcess|powershell|cmd(\.exe)? /c|mshta|rundll32|regsvr32", re.I),
    "downloads files": re.compile(r"URLDownloadToFile|XMLHTTP|WinHttp|InternetOpen|DownloadFile|DownloadString|Net\.WebClient", re.I),
    "writes files": re.compile(r"ADODB\.Stream|SaveToFile|CreateTextFile|\bOpen\b[^\n]{1,200}\bFor (Output|Binary|Append)", re.I),
    "calls Windows directly": re.compile(r"\bDeclare\b[^\n]{0,40}\b(Function|Sub)\b|VirtualAlloc|RtlMoveMemory|CreateThread", re.I),
    "hides its text": re.compile(r"(Chr[$W]?\(\d+\)[^\n]{0,8}){4,}|StrReverse|FromBase64|Xor \d|(\"[^\"\n]{1,4}\" ?[&+] ?){6,}", re.I),
}
PDF_TRAPS = {
    "/Launch": ("starts a program", "high"), "/JavaScript": ("contains JavaScript", "medium"), "/JS": ("contains JavaScript", "medium"),
    "/EmbeddedFile": ("carries another file", "medium"), "/SubmitForm": ("sends what you type to an address", "medium"), "/RichMedia": ("contains Flash", "medium"),
}


class MacrosModule(FileModule):
    name = "macros"
    description = "Code and traps in Office documents and PDF files"

    def fits(self, kind: Kind) -> bool:
        return kind.family in {"office", "pdf"} or kind.name == "RTF document"

    def look(self, path: Path, out: Path, **options) -> dict[str, Any]:
        kind = recognise(path)
        if kind.family == "pdf":
            return self.pdf(path)
        if kind.family == "office":
            return self.office(path)
        if kind.name == "RTF document":
            return self.rtf(path)
        raise Skip("Not an Office document or a PDF")

    @staticmethod
    def office(path: Path) -> dict[str, Any]:
        try:
            macros = macros_of(path)
        except ImportError:
            raise Skip("The reader for old Office files is missing. Install it with: pip install olefile") from None
        code = "\n".join(text for _, text in macros)
        abilities = [ability for ability, pattern in CAN.items() if pattern.search(code)]
        starts = sorted({match.group(1) for match in STARTS.finditer(code)})
        findings, outside, extras = [], [], []
        if macros:
            automatic = AT_ONCE.search(code)
            severity = "high" if automatic and abilities or len(abilities) > 1 else "medium"
            when = f"runs as soon as the document opens (through {automatic.group(1)})" if automatic else "runs when something in the document is used"
            line = next((line.strip() for ability in abilities for line in code.splitlines() if CAN[ability].search(line)), "")
            findings.append(finding(
                f"{path.name} contains a macro" + (f" that {abilities[0]}" if abilities else ""), severity,
                f"The code {when}." + (f" It {', '.join(abilities)}." if abilities else "") + (f" For example: {short(line, 160)}" if line else ""), where=macros[0][0]))
        if zipfile.is_zipfile(path):
            outside = [{"what": what, "address": address} for what, address in links_outside(path)]
            for item in outside:
                if item["what"] in {"attachedTemplate", "oleObject", "frame", "subDocument"} or item["what"] == "image" and item["address"].startswith(("\\\\", "file:")):
                    findings.append(finding(
                        f"{path.name} loads something from another computer", "high",
                        f"When it opens, it fetches its {item['what']} from {short(item['address'], 200)}. Macros can arrive that way without being in the file.", where=item["address"]))
            with zipfile.ZipFile(path) as pack:
                names = pack.namelist()
                extras = [name for name in names if "/embeddings/" in name or "/activeX/" in name or "/macrosheets/" in name]
                if any("/macrosheets/" in name for name in names):
                    findings.append(finding(f"{path.name} uses macros in cells", "high", "Excel 4 macros from 1992 hide in ordinary cells. Today almost only malware uses them.", where=next(name for name in names if "/macrosheets/" in name)))
                for name in names:
                    if re.fullmatch(r"(word|xl)/[\w/]+\.xml", name) and (match := re.search(rb"\bDDE(AUTO)?\b[^<]{0,200}", part(pack, name))):
                        findings.append(finding(f"{path.name} starts a program through DDE", "high", f"A field in the text runs: {short(match.group().decode('utf-8', 'replace'), 160)}", where=name))
                        break
        summary = f"{count(len(macros), 'macro')}" + (f": {', '.join(abilities)}" if abilities else "") if macros else "No macros"
        return {"summary": summary, "macros": [{"name": name, "code": text[:100_000]} for name, text in macros], "starts_with": starts, "abilities": abilities,
                "loaded_from_outside": outside, "embedded": extras, "findings": findings}

    @staticmethod
    def pdf(path: Path) -> dict[str, Any]:
        try:
            from pypdf import PdfReader
            from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, StreamObject
        except ImportError:
            raise Skip("The reader for PDF files is missing. Install it with: pip install pypdf") from None
        seen: dict[str, int] = {}
        scripts, links, opens = [], [], False
        try:
            reader = PdfReader(str(path), strict=False)
            if reader.is_encrypted and not reader.decrypt(""):
                return {"summary": "Locked with a password", "traps": {}, "scripts": [], "links": [], "findings": [finding(
                    f"{path.name} is locked with a password", "low", "Its contents cannot be checked without the password.", where=path.name)]}
            todo, known = [reader.trailer], set()
            while todo and len(known) < 200_000:
                item = todo.pop()
                if isinstance(item, IndirectObject):
                    if (item.idnum, item.generation) in known:
                        continue
                    known.add((item.idnum, item.generation))
                    try:
                        item = item.get_object()
                    except Exception:
                        continue
                if isinstance(item, ArrayObject):
                    todo += list(item)
                elif isinstance(item, DictionaryObject):
                    names = set(item) | {str(value) for key, value in item.items() if key in ("/S", "/Type", "/Subtype")}
                    for name in PDF_TRAPS:
                        seen[name] = seen.get(name, 0) + (name in names)
                    opens |= "/OpenAction" in item or "/AA" in item
                    if "/JS" in item:
                        script = item["/JS"]
                        scripts.append(short(script.get_data().decode("latin-1") if isinstance(script, StreamObject) else str(script), 5000))
                    if isinstance(item.get("/URI"), (str, bytes)):
                        links.append(str(item["/URI"]))
                    todo += [value for key, value in item.items() if key != "/Parent"]
        except Exception as error:
            raise ValueError(f"The PDF is damaged: {error}") from None
        traps = {name: number for name, number in seen.items() if number}
        findings = []
        for what, severity in dict(PDF_TRAPS[name] for name in traps).items():
            findings.append(finding(f"{path.name} {what}", "high" if opens and "JavaScript" in what else severity,
                                    ("It starts by itself when the document opens. " if opens else "") + (f"The code says: {short(scripts[0], 200)}" if scripts and "JavaScript" in what else "An ordinary document does not need that."), where=path.name))
        links = list(dict.fromkeys(links))
        return {"summary": (", ".join(sorted({PDF_TRAPS[name][0] for name in traps})) or "Nothing active") + f", {count(len(links), 'link')}", "traps": traps, "opens_by_itself": opens, "scripts": scripts, "links": links, "findings": findings}

    @staticmethod
    def rtf(path: Path) -> dict[str, Any]:
        data = path.read_bytes()[:64 << 20]
        objects = len(re.findall(rb"\\objdata", data))
        template = re.search(rb"\\\*\\template\s+(https?://[^}\s]+|\\\\\\\\[^}\s]+)", data)
        findings = []
        if template:
            findings.append(finding(f"{path.name} loads something from another computer", "high", f"When it opens, it fetches a template from {template[1].decode('latin-1')}.", where=template[1].decode("latin-1")))
        if objects:
            findings.append(finding(f"{path.name} has {count(objects, 'object')} inside", "medium", "Old holes in Word are attacked with objects in RTF files.", where=path.name))
        return {"summary": f"{count(objects, 'object')} inside" if objects else "No objects inside", "objects": objects, "findings": findings}
