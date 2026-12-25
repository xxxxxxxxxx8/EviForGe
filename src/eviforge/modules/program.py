from __future__ import annotations

import re
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, event, finding, moment, short
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.strings import COMMAND
from eviforge.modules.triage import shannon_entropy

ABILITIES = {
    "reads the keyboard": r"SetWindowsHookEx|GetAsyncKeyState|GetKeyState|GetRawInputData|XRecord",
    "takes pictures of the screen": r"BitBlt|GetDC$|PrintWindow|XGetImage",
    "writes into other programs": r"WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|NtMapViewOfSection|QueueUserAPC|SetThreadContext|ptrace|process_vm_writev",
    "downloads files": r"URLDownloadToFile|InternetOpenUrl|InternetReadFile|WinHttpReadData|HttpSendRequest|curl_easy",
    "talks over the network": r"^(connect|WSAStartup|WSAConnect|socket|send|recv|InternetConnect\w*|WinHttpConnect|getaddrinfo)$",
    "waits for connections": r"^(listen|accept|accept4|bind)$",
    "starts other programs": r"CreateProcess|WinExec|ShellExecute|^system$|^execve?[lpe]*$|^posix_spawn|^popen$",
    "adds itself to the startup or services": r"RegSetValue|CreateService|SHGetSpecialFolderPath",
    "encrypts data": r"CryptEncrypt|BCryptEncrypt|CryptGenKey|EVP_Encrypt|AES_encrypt",
    "steals saved passwords": r"CryptUnprotectData|LsaRetrievePrivateData|CredEnumerate|SamIConnect",
    "looks for a debugger": r"IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString",
    "gives itself more rights": r"AdjustTokenPrivileges|LookupPrivilegeValue|ImpersonateLoggedOnUser|^setuid$|^seteuid$",
}
SERIOUS = {"writes into other programs", "reads the keyboard", "steals saved passwords", "downloads files"}
MACHINES = {0x14C: "32-bit Intel", 0x8664: "64-bit Intel", 0xAA64: "64-bit ARM", 0x1C0: "ARM", 0x1C4: "ARM", 3: "32-bit Intel", 62: "64-bit Intel", 40: "ARM", 183: "64-bit ARM", 8: "MIPS", 20: "PowerPC", 243: "RISC-V"}


def build_date(stamp: int, checksum: bool, net: bool) -> tuple[str | None, str]:
    """When a program was built, or why its date field does not say it. The C# compiler marks a checksum by setting the highest bit."""
    date = moment(stamp) if stamp else None
    if not date:
        return None, "The date field is empty."
    if checksum or net and stamp >> 31:
        return None, "The date field holds a checksum. The program was built so that the same source always gives the same file."
    if stamp == 0x2A425E19:
        return None, "Old versions of Delphi write the same day in 1992 into every program."
    if stamp > datetime.now(timezone.utc).timestamp() + 86400 or date < "1993":
        return None, f"The date field says {date[:10]}, which cannot be right. Some build tools write a checksum there."
    return date, ""


def abilities_of(functions: list[str]) -> dict[str, list[str]]:
    found = {}
    for ability, pattern in ABILITIES.items():
        used = sorted({name for name in functions if re.search(pattern, name)})
        if used:
            found[ability] = used[:12]
    return found


class ProgramModule(FileModule):
    name = "program"
    description = "What a program can do, when it was built and whether it hides its code"

    def fits(self, kind: Kind) -> bool:
        return kind.family in {"program", "shortcut"}

    def look(self, path: Path, out: Path, **options) -> dict[str, Any]:
        kind = recognise(path)
        if kind.name == "Windows program":
            seen = self.windows(path)
        elif kind.name == "Linux program":
            seen = self.linux(path)
        elif kind.family == "shortcut":
            return self.shortcut(path)
        else:
            raise Skip(f"Not a program that this module can read: {kind.name}")
        able, packed = seen["abilities"], [part["name"] for part in seen["sections"] if part["entropy"] > 7.2 and part["size"] > 4096 and part["name"] not in (".rsrc", ".reloc")]
        findings = []
        if packed:
            findings.append(finding(f"{path.name} hides its code", "medium", f"The part {packed[0]} is almost pure noise, so the program is packed or encrypted and unpacks itself while it runs.", where=packed[0]))
        serious = [ability for ability in able if ability in SERIOUS]
        if serious:
            level = "high" if len(serious) > 1 or "steals saved passwords" in serious else "medium"
            findings.append(finding(f"{path.name} {serious[0]}", level, "Judging by the functions it uses, it " + ", ".join(able) + ".", where=", ".join(able[serious[0]][:4])))
        built = seen["built"]
        events = [event(built, f"{path.name} was built", "file")] if built else []
        return {"summary": f"{seen['machine']} {kind.name}" + (f", built {built[:10]}" if built else "") + (f": {', '.join(list(able)[:3])}" if able else ""), **seen, "findings": findings, "events": events}

    @staticmethod
    def windows(path: Path) -> dict[str, Any]:
        try:
            import pefile
        except ImportError:
            raise Skip("The reader for Windows programs is missing. Install it with: pip install pefile") from None
        try:
            program = pefile.PE(str(path))
        except pefile.PEFormatError as error:
            raise ValueError(f"The program is damaged: {error}") from None
        with program:
            libraries, functions = {}, []
            for entry in [*getattr(program, "DIRECTORY_ENTRY_IMPORT", []), *getattr(program, "DIRECTORY_ENTRY_DELAY_IMPORT", [])]:
                names = [item.name.decode("latin-1") for item in entry.imports if item.name]
                libraries[(entry.dll or b"?").decode("latin-1")] = names[:300]
                functions += names
            sections = [{"name": part.Name.rstrip(b"\0").decode("latin-1"), "size": part.SizeOfRawData, "entropy": round(part.get_entropy(), 2)} for part in program.sections]
            about = {}
            for group in getattr(program, "FileInfo", []) or []:
                for info in group:
                    for table in getattr(info, "StringTable", []):
                        about.update({key.decode("utf-8", "replace"): short(value.decode("utf-8", "replace"), 200) for key, value in table.entries.items()})
            folders = program.OPTIONAL_HEADER.DATA_DIRECTORY
            built, note = build_date(program.FILE_HEADER.TimeDateStamp, any(entry.struct.Type == 16 for entry in getattr(program, "DIRECTORY_ENTRY_DEBUG", [])), len(folders) > 14 and bool(folders[14].VirtualAddress))
            security = program.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            overlay = program.get_overlay_data_start_offset()
            exports = [item.name.decode("latin-1") for item in getattr(getattr(program, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) if item.name]
            return {"machine": MACHINES.get(program.FILE_HEADER.Machine, "Unknown"), "kind": "library" if program.is_dll() else "driver" if program.is_driver() else "program",
                    "window": program.OPTIONAL_HEADER.Subsystem == 2, "built": built, "build_note": note, "about": about, "signature_inside": bool(security.VirtualAddress and security.Size),
                    "extra_data": path.stat().st_size - overlay if overlay else 0, "fingerprint": program.get_imphash(), "sections": sections, "libraries": libraries, "gives": exports[:300], "abilities": abilities_of(functions)}

    @staticmethod
    def linux(path: Path) -> dict[str, Any]:
        data = path.read_bytes()[:256 << 20]
        order, wide = "<" if data[5] == 1 else ">", data[4] == 2
        try:
            kind, machine = struct.unpack_from(order + "HH", data, 16)
            start = struct.unpack_from(order + ("Q" if wide else "I"), data, 40 if wide else 32)[0]
            each, number, names_at = struct.unpack_from(order + "HHH", data, 58 if wide else 46)
            shape = order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII")
            table = [struct.unpack_from(shape, data, start + each * index) for index in range(number)] if start else []
        except struct.error:
            raise ValueError("The program is damaged") from None

        def word(at: int) -> str:
            return data[at:data.find(b"\0", at)].decode("latin-1")

        names = table[names_at][4] if names_at < len(table) else 0
        parts = {word(names + row[0]): row for row in table}
        functions, libraries = [], []
        strings, symbols, dynamic = parts.get(".dynstr"), parts.get(".dynsym"), parts.get(".dynamic")
        if strings and symbols:
            size = 24 if wide else 16
            for at in range(symbols[4], min(symbols[4] + symbols[5], len(data) - size), size):
                name, section = struct.unpack_from(order + "I", data, at)[0], struct.unpack_from(order + "H", data, at + (6 if wide else 14))[0]
                if name and section == 0:
                    functions.append(word(strings[4] + name))
        if strings and dynamic:
            pair = struct.Struct(order + ("qQ" if wide else "iI"))
            for at in range(dynamic[4], min(dynamic[4] + dynamic[5], len(data) - pair.size), pair.size):
                tag, value = pair.unpack_from(data, at)
                if tag == 1:
                    libraries.append(word(strings[4] + value))
        loader = parts.get(".interp")
        sections = [{"name": name, "size": row[5], "entropy": round(shannon_entropy(data[row[4]:row[4] + row[5]]), 2)} for name, row in parts.items() if name and row[1] != 8]
        return {"machine": MACHINES.get(machine, "Unknown"), "kind": {2: "program", 3: "program or library", 1: "object file", 4: "crash dump"}.get(kind, "program"), "built": None,
                "loader": word(loader[4]) if loader else None, "names_removed": ".symtab" not in parts, "packed_with_upx": b"UPX!" in data[:4096] or not table and b"UPX!" in data,
                "sections": sections, "libraries": {name: [] for name in libraries}, "functions": functions[:1000], "abilities": abilities_of(functions)}

    @staticmethod
    def shortcut(path: Path) -> dict[str, Any]:
        """A shortcut of Windows: what it points to and what it really starts."""
        data = path.read_bytes()[:1 << 20]
        flags = struct.unpack_from("<I", data, 20)[0]
        clocks = struct.unpack_from("<QQQ", data, 28)
        made, _, written = (moment(datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=clock // 10)) if clock else None for clock in clocks)
        at, target = 76, ""
        if flags & 1:
            at += 2 + struct.unpack_from("<H", data, at)[0]
        if flags & 2:
            size, _, _, _, local = struct.unpack_from("<IIIII", data, at)
            if local:
                target = data[at + local:data.find(b"\0", at + local)].decode("cp1252", "replace")
            at += size
        texts = {}
        for bit, name in ((4, "description"), (8, "relative_path"), (16, "folder"), (32, "arguments"), (64, "icon")):
            if flags & bit and at + 2 <= len(data):
                size = struct.unpack_from("<H", data, at)[0]
                step = 2 if flags & 128 else 1
                texts[name] = data[at + 2:at + 2 + size * step].decode("utf-16-le" if step == 2 else "cp1252", "replace")
                at += 2 + size * step
        whole = f"{target or texts.get('relative_path', '')} {texts.get('arguments', '')}".strip()
        findings = []
        if COMMAND.search(whole) or re.search(r"powershell|cmd\.exe|mshta|wscript|rundll32", whole, re.I):
            findings.append(finding(f"{path.name} starts a command, not a document", "high", f"Opening it runs: {short(whole, 300)}", time=written, where=short(whole, 200)))
        return {"summary": f"Shortcut to {short(whole or 'nothing', 100)}", "target": target, **texts, "made": made, "changed": written, "findings": findings,
                "events": [event(made, f"The target of {path.name} was made", "file")] if made else []}
