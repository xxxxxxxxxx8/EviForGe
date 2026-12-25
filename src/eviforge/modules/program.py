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

SAMPLE, MOST_SYMBOLS = 1 << 20, 200_000
# What the functions of a program tell. Those that every second program uses, such as IsDebuggerPresent or GetDC, are left out on purpose.
ABILITIES = {
    "reads the keyboard": r"^(GetAsyncKeyState|GetRawInputData|XRecord\w+|XQueryKeymap)$",
    "takes pictures of the screen": r"^(PrintWindow|XGetImage|XShmGetImage)$",
    "writes into other programs": r"^(WriteProcessMemory|CreateRemoteThread(Ex)?|(Nt|Zw)(MapViewOfSection|WriteVirtualMemory|CreateThreadEx)|RtlCreateUserThread|process_vm_writev)$",
    "controls other programs": r"^(ptrace|SetThreadContext|DebugActiveProcess|QueueUserAPC)$",
    "downloads files": r"^(URLDownloadTo(Cache)?File[AW]|InternetReadFile(Ex[AW])?|WinHttpReadData(Ex)?|curl_easy_perform)$",
    "talks over the network": r"^(connect|WSAConnect|socket|WSASocket[AW]|send|sendto|recv|recvfrom|InternetConnect[AW]|WinHttpConnect|getaddrinfo)$",
    "waits for connections": r"^(listen|accept4?|WSAAccept)$",
    "starts other programs": r"^(CreateProcess\w*|WinExec|ShellExecute\w*|system|execv?[lpe]*|posix_spawnp?|popen)$",
    "writes to the registry": r"^Reg(SetValue|SetKeyValue)\w*$",
    "installs services": r"^CreateService[AW]$",
    "encrypts data": r"^(B?CryptEncrypt|CryptGenKey|EVP_EncryptInit(_ex2?)?|AES_encrypt)$",
    "reads saved passwords": r"^(CryptUnprotectData|LsaRetrievePrivateData|CredEnumerate[AW]|SamIConnect|SamrQueryInformationUser)$",
    "looks for a debugger": r"^(CheckRemoteDebuggerPresent|(Nt|Zw)SetInformationThread)$",
    "changes its own rights": r"^(AdjustTokenPrivileges|ImpersonateLoggedOnUser|sete?uid|setresuid)$",
}
# Some calls only mean something together with another one.
TOGETHER = {
    "reads the keyboard": [("SetWindowsHookEx", r"^(GetKeyNameText[AW]|ToAscii(Ex)?|ToUnicode(Ex)?|GetKeyboardState)$")],
    "takes pictures of the screen": [("BitBlt", r"^(GetDesktopWindow|CreateDC[AW])$")],
}
SERIOUS = ("reads saved passwords", "writes into other programs", "reads the keyboard")
MACHINES = {0x14C: "32-bit Intel", 0x8664: "64-bit Intel", 0xAA64: "64-bit ARM", 0x1C0: "ARM", 0x1C4: "ARM", 0x200: "Itanium", 0xEBC: "EFI byte code", 0x5064: "64-bit RISC-V", 2: "SPARC", 3: "32-bit Intel", 4: "Motorola 68000",
            8: "MIPS", 15: "HP PA-RISC", 18: "SPARC", 20: "PowerPC", 21: "64-bit PowerPC", 22: "IBM Z", 40: "ARM", 42: "SuperH", 43: "64-bit SPARC", 50: "Itanium", 62: "64-bit Intel", 94: "Xtensa", 183: "64-bit ARM", 243: "RISC-V",
            247: "Linux kernel (BPF)", 258: "LoongArch", 0x9026: "Alpha"}
# Libraries of .NET that were made ready for another system carry its mark in the number of the processor.
SYSTEMS = {0x7B79: "Linux", 0x4644: "macOS", 0xADC4: "FreeBSD", 0x1993: "NetBSD"}
PACKERS = {"UPX": "UPX", "MPRESS": "MPRESS", ".MPRESS": "MPRESS", ".aspack": "ASPack", ".vmp": "VMProtect", ".themida": "Themida", ".petite": "Petite", ".nsp": "NsPack", ".enigma": "Enigma", "PEC2": "PECompact"}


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


def noise(data: bytes) -> float:
    """How close a part of a program is to pure noise, from 0 to 8. Of a long part every few bytes are enough."""
    return round(shannon_entropy(data[::len(data) // SAMPLE | 1]), 2)


def abilities_of(functions: list[str]) -> dict[str, list[str]]:
    found, names = {}, sorted(set(functions))
    for ability, pattern in ABILITIES.items():
        used = [name for name in names if re.search(pattern, name)]
        for first, second in TOGETHER.get(ability, []):
            pair = [name for name in names if name.startswith(first)], [name for name in names if re.search(second, name)]
            used += pair[0] + pair[1] if all(pair) else []
        if used:
            found[ability] = used[:12]
    return found


def in_words(items: list[str]) -> str:
    return ", ".join(items[:-1]) + " and " + items[-1] if len(items) > 1 else "".join(items)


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
        limit = 7.8 if seen.get("made_for_net") else 7.2
        able, packer = seen["abilities"], seen["packed_with"]
        hidden = packer or next((part["name"] for part in seen["sections"] if part["code"] and part["entropy"] > limit and part["size"] > 4096), None)
        findings = []
        if hidden:
            why = f"It is packed with {packer}." if packer else f"The code in {hidden} is almost pure noise, so it is packed or encrypted."
            findings.append(finding(f"{path.name} hides its code", "medium", f"{why} It unpacks itself only while it runs, so a look at the file shows little of what it does.", where=hidden))
        serious = [ability for ability in SERIOUS if ability in able]
        if not serious and {"downloads files", "starts other programs"} <= able.keys() and kind.name == "Windows program":
            serious = ["downloads files", "starts other programs"]
        if serious:
            level = "high" if len(serious) > 1 and serious[0] in SERIOUS else "medium"
            findings.append(finding(f"{path.name} {in_words(serious)}", level, f"Judging by the functions it uses, it {in_words(list(able))}.", where=", ".join(name for ability in serious for name in able[ability][:3])))
        built = seen["built"]
        events = [event(built, f"{path.name} was built", "file")] if built else []
        return {"summary": (f"{seen['machine']} {kind.name}" if seen["machine"] else f"{kind.name} for an unknown processor") + (f", built {built[:10]}" if built else "") + (f": {', '.join(list(able)[:3])}" if able else ""), **seen, "findings": findings, "events": events}

    @staticmethod
    def windows(path: Path) -> dict[str, Any]:
        try:
            import pefile
        except ImportError:
            raise Skip("The reader for Windows programs is missing. Install it with: pip install pefile") from None
        try:
            program = pefile.PE(str(path), fast_load=True)
            # Exports, imports, resources, debug entries and delayed imports. The rest takes long and says nothing here.
            program.parse_data_directories([0, 1, 2, 6, 13])
        except Exception as error:
            # The reader stumbles over damaged files in many ways.
            raise ValueError(f"The program is damaged: {short(str(error), 200) or type(error).__name__}") from None
        with program:
            libraries, functions = {}, []
            for entry in [*getattr(program, "DIRECTORY_ENTRY_IMPORT", []), *getattr(program, "DIRECTORY_ENTRY_DELAY_IMPORT", [])]:
                names = [item.name.decode("latin-1") for item in entry.imports if item.name]
                libraries[(entry.dll or b"?").decode("latin-1")] = names[:300]
                functions += names
            sections = [{"name": ProgramModule.long_name(program, part.Name), "size": part.SizeOfRawData, "entropy": noise(part.get_data(length=64 << 20)), "code": bool(part.Characteristics & 0x20000020)} for part in program.sections]
            about = {}
            for group in getattr(program, "FileInfo", []) or []:
                for info in group:
                    for table in getattr(info, "StringTable", []):
                        about.update({key.decode("utf-8", "replace"): short(value.decode("utf-8", "replace"), 200) for key, value in table.entries.items()})
            folders, number = [(folder.VirtualAddress, folder.Size) for folder in program.OPTIONAL_HEADER.DATA_DIRECTORY] + [(0, 0)] * 16, program.FILE_HEADER.Machine
            net = bool(folders[14][0])
            built, note = build_date(program.FILE_HEADER.TimeDateStamp, any(entry.struct.Type == 16 for entry in getattr(program, "DIRECTORY_ENTRY_DEBUG", [])), net)
            system = next((mask for mask in SYSTEMS if number ^ mask in MACHINES), 0) if number not in MACHINES else 0
            # The signature stands behind the program as well, but belongs to it.
            size, overlay = path.stat().st_size, program.get_overlay_data_start_offset()
            extra = size - overlay - (folders[4][1] if folders[4][0] >= overlay else 0) if overlay else 0
            exports = [item.name.decode("latin-1") for item in getattr(getattr(program, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) if item.name]
            return {"machine": MACHINES.get(number ^ system), "system": SYSTEMS.get(system, "Windows"), "kind": "library" if program.is_dll() else "driver" if program.is_driver() else "program", "made_for_net": net,
                    "window": program.OPTIONAL_HEADER.Subsystem == 2, "built": built, "build_note": note, "about": about, "signature_inside": all(folders[4]), "extra_data": max(extra, 0),
                    "packed_with": next((packer for part in sections for start, packer in PACKERS.items() if part["name"].startswith(start)), None),
                    "fingerprint": program.get_imphash(), "sections": sections, "libraries": libraries, "gives": exports[:300], "abilities": abilities_of(functions)}

    @staticmethod
    def long_name(program, name: bytes) -> str:
        """Compilers from the Unix world keep names of more than eight letters behind the program."""
        name, about = name.rstrip(b"\0"), program.FILE_HEADER
        if re.fullmatch(rb"/\d{1,7}", name) and about.PointerToSymbolTable:
            at = about.PointerToSymbolTable + 18 * about.NumberOfSymbols + int(name[1:])
            name = bytes(program.__data__[at:at + 200]).split(b"\0")[0] or name
        return name.decode("latin-1")

    @staticmethod
    def linux(path: Path) -> dict[str, Any]:
        """Read like the system does it: what a program needs stands in its segments. The table of sections is only a help for people, and packers leave it out."""
        with path.open("rb") as file:
            data = file.read(256 << 20)
        order, wide = "<" if data[5:6] == b"\1" else ">", data[4:5] == b"\2"
        try:
            kind, machine = struct.unpack_from(order + "HH", data, 16)
            segments_at, sections_at = struct.unpack_from(order + ("QQ" if wide else "II"), data, 32 if wide else 28)
            each_segment, segment_count, each, number, names_at = struct.unpack_from(order + "5H", data, 54 if wide else 42)
        except struct.error:
            raise ValueError("The program is damaged") from None

        def rows(shape: str, start: int, step: int, number: int) -> list[tuple]:
            shape, step = struct.Struct(order + shape), step or 1
            return [shape.unpack_from(data, at) for at in range(start, min(start + step * number, len(data) - shape.size + 1), step)] if start else []

        def word(at: int) -> str:
            return data[at:at + 1000].split(b"\0")[0].decode("latin-1")

        def place(address: int) -> int:
            """Where something that has an address in memory lies in the file."""
            return next((at + address - home for home, at, size in loaded if home <= address < home + size), len(data))

        # Kind, flags, place in the file, address in memory, size in the file.
        segments = [(row[0], row[1], row[2], row[3], row[5]) if wide else (row[0], row[6], row[1], row[2], row[4]) for row in rows("IIQQQQQQ" if wide else "8I", segments_at, each_segment, segment_count)]
        loaded = [(home, at, size) for sort, _, at, home, size in segments if sort == 1]
        table = rows("IIQQQQIIQQ" if wide else "10I", sections_at, each, number)
        names = table[names_at][4] if names_at < len(table) else len(data)
        parts = [(word(names + row[0]), row) for row in table if row[1] not in (0, 8)]
        found: dict[int, list[int]] = {}
        for tag, value in rows("qQ" if wide else "iI", *next(((at, 16 if wide else 8, size // (16 if wide else 8)) for sort, _, at, _, size in segments if sort == 2), (0, 0, 0))):
            if not tag:
                break
            found.setdefault(tag, []).append(value)
        strings, symbols = (place(found[tag][0]) if tag in found else 0 for tag in (5, 6))
        # A part of a program, such as a driver, was never prepared for loading. Its symbols are only in a section.
        listed = next((row for _, row in parts if row[1] == 11 and row[4] == symbols), None) or (next((row for _, row in parts if row[1] == 2), None) if not symbols else None)
        end = strings if strings > symbols else len(data)
        if listed:
            strings, symbols, end = table[listed[6]][4] if listed[6] < len(table) else strings, listed[4], listed[4] + listed[5]
        step = 24 if wide else 16
        outside = [row[0] for row in rows("IBBHQQ" if wide else "IIIBBH", symbols, step, min((end - symbols) // step, MOST_SYMBOLS)) if row[0] and row[3 if wide else 5] == 0]
        functions = [name.split("@")[0] for name in (word(strings + at) for at in outside) if re.fullmatch(r"[\w.$@]+", name)]
        sections = [{"name": name, "size": row[5], "entropy": noise(data[row[4]:row[4] + row[5]]), "code": bool(row[2] & 4)} for name, row in parts if name]
        if not sections:
            sections = [{"name": f"segment {index}", "size": size, "entropy": noise(data[at:at + size]), "code": bool(flags & 1)} for index, (sort, flags, at, _, size) in enumerate(segments) if sort == 1 and size]
        loader = next((word(at) for sort, _, at, _, _ in segments if sort == 3), None)
        return {"machine": MACHINES.get(machine), "kind": {2: "program", 3: "program or library", 1: "object file", 4: "crash dump"}.get(kind, "program"), "built": None,
                "loader": loader, "names_removed": all(row[1] != 2 for _, row in parts), "packed_with": "UPX" if b"UPX!" in data[:4096] or not table and b"UPX!" in data[-4096:] else None,
                "sections": sections, "libraries": {word(strings + at): [] for at in found.get(1, [])}, "functions": functions[:1000], "abilities": abilities_of(functions)}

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
