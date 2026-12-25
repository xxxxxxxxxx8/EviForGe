from __future__ import annotations

import base64
import binascii
import re
from bisect import bisect_right
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, count, finding, short
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.values import host_of, is_ordinary, urls_in

BLOCK = 4 << 20
LONGEST = 64 << 10
PAGE = 1 << 20
COMMAND = re.compile(
    r"\b(?:powershell|pwsh|cmd(?:\.exe)? /c|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|vssadmin|"
    r"net user|net localgroup|whoami|wget|curl|nc(?:at)? -|/bin/(?:ba|z)?sh|chmod \+x|crontab|base64 -d|/dev/tcp/)", re.I)
# The bare name of a program stands in many files. An order also says what to do with it.
ORDER = re.compile(
    r"\b(?:powershell|pwsh)(?:\.exe)?[\"']?\s+(?:[-/&$\"]|iex\b|invoke)|\bcmd(?:\.exe)?[\"']?\s+/[ckr]\s*\S|\b(?:wscript|cscript|mshta)(?:\.exe)?[\"']?\s+\S*[:./\\]\S|\brundll32(?:\.exe)?[\"']?\s+\S+,\s*\S|"
    r"\bregsvr32(?:\.exe)?[\"']?\s+[/\w]|\bcertutil(?:\.exe)?\s+[-/]|\bbitsadmin(?:\.exe)?\s+/|\bschtasks(?:\.exe)?\s+/|\bvssadmin(?:\.exe)?\s+\w+\s|\bnet1?(?:\.exe)?\s+(?:user|localgroup|stop)\s+\S|\breg(?:\.exe)?\s+(?:add|delete)\s+\S|"
    r"\b(?:wget|curl)(?:\.exe)?\s+(?:-|[\"']?(?:https?|ftp):)|\bnc(?:at)?(?:\.exe)?\s+-|/bin/(?:ba|da|z)?sh\s+-|\bchmod\s+(?:\+x|[0-7]{3,4})\s|\bcrontab\s+-|\bbase64\s+(?:-d|--decode)\b|/dev/(?:tcp|udp)/\S", re.I)
ORDER_NAMES = ("powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "schtasks", "vssadmin", "net user", "net localgroup", "net stop", "net.exe", "net1",
               "reg add", "reg delete", "reg.exe", "wget", "curl", "nc -", "nc.exe", "ncat", "/bin/", "chmod", "crontab -", "base64 -", "/dev/tcp", "/dev/udp")
# Ordinary programs start others too, so for them only the tricks of attackers count.
ATTACK = re.compile(
    r"\b(?:powershell|pwsh)\b.{0,200}?(?:\s-e(?:nc?|c)?\w*\s+[\w+/=]{16}|\bhidden\b|downloadstring|\biex\b)|\bvssadmin\S*\s+delete|\bshadowcopy\s+delete|\brecoveryenabled\s+no\b|\bnet1?(?:\.exe)?\s+(?:user|localgroup)\s+\S+\s+\S+\s+/add|"
    r"\bcertutil\S*\s.{0,80}?-(?:urlcache|decode)\b|\bbitsadmin\S*\s.{0,80}?/transfer|\breg(?:\.exe)?\s+add\s.{0,80}?\\CurrentVersion\\Run|\b(?:wget|curl)\s.{0,200}?\|\s*(?:ba)?sh\b|\bbash\s+-i\s*>&|\bnc(?:at)?(?:\.exe)?\s+(?:-\w+\s+)*-e\s|\bsekurlsa::", re.I)
STARTUP = re.compile(r"\\CurrentVersion\\Run|/etc/cron|\.bashrc|LaunchAgents|\\Start Menu\\Programs\\Startup", re.I)
STARTUP_NAMES = ("currentversion", "/etc/cron", ".bashrc", "launchagents", "start menu")
BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}")
READABLE = frozenset(b"\t\0" + bytes(range(32, 127)))
# Commands and addresses are at home in these, or another module judges them.
QUIET = {"text", "script", "log", "mail", "database", "capture", "disk", "image", "memory", "eventlog", "registry", "pdf", "office", "archive", "shortcut", "data"}


def find_strings(path: Path, shortest: int = 6) -> Iterator[tuple[int, str, bool]]:
    """Readable text in a file as (offset, text, wide). Wide is the two bytes a letter that Windows uses."""
    pattern = re.compile(rb"[\x20-\x7e\t]{%d,}|(?:[\x20-\x7e\t]\0){%d,}" % (shortest, shortest))
    with path.open("rb") as file:
        base, data = 0, b""
        while True:
            block = file.read(BLOCK)
            data += block
            cut = len(data)
            # A text that touches the end of this block may go on in the next one.
            while block and cut and len(data) - cut < LONGEST and data[cut - 1] in READABLE:
                cut -= 1
            for match in pattern.finditer(data, 0, cut):
                raw = match.group()
                wide = raw[1] == 0
                yield base + match.start(), (raw[::2] if wide else raw).decode("ascii"), wide
            if not block:
                return
            base, data = base + cut, data[cut:]


class Page:
    """Many texts of a file in one piece, one on each line. Searching them one by one takes ten times as long."""

    def __init__(self, texts: list[tuple[int, str, bool]]):
        self.texts, self.starts, size = texts, [], 0
        for _, text, _ in texts:
            self.starts.append(size)
            size += len(text) + 1
        self.text = "\n".join(text for _, text, _ in texts)

    def line(self, at: int) -> str:
        return self.texts[bisect_right(self.starts, at) - 1][1]

    def place(self, at: int) -> int:
        """Where a letter of this page stands in the file."""
        number = bisect_right(self.starts, at) - 1
        start, _, wide = self.texts[number]
        return start + (at - self.starts[number]) * (1 + wide)

    def lines_with(self, names: tuple[str, ...]) -> list[int]:
        """Where the lines start that contain one of these names, in small letters."""
        low, found = self.text.lower(), set()
        for name in names:
            at = low.find(name)
            while at >= 0:
                number = bisect_right(self.starts, at)
                found.add(self.starts[number - 1])
                at = low.find(name, self.starts[number]) if number < len(self.starts) else -1
        return sorted(found)


def pages(path: Path, shortest: int = 6) -> Iterator[Page]:
    texts, size = [], 0
    for item in find_strings(path, shortest):
        texts.append(item)
        size += len(item[1]) + 1
        if size > PAGE:
            yield Page(texts)
            texts, size = [], 0
    if texts:
        yield Page(texts)


def unpack_base64(text: str) -> str | None:
    """What a base64 text says, when it says anything readable."""
    try:
        raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) > 8 and raw[1::2].count(0) > len(raw) * 0.4:
        raw = raw[::2]
    if all(32 <= byte < 127 or byte in (9, 10, 13) for byte in raw):
        return raw.decode("ascii")
    return None


class StringsModule(FileModule):
    name = "strings"
    description = "Readable text hidden in a file, also the kind Windows writes"

    def fits(self, kind: Kind) -> bool:
        return kind.family not in {"text", "log", "mail", "empty", "script"}

    def look(self, path: Path, out: Path, min_length: int = 6, max_strings: int = 20_000, **options) -> dict[str, Any]:
        found, commands, startup, links, decoded = [], [], [], [], []
        total = 0
        for page in pages(path, max(4, int(min_length))):
            total += len(page.texts)
            found += [{"at": at, "text": text[:2000], "wide": wide} for at, text, wide in page.texts[:max(0, max_strings - len(found))]]
            for names, pattern, items in ((ORDER_NAMES, ORDER, commands), (STARTUP_NAMES, STARTUP, startup)):
                for at in page.lines_with(names) if len(items) < 200 else []:
                    line = page.line(at)
                    if (match := pattern.search(line)) and len(items) < 200:
                        items.append({"at": page.place(at), "text": short(line if len(line) < 300 else line[max(0, match.start() - 60):match.start() + 400], 300)})
            links += [url for url, _ in urls_in(page.text)][:200 - len(links)] if len(links) < 200 else []
            for match in BASE64.finditer(page.text) if len(decoded) < 200 else []:
                meaning = unpack_base64(match.group())
                if meaning and len(decoded) < 200:
                    decoded.append({"at": page.place(match.start()), "text": short(meaning, 500)})
        findings = []
        family = recognise(path).family
        if family == "program":
            tricks = [item for item in commands if ATTACK.search(item["text"])]
            if tricks:
                findings.append(finding(f"{path.name} contains the commands of an attack", "high", f"Ordinary programs do not say: {tricks[0]['text']}", where=f"byte {tricks[0]['at']:,}"))
        elif family not in QUIET:
            if commands:
                findings.append(finding(
                    f"{path.name} contains commands", "high",
                    f"Data files have no reason to carry a command line such as: {commands[0]['text']}", where=f"byte {commands[0]['at']:,}"))
            links = [link for link in dict.fromkeys(links) if not is_ordinary(host_of(link))]
            if links:
                findings.append(finding(
                    f"{path.name} knows {count(len(links), 'web address', 'web addresses')}", "medium" if family == "unknown" else "low",
                    "Check whether this computer ever contacted " + ", ".join(short(link, 80) for link in links[:3]) + ".", where=links[0]))
        if item := next((item for item in decoded if ORDER.search(item["text"])), None):
            findings.append(finding(f"{path.name} hides a command in base64", "high", f"Unpacked, it says: {item['text']}", where=f"byte {item['at']:,}"))
        return {"summary": f"{count(total, 'readable text')}" + (f", {count(len(commands), 'command')}" if commands else ""),
                "count": total, "limit_reached": total > len(found), "min_length": min_length,
                "commands": commands, "startup": startup, "base64": decoded, "strings": found, "findings": findings}
