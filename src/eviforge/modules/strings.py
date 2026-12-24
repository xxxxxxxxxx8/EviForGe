from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, count, finding, short
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.values import TRAILING, URL, host_of, is_ordinary

BLOCK = 4 << 20
LONGEST = 64 << 10
COMMAND = re.compile(
    r"\b(?:powershell|pwsh|cmd(?:\.exe)? /c|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|vssadmin|"
    r"net user|net localgroup|whoami|wget|curl|nc(?:at)? -|/bin/(?:ba|z)?sh|chmod \+x|crontab|base64 -d|/dev/tcp/)", re.I)
STARTUP = re.compile(r"\\CurrentVersion\\Run|/etc/cron|\.bashrc|LaunchAgents|\\Start Menu\\Programs\\Startup", re.I)
BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}")
READABLE = frozenset(b"\t\0" + bytes(range(32, 127)))
QUIET = {"text", "script", "log", "mail", "database", "capture", "disk", "image", "memory", "eventlog", "registry", "pdf", "office", "archive"}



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
        for at, text, wide in find_strings(path, max(4, int(min_length))):
            total += 1
            if len(found) < max_strings:
                found.append({"at": at, "text": text[:2000], "wide": wide})
            if COMMAND.search(text) and len(commands) < 200:
                commands.append({"at": at, "text": short(text, 300)})
            if STARTUP.search(text) and len(startup) < 200:
                startup.append({"at": at, "text": short(text, 300)})
            links += [match.group().rstrip(TRAILING) for match in URL.finditer(text)][: 200 - len(links)]
            for match in BASE64.finditer(text):
                meaning = unpack_base64(match.group())
                if meaning and len(decoded) < 200:
                    decoded.append({"at": at + match.start(), "text": short(meaning, 500)})
        findings = []
        if recognise(path).family not in QUIET:
            if commands:
                findings.append(finding(
                    f"{path.name} contains commands", "high",
                    f"Data files have no reason to carry a command line such as: {commands[0]['text']}", where=f"byte {commands[0]['at']:,}"))
            links = [link for link in dict.fromkeys(links) if not is_ordinary(host_of(link))]
            if links:
                findings.append(finding(
                    f"{path.name} knows {count(len(links), 'web address', 'web addresses')}", "medium",
                    "Check whether this computer ever contacted " + ", ".join(short(link, 80) for link in links[:3]) + ".", where=links[0]))
        if decoded and any(COMMAND.search(item["text"]) for item in decoded):
            item = next(item for item in decoded if COMMAND.search(item["text"]))
            findings.append(finding(f"{path.name} hides a command in base64", "high", f"Unpacked, it says: {item['text']}", where=f"byte {item['at']:,}"))
        return {"summary": f"{count(total, 'readable text')}" + (f", {count(len(commands), 'command')}" if commands else ""),
                "count": total, "limit_reached": total > len(found), "min_length": min_length,
                "commands": commands, "startup": startup, "base64": decoded, "strings": found, "findings": findings}
