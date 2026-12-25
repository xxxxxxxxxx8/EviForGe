"""Shortcuts of Windows: where they lead, what opening them really starts and on which computer they were made."""
from __future__ import annotations

import re
import struct
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from eviforge.modules.base import event, finding, moment, short
from eviforge.modules.names import leaf, trick, visible

DRIVES = {2: "removable drive", 3: "hard disk", 4: "network drive", 5: "CD or DVD", 6: "memory disk"}
TEXTS = ((4, "description"), (8, "relative_path"), (16, "folder"), (32, "arguments"), (64, "icon"))
UNICODE, HAS_ENVIRONMENT, AS_ADMINISTRATOR = 0x80, 0x200, 0x2000
# Programs that run whatever stands behind their name.
SHELL = re.compile(r"(?:^|[\\/])(cmd|powershell|powershell_ise|pwsh|mshta|wscript|cscript|rundll32|regsvr32|msiexec|certutil|bitsadmin|curl|conhost|forfiles|wmic|ftp|ssh|pcalua|schtasks)(?:\.exe)?$|%comspec%$", re.I)
# What an ordinary shortcut has no reason to say.
HOSTILE = re.compile(r"""https?:|ftp:|\\\\[\w.-]+@|\s[-/]e(?:c|nc\w*)?\s+[A-Za-z0-9+/=]{16}|[-/]w\w*\s+(?:h\w*|1)\b|hidden|\biex\b|\biwr\b|\bstart\b|invoke-|downloadstring|frombase64|javascript:|vbscript:|
    %(?:temp|tmp|appdata|localappdata|public)%|\$env:|\\temp\\|\bcertutil|\bcurl\b|\bbitsadmin|\bmshta|\b[wc]script\b|\bregsvr32|\brundll32|\bpowershell|\bfindstr\b|\bcopy\b|\.(?:vbs|vbe|jse?|wsf|hta|ps1|scr|dat|tmp)\b""", re.I | re.X)
# Places inside Windows that have a number instead of a path.
PLACES = {"20d04fe0-3aea-1069-a2d8-08002b30309d": "This PC", "450d8fba-ad25-11d0-98a8-0800361b1103": "Documents", "26ee0668-a00a-44d7-9371-beb064c98683": "Control Panel", "5399e694-6ce5-4d6c-8fce-1d8870fdcba0": "Control Panel",
          "21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel", "645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin", "208d2c60-3aea-1069-a2d7-08002b30309d": "Network", "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
          "871c5380-42a0-1069-a2ea-08002b30309d": "Internet Explorer", "2559a1f3-21d7-11d4-bdaf-00c04f60b9f0": "Run", "59031a47-3f72-44a7-89c5-5595fe6b30ee": "the folder of the user", "679f85cb-0220-4080-b29b-5540cc05aab6": "Quick access",
          "22877a6d-37a1-461a-91b0-dbda5aaebc99": "Recent files", "031e4825-7b94-4dc3-b131-e946b44c8dd5": "Libraries"}
PANEL_FILE = re.compile(rb"(?:[A-Za-z]:|\\)\\[\x20-\xff]{3,}|(?:[A-Za-z]\0:\0|\\\0)\\\0(?:[^\0][\0-\x06]){3,}")
AT_HOME = re.compile(r"(?:[a-z]:|%\w+%)\\(?:(?:windows|winnt)\\)?(?:system32|syswow64|program files)", re.I)
STORE_APP = re.compile(rb"(?:[\w.-]\0){3,}_\0(?:[a-z0-9]\0){13}!\0(?:[\w.]\0)+")
OF_WINDOWS = re.compile(r"^res://%systemroot%\\system32\\[\w.]+/\S+$", re.I)
BLANKS = re.compile(r"\s{40,}|^\s*[\n\r\v\f\x1c-\x1f]")


def number(data: bytes, at: int, size: int = 4) -> int:
    return int.from_bytes(data[at:at + size], "little")


def text_at(data: bytes, at: int, wide: bool = False) -> str:
    """A text up to its closing zero."""
    if wide:
        end = next((spot for spot in range(at, len(data) - 1, 2) if data[spot:spot + 2] == b"\0\0"), len(data))
        return data[at:end].decode("utf-16-le", "replace")
    return data[at:].split(b"\0")[0].decode("cp1252", "replace")


def windows_time(ticks: int) -> str | None:
    try:
        return moment(datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)) if ticks else None
    except OverflowError:
        return None


def steps(data: bytes) -> tuple[list[str], str]:
    """The way to the target, one entry for every folder, and the file behind an item of the Control Panel. Windows follows this list first."""
    found, panel, at = [], "", 0
    while (size := number(data, at, 2)) > 2 and at + size <= len(data):
        item, at = data[at + 2:at + size], at + size
        sort = item[0]
        if sort == 0x1F and len(item) >= 18:
            found.append(PLACES.get(str(uuid.UUID(bytes_le=item[2:18])), "a place inside Windows"))
        elif sort & 0x70 == 0x20 and item[2:3] == b":":
            found = [text_at(item, 1)]
        elif sort & 0x70 == 0x30:
            name = text_at(item, 12, wide=bool(sort & 4))
            if (block := item.find(b"\x04\0\xef\xbe") - 4) > 0:
                version = number(item, block + 2, 2)
                # Every version of Windows put a few more numbers in front of the long name.
                name = text_at(item, block + 20 + 18 * (version >= 7) + 4 * (version >= 8) + 4 * (version >= 9), wide=True) or name
            found.append(name)
        elif sort & 0x70 == 0x40:
            found.append(text_at(item, 3))
        elif sort == 0x61:
            found.append(text_at(item, 6, wide=bool(number(item, 1, 1) & 0x80)))
        elif sort == 0 and not panel and (named := PANEL_FILE.search(item)):
            panel = (named[0].decode("utf-16-le", "replace") if named[0][1:2] == b"\0" else named[0].decode("cp1252", "replace")).split("\0")[0]
    return [step for step in found if step], panel


def joined(parts: list[str]) -> str:
    return "\\".join([*(part.rstrip("\\") for part in parts[:-1]), *parts[-1:]])


def place(data: bytes) -> tuple[str, dict[str, Any]]:
    """The path of the target when the shortcut was made, and the drive or the computer it was on."""
    head, flags, drive_at, local_at, net_at, rest_at = struct.unpack_from("<6I", data.ljust(28, b"\0"), 4)
    wide = head >= 0x24
    rest = text_at(data, number(data, 32), wide=True) if wide and number(data, 32) else text_at(data, rest_at) if rest_at else ""
    if flags & 1:
        local = text_at(data, number(data, 28), wide=True) if wide and number(data, 28) else text_at(data, local_at)
        label_at = number(data, drive_at + 12)
        label = text_at(data, drive_at + number(data, drive_at + 16), wide=True) if label_at == 0x14 else text_at(data, drive_at + label_at)
        serial = number(data, drive_at + 8)
        return local + rest, {"kind": DRIVES.get(number(data, drive_at + 4), "drive"), "label": label, "serial": f"{serial >> 16:04X}-{serial & 0xFFFF:04X}"}
    if flags & 2:
        name_at = number(data, net_at + 8)
        share = text_at(data, net_at + number(data, net_at + 20), wide=True) if name_at > 0x14 else text_at(data, net_at + name_at)
        return joined([share, rest] if rest else [share]), {"kind": "network drive", "label": share, "serial": ""}
    return "", {}


def read(data: bytes) -> dict[str, Any]:
    if len(data) < 76:
        raise ValueError("The shortcut is damaged: it ends inside its first lines")
    flags, at, way, panel, path, drive = number(data, 20), 76, [], "", "", {}
    made, opened, changed = (windows_time(number(data, spot, 8)) for spot in (28, 36, 44))
    if flags & 1:
        size = number(data, at, 2)
        (way, panel), at = steps(data[at + 2:at + 2 + size]), at + 2 + size
    if flags & 2:
        size = number(data, at)
        (path, drive), at = place(data[at:at + size]), at + size
    texts = {}
    for bit, name in TEXTS:
        if flags & bit:
            size, wide = number(data, at, 2), bool(flags & UNICODE)
            texts[name] = data[at + 2:at + 2 + size * (1 + wide)].decode("utf-16-le" if wide else "cp1252", "replace").rstrip("\0")
            at += 2 + size * (1 + wide)
    whole, environment, computer, card, app = at <= len(data), "", "", "", ""
    while (size := number(data, at)) >= 8 and at < len(data):
        block, mark, at = data[at:at + size], number(data, at + 4), at + size
        if mark == 0xA0000001:
            environment = text_at(block[268:788], 0, wide=True) or text_at(block[8:268], 0)
        elif mark == 0xA0000003 and len(block) >= 96:
            computer, ident = text_at(block[16:32], 0), uuid.UUID(bytes_le=block[80:96])
            # The number of the file holds the address of the network card, unless its first byte says that it was made up.
            card = ":".join(f"{byte:02x}" for byte in ident.bytes[10:]) if ident.version == 1 and not ident.bytes[10] & 1 else ""
        elif mark == 0xA0000009 and (named := STORE_APP.search(block)):
            app = named[0].decode("utf-16-le")
    return {"target": path or panel or app or environment or joined(way), "environment": environment, **texts, "drive": drive or None, "computer": computer, "hardware_address": card, "control_panel_file": panel,
            "as_administrator": bool(flags & AS_ADMINISTRATOR), "made": made, "opened": opened, "changed": changed, "whole": whole}


def started(link: dict[str, Any]) -> tuple[str, str]:
    """The program that opening the shortcut starts, and the words it gets."""
    return link["target"] or link.get("relative_path", ""), link.get("arguments", "")


def judge(link: dict[str, Any], name: str) -> list[dict[str, Any]]:
    findings, title, (program, words) = [], visible(leaf(name)), started(link)
    line, when = " ".join(f"{program} {words}".split()), link["changed"]
    shell, hostile, panel = SHELL.search(program.strip('" ')), HOSTILE.search(OF_WINDOWS.sub("", words)), link["control_panel_file"]
    if panel and not AT_HOME.match(panel):
        findings.append(finding(f"{title} starts a program without being opened", "critical", f"It poses as an item of the Control Panel. Without the updates of 2010, 2015 and 2017, Windows loads {short(panel, 200)} as soon as it draws the picture of the shortcut.", time=when, where=short(panel, 200)))
    if shell and hostile:
        findings.append(finding(f"{title} starts a command, not a document", "high", f"Opening it runs: {short(line, 300)}", time=when, where=short(line, 200)))
    elif shell and words.strip() and re.search(r"(?:^|\s)/[cr]\s", words, re.I):
        findings.append(finding(f"{title} starts a command", "medium", f"Opening it runs: {short(line, 300)}", time=when, where=short(line, 200)))
    if gap := BLANKS.search(words):
        findings.append(finding(f"{title} hides a part of its target", "high", f"{len(gap[0]):,} blanks push the rest of the command out of the window in which Windows shows it: {short(' '.join(words[gap.end():].split()) or line, 200)}", where=short(line, 200)))
    shown = link["environment"]
    if "." in leaf(shown) and "\\" in link["target"] and leaf(shown).lower() != leaf(link["target"]).lower():
        findings.append(finding(f"{title} names two different targets", "medium", f"One part of it leads to {short(shown, 150)}, another to {short(link['target'], 150)}. Ordinary shortcuts name one.", where=short(shown, 200)))
    icon = re.match(r"\\\\([^\\?.][^\\]*)\\", link.get("icon", ""))
    if icon and not program.lower().startswith(icon[0].lower()):
        findings.append(finding(f"{title} takes its picture from another computer", "high", f"Windows loads {short(link['icon'], 150)} as soon as someone looks into the folder, and signs in there with the name and the password hash of the user.", where=short(link["icon"], 200)))
    # Windows itself writes "plan.pdf.lnk" for a document that was opened.
    why = trick(name)
    if why and (shell or leaf(program).lower() != leaf(name).lower().removesuffix(".lnk")):
        findings.append(finding(f"{title} hides what it is", "high", f"Look closely at the name: {why}. It starts {short(line or 'nothing', 200)}.", where=title))
    return findings


def events(link: dict[str, Any], name: str) -> list[dict[str, Any]]:
    target = f"{visible(leaf(started(link)[0])) or 'The target'}, which {visible(name)} leads to,"
    return [event(link[key], f"{target} was {what}", "file") for key, what in (("made", "made"), ("changed", "last changed")) if link[key]]


def summary(link: dict[str, Any]) -> str:
    drive, line = link["drive"], " ".join(" ".join(started(link)).split())
    far = f" on the {drive['kind']} {drive['label']}".rstrip() if drive and drive["kind"] != "hard disk" else ""
    return f"Shortcut to {short(line or 'nothing', 100)}{far}" + (f", made on {link['computer']}" if link["computer"] else "") + ("" if link["whole"] else ", cut short")
