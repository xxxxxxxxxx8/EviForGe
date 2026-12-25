"""Opens mails that Outlook saved as .msg files and gives them the form that every other mail has."""
from __future__ import annotations

import codecs
import re
import struct
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from email import message_from_bytes
from email.encoders import encode_base64
from email.message import Message
from email.mime.base import MIMEBase
from email.mime.message import MIMEMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.parser import HeaderParser
from email.utils import format_datetime

from eviforge.modules.office import LIMIT, elsewhere, packages_in, stream
from eviforge.modules.parse_text import from_rtf

PAGES = {1200: "utf-16-le", 20127: "ascii", 20866: "koi8-r", 21866: "koi8-u", 50220: "iso2022-jp", 51932: "euc-jp", 51949: "euc-kr", 65001: "utf-8"}
# Alphabets by language, for messages that only name a language.
LANGUAGES = {1250: (5, 14, 21, 24, 26, 27, 28, 36), 1251: (2, 25, 34, 35, 47), 1253: (8,), 1254: (31,), 1255: (13,), 1256: (1, 32, 41), 1257: (37, 38, 39), 1258: (42,), 874: (30,), 932: (17,), 949: (18,)}
# What the window of the RTF compression holds before the first byte, see MS-OXRTFCP.
WINDOW = (rb"{\rtf1\ansi\mac\deff0\deftab720{\fonttbl;}{\f0\fnil \froman \fswiss \fmodern \fscript \fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\colortbl\red0\green0\blue0" b"\r\n"
          rb"\par \pard\plain\f0\fs20\b\i\u\tab\tx")


class Folder:
    """A message, a person or an attachment. Its properties have numbers, which MS-OXPROPS lists. Short ones share a stream, long ones have a stream each."""

    def __init__(self, box, home: list[str], head: int) -> None:
        self.box, self.home = box, home
        rows = stream(box, [*home, "__properties_version1.0"])[head:]
        self.short = {number: value for _, number, value in struct.iter_unpack("<HH4x8s", rows[: len(rows) // 16 * 16])}
        language = self.number(0x3FF1)
        chinese = 936 if language in (0x804, 0x1004) else 950 if language & 1023 == 4 else 0
        self.page = alphabet(self.number(0x3FFD) or chinese or next((page for page, group in LANGUAGES.items() if language & 1023 in group), 1252))

    def number(self, name: int) -> int:
        return int.from_bytes(self.short.get(name, b"")[:4], "little")

    def time(self, name: int) -> str:
        try:
            ticks = int.from_bytes(self.short.get(name, b""), "little")
            return format_datetime(datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)) if ticks else ""
        except OverflowError:
            return ""

    def bytes(self, name: int, kind: str = "0102") -> bytes:
        return stream(self.box, [*self.home, f"__substg1.0_{name:04X}{kind}"])

    def text(self, *names: int) -> str:
        """The first of these properties that says something."""
        for name in names:
            found = self.bytes(name, "001F").decode("utf-16-le", "replace") or self.bytes(name, "001E").decode(self.page, "replace")
            if found := found.rstrip("\0"):
                return found
        return ""

    def inside(self, start: str) -> list[str]:
        depth = len(self.home)
        return sorted({name[depth] for name in self.box.listdir() if name[:depth] == self.home and len(name) > depth and name[depth].startswith(start)})


def alphabet(page: int) -> str:
    name = PAGES.get(page) or (f"iso8859-{page - 28590}" if 28590 < page < 28606 else f"cp{page}")
    try:
        codecs.lookup(name)
        return name
    except LookupError:
        return "cp1252"


def person(name: str, address: str) -> str:
    name = name.replace('"', "'")
    return f'"{name}" <{address}>' if name and address and name != address else address or name


def message_in(box, home: list[str] | None = None) -> Message:
    """The message in an open container. A message that is attached to another one lies in a folder of its own."""
    home = home or []
    top, mail = Folder(box, home, 24 if home else 32), MIMEMultipart()
    lines = re.sub(r"\AMicrosoft Mail Internet Headers.*\n", "", top.text(0x007D))
    for key, value in HeaderParser().parsestr(lines).raw_items():
        if not key.lower().startswith(("content-", "mime-version")):
            mail[key] = value
    receivers = [Folder(box, [*home, name], 8) for name in top.inside("__recip_version1.0_#")]
    lists = {kind: ", ".join(person(one.text(0x3001), one.text(0x39FE, 0x3003)) for one in receivers if one.number(0x0C15) & 3 == number) for number, kind in ((1, "To"), (2, "Cc"))}
    known = {"From": person(top.text(0x0042, 0x0C1A), top.text(0x5D02, 0x0065, 0x5D01, 0x0C1F)), "To": lists["To"] or top.text(0x0E04), "Cc": lists["Cc"] or top.text(0x0E03),
             "Subject": top.text(0x0037), "Date": top.time(0x0039) or top.time(0x0E06), "Message-ID": top.text(0x1035)}
    for key, value in known.items():
        if value and key not in mail:
            mail[key] = " ".join(value.split())
    for part in (*bodies(top), *attachments(box, top)):
        mail.attach(part)
    # A reminder can name a sound on a stranger's server. Outlook then signs in there without asking, see CVE-2023-23397.
    names = [name for name in top.inside("__substg1.0_") if re.fullmatch(r"[89A-F][0-9A-F]{3}001[EF]", name[12:], re.I)]
    mail.sound = next((text for name in names if elsewhere(text := top.text(int(name[12:16], 16))) == "network"), "")
    return mail


def bodies(top: Folder) -> Iterator[Message]:
    text, page = top.text(0x1000), top.bytes(0x1013).decode(alphabet(top.number(0x3FDE) or 65001), "replace") or top.text(0x1013)
    if not page:
        rich = unpack_rtf(top.bytes(0x1009)).decode(top.page, "replace")
        if "\\fromhtml" in rich:
            page = page_in(rich, top.page)
        elif not text:
            text = from_rtf(rich)
    for content, kind in ((text, "plain"), (page, "html")):
        if content:
            yield MIMEText(content, kind, "utf-8")


def attachments(box, top: Folder) -> Iterator[Message]:
    for name in top.inside("__attach_version1.0_#"):
        item = Folder(box, [*top.home, name], 8)
        inner = [*item.home, "__substg1.0_3701000D"]
        if box.exists([*inner, "__properties_version1.0"]):
            if len(inner) < 40:
                yield MIMEMessage(message_in(box, inner))
            continue
        kind = item.text(0x370E)
        if kind == "multipart/signed":
            yield message_from_bytes(item.bytes(0x3701))
            continue
        yield attachment(item.text(0x3707, 0x3704, 0x3001), item.bytes(0x3701), kind if re.fullmatch(r"[\w.+-]+/[\w.+-]+", kind) else "application/octet-stream")
    if not top.home:
        for name, content in packages_in(box):
            yield attachment(name, content, "application/octet-stream")


def attachment(name: str, content: bytes, kind: str) -> Message:
    part = MIMEBase(*kind.split("/"))
    part.set_payload(content)
    encode_base64(part)
    part.add_header("Content-Disposition", "attachment", filename=("utf-8", "", name))
    return part


def unpack_rtf(data: bytes) -> bytes:
    """Formatted text, compressed by pointing back into the last 4,096 bytes."""
    if data[8:12] != b"LZFu":
        return data[16:] if data[8:12] == b"MELA" else b""
    out, at = bytearray(WINDOW), 16
    while at < len(data) and len(out) < LIMIT:
        flags = data[at]
        at += 1
        for bit in range(8):
            if flags >> bit & 1:
                word = int.from_bytes(data[at:at + 2], "big")
                at += 2
                back = (len(out) - (word >> 4)) % 4096
                if not back or at > len(data):
                    return bytes(out[len(WINDOW):])
                for _ in range((word & 15) + 2):
                    out.append(out[-back] if back <= len(out) else 32)
            else:
                out += data[at:at + 1]
                at += 1
    return bytes(out[len(WINDOW):])


def page_in(rich: str, page: str) -> str:
    """The web page that Outlook wrapped into RTF. What stands between htmlrtf and htmlrtf0 is only there for programs that show the RTF."""
    pieces = re.split(r"\\htmlrtf(0?)\b ?", rich[max(0, rich.find("{\\*\\htmltag")):])
    text = pieces[0] + "".join(piece for end, piece in zip(pieces[1::2], pieces[2::2]) if end)
    text = re.sub(r"(?:\\'[0-9a-fA-F]{2})+", lambda match: bytes.fromhex(match[0].replace("\\'", "")).decode(page, "replace"), text)
    text = re.sub(r"\\u(-?\d{1,6}) ?\??", lambda match: chr(int(match[1]) % 65536), text)
    text = re.sub(r"\\(par|line)\b ?", "\n", re.sub(r"\\tab\b ?", "\t", text))
    text = re.sub(r"\\\*|\\[a-z]+-?\d* ?|(?<!\\)[{}]", "", text)
    return re.sub(r"\\([\\{}])", r"\1", text).encode("utf-16", "surrogatepass").decode("utf-16", "replace")
