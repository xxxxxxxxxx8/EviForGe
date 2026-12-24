"""An invented case to practise on. Every file is made here, so the package carries no strange binaries."""
from __future__ import annotations

import os
import random
import sqlite3
import struct
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
from io import BytesIO
from ipaddress import ip_address
from pathlib import Path

from sqlalchemy.orm import Session

from eviforge.config import Settings
from eviforge.core.custody import append_entry
from eviforge.core.ingest import ingest_file
from eviforge.core.models import IOC, Case, Event, Evidence

TITLE = "The invoice that came at night"
NOTE = ("Invented, for practising. Sam runs a small bakery and still had the laptop open at two in the morning, when a flour supplier threatened to stop all deliveries. "
        "By sunrise a copy of the till was somewhere else, and nobody knows whose USB stick lies next to the flour.")
NIGHT = datetime(2026, 3, 14, 2, 11, tzinfo=timezone.utc)
CHROME_ZERO = datetime(1601, 1, 1, tzinfo=timezone.utc)
LINK = "http://files.example.net/invoice-4471"
STRANGER, FILE_SERVER, LAPTOP, SERVER, ROUTER = "203.0.113.50", "198.51.100.23", "192.168.0.23", "192.168.0.5", "192.168.0.1"


def after(minutes: float = 0, seconds: float = 0) -> datetime:
    return NIGHT + timedelta(minutes=minutes, seconds=seconds)


def till() -> bytes:
    chance, minute, lines = random.Random(13), 6 * 60, ["date;time;item;pieces;euro"]
    goods = {"roll": .45, "rye bread": 4.2, "croissant": 1.6, "apple cake": 2.9, "pretzel": 1.1, "coffee": 2.4}
    while minute < 18 * 60:
        item, pieces = chance.choice(list(goods)), chance.choice((1, 1, 2, 2, 3, 6))
        lines.append(f"2026-03-13;{minute // 60:02}:{minute % 60:02};{item};{pieces};{goods[item] * pieces:.2f}")
        minute += chance.choice((0, 0, 0, 0, 1, 1, 2))
    return "\r\n".join(lines).encode()


def price_list() -> bytes:
    """A document that fetches its template from somebody else's computer."""
    kinds = "http://schemas.openxmlformats.org/package/2006/content-types"
    office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    links = "http://schemas.openxmlformats.org/package/2006/relationships"
    word = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    parts = {
        "[Content_Types].xml": f'<Types xmlns="{kinds}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                               '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        "_rels/.rels": f'<Relationships xmlns="{links}"><Relationship Id="r1" Type="{office}/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/document.xml": f'<w:document xmlns:w="{word}"><w:body><w:p><w:r><w:t>Rye flour, 25 kg, now 19.90</w:t></w:r></w:p></w:body></w:document>',
        "word/_rels/settings.xml.rels": f'<Relationships xmlns="{links}"><Relationship Id="r1" Type="{office}/attachedTemplate" Target="http://files.example.net/letterhead.dotm" TargetMode="External"/></Relationships>',
    }
    pack = BytesIO()
    with zipfile.ZipFile(pack, "w", zipfile.ZIP_DEFLATED) as out:
        for name, text in parts.items():
            out.writestr(zipfile.ZipInfo(name, (2026, 3, 14, 2, 4, 0)), text)
    return pack.getvalue()


def mail(path: Path) -> datetime:
    message = EmailMessage()
    message["From"] = "Flour & Co. Billing <billing@fl0ur-and-co.example>"
    message["To"] = "Sam <sam@corner-bakery.example>"
    message["Reply-To"] = "fast-payment@mail.example.net"
    message["Subject"] = "LAST NOTICE: invoice 4471 is overdue"
    message["Date"] = format_datetime(NIGHT)
    message["Message-ID"] = "<4471@fl0ur-and-co.example>"
    message.set_content(f"Dear customer,\n\nyour invoice is 30 days late. We stop all flour deliveries this morning\nunless you check it tonight: {LINK}\n\nOur new prices are attached.\n\nFlour & Co.\n")
    message.add_attachment(price_list(), maintype="application", subtype="vnd.openxmlformats-officedocument.wordprocessingml.document", filename="price list.docx")
    message.set_boundary("=_flour_and_co")
    path.write_bytes(bytes(message))
    return NIGHT


def history(path: Path) -> datetime:
    visits = [
        (-9 * 60, "https://weather.example.com/tomorrow", "Weather for tomorrow"),
        (-8 * 60, "https://recipes.example.org/rye-sourdough", "Rye sourdough, the slow way"),
        (2, "https://mail.example.com/inbox", "Inbox (1)"),
        (3, LINK, "Your invoice"),
        (6, "https://search.example.com/?q=invoice+opens+black+window", "invoice opens black window"),
        (7, "https://search.example.com/?q=is+flour+and+co+spelled+with+a+zero", "is flour and co spelled with a zero"),
    ]
    base = sqlite3.connect(path)
    base.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)")
    for minutes, url, title in visits:
        base.execute("INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, 1, ?)", (url, title, (after(minutes) - CHROME_ZERO) // timedelta(microseconds=1)))
    base.commit()
    base.close()
    return after(7)


def the_download() -> bytes:
    noise = random.Random(4471)
    text = b"\0".join([b"http://files.example.net/hello", b"updater/1.0", b"C:\\Users\\Public\\update.tmp", b"send: till.csv"])
    return noise.randbytes(30_000) + b"\0" + text + b"\0" + noise.randbytes(12_000)


def download(path: Path) -> datetime:
    path.write_bytes(the_download())
    return after(4)


def server_log(path: Path) -> datetime:
    lines = [(second, f"sshd[{3100 + second}]: Failed password for sam from {STRANGER} port {40000 + second} ssh2") for second in range(0, 420, 12)]
    lines.append((431, f"sshd[3531]: Accepted password for sam from {STRANGER} port 40431 ssh2"))
    lines.append((458, "sudo: sam : TTY=pts/0 ; PWD=/srv/till ; USER=root ; COMMAND=/usr/bin/cp till.csv /tmp"))
    path.write_text("".join(f"{after(9, second):%b %d %H:%M:%S} bakery {line}\n" for second, line in lines))
    return after(9, 458)


class Wire:
    """Writes a network capture: whole conversations, packet by packet."""

    def __init__(self) -> None:
        self.packets: list[tuple[datetime, bytes]] = []
        self.port = 49700

    @staticmethod
    def _sum(data: bytes) -> int:
        total = sum(struct.unpack(f">{(len(data) + 1) // 2}H", data + b"\0" * (len(data) % 2)))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return ~total & 0xFFFF

    def _packet(self, time: datetime, source: str, target: str, protocol: int, body: bytes, sum_at: int) -> None:
        ends = ip_address(source).packed + ip_address(target).packed
        checksum = self._sum(ends + struct.pack(">HH", protocol, len(body)) + body)
        body = body[:sum_at] + struct.pack(">H", checksum) + body[sum_at + 2:]
        head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), len(self.packets) & 0xFFFF, 0x4000, 64, protocol, 0) + ends
        head = head[:10] + struct.pack(">H", self._sum(head)) + head[12:]
        cards = b"\x02\0\0\0\0\x01" + b"\x02\0\0\0\0" + ends[3:4]
        self.packets.append((time, cards + b"\x08\0" + head + body))

    def ask_name(self, time: datetime, client: str, name: str, answer: str) -> None:
        question = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\0\0\x01\0\x01"
        reply = b"\xc0\x0c\0\x01\0\x01" + struct.pack(">IH", 300, 4) + ip_address(answer).packed
        self.port += 1
        for source, target, ports, body, wait in ((client, ROUTER, (self.port, 53), struct.pack(">6H", 7, 0x0100, 1, 0, 0, 0) + question, 0), (ROUTER, client, (53, self.port), struct.pack(">6H", 7, 0x8180, 1, 1, 0, 0) + question + reply, .02)):
            self._packet(time + timedelta(seconds=wait), source, target, 17, struct.pack(">4H", *ports, 8 + len(body), 0) + body, 6)

    def talk(self, time: datetime, client: str, server: str, port: int, question: bytes, answer: bytes) -> None:
        self.port += 1
        ends, counted, clock = {client: self.port, server: port}, {client: 1000, server: 5000}, time

        def send(source: str, target: str, flags: int, body: bytes = b"") -> None:
            nonlocal clock
            self._packet(clock, source, target, 6, struct.pack(">HHIIBBHHH", ends[source], ends[target], counted[source], counted[target] if flags & 16 else 0, 5 << 4, flags, 64240, 0, 0) + body, 16)
            counted[source] += len(body) + (flags & 3 != 0)
            clock += timedelta(milliseconds=9)

        send(client, server, 2), send(server, client, 18), send(client, server, 16)
        for source, target, data in ((client, server, question), (server, client, answer)):
            for start in range(0, len(data), 1400):
                send(source, target, 24, data[start:start + 1400])
            send(target, source, 16)
        send(client, server, 17), send(server, client, 17), send(client, server, 16)

    def save(self, path: Path) -> None:
        with path.open("wb") as out:
            out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for time, packet in sorted(self.packets, key=lambda item: item[0]):
                out.write(struct.pack("<4I", int(time.timestamp()), time.microsecond, len(packet), len(packet)) + packet)


def capture(path: Path) -> datetime:
    wire, file, sales = Wire(), the_download(), till()
    wire.ask_name(after(1, 58), LAPTOP, "mail.example.com", "198.51.100.7")
    wire.ask_name(after(3), LAPTOP, "files.example.net", FILE_SERVER)
    wire.talk(after(3, .1), LAPTOP, FILE_SERVER, 80, b"GET /invoice-4471 HTTP/1.1\r\nHost: files.example.net\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
              b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"invoice-4471.bin\"\r\nContent-Length: " + str(len(file)).encode() + b"\r\n\r\n" + file)
    for minute in range(12):
        wire.talk(after(5 + minute), LAPTOP, STRANGER, 8080, b"GET /news?id=4471 HTTP/1.1\r\nHost: 203.0.113.50:8080\r\nUser-Agent: updater/1.0\r\n\r\n", b"HTTP/1.1 204 No Content\r\n\r\n")
    wire.talk(after(18, 20), SERVER, STRANGER, 80, b"POST /drop/till.csv HTTP/1.1\r\nHost: 203.0.113.50\r\nUser-Agent: curl/8.5.0\r\nContent-Length: " + str(len(sales)).encode() + b"\r\n\r\n" + sales, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    wire.save(path)
    return after(19)


class Stick:
    """A small USB stick with a FAT12 file system."""

    SECTOR, FAT, ROOT = 512, 3, 7
    COUNT = 720

    def __init__(self, label: str) -> None:
        self.entries, self.chain, self.data = [self._entry(label.ljust(11).encode(), 0x08, 0, 0, NIGHT)], [0xFFD, 0xFFF], b""

    @staticmethod
    def _entry(name: bytes, kind: int, start: int, size: int, time: datetime) -> bytes:
        date, clock = (time.year - 1980) << 9 | time.month << 5 | time.day, time.hour << 11 | time.minute << 5 | time.second // 2
        return struct.pack("<11s3B7HI", name, kind, 0, 0, clock, date, date, 0, clock, date, start, size)

    def add(self, name: str, content: bytes, time: datetime, deleted: bool = False) -> None:
        stem, _, ending = name.rpartition(".")
        short = ("".join(char for char in stem.upper() if char.isalnum())[:6] + f"~{len(self.entries)}").ljust(8)[:8] + ending.upper()[:3].ljust(3)
        control = 0
        for byte in short.encode():
            control = ((control & 1) << 7) + (control >> 1) + byte & 0xFF
        letters = name.encode("utf-16-le")
        letters = (letters + b"\0\0").ljust(-(-(len(letters) + 2) // 26) * 26, b"\xff") if len(letters) % 26 else letters
        pieces = [letters[at:at + 26] for at in range(0, len(letters), 26)]
        entries = [struct.pack("<B10sBBB12sH4s", number | (0x40 if number == len(pieces) else 0), piece[:10], 0x0F, 0, control, piece[10:22], 0, piece[22:]) for number, piece in reversed(list(enumerate(pieces, 1)))]
        start, size = len(self.chain), -(-len(content) // self.SECTOR)
        entries.append(self._entry(short.encode(), 0x20, start, len(content), time))
        self.chain += [0] * size if deleted else [*range(start + 1, start + size), 0xFFF]
        self.data += content.ljust(size * self.SECTOR, b"\0")
        self.entries += [b"\xe5" + entry[1:] for entry in entries] if deleted else entries

    def save(self, path: Path) -> None:
        chain = self.chain + [0] * (len(self.chain) % 2)
        fat = b"".join(struct.pack("<I", low | high << 12)[:3] for low, high in zip(chain[::2], chain[1::2])).ljust(self.FAT * self.SECTOR, b"\0")
        boot = struct.pack("<3s8sHBHBHHBHHHIIBBBI11s8s", b"\xeb\x3c\x90", b"MSDOS5.0", self.SECTOR, 1, 1, 2, self.ROOT * 16, self.COUNT, 0xF8, self.FAT, 18, 2, 0, 0, 0x80, 0, 0x29, 0x44710314, self.entries[0][:11], b"FAT12   ")
        path.write_bytes((boot.ljust(510, b"\0") + b"\x55\xaa" + fat * 2 + b"".join(self.entries).ljust(self.ROOT * self.SECTOR, b"\0") + self.data).ljust(self.COUNT * self.SECTOR, b"\0"))


def usb_stick(path: Path) -> datetime:
    """Its clock runs on local time, one hour ahead, and FAT does not say so."""
    local = timedelta(hours=1)
    stick = Stick("FLOUR")
    stick.add("opening hours.txt", b"Mon-Fri 6-18\r\nSat 6-13\r\nSun closed\r\n", datetime(2025, 11, 3, 14, 20, tzinfo=timezone.utc))
    stick.add("rye sourdough.txt", b"500 g rye flour\r\n400 ml water\r\n100 g starter\r\nand a whole night\r\n", datetime(2026, 1, 18, 20, 5, tzinfo=timezone.utc))
    stick.add("till.csv", till(), after(24) + local, deleted=True)
    stick.add("invoice-4471.pdf.exe", the_download(), after(26) + local)
    stick.save(path)
    return after(4 * 60)


FILES = {"overdue.eml": mail, "History": history, "invoice-4471.bin": download, "auth.log": server_log, "night.pcap": capture, "usb-stick.img": usb_stick}


def write_files(folder: str | Path) -> list[Path]:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    for name, write in FILES.items():
        path = folder / name
        path.unlink(missing_ok=True)
        changed = write(path).timestamp()
        os.utime(path, (changed, changed))
    return [folder / name for name in FILES]


def open_sample(session: Session, settings: Settings, *, actor: str) -> tuple[Case, list[Evidence]]:
    """Put the sample on the bench. Nothing is examined yet."""
    case = Case(name=TITLE, note=NOTE)
    session.add(case)
    session.commit()
    root = settings.vault_dir / case.id
    for name in ("evidence", "artifacts", "manifests"):
        (root / name).mkdir(parents=True, exist_ok=True)
    append_entry(root / "chain_of_custody.log", actor=actor, action="case.create", details={"name": TITLE})
    session.add(IOC(case_id=case.id, type="ip", value=STRANGER, confidence="high", tags="The bank blocked a payment from it that morning"))
    session.add(Event(case_id=case.id, time=after(3 * 60 + 54).isoformat(), kind="note", what="Sam unlocks the shop, sees the copied file on the server and pulls the network cable", zone_known=True, author=actor))
    exhibits = []
    with tempfile.TemporaryDirectory() as folder:
        for path in write_files(folder):
            exhibits.append(ingest_file(session, settings, case.id, path, user=actor, origin="the sample case"))
            session.commit()
    return case, exhibits
