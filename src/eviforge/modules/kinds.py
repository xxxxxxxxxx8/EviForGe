"""Tells what a file is from its first bytes, because a name can say anything."""
from __future__ import annotations

import re
import struct
import uuid
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path, PurePath
from typing import BinaryIO


@dataclass(frozen=True)
class Kind:
    name: str
    family: str
    suffixes: tuple[str, ...] = ()


UNKNOWN = Kind("Unknown data", "unknown")
EMPTY = Kind("Empty file", "empty")
PROGRAM = Kind("Windows program", "program", (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".efi", ".mui", ".com"))
ZIP = Kind("ZIP archive", "archive", (".zip",))
OLE = Kind("Old Office document", "office", (".doc", ".xls", ".ppt", ".dot", ".xlt", ".msg", ".msi", ".db"))
# What the streams inside an old Office container give away. The first one that is there decides.
OLD_OFFICE = [
    ("EncryptedPackage", Kind("Locked Office document", "office", (".docx", ".docm", ".xlsx", ".xlsm", ".xlsb", ".pptx", ".pptm", ".dotx", ".xltx"))),
    ("__properties_version1.0", Kind("Outlook message", "mail", (".msg", ".oft"))),
    ("WordDocument", Kind("Old Word document", "office", (".doc", ".dot", ".wbk", ".wiz", ".rtf"))),
    ("Workbook", Kind("Old Excel workbook", "office", (".xls", ".xlt", ".xla", ".xlb", ".xlm", ".xlw"))),
    ("Book", Kind("Old Excel workbook", "office", (".xls", ".xlt", ".xla", ".xlb", ".xlm", ".xlw"))),
    ("PowerPoint Document", Kind("Old PowerPoint slides", "office", (".ppt", ".pot", ".pps", ".ppa"))),
]
INSTALLERS = {uuid.UUID(f"000c10{number}-0000-0000-c000-000000000046").bytes_le for number in ("82", "84", "86")}
OLD_NAMES = {OLE.name, *(kind.name for _, kind in OLD_OFFICE)}
INSTALLER = Kind("Windows installer", "program", (".msi", ".msp", ".mst", ".msm"))

STARTS = [
    (b"\xd4\xc3\xb2\xa1", Kind("Packet capture", "capture", (".pcap", ".cap", ".dmp"))),
    (b"\xa1\xb2\xc3\xd4", Kind("Packet capture", "capture", (".pcap", ".cap", ".dmp"))),
    (b"\x4d\x3c\xb2\xa1", Kind("Packet capture", "capture", (".pcap", ".cap", ".dmp"))),
    (b"\xa1\xb2\x3c\x4d", Kind("Packet capture", "capture", (".pcap", ".cap", ".dmp"))),
    (b"\x0a\x0d\x0d\x0a", Kind("Packet capture", "capture", (".pcapng", ".pcap", ".cap"))),
    (b"ElfFile\0", Kind("Windows event log", "eventlog", (".evtx",))),
    (b"regf", Kind("Windows registry hive", "registry", (".dat", ".hve", ".hiv", ".reg"))),
    (b"SQLite format 3\0", Kind("SQLite database", "database", (".sqlite", ".sqlite3", ".db", ".db3"))),
    (b"\xff\xd8\xff", Kind("JPEG picture", "picture", (".jpg", ".jpeg", ".jpe", ".jfif"))),
    (b"\x89PNG\r\n\x1a\n", Kind("PNG picture", "picture", (".png",))),
    (b"GIF87a", Kind("GIF picture", "picture", (".gif",))),
    (b"GIF89a", Kind("GIF picture", "picture", (".gif",))),
    (b"II*\0", Kind("TIFF picture", "picture", (".tif", ".tiff", ".dng", ".nef", ".cr2", ".arw"))),
    (b"MM\0*", Kind("TIFF picture", "picture", (".tif", ".tiff", ".nef"))),
    (b"%PDF-", Kind("PDF document", "pdf", (".pdf",))),
    # Word opens these even when the f is missing, and attackers know it.
    (b"{\\rt", Kind("RTF document", "text", (".rtf", ".doc", ".docx", ".wri"))),
    (b"Rar!\x1a\x07", Kind("RAR archive", "archive", (".rar",))),
    (b"7z\xbc\xaf\x27\x1c", Kind("7z archive", "archive", (".7z",))),
    (b"\x1f\x8b", Kind("Gzip archive", "archive", (".gz", ".tgz"))),
    (b"BZh", Kind("Bzip2 archive", "archive", (".bz2", ".tbz2"))),
    (b"\xfd7zXZ\0", Kind("XZ archive", "archive", (".xz", ".txz"))),
    (b"\x28\xb5\x2f\xfd", Kind("Zstandard archive", "archive", (".zst",))),
    (b"MSCF", Kind("Windows cabinet", "archive", (".cab", ".msu"))),
    (b"\x7fELF", Kind("Linux program", "program", (".elf", ".so", ".o", ".ko", ".bin", ".run"))),
    (b"\xcf\xfa\xed\xfe", Kind("Mac program", "program", (".dylib", ".bundle", ".o"))),
    (b"\xce\xfa\xed\xfe", Kind("Mac program", "program", (".dylib", ".bundle", ".o"))),
    (b"\xca\xfe\xba\xbe", Kind("Java class or Mac program", "program", (".class", ".dylib"))),
    (b"dex\n", Kind("Android program", "program", (".dex",))),
    (b"\0asm", Kind("WebAssembly program", "program", (".wasm",))),
    (b"L\0\0\0\x01\x14\x02\0", Kind("Windows shortcut", "shortcut", (".lnk",))),
    (b"!BDN", Kind("Outlook data file", "mail", (".pst", ".ost"))),
    (b"EVF\x09\x0d\x0a\xff\0", Kind("EnCase disk image", "image", (".e01",))),
    (b"KDMV", Kind("VMware disk", "image", (".vmdk",))),
    (b"QFI\xfb", Kind("QEMU disk", "image", (".qcow2", ".qcow"))),
    (b"vhdxfile", Kind("Hyper-V disk", "image", (".vhdx", ".avhdx"))),
    (b"conectix", Kind("Hyper-V disk", "image", (".vhd",))),
    (b"EVF2\r\n\x81\0", Kind("New EnCase disk image", "image", (".ex01",))),
    (b"AFF10\r\n\0", Kind("AFF disk image", "image", (".aff",))),
    (b"MDMP", Kind("Windows crash dump", "memory", (".dmp", ".mdmp"))),
    (b"\x1a\x45\xdf\xa3", Kind("Matroska video", "media", (".mkv", ".webm"))),
    (b"OggS", Kind("Ogg sound", "media", (".ogg", ".oga", ".ogv", ".opus"))),
    (b"ID3", Kind("MP3 sound", "media", (".mp3",))),
    (b"fLaC", Kind("FLAC sound", "media", (".flac",))),
]
OFFICE = {
    "word/": Kind("Word document", "office", (".docx", ".docm", ".dotx", ".dotm")),
    "xl/": Kind("Excel workbook", "office", (".xlsx", ".xlsm", ".xlsb", ".xltx", ".xltm")),
    "ppt/": Kind("PowerPoint slides", "office", (".pptx", ".pptm", ".ppsx", ".potx")),
    "classes.dex": Kind("Android app", "archive", (".apk",)),
    "META-INF/MANIFEST.MF": Kind("Java archive", "archive", (".jar", ".war")),
}
OPEN_DOCUMENT = {
    b"text": Kind("OpenDocument text", "office", (".odt", ".ott", ".odm", ".oth")),
    b"spreadsheet": Kind("OpenDocument spreadsheet", "office", (".ods", ".ots")),
    b"presentation": Kind("OpenDocument slides", "office", (".odp", ".otp")),
}
# Marks of disks and file systems that do not begin with the first byte.
DISKS = [(512, b"EFI PART"), (4096, b"EFI PART"), (0, b"LUKS\xba\xbe"), (0, b"XFSB"), (3, b"-FVE-FS-"), (32, b"NXSB"), (1024, b"H+\0\4"), (1024, b"HX\0\5"), (0x10040, b"_BHRfS_M"), (512, b"LABELONE"), (4086, b"SWAPSPACE2")]
MAIL = Kind("E-mail", "mail", (".eml", ".emlx", ".mht", ".txt"))
MAILBOX = Kind("Mailbox", "mail", (".mbox", ".mbx"))
LOG = Kind("Log", "log")
HTML = Kind("Web page", "text", (".html", ".htm", ".hta", ".svg", ".php", ".asp", ".aspx", ".jsp", ".xhtml"))
SCRIPT = Kind("Script", "script", (".sh", ".py", ".pl", ".rb", ".js", ".php", ".ps1", ".bat", ".cmd", ".vbs", ".lua"))
TEXT = Kind("Text", "text")

# The line in front of every mail in a mailbox. Thunderbird leaves it empty.
MAIL_MARK = r"From (?:\S.*\d:\d\d.*\d{4}.*|\s*)\n(?:[!-9;-~]+:|>From )"
HEADER = re.compile(r"^(Return-Path|Received|From|To|Subject|Date|Message-ID|MIME-Version|Delivered-To|DKIM-Signature):", re.I | re.M)
SYSLOG = re.compile(r"^(?:<\d+>)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*) \S+ [\w./()-]+(?:\[\d+\])?:", re.M)
ACCESS = re.compile(r'^\S+ \S+ \S+ \[\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] "', re.M)
SCRIPT_START = re.compile(r"\A(#!|@echo off|<\?php|<script|param\s*\(|powershell|\$\w+\s*=)", re.I)


def recognise(path: Path) -> Kind:
    with path.open("rb") as file:
        return recognise_file(file, path.name)


def recognise_bytes(data: bytes, name: str = "") -> Kind:
    return recognise_file(BytesIO(data), name)


def recognise_file(file: BinaryIO, name: str) -> Kind:
    head = file.read(66_000)
    if not head:
        return EMPTY
    for start, kind in STARTS:
        if head.startswith(start):
            return kind
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return _inside_zip(file)
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return _inside_ole(file, head)
    if head.startswith(b"MZ"):
        at = struct.unpack_from("<I", head, 0x3C)[0] if len(head) > 0x40 else 0
        return PROGRAM if head[at:at + 4] == b"PE\0\0" else Kind("DOS program", "program", (".exe", ".com"))
    if head.startswith(b"RIFF"):
        return {b"WEBP": Kind("WebP picture", "picture", (".webp",)), b"WAVE": Kind("WAV sound", "media", (".wav",))}.get(
            head[8:12], Kind("RIFF media", "media", (".avi", ".ani")))
    if head[4:8] == b"ftyp":
        still = head[8:12] in {b"heic", b"heix", b"mif1", b"avif"}
        return Kind("HEIF picture", "picture", (".heic", ".heif", ".avif")) if still else Kind("MP4 video", "media", (".mp4", ".mov", ".m4a", ".m4v", ".3gp"))
    if head.startswith(b"BM") and len(head) > 30 and head[6:10] == b"\0\0\0\0":
        return Kind("BMP picture", "picture", (".bmp", ".dib"))
    if head[257:262] == b"ustar":
        return Kind("TAR archive", "archive", (".tar",))
    if head[64:68] == b"\x7f\x10\xda\xbe":
        return Kind("VirtualBox disk", "image", (".vdi",))
    if head[0x8001:0x8006] == b"CD001":
        return Kind("CD or DVD image", "image", (".iso",))
    if _is_disk(head) or not any(head[:512]) and _was_a_disk(file, head):
        return Kind("Disk image", "disk", (".img", ".dd", ".raw", ".bin", ".ima", ".001", ".vhd"))
    kind = _written(head, PurePath(name).suffix.lower())
    # A PDF may start with rubbish, but a program that writes PDF files is not one.
    return Kind("PDF document", "pdf", (".pdf",)) if kind.family != "script" and re.search(rb"(\A|[\r\n\0])%PDF-\d", head[:1024]) else kind


def _inside_zip(file: BinaryIO) -> Kind:
    try:
        with zipfile.ZipFile(file) as pack:
            names = pack.namelist()
            if "mimetype" in names and pack.getinfo("mimetype").file_size < 200:
                kind = pack.read("mimetype").strip()
                if kind == b"application/epub+zip":
                    return Kind("E-book", "archive", (".epub",))
                if kind.startswith(b"application/vnd.oasis.opendocument."):
                    return OPEN_DOCUMENT.get(re.split(rb"[.-]", kind)[3], Kind("OpenDocument file", "office", (".odg", ".otg", ".odf", ".odc", ".odb", ".odi")))
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, ValueError):
        return ZIP
    for start, kind in OFFICE.items():
        if any(name.startswith(start) for name in names):
            return kind
    return ZIP


def _inside_ole(file: BinaryIO, head: bytes) -> Kind:
    """An old Office container is a small file system. The names in its folder say what it is."""
    if len(head) < 512 or not 9 <= head[30] <= 16:
        return OLE
    size, names, seen, place = 1 << head[30], set(), set(), struct.unpack_from("<I", head, 48)[0]

    def sector(number: int) -> bytes:
        file.seek((number + 1) * size)
        return file.read(size)

    while place < 0xFFFFFFF0 and place not in seen and len(seen) < 256:
        data = sector(place)
        if not seen and data[80:96] in INSTALLERS:
            return INSTALLER
        seen.add(place)
        for at in range(0, len(data) - 127, 128):
            names.add(data[at:at + max(0, min(struct.unpack_from("<H", data, at + 64)[0] - 2, 64))].decode("utf-16-le", "replace"))
        table, at = divmod(place, size // 4)
        block = sector(struct.unpack_from("<I", head, 76 + 4 * table)[0])[at * 4:at * 4 + 4] if table < 109 else b""
        place = struct.unpack("<I", block)[0] if len(block) == 4 else 0xFFFFFFFF
    return next((kind for name, kind in OLD_OFFICE if name in names), OLE)


def _is_disk(head: bytes) -> bool:
    if any(head[at:at + len(mark)] == mark for at, mark in DISKS) or has_ext_numbers(head[1024:1124]):
        return True
    if head[510:512] != b"\x55\xaa":
        return False
    if head[3:11] in (b"NTFS    ", b"EXFAT   ") or head[54:57] == b"FAT" or head[82:85] == b"FAT" or has_fat_numbers(head):
        return True
    entries = [head[at:at + 16] for at in range(446, 510, 16)]
    used = [entry for entry in entries if entry[4]]
    return bool(used) and all(entry[0] in (0, 0x80) for entry in entries) and all(any(entry[8:16]) for entry in used)


def has_ext_numbers(block: bytes) -> bool:
    """Two bytes alone also turn up by chance. The numbers around them have to make sense for a Linux file system."""
    if len(block) < 100 or block[56:58] != b"\x53\xef":
        return False
    size, state, errors, revision = struct.unpack_from("<I", block, 24)[0], *struct.unpack_from("<HH", block, 58), struct.unpack_from("<I", block, 76)[0]
    return size <= 6 and state < 8 and errors < 8 and revision < 2 and all(struct.unpack_from("<II", block))


def has_fat_numbers(boot: bytes) -> bool:
    """Some cameras leave out the word FAT. The numbers at the start have to make sense then."""
    if len(boot) < 512 or boot[0] not in (0xEB, 0xE9):
        return False
    sector, per, reserved, copies = struct.unpack_from("<HBHB", boot, 11)
    return sector in (512, 1024, 2048, 4096) and per.bit_count() == 1 and reserved > 0 and copies in (1, 2) and boot[21] >= 0xF0 and any(boot[19:21] + boot[32:36])


def _was_a_disk(file: BinaryIO, head: bytes) -> bool:
    """When the start was wiped, a copy of the partition table or of the first sector is still there."""
    if head[6 * 512 + 82:][:5] == b"FAT32" or head[12 * 512 + 3:][:8] == b"EXFAT   ":
        return True
    size = file.seek(0, 2)
    for sector in (512, 4096):
        file.seek(max(0, size - sector))
        end = file.read(12)
        if end.startswith(b"EFI PART") or end[3:11] == b"NTFS    ":
            return True
    return False


def decode(data: bytes) -> str | None:
    """The text in some bytes, or None when they are not text."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data[: len(data) // 2 * 2].decode("utf-16", "replace")
    if b"\0" in data:
        return None
    for skip in range(4):
        try:
            text = data[: len(data) - skip].decode("utf-8-sig")
            break
        except UnicodeDecodeError as error:
            if error.start < len(data) - 4:
                text = data.decode("cp1252", "replace")
                break
    else:
        return None
    strange = sum(1 for char in text[:4096] if ord(char) < 32 and char not in "\t\r\n\f\x1b\x08" or char == "\ufffd")
    return text if strange * 50 <= min(len(text), 4096) else None


def _written(head: bytes, suffix: str) -> Kind:
    text = decode(head)
    if text is None:
        return UNKNOWN
    first = text.lstrip()[:3000]
    if re.match(MAIL_MARK, first):
        return MAILBOX
    headers = {match.lower() for match in HEADER.findall(re.split(r"\r?\n\r?\n", first)[0])}
    if len(headers) >= 3 and (headers - {"from", "to", "subject"} or suffix in {".eml", ".emlx", ".mht"}):
        return MAIL
    if ACCESS.search(first) or len(SYSLOG.findall(first)) >= min(3, first.count("\n") or 1):
        return LOG
    if SCRIPT_START.match(first) or suffix in SCRIPT.suffixes or suffix == ".hta":
        return SCRIPT
    if re.match(r"(<!--.*?-->\s*)?<(!doctype html|html|head|body|\?xml)", first, re.I | re.S):
        return HTML
    return TEXT
