"""Tells what a file is from its first bytes, because a name can say anything."""
from __future__ import annotations

import re
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path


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
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", OLE),
    (b"{\\rtf", Kind("RTF document", "text", (".rtf", ".doc"))),
    (b"Rar!\x1a\x07", Kind("RAR archive", "archive", (".rar",))),
    (b"7z\xbc\xaf\x27\x1c", Kind("7z archive", "archive", (".7z",))),
    (b"\x1f\x8b", Kind("Gzip archive", "archive", (".gz", ".tgz"))),
    (b"BZh", Kind("Bzip2 archive", "archive", (".bz2", ".tbz2"))),
    (b"\xfd7zXZ\0", Kind("XZ archive", "archive", (".xz", ".txz"))),
    (b"\x28\xb5\x2f\xfd", Kind("Zstandard archive", "archive", (".zst",))),
    (b"MSCF", Kind("Windows cabinet", "archive", (".cab", ".msu"))),
    (b"\x7fELF", Kind("Linux program", "program", (".elf", ".so", ".o", ".ko", ".bin", ".run"))),
    (b"\xcf\xfa\xed\xfe", Kind("Mac program", "program", (".dylib", ".bundle", ".o"))),
    (b"\xca\xfe\xba\xbe", Kind("Java class or Mac program", "program", (".class", ".dylib"))),
    (b"dex\n", Kind("Android program", "program", (".dex",))),
    (b"\0asm", Kind("WebAssembly program", "program", (".wasm",))),
    (b"L\0\0\0\x01\x14\x02\0", Kind("Windows shortcut", "shortcut", (".lnk",))),
    (b"EVF\x09\x0d\x0a\xff\0", Kind("EnCase disk image", "image", (".e01",))),
    (b"KDMV", Kind("VMware disk", "image", (".vmdk",))),
    (b"QFI\xfb", Kind("QEMU disk", "image", (".qcow2", ".qcow"))),
    (b"vhdxfile", Kind("Hyper-V disk", "image", (".vhdx",))),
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
    b"application/vnd.oasis.opendocument.text": Kind("OpenDocument text", "office", (".odt", ".ott")),
    b"application/vnd.oasis.opendocument.spreadsheet": Kind("OpenDocument spreadsheet", "office", (".ods",)),
    b"application/vnd.oasis.opendocument.presentation": Kind("OpenDocument slides", "office", (".odp",)),
    b"application/epub+zip": Kind("E-book", "archive", (".epub",)),
}
MAIL = Kind("E-mail", "mail", (".eml", ".emlx", ".mht", ".txt"))
MAILBOX = Kind("Mailbox", "mail", (".mbox", ".mbx"))
LOG = Kind("Log", "log")
HTML = Kind("Web page", "text", (".html", ".htm", ".hta", ".svg", ".php", ".asp", ".aspx", ".jsp", ".xhtml"))
SCRIPT = Kind("Script", "script", (".sh", ".py", ".pl", ".rb", ".js", ".php", ".ps1", ".bat", ".cmd", ".vbs", ".lua"))
TEXT = Kind("Text", "text")

HEADER = re.compile(r"^(Return-Path|Received|From|To|Subject|Date|Message-ID|MIME-Version|Delivered-To|DKIM-Signature):", re.I | re.M)
SYSLOG = re.compile(r"^(?:<\d+>)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*) \S+ [\w./()-]+(?:\[\d+\])?:", re.M)
ACCESS = re.compile(r'^\S+ \S+ \S+ \[\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}\] "', re.M)
SCRIPT_START = re.compile(r"\A(#!|@echo off|<\?php|<script|param\s*\(|powershell|\$\w+\s*=)", re.I)


def recognise(path: Path) -> Kind:
    with path.open("rb") as file:
        head = file.read(66_000)
    if not head:
        return EMPTY
    for start, kind in STARTS:
        if head.startswith(start):
            return kind
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return _inside_zip(path)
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
    if head[0x8001:0x8006] == b"CD001":
        return Kind("CD or DVD image", "image", (".iso",))
    if _is_disk(head):
        return Kind("Disk image", "disk", (".img", ".dd", ".raw", ".bin", ".ima", ".001", ".vhd"))
    if b"%PDF-" in head[:1024]:
        return Kind("PDF document", "pdf", (".pdf",))
    return _written(head, path.suffix.lower())


def _inside_zip(path: Path) -> Kind:
    try:
        with zipfile.ZipFile(path) as pack:
            names = pack.namelist()
            if "mimetype" in names and pack.getinfo("mimetype").file_size < 200:
                found = OPEN_DOCUMENT.get(pack.read("mimetype").strip())
                if found:
                    return found
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, ValueError):
        return ZIP
    for start, kind in OFFICE.items():
        if any(name.startswith(start) for name in names):
            return kind
    return ZIP


def _is_disk(head: bytes) -> bool:
    if head[512:520] == b"EFI PART" or head[0x438:0x43A] == b"\x53\xef" or head.startswith((b"LUKS\xba\xbe", b"XFSB")) or head[3:11] == b"-FVE-FS-":
        return True
    if head[510:512] != b"\x55\xaa":
        return False
    if head[3:11] in (b"NTFS    ", b"EXFAT   ") or head[54:57] == b"FAT" or head[82:85] == b"FAT":
        return True
    entries = [head[at:at + 16] for at in range(446, 510, 16)]
    used = [entry for entry in entries if entry[4]]
    return bool(used) and all(entry[0] in (0, 0x80) for entry in entries) and all(any(entry[8:16]) for entry in used)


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
    if re.match(r"From \S+.*\d{4}\r?\n", first):
        return MAILBOX
    if len(set(match.lower() for match in HEADER.findall(first.split("\n\n")[0]))) >= 3:
        return MAIL
    if ACCESS.search(first) or len(SYSLOG.findall(first)) >= min(3, first.count("\n") or 1):
        return LOG
    if SCRIPT_START.match(first) or suffix in {".ps1", ".bat", ".cmd", ".vbs", ".js", ".sh", ".hta"}:
        return SCRIPT
    if re.match(r"(<!--.*?-->\s*)?<(!doctype html|html|head|body|\?xml)", first, re.I | re.S):
        return HTML
    return TEXT
