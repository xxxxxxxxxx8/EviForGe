"""File names that try to fool the person who reads them."""
from __future__ import annotations

import re

RUNS = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".msi", ".jar", ".cpl", ".dll", ".url", ".chm", ".reg", ".iso", ".img", ".vhd", ".one", ".apk", ".sh"}
CALM = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".htm", ".html", ".eml"}
BACKWARDS = "\u202e"


def leaf(name: str) -> str:
    return name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def suffixes(name: str) -> list[str]:
    return ["." + part.strip().lower() for part in leaf(name).split(".")[1:]]


def runs_when_opened(name: str) -> bool:
    return suffixes(name)[-1:] != [] and suffixes(name)[-1] in RUNS


def trick(name: str) -> str | None:
    """What is dishonest about a name, or None."""
    if BACKWARDS in name:
        return "a hidden character makes part of the name read backwards"
    ends = suffixes(name)
    if len(ends) > 1 and ends[-1] in RUNS and ends[-2] in CALM:
        return f"it looks like a {ends[-2]} file, but the real ending is {ends[-1]}"
    if ends and ends[-1] in RUNS and re.search(r" {4,}", leaf(name)):
        return f"a row of spaces pushes the real ending {ends[-1]} out of sight"
    return None


def safe_name(name: str, most: int = 120) -> str:
    """A name for a recovered file that every system accepts. Its end says more than its beginning."""
    plain = re.sub(r"[^\w.+-]+", "_", leaf(name)).encode("utf-8", "ignore")[-most:]
    return plain.decode("utf-8", "ignore").lstrip(".") or "file"


def visible(name: str) -> str:
    """A name that is safe to print, with invisible characters written out."""
    return "".join(char if char.isprintable() and char != BACKWARDS else f"<U+{ord(char):04X}>" for char in name)
