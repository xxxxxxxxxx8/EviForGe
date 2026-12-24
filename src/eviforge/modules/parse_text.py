from __future__ import annotations

import os
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count
from eviforge.modules.kinds import Kind, decode, recognise
from eviforge.modules.office import text_of
from eviforge.modules.strings import find_strings

LIMIT = 2_000_000
RTF_SKIP = re.compile(r"\{\\\*?\\?(fonttbl|colortbl|stylesheet|info|pict|object|themedata|datastore|latentstyles|listtable|generator|rsidtbl)[^{}]*(\{[^{}]*(\{[^{}]*\}[^{}]*)*\}[^{}]*)*\}")


class Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text, self.quiet = [], 0

    def handle_starttag(self, tag, attributes):
        self.quiet += tag in {"script", "style"}
        if tag in {"p", "br", "div", "li", "tr", "h1", "h2", "h3"}:
            self.text.append("\n")

    def handle_endtag(self, tag):
        self.quiet -= tag in {"script", "style"} and self.quiet > 0

    def handle_data(self, data):
        if not self.quiet:
            self.text.append(data)


def from_html(source: str) -> str:
    page = Page()
    page.feed(source)
    return re.sub(r"\n\s*\n\s*", "\n\n", "".join(page.text)).strip()


def from_rtf(source: str) -> str:
    source = RTF_SKIP.sub("", source)
    source = re.sub(r"\\'([0-9a-fA-F]{2})", lambda match: bytes.fromhex(match[1]).decode("cp1252", "replace"), source)
    source = re.sub(r"\\u(-?\d+) ?\??", lambda match: chr(int(match[1]) % 65536), source)
    source = re.sub(r"\\(par|line|row)\b ?", "\n", source)
    source = re.sub(r"\\[a-zA-Z]+-?\d* ?|[{}]", "", source)
    return re.sub(r"\n{3,}", "\n\n", source).strip()


def from_pdf(path: Path) -> str:
    try:
        from pypdf import PdfReader
    except ImportError:
        raise Skip("The reader for PDF files is missing. Install it with: pip install pypdf") from None
    reader, pages, size = PdfReader(str(path), strict=False), [], 0
    if reader.is_encrypted and not reader.decrypt(""):
        raise Skip("The PDF is locked with a password")
    for page in reader.pages:
        try:
            pages.append(page.extract_text() or "")
        except Exception:
            pages.append("")
        size += len(pages[-1])
        if size > LIMIT:
            break
    return "\n\n".join(pages)


def from_tika(path: Path) -> str:
    """Apache Tika reads a thousand more formats. It is asked only when EVIFORGE_TIKA_URL names one."""
    server = os.getenv("EVIFORGE_TIKA_URL", "").rstrip("/")
    if not server:
        return ""
    import requests

    with path.open("rb") as file:
        answer = requests.put(f"{server}/tika", data=file, headers={"Accept": "text/plain"}, timeout=120)
    answer.raise_for_status()
    return answer.text


class ParseTextModule(FileModule):
    name = "parse_text"
    description = "The words in a document, a PDF or a web page, ready to search"

    def fits(self, kind: Kind) -> bool:
        return kind.family in {"office", "pdf", "text", "script"}

    def look(self, path: Path, out: Path, **options) -> dict[str, Any]:
        kind, text = recognise(path), ""
        if kind.family == "pdf":
            text = from_pdf(path)
        elif kind.name == "Old Office document":
            text = from_tika(path) or "\n".join(piece for _, piece, _ in find_strings(path, 8))
        elif kind.family == "office":
            text = text_of(path)
        elif kind.family in {"text", "script", "log", "mail"}:
            with path.open("rb") as file:
                text = decode(file.read(LIMIT * 4)) or ""
            if kind.name == "Web page":
                text = from_html(text)
            elif kind.name == "RTF document":
                text = from_rtf(text)
        if not text.strip():
            text = from_tika(path)
        if not text.strip():
            raise Skip("No text in this file" if kind.family in {"pdf", "office"} else f"Not a document: {kind.name}")
        words = len(re.findall(r"\w+", text))
        out.mkdir(parents=True, exist_ok=True)
        (out / "text.txt").write_text(text[:LIMIT], encoding="utf-8", errors="replace")
        return {"summary": f"{count(words, 'word')} of text", "words": words, "cut_off": len(text) > LIMIT, "text": text[:200_000], "saved_as": f"{out.name}/text.txt"}
