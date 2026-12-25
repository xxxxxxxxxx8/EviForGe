from __future__ import annotations

import email
import hashlib
import re
from collections.abc import Iterator
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesHeaderParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import parse_qs, unquote

from eviforge.modules.base import FileModule, Skip, count, event, finding, moment, short
from eviforge.modules.inventory import InventoryModule
from eviforge.modules.kinds import MAIL_MARK, Kind, decode, recognise, recognise_bytes
from eviforge.modules.macros import MacrosModule
from eviforge.modules.names import leaf, runs_when_opened, safe_name, suffixes, trick, visible
from eviforge.modules.office import open_box
from eviforge.modules.outlook import message_in
from eviforge.modules.values import EMAIL, IPV4, TRAILING, URL, host_of, is_ip, is_outside

# Digits, Cyrillic letters and Greek letters that pass for a Latin one.
SWAPS = str.maketrans("013457\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u04bb\u0501\u051b\u051d\u04cf\u03bf\u03b1\u03c1\u03bd\u03b9\u03ba", "oleastaeopcyxijshdqwloapvik")
FAMOUS = set("paypal google gmail microsoft outlook office apple icloud amazon netflix facebook instagram whatsapp linkedin twitter dropbox docusign adobe ebay fedex mastercard spotify github "
             "steam telegram binance coinbase booking yahoo wellsfargo santander barclays revolut klarna sparkasse postbank commerzbank".split())
REGISTRIES = {"co", "com", "org", "net", "gov", "gob", "edu", "ac", "or", "ne", "go", "nom", "mil", "ltd", "plc", "sch", "nhs", "asn"}
FILES = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "htm", "html", "php", "js", "json", "xml", "jpg", "png", "gif", "zip", "exe", "md", "py"}
# Mail filters and search engines wrap links into their own. The real target is in the part named here.
WRAPPERS = {"safelinks.protection.outlook.com": "url", "urldefense.proofpoint.com": "u", "www.google.com": "q", "l.facebook.com": "u"}
MOST_SAVED = 1_000
DISKS = {".iso", ".img", ".vhd", ".vhdx", ".ima"}
SMUGGLES = re.compile(r"\batob\s*\(|\bnew\s+Blob\b|createObjectURL|msSaveOrOpenBlob", re.I)
ASKS_PASSWORD = re.compile(r"<input[^>]{0,500}\btype\s*=\s*[\"']?password", re.I)
# The address stands in angle brackets. Everything in front of it is a name that the sender chose, even when it looks like an address.
PERSON = re.compile(r'((?:"(?:[^"\\]|\\.)*"|=\?[^?]*\?[bq]\?[^?]*\?=|[^<"])*+)<([^<>]*)>', re.I)


class Links(HTMLParser):
    """Collects the links of a page together with the text a reader sees."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[dict[str, str]] = []
        self.text: list[str] = []
        self.open: dict[str, str] | None = None
        self.quiet = 0

    def handle_starttag(self, tag, attributes):
        self.quiet += tag in {"script", "style"}
        address = dict(attributes).get("href" if tag == "a" else "action" if tag == "form" else "")
        if address:
            self.open = {"to": address.strip(), "shown": ""}
            self.links.append(self.open)

    def handle_endtag(self, tag):
        self.quiet -= tag in {"script", "style"} and self.quiet > 0
        if tag == "a":
            self.open = None
        if tag in {"p", "div", "tr", "br", "li"}:
            self.text.append("\n")

    def handle_data(self, data):
        if not self.quiet:
            self.text.append(data)
            if self.open is not None:
                self.open["shown"] += data


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(" >.")


def base_domain(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-3 if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in REGISTRIES else -2:])


def looks_like(domain: str, said: str) -> str | None:
    """The domain this one imitates by swapping letters, or None. Honest names hold digits too, so the plain word has to be famous or part of what the sender says about itself."""
    try:
        domain = domain.encode("ascii").decode("idna") if "xn--" in domain else domain
    except UnicodeError:
        pass
    words = FAMOUS | set(re.findall(r"[a-z]{4,}", said.lower()))
    for part in re.split(r"[.-]", domain):
        for plain in (part.translate(SWAPS), part.replace("1", "i").translate(SWAPS), part.replace("rn", "m"), part.replace("vv", "w")):
            if plain != part and plain in words:
                return domain.replace(part, plain, 1)
    return None


def shown_host(text: str) -> str:
    """The address that a reader believes to see in the text of a link, or nothing."""
    text = text.strip().lower()[:500]
    match = URL.search(text) or re.search(r"\bwww\.(?:[a-z0-9-]+\.)+[a-z]{2,}", text) or re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/\S*)?", text)
    host = host_of(match.group()) if match else ""
    return "" if host.rsplit(".", 1)[-1] in FILES else host


def unwrapped(address: str) -> str:
    """The real target of a link that a filter on the way replaced by one of its own."""
    host = host_of(address)
    if host == "urldefense.com" and (inner := re.search(r"/v3/__(.+?)__;", address)):
        return inner[1]
    key = next((key for wrapper, key in WRAPPERS.items() if host == wrapper or host.endswith("." + wrapper)), "")
    inner = parse_qs(address.partition("?")[2].partition("#")[0]).get(key, [""])[0]
    if host == "urldefense.proofpoint.com":
        inner = unquote(inner.replace("-", "%").replace("_", "/"))
    return inner if "://" in inner else address


def parse(data: bytes) -> Message:
    """Without the newer policy of the email package: a header full of brackets crashes it, and a long one keeps it busy for hours."""
    try:
        return email.message_from_bytes(data)
    except RecursionError:
        return BytesHeaderParser().parsebytes(data)


def messages(path: Path, kind: Kind) -> Iterator[Message]:
    if kind.name == "Outlook data file":
        raise Skip("Outlook keeps this file in a form of its own. Turn it into a mailbox first, for example with readpst -r, and add that")
    if kind.name == "Outlook message":
        try:
            box = open_box(path)
        except ImportError:
            raise Skip("The reader for Outlook messages is missing. Install it with: pip install olefile") from None
        if not box:
            raise ValueError("The Outlook message is damaged and cannot be opened")
        with box:
            yield message_in(box)
        return
    with path.open("rb") as file:
        if kind.name == "Mailbox":
            yield from map(parse, split(file))
        else:
            data = file.read()
            # Apple Mail writes the length of a mail in front of it and its own notes behind.
            if size := re.match(rb"(\d{1,12}) *\r?\n", data):
                data = data[size.end():][:int(size[1])]
            yield parse(data)


def split(file: BinaryIO) -> Iterator[bytes]:
    """The mails in a mailbox. A line of text can begin with "From " too, so an empty line has to stand in front of the mark and a header behind it."""
    mail, start, empty = [], b"", True
    for line in file:
        if start:
            if re.match(MAIL_MARK.encode(), start + line):
                if mail:
                    yield b"".join(mail)
                mail = []
            else:
                mail.append(start)
            start = b""
        if empty and line.startswith(b"From "):
            start = line
        else:
            mail.append(line[1:] if line[:1] == b">" and line.lstrip(b">").startswith(b"From ") else line)
        empty = not line.strip()
    if mail:
        yield b"".join(mail)


def header(message: Message, name: str) -> str:
    return decoded(next(iter(all_headers(message, name)), ""))


def all_headers(message: Message, name: str) -> list[str]:
    return [" ".join(str(value).split()).encode("utf-8", "surrogateescape").decode("utf-8", "replace") for key, value in message.raw_items() if key.lower() == name.lower()]


def decoded(text: str) -> str:
    """A header line without its encoding. Very long ones stay as they are, because decoding them can take minutes."""
    try:
        return str(make_header(decode_header(text))) if "=?" in text and len(text) < 4000 else text
    except (HeaderParseError, LookupError, ValueError):
        return text


def people(message: Message, name: str) -> list[tuple[str, str]]:
    """Everybody in a line like From, as (name, address)."""
    found = []
    for line in all_headers(message, name):
        named, at = [], 0
        while match := PERSON.match(line, at):
            named.append((decoded(match[1].strip(" ,").strip('"')).strip(), match[2].rsplit(":", 1)[-1].strip()))
            at = match.end()
        found += named or [(name, address or name) for name, address in getaddresses([decoded(line)[:10_000]]) if name or address]
    return found


def when(text: str) -> str | None:
    try:
        return moment(parsedate_to_datetime(text.rsplit(";", 1)[-1].strip()))
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def parts_of(message: Message) -> Iterator[Message]:
    """The parts of a mail. A mail that is attached to it speaks for itself later."""
    todo = [message]
    while todo:
        part = todo.pop()
        yield part
        if part.is_multipart() and part.get_content_maintype() == "multipart":
            todo += reversed(part.get_payload())


def text_in(part: Message) -> str:
    data = part.get_payload(decode=True) or b""
    for page in (part.get_content_charset("utf-8"), "utf-8"):
        try:
            return data.decode(page)
        except (LookupError, ValueError):
            continue
    return data.decode("latin-1")


def bodies(message: Message) -> tuple[str, list[dict[str, str]]]:
    plain, links = [], []
    for part in parts_of(message):
        if part.get_content_maintype() != "text" or part.get_filename():
            continue
        text = text_in(part)
        if part.get_content_subtype() == "html":
            page = Links()
            page.feed(text)
            links += page.links
            text = "".join(page.text)
        links += [{"to": match.group().rstrip(TRAILING), "shown": ""} for match in URL.finditer(text)]
        plain.append(text.strip())
    unique = {}
    for link in links:
        link["to"] = unwrapped(link["to"])
        unique.setdefault(link["to"], link)
    return "\n\n".join(dict.fromkeys(plain)), list(unique.values())


def attachments(message: Message, out: Path, known: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, Any]]:
    """Saves what is attached to a mail and looks into it. The same file in many mails is kept once."""
    found = []
    for part in parts_of(message):
        name = decoded(part.get_filename() or "")
        if part.is_multipart() or part.get_content_maintype() == "text" and not name and part.get_content_disposition() != "attachment":
            continue
        data = part.get_payload(decode=True) or b""
        name = name or "attachment" + "".join(recognise_bytes(data).suffixes[:1])
        key = name, hashlib.sha256(data).hexdigest()
        if key not in known and len(known) < MOST_SAVED:
            out.mkdir(parents=True, exist_ok=True)
            saved = out / f"{len(known) + 1:03d}-{safe_name(name)}"
            saved.write_bytes(data)
            kind = recognise(saved)
            known[key] = {"name": visible(leaf(name)), "real_name": name, "size": len(data), "kind": kind.name, "family": kind.family, "said_to_be": part.get_content_type(),
                          "sha256": key[1], "saved_as": f"{out.name}/{saved.name}", "traps": look_inside(saved, visible(leaf(name)), kind)}
        if key in known:
            found.append(known[key])
    return found


def look_inside(saved: Path, name: str, kind: Kind) -> list[dict[str, Any]]:
    """What the modules for documents and archives say about an attachment, under the name it had in the mail."""
    module = MacrosModule() if MacrosModule().fits(kind) else InventoryModule() if kind.family == "archive" else None
    if not module:
        return judge_page(saved, name) if kind.name == "Web page" or suffixes(name)[-1:] in ([".html"], [".htm"], [".svg"]) else []
    try:
        seen = module.look(saved, saved.with_name(f"{saved.name}-inside"))["findings"]
    except Skip:
        return []
    except Exception as error:
        # One strange attachment must not hide the rest of the mail.
        return [finding(f"The attachment {name} cannot be examined", "low", f"{short(str(error), 200) or type(error).__name__}. It was saved as it is.", where=name)]
    return [{**item, "title": item["title"].replace(saved.name, f"The attachment {name}"), "why": item["why"].replace(saved.name, name), "where": (item["where"] or name).replace(saved.name, name)} for item in seen]


def judge_page(saved: Path, name: str) -> list[dict[str, Any]]:
    text = decode(saved.read_bytes()[:4 << 20]) or ""
    if ASKS_PASSWORD.search(text):
        page = Links()
        page.feed(text)
        target = next((link["to"] for link in page.links if host_of(link["to"]) and "://" in link["to"]), "")
        return [finding(f"The attachment {name} asks for a password", "high", "A login page never comes as a file. This one imitates a service" + (f" and sends what is typed in to {short(target, 200)}." if target else "."), where=target or name)]
    if SMUGGLES.search(text):
        return [finding(f"The attachment {name} puts a file together in the browser", "high", "The page carries the file as text and builds it when somebody opens it, so that no filter sees it on the way.", where=name)]
    if re.search(r"<script\b", text, re.I):
        return [finding(f"The attachment {name} is a page with a script", "medium", "An honest page is a link, not an attachment. Read the script before anybody opens it.", where=name)]
    return []


def carried(message: Message, attached: list[dict[str, Any]], out: Path) -> Iterator[Message]:
    """The mails that are attached to a mail, for example because somebody forwarded a suspicious one."""
    for part in parts_of(message):
        if part.get_content_type() in {"message/rfc822", "message/global"} and part.is_multipart():
            yield part.get_payload(0)
    for item in attached:
        if item["family"] == "mail":
            yield from messages(out.parent / item["saved_as"], Kind(item["kind"], "mail"))


def judge(mail: dict[str, Any], message: Message) -> list[dict[str, Any]]:
    title, found = short(mail["subject"] or "a mail without a subject", 60), []
    sent = {"time": mail["date"]}

    def say(text: str, severity: str, why: str, where: str | None = None) -> None:
        found.append(finding(text, severity, why, where=where or title, **sent))

    if message.get_content_maintype() == "multipart" and not message.is_multipart():
        say("The parts of a mail cannot be told apart", "medium", f"“{title}” says that it has several parts, but they are damaged or lie inside each other hundreds of times. Filters give up on such a mail, so look at it yourself.")
    if sound := getattr(message, "sound", ""):
        say("The reminder of a mail loads its sound from another computer", "high", f"As soon as the reminder is due, Outlook signs in at {short(sound, 200)} without asking, and whoever runs that server gets the login. The hole is known as CVE-2023-23397.", sound)
    others = [address for _, address in people(message, "From") if address != mail["from_address"]]
    if others:
        say("A mail names more than one sender", "medium", f"Mail programs show only one of them. Besides {mail['from_address']} the mail “{title}” names {others[0]}.", others[0])
    # Inside a company Outlook writes a path of its own instead of an address.
    sender = domain_of(mail["from_address"]) if "@" in mail["from_address"] else ""
    home, circular = base_domain(sender), any(all_headers(message, name) for name in ("List-Id", "List-Post", "List-Unsubscribe"))
    copy = looks_like(sender, f"{mail['from_name']} {mail['subject']}")
    if copy:
        say(f"The sender's domain imitates {copy}", "high", f"The mail “{title}” comes from {sender}. Read it letter by letter.", sender)
    claimed = EMAIL.search(mail["from_name"])
    if claimed and base_domain(domain_of(claimed.group())) != home:
        say(f"The sender's name shows a different address: {claimed.group()}", "high", f"Mail programs often show only the name. The real address is {mail['from_address']}.", mail["from_address"])
    reply = domain_of(mail["reply_to"]) if mail["reply_to"] and sender else ""
    # Answers to a mailing list go to the list, which is among the receivers.
    known = " ".join([mail["to"], mail["cc"], *all_headers(message, "List-Id"), *all_headers(message, "List-Post")]).lower()
    if reply and base_domain(reply) != home and mail["reply_to"].lower() not in known:
        say("Answers go to someone else", "low" if circular else "medium", f"The mail “{title}” comes from {sender}, but a reply would go to {mail['reply_to']}.", mail["reply_to"])
    # The server that received the mail writes on top. What stands below under another name can be the sender's own invention.
    checks = all_headers(message, "Authentication-Results")
    checks = " ".join(text for text in checks if text.split(";")[0] == checks[0].split(";")[0]).lower()
    failed = [name for name in ("spf", "dkim", "dmarc") if re.search(rf"\b{name}=(fail|softfail|permerror)", checks)]
    if failed and "dmarc=pass" not in checks:
        say("The mail server could not confirm the sender", "medium", f"{', '.join(failed).upper()} failed for “{title}”. Anyone could have written that sender address.", sender)
    for link in mail["links"]:
        host, shown = host_of(link["to"]), shown_host(link["shown"])
        if shown and host and base_domain(shown) != base_domain(host) != home:
            say(f"A link says {short(link['shown'], 50)} but opens {host}", "medium" if circular else "high", "The text and the target of the link do not match. " + ("Newsletters count clicks that way, phishing uses it too." if circular else "That is the oldest trick in phishing."), link["to"])
        elif is_ip(host) and is_outside(host):
            say(f"A link goes to the bare address {host}", "medium", "Serious senders use a name, not a number.", link["to"])
    stranger = next((link["to"] for link in mail["links"] if link["to"].lower().startswith("http") and base_domain(host_of(link["to"])) not in {home, ""}), "")
    if copy and stranger:
        say(f"The mail wants a click on {base_domain(host_of(stranger))}", "high", f"The link does not even belong to the sender: {short(stranger, 200)}", stranger)
    for item in mail["attachments"]:
        why = trick(item["real_name"] or "")
        if why:
            say(f"The attachment {item['name']} hides what it is", "high", f"Look closely at the name: {why}.", item["saved_as"])
        elif set(suffixes(item["name"])[-1:]) & DISKS or item["family"] in {"disk", "image"}:
            say(f"The attachment {item['name']} is a disk image", "high", "Windows opens it like a USB stick, and the programs on it start without the usual warning about files from the internet.", item["saved_as"])
        elif item["family"] == "program" or runs_when_opened(item["name"]):
            say(f"The attachment {item['name']} is a program", "high", f"Opening it runs code. The contents say {item['kind']}.", item["saved_as"])
        for trap in item["traps"]:
            say(trap["title"], trap["severity"], f"{trap['why']} It came with the mail “{title}”.", trap["where"])
        if item["kind"] in {"RAR archive", "7z archive", "Windows cabinet", "Zstandard archive"}:
            say(f"The attachment {item['name']} can carry other files", "low", "An archive of this kind cannot be opened here. Unpack it elsewhere and add what is inside.", item["saved_as"])
    return found


class EmailModule(FileModule):
    name = "email"
    description = "Who really sent a mail, where its links lead and what is attached"

    def fits(self, kind: Kind) -> bool:
        return kind.family == "mail"

    def look(self, path: Path, out: Path, max_messages: int = 5_000, **options) -> dict[str, Any]:
        kind = recognise(path)
        if kind.family != "mail" and path.suffix.lower() not in {".eml", ".mbox"}:
            raise Skip("Not a mail or a mailbox")
        mails, findings, events, known = [], [], [], {}
        sources = [(messages(path, kind), None)]
        while sources and len(mails) < max_messages:
            message = next(sources[-1][0], None)
            if message is None:
                sources.pop()
                continue
            name, address = (people(message, "From") or [("", "")])[0]
            text, links = bodies(message)
            hops = [{"text": short(hop, 300), "time": when(hop), "ip": next(iter(IPV4.findall(hop)), None)} for hop in reversed(all_headers(message, "Received"))]
            reply = people(message, "Reply-To")
            mail = {
                "subject": header(message, "Subject"), "from": header(message, "From"), "from_name": name, "from_address": address,
                "to": header(message, "To"), "cc": header(message, "Cc"), "reply_to": reply[0][1] if reply else "",
                "date": when(header(message, "Date")), "message_id": header(message, "Message-ID"), "program": header(message, "X-Mailer") or header(message, "User-Agent"),
                "text": text[:20_000], "links": links[:200], "hops": hops, "attachments": attachments(message, out, known), "attached_to": sources[-1][1],
            }
            sources.append((carried(message, mail["attachments"], out), mail["subject"] or "a mail without a subject"))
            mails.append(mail)
            findings += judge(mail, message)
            events.append(event(mail["date"], f"Mail from {mail['from_address'] or 'an unknown sender'}: {short(mail['subject'] or 'no subject', 80)}", "mail"))
        if not mails:
            raise Skip("The mailbox is empty")
        if any(next(source, None) for source, _ in sources):
            findings.append(finding(f"Only the first {max_messages:,} mails in {path.name} were read", "low", "There are more. Run the module again with a higher max_messages to read them all.", where=path.name))
        if len(known) == MOST_SAVED:
            findings.append(finding(f"{path.name} has more attachments than were saved", "low", f"Only the first {MOST_SAVED:,} different ones were saved and examined.", where=path.name))
        attached = sum(len(mail["attachments"]) for mail in mails)
        summary = f"{count(len(mails), 'mail')} with {count(sum(len(mail['links']) for mail in mails), 'link')} and {count(attached, 'attachment')}"
        return {"summary": summary, "messages_count": len(mails), "messages": mails, "findings": findings, "events": events}
