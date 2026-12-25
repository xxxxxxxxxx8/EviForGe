from __future__ import annotations

import email
import hashlib
import mailbox
import re
from collections.abc import Iterator
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.message import Message
from email.parser import BytesHeaderParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, event, finding, moment, short
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.names import leaf, runs_when_opened, trick, visible
from eviforge.modules.values import EMAIL, IPV4, TRAILING, URL, host_of, is_ip

SWAPS = str.maketrans("013457", "oleast")
CONTAINERS = {".zip", ".rar", ".7z", ".iso", ".img", ".html", ".htm"}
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
    keep = 3 if len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else 2
    return ".".join(parts[-keep:])


def looks_like(domain: str) -> str | None:
    """The domain this one imitates by swapping letters for digits, or None."""
    name = domain.split(".")[0]
    if domain.startswith("xn--") or ".xn--" in domain:
        try:
            return domain.encode("ascii").decode("idna")
        except UnicodeError:
            return domain
    plain = name.translate(SWAPS)
    inside = re.search(r"[a-z][013457]+[a-z]", name)
    return domain.replace(name, plain, 1) if inside and plain != name else None


def parse(data: bytes) -> Message:
    """Without the newer policy of the email package: a header full of brackets crashes it, and a long one keeps it busy for hours."""
    try:
        return email.message_from_bytes(data)
    except RecursionError:
        return BytesHeaderParser().parsebytes(data)


def messages(path: Path, kind: Kind, limit: int) -> Iterator[Message]:
    if kind.name == "Mailbox":
        box = mailbox.mbox(str(path), create=False)
        try:
            for number, key in enumerate(box.iterkeys()):
                if number >= limit:
                    return
                yield parse(box.get_bytes(key))
        finally:
            box.close()
    else:
        yield parse(path.read_bytes())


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
    except (TypeError, ValueError, IndexError):
        return None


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
    for part in message.walk():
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
        unique.setdefault(link["to"], link)
    return "\n\n".join(dict.fromkeys(plain)), list(unique.values())


def attachments(message: Message, out: Path, number: int) -> list[dict[str, Any]]:
    found = []
    for part in message.walk():
        name = decoded(part.get_filename() or "")
        if part.is_multipart() or not (name or part.get_content_disposition() == "attachment"):
            continue
        data = part.get_payload(decode=True) or b""
        out.mkdir(parents=True, exist_ok=True)
        saved = out / f"{number:04d}-{len(found):02d}.bin"
        saved.write_bytes(data)
        found.append({"name": visible(leaf(name or "attachment")), "real_name": name, "size": len(data), "kind": recognise(saved).name, "family": recognise(saved).family,
                      "said_to_be": part.get_content_type(), "sha256": hashlib.sha256(data).hexdigest(), "saved_as": f"{out.name}/{saved.name}"})
    return found


def judge(mail: dict[str, Any], message: Message) -> list[dict[str, Any]]:
    title, found = short(mail["subject"] or "a mail without a subject", 60), []
    sent = {"time": mail["date"]}

    def say(text: str, severity: str, why: str, where: str | None = None) -> None:
        found.append(finding(text, severity, why, where=where or title, **sent))

    if message.get_content_maintype() == "multipart" and not message.is_multipart():
        say("The parts of a mail cannot be told apart", "medium", f"“{title}” says that it has several parts, but they are damaged or lie inside each other hundreds of times. Filters give up on such a mail, so look at it yourself.")
    others = [address for _, address in people(message, "From") if address != mail["from_address"]]
    if others:
        say("A mail names more than one sender", "medium", f"Mail programs show only one of them. Besides {mail['from_address']} the mail “{title}” names {others[0]}.", others[0])
    sender = domain_of(mail["from_address"])
    copy = looks_like(sender)
    if copy:
        say(f"The sender's domain imitates {copy}", "high", f"The mail “{title}” comes from {sender}. Read it letter by letter.", sender)
    claimed = EMAIL.search(mail["from_name"])
    if claimed and domain_of(claimed.group()) != sender:
        say(f"The sender's name shows a different address: {claimed.group()}", "high", f"Mail programs often show only the name. The real address is {mail['from_address']}.", mail["from_address"])
    reply = domain_of(mail["reply_to"]) if mail["reply_to"] else ""
    if reply and base_domain(reply) != base_domain(sender):
        say("Answers go to someone else", "medium", f"The mail “{title}” comes from {sender}, but a reply would go to {mail['reply_to']}.", mail["reply_to"])
    checks = " ".join(all_headers(message, "Authentication-Results")).lower()
    failed = [name for name in ("spf", "dkim", "dmarc") if re.search(rf"\b{name}=(fail|softfail|permerror)", checks)]
    if failed:
        say("The mail server could not confirm the sender", "medium", f"{', '.join(failed).upper()} failed for “{title}”. Anyone could have written that sender address.", sender)
    for link in mail["links"]:
        host, shown = host_of(link["to"]), URL.search(link["shown"]) or re.search(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", link["shown"].lower())
        if shown and host and base_domain(host_of(shown.group())) != base_domain(host):
            say(f"A link says {short(link['shown'], 50)} but opens {host}", "high", "The text and the target of the link do not match. That is the oldest trick in phishing.", link["to"])
        elif is_ip(host):
            say(f"A link goes to the bare address {host}", "medium", "Serious senders use a name, not a number.", link["to"])
    strangers = sorted({base_domain(host_of(link["to"])) for link in mail["links"] if link["to"].lower().startswith("http")} - {base_domain(sender), ""})
    if copy and strangers:
        say(f"The mail wants a click on {strangers[0]}", "high", f"The link does not even belong to the sender: {mail['links'][0]['to']}", mail["links"][0]["to"])
    for item in mail["attachments"]:
        why = trick(item["real_name"] or "")
        if why:
            say(f"The attachment {item['name']} hides what it is", "high", f"Look closely at the name: {why}.", item["saved_as"])
        elif item["family"] == "program" or runs_when_opened(item["name"]):
            say(f"The attachment {item['name']} is a program", "high", f"Opening it runs code. By its contents it is a {item['kind']}.", item["saved_as"])
        elif "." + item["name"].rsplit(".", 1)[-1].lower() in CONTAINERS:
            say(f"The attachment {item['name']} can carry other files", "low", "Add it to the case as evidence of its own to see what is inside.", item["saved_as"])
    return found


class EmailModule(FileModule):
    name = "email"
    description = "Who really sent a mail, where its links lead and what is attached"

    def fits(self, kind: Kind) -> bool:
        return kind.family == "mail"

    def look(self, path: Path, out: Path, max_messages: int = 2_000, **options) -> dict[str, Any]:
        kind = recognise(path)
        if kind.family != "mail" and path.suffix.lower() not in {".eml", ".mbox"}:
            raise Skip("Not a mail or a mailbox")
        mails, findings, events = [], [], []
        for number, message in enumerate(messages(path, kind, max_messages)):
            name, address = (people(message, "From") or [("", "")])[0]
            text, links = bodies(message)
            hops = [{"text": short(hop, 300), "time": when(hop), "ip": next(iter(IPV4.findall(hop)), None)} for hop in reversed(all_headers(message, "Received"))]
            reply = people(message, "Reply-To")
            mail = {
                "subject": header(message, "Subject"), "from": header(message, "From"), "from_name": name, "from_address": address,
                "to": header(message, "To"), "cc": header(message, "Cc"), "reply_to": reply[0][1] if reply else "",
                "date": when(header(message, "Date")), "message_id": header(message, "Message-ID"), "program": header(message, "X-Mailer") or header(message, "User-Agent"),
                "text": text[:20_000], "links": links[:200], "hops": hops, "attachments": attachments(message, out, number),
            }
            mails.append(mail)
            findings += judge(mail, message)
            events.append(event(mail["date"], f"Mail from {mail['from_address'] or 'an unknown sender'}: {short(mail['subject'] or 'no subject', 80)}", "mail"))
        if not mails:
            raise Skip("The mailbox is empty")
        attached = sum(len(mail["attachments"]) for mail in mails)
        summary = f"{count(len(mails), 'mail')} with {count(sum(len(mail['links']) for mail in mails), 'link')} and {count(attached, 'attachment')}"
        return {"summary": summary, "messages_count": len(mails), "messages": mails, "findings": findings, "events": events}
