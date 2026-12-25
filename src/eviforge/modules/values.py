"""Finds the values that tie evidence together: addresses, domains, accounts, hashes."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator

URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\\^`{|}\x00-\x1f]{3,2000}", re.I)
EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w-])")
# These name their first letter before they look behind it. Python then skips everything else three times faster.
IPV4 = re.compile(r"(?=[0-9])(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w]|\.\d)")
HASH = re.compile(r"[A-Fa-f0-9](?<![A-Fa-f0-9]{2})(?:[A-Fa-f0-9]{63}|[A-Fa-f0-9]{39}|[A-Fa-f0-9]{31})(?![A-Fa-f0-9])")
MAILBOX = re.compile(r"(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}$")
SCHEME = re.compile(r"\b(?:https?|ftp)$", re.I)
HOST = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$")
TRAILING = ".,;:!?)]}'\""
HASHES = {32: "md5", 40: "sha1", 64: "sha256"}


# Addresses that sit in half of all programs and documents and mean nothing.
ORDINARY = re.compile(
    r"(^|\.)(gnu\.org|w3\.org|microsoft\.com|windows\.com|adobe\.com|apple\.com|xmlsoap\.org|openxmlformats\.org|purl\.org|xiph\.org|mozilla\.org|python\.org|kernel\.org|"
    r"freedesktop\.org|debian\.org|ubuntu\.com|launchpad\.net|sourceware\.org|github\.com|openssl\.org|digicert\.com|verisign\.com|symantec\.com|globalsign\.(com|net)|"
    r"sectigo\.com|iptc\.org|color\.org|translationproject\.org)$")


def is_ordinary(host: str) -> bool:
    return bool(ORDINARY.search(host))


def host_of(url: str) -> str:
    rest = url.split("://", 1)[-1]
    host = re.split(r"[/?#]", rest, maxsplit=1)[0].rsplit("@", 1)[-1]
    return re.sub(r":\d*$", "", host).strip("[]").lower().rstrip(".")


def is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


# Ranges set aside for examples and tests. Python calls them private, but a sample case uses them as the outside world.
EXAMPLES = [ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def is_outside(ip: str) -> bool:
    """Whether an address belongs to the internet, not to a home or office network."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_global or any(address in net for net in EXAMPLES if net.version == address.version)


def values_in(text: str) -> Iterator[tuple[str, str]]:
    """Every (type, value) in a text. The same value can come more than once."""
    for kind, value, _ in values_with_places(text):
        yield kind, value


def urls_in(text: str) -> Iterator[tuple[str, int]]:
    at = text.find("://")
    while at >= 0:
        scheme = SCHEME.search(text, max(0, at - 5), at)
        match = URL.match(text, scheme.start()) if scheme else None
        if match:
            yield match.group().rstrip(TRAILING), match.start()
        at = text.find("://", max(at + 3, match.end() if match else 0))


def emails_in(text: str) -> Iterator[tuple[str, int]]:
    at, done = text.find("@"), 0
    while at >= 0:
        name = MAILBOX.search(text, max(done, at - 64), at)
        if match := EMAIL.match(text, name.start()) if name else None:
            yield match.group().lower(), match.start()
        done = match.end() if match else at + 1
        at = text.find("@", done)


def values_with_places(text: str) -> Iterator[tuple[str, str, int]]:
    for url, at in urls_in(text):
        yield "url", url, at
        host = host_of(url)
        if not is_ip(host) and HOST.match(host):
            yield "domain", host, at
    for address, at in emails_in(text):
        yield "email", address, at
        yield "domain", address.rsplit("@", 1)[1], at
    for match in IPV4.finditer(text):
        yield "ip", match.group(), match.start()
    for match in HASH.finditer(text):
        value = match.group().lower()
        if len(set(value)) > 4:
            yield HASHES[len(value)], value, match.start()
