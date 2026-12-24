from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, count, finding
from eviforge.modules.kinds import Kind
from eviforge.modules.strings import find_strings
from eviforge.modules.values import values_in

CARD = re.compile(r"(?<![\d.])(?:[3-6]\d{3})(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?(?![\d.])|(?<![\d.])3[47]\d{2}[ -]?\d{6}[ -]?\d{5}(?![\d.])")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
MAC = re.compile(r"(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])")
COIN = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{39,59}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b")
SECRETS = {
    "private key": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "Amazon key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "Google key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "Slack token": re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}"),
    "login token": re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
    "password": re.compile(r"(?i:\b(?:password|passwd|mot de passe)[\"']?\s*[=:]|(?<=[?&;\s])pwd=)\s*[\"']?([^\s\"'&;,/][^\s\"'&;,]{3,63})"),
}
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def luhn(digits: str) -> bool:
    doubled = [int(d) * (1 + i % 2) for i, d in enumerate(reversed(digits))]
    return sum(d - 9 if d > 9 else d for d in doubled) % 10 == 0


def is_card(text: str) -> bool:
    digits = re.sub(r"\D", "", text)
    return 13 <= len(digits) <= 19 and len(set(digits)) > 3 and luhn(digits)


def is_iban(text: str) -> bool:
    plain = text.replace(" ", "")
    if not 15 <= len(plain) <= 34:
        return False
    return int("".join(str(int(char, 36)) for char in plain[4:] + plain[:4])) % 97 == 1


def is_coin(text: str) -> bool:
    if text.startswith("bc1"):
        return True
    number = 0
    for char in text:
        number = number * 58 + ALPHABET.index(char)
    raw = number.to_bytes(25, "big") if number < 1 << 200 else b""
    return len(raw) == 25 and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def masked(text: str) -> str:
    """Enough of a secret to recognise it, not enough to use it."""
    if len(text) < 8:
        return text[0] + "•" * (len(text) - 1)
    keep = min(4, len(text) // 4)
    return text[:keep] + "•" * min(12, len(text) - 2 * keep) + text[-keep:]


class BulkModule(FileModule):
    name = "bulk"
    description = "Addresses, accounts, card numbers and secrets anywhere in the raw data"

    def fits(self, kind: Kind) -> bool:
        return kind.family != "empty"

    def look(self, path: Path, out: Path, limit: int = 5_000, **options) -> dict[str, Any]:
        seen: dict[str, dict[str, dict[str, Any]]] = {}

        def note(kind: str, value: str, at: int) -> None:
            of_kind = seen.setdefault(kind, {})
            if value in of_kind:
                of_kind[value]["count"] += 1
            elif len(of_kind) < limit:
                of_kind[value] = {"value": value, "count": 1, "at": at}

        for at, text, wide in find_strings(path, 6):
            for kind, value in values_in(text):
                note(kind, value, at)
            for match in CARD.finditer(text):
                if is_card(match.group()):
                    note("card", masked(re.sub(r"\D", "", match.group())), at + match.start())
            for match in IBAN.finditer(text):
                if is_iban(match.group()):
                    note("bank account", masked(match.group().replace(" ", "")), at + match.start())
            for match in COIN.finditer(text):
                if is_coin(match.group()):
                    note("bitcoin", match.group(), at + match.start())
            for match in MAC.finditer(text):
                note("hardware address", match.group().lower().replace("-", ":"), at + match.start())
            for label, pattern in SECRETS.items():
                for match in pattern.finditer(text):
                    secret = match.group(match.lastindex or 0)
                    note("secret", label if label == "private key" else f"{label} {masked(secret)}", at + match.start())

        values = {kind: sorted(found.values(), key=lambda item: -item["count"]) for kind, found in sorted(seen.items())}
        total = sum(len(found) for found in values.values())
        findings = []
        cards = values.get("card", []) + values.get("bank account", [])
        if cards:
            findings.append(finding(
                f"{path.name} contains {count(len(cards), 'card or account number')}", "high",
                "The check digits are right, so these are probably real. Handle the file as personal data.", where=f"byte {cards[0]['at']:,}"))
        secrets = values.get("secret", [])
        if secrets:
            findings.append(finding(
                f"{path.name} contains {count(len(secrets), 'password or key', 'passwords or keys')}", "high",
                f"First one: {secrets[0]['value']}. Whoever had this file could use them, so they need to be changed.", where=f"byte {secrets[0]['at']:,}"))
        parts = [count(len(found), kind, {"url": "web addresses", "ip": "IP addresses", "email": "e-mail addresses"}.get(kind))
                 for kind, found in values.items() if kind in {"url", "ip", "email", "domain", "card", "secret"}]
        return {"summary": ", ".join(parts) if parts else "No addresses or secrets", "count": total, "values": values, "findings": findings}


BulkExtractorModule = BulkModule
