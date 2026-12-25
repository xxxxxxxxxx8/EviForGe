from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, count, finding
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.strings import pages
from eviforge.modules.values import values_with_places

# Four groups with the same sign between them, or none at all. The first letter comes before the look behind it, which makes the search several times faster.
CARD = re.compile(r"[2-6](?<![\w.][2-6])\d{3}(?:([ -]?)\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?|([ -]?)\d{6}\2\d{5}|(-?)\d{6}\3\d{4})(?![\w.])")
# The first digits of Visa, Mastercard, Discover, JCB, UnionPay and Maestro, then those of American Express and Diners Club with their shorter numbers.
ISSUERS = {19: r"4|6[2-7]", 16: r"4|5[0-8]|2(?:2[2-9]|[3-6]|7[01])|35[2-8]|6(?:011|2|4[4-9]|5|[37])", 15: r"3[47]", 14: r"3(?:0[0-5]|[689])"}
IBAN = re.compile(r"[A-Z](?<!\w[A-Z])[A-Z]\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
IBAN_LENGTHS = {country: int(size) for size, countries in {
    "15": "NO", "16": "BE", "18": "DK FI FO GL NL", "19": "MK SI", "20": "AT BA EE KZ LT LU XK", "21": "CH HR LI LV", "22": "BG BH CR DE GB GE IE ME RS VA", "23": "AE GI IL IQ OM TL", "24": "AD CZ ES MD PK RO SA SE SK TN VG",
    "25": "LY PT ST", "26": "IS TR", "27": "BI DJ FR GR IT MC MR SM", "28": "AL AZ BY CY DO GT HU LB NI PL SV", "29": "BR EG PS QA UA", "30": "JO KW MU", "31": "MT SC", "32": "LC", "33": "RU"}.items() for country in countries.split()}
# Numbers that banks and manuals print to show what one looks like.
PRINTED = {"4111111111111111", "4242424242424242", "4012888888881881", "4222222222222", "4000056655665556", "4000000000000002", "5555555555554444", "5105105105105100", "5200828282828210", "2223003122003222", "378282246310005", "371449635398431",
           "378734493671000", "6011111111111117", "6011000990139424", "3530111333300000", "3566002020360505", "30569309025904", "38520000023237", "4444333322221111", "5454545454545454", "1234567890123456",
           "DE89370400440532013000", "GB82WEST12345698765432", "GB29NWBK60161331926819", "FR1420041010050500013M02606", "FR7630006000011234567890189", "NL91ABNA0417164300", "CH9300762011623852957", "ES9121000418450200051332", "AT611904300234573201"}
MAC = re.compile(r"[0-9A-Fa-f](?<![\w:-][0-9A-Fa-f])[0-9A-Fa-f][:-](?:[0-9A-Fa-f]{2}[:-]){4}[0-9A-Fa-f]{2}(?![\w:-])")
COIN = re.compile(r"[b13](?<!\w[b13])(?:(?<=b)c1[ac-hj-np-z02-9]{39,59}|(?<=[13])[1-9A-HJ-NP-Za-km-z]{25,34})\b")
SECRETS = {
    "Amazon key": re.compile(r"A(?<!\wA)(?:KIA|SIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"gh(?<!\wgh)[pousr]_[A-Za-z0-9]{36,}\b"),
    "Google key": re.compile(r"AIza(?<!\wAIza)[0-9A-Za-z_-]{35}\b"),
    "Slack token": re.compile(r"xox(?<!\wxox)[abprs]-[0-9A-Za-z-]{10,}"),
    "login token": re.compile(r"eyJ(?<!\weyJ)[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
}
KEY = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----(?:\\[nr]|\s)*(?:[A-Za-z0-9+/=]{40}|(?:Proc-Type|DEK-Info|Version|Comment): )")
PASSWORD_NAMES = ("password", "passwd", "passwort", "kennwort", "mot de passe", "contrase", "pwd=")
PASSWORD = re.compile(r"(?i:\b(?:[\w-]{0,20}password|passwd|passwort|kennwort|mot de passe|contraseña)[\"']?\s*(?:=(?![=>])|:(?![:=]))|(?<=[?&;\s])pwd=)\s*(?:\"([^\"\s]{4,64})\"|'([^'\s]{4,64})'|([^\s\"'&;,/(<$%{\[][^\s\"'&;,]{3,63})(?=[\s&;,]|$))")
# What stands in the place of a password in source code, manuals and forms.
STAND_IN = re.compile(
    r"(?i:(?:my|your|the|new|old|a|this|some|user|test|default|db|root|admin|secret|plain|raw)?[_-]?(?:pass(?:word|wd?|phrase)?|passwort|pw|pwd|secret|value|string|text|key|token|user(?:name)?|input|credentials?)\d?|none|null|nil|true|false|str(?:ing)?|bytes|char|int|bool|undefined|"
    r"optional|required|unknown|empty|invalid|incorrect|wrong|missing|example|sample|enter|please|hidden|redacted|(?:x|\*|•|\.|-|_|#|\?)+)[.:,!?)]*")
CODE = re.compile(r"[(){}\[\]<>|`\\]|::|->|=>|\$\w|%[sdr(]|^[A-Za-z_]+\.[A-Za-z_.]+$|^[A-Z][A-Z_]+$|^self\b")
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def luhn(digits: str) -> bool:
    doubled = [int(d) * (1 + i % 2) for i, d in enumerate(reversed(digits))]
    return sum(d - 9 if d > 9 else d for d in doubled) % 10 == 0


def is_card(text: str) -> bool:
    digits = re.sub(r"\D", "", text)
    return bool(re.match(ISSUERS.get(len(digits), r"\Z"), digits)) and len(set(digits)) > 4 and luhn(digits) and digits not in PRINTED


def stands_alone(text: str, start: int, end: int) -> bool:
    """Long tables of numbers contain some with the right check digit by chance."""
    return not re.search(r"\d[\s,.-]*$", text[max(0, start - 4):start]) and not re.match(r"[\s,.-]*\d{4}", text[end:end + 8])


def is_iban(text: str) -> bool:
    plain = text.replace(" ", "")
    return IBAN_LENGTHS.get(plain[:2]) == len(plain) and int("".join(str(int(char, 36)) for char in plain[4:] + plain[:4])) % 97 == 1 and plain not in PRINTED


def passwords_in(text: str, program: bool) -> Iterator[tuple[str, int]]:
    for match in PASSWORD.finditer(text):
        quoted, plain = match[1] or match[2], match[3]
        secret = quoted or plain.rstrip(".:!?)")
        if len(secret) < 4 or STAND_IN.fullmatch(secret) or CODE.search(secret):
            continue
        # A word without quotes is a password in a list of settings, but a variable in source code and half a sentence in a program.
        if quoted or not program and (re.search(r"\d", secret) or re.fullmatch(r"\s*[\w.\"'-]+\s*[=:]\s*\S+\s*", text)):
            yield secret, match.start()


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
        program = recognise(path).family == "program"

        def note(kind: str, value: str, at: int) -> None:
            of_kind = seen.setdefault(kind, {})
            if value in of_kind:
                of_kind[value]["count"] += 1
            elif len(of_kind) < limit:
                of_kind[value] = {"value": value, "count": 1, "at": at}

        for page in pages(path):
            text = page.text
            for kind, value, at in values_with_places(text):
                note(kind, value, page.place(at))
            for match in CARD.finditer(text):
                if is_card(match.group()) and stands_alone(text, *match.span()):
                    note("card", masked(re.sub(r"\D", "", match.group())), page.place(match.start()))
            for match in IBAN.finditer(text):
                if is_iban(match.group()):
                    note("bank account", masked(match.group().replace(" ", "")), page.place(match.start()))
            for match in COIN.finditer(text):
                if is_coin(match.group()):
                    note("bitcoin", match.group(), page.place(match.start()))
            for match in MAC.finditer(text):
                note("hardware address", match.group().lower().replace("-", ":"), page.place(match.start()))
            for label, pattern in SECRETS.items():
                for match in pattern.finditer(text):
                    note("secret", f"{label} {masked(match.group())}", page.place(match.start()))
            for at in page.lines_with(PASSWORD_NAMES):
                for secret, start in passwords_in(page.line(at), program):
                    note("secret", f"password {masked(secret)}", page.place(at + start))
            # Programs that read keys also contain the first line of one. Only what stands behind it makes it a key.
            for match in KEY.finditer(text):
                note("secret", "private key", page.place(match.start()))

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
