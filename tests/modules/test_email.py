from __future__ import annotations

import pytest

from eviforge.modules.email import EmailModule


def raw(*headers: str, text: str = "Hello", kind: str = "text/plain; charset=utf-8") -> bytes:
    return "\r\n".join([*headers, "To: sam@bakery.example", "Subject: Your account", "Date: Sat, 14 Mar 2026 02:11:00 +0000", f"Content-Type: {kind}", "", text]).encode()


def titles(result: dict) -> dict[str, str]:
    return {item["title"]: item["severity"] for item in result["findings"]}


@pytest.mark.parametrize(("line", "name", "address", "expected"), [
    # Python takes the address in the name for the sender, which is the very mistake this trick is made for.
    ("billing@corp.example <evil@stranger.example>", "billing@corp.example", "evil@stranger.example", {"The sender's name shows a different address: billing@corp.example": "high"}),
    ('"Boss <boss@corp.example>" <evil@stranger.example>', "Boss <boss@corp.example>", "evil@stranger.example", {"The sender's name shows a different address: boss@corp.example": "high"}),
    ("Jo <jo@shop.example>, Boss <boss@corp.example>", "Jo", "jo@shop.example", {"A mail names more than one sender": "medium"}),
    ("Müller, Jo <jo@shop.example>", "Müller, Jo", "jo@shop.example", {}),
    ("=?utf-8?B?SsO2cmc=?= <joerg@shop.example>", "Jörg", "joerg@shop.example", {}),
    ("jo@shop.example (Jo)", "Jo", "jo@shop.example", {}),
])
def test_the_sender_is_the_address_behind_the_name(look, line: str, name: str, address: str, expected: dict[str, str]) -> None:
    result = look(EmailModule, ("mail.eml", raw(f"From: {line}")))
    assert (result["messages"][0]["from_name"], result["messages"][0]["from_address"]) == (name, address)
    assert titles(result) == expected


@pytest.mark.parametrize("header", [
    "Content-Type: text/plain " + "(" * 5_000,
    "Content-Transfer-Encoding: " + "(" * 5_000,
    "Content-Type: text/plain; name=" + '"a' * 20_000,
    "X: 1\r\nSubject: " + "=?utf-8?q?a" * 20_000,
    "Reply-To: " + "<a" * 50_000,
])
def test_no_header_can_stop_the_examination(look, header: str) -> None:
    result = look(EmailModule, ("mail.eml", raw(header, 'From: "boss@corp.example" <evil@stranger.example>')))
    assert "The sender's name shows a different address: boss@corp.example" in titles(result)


@pytest.mark.parametrize("body", ["".join(f"Content-Type: multipart/mixed; boundary=b{n}\r\n\r\n--b{n}\r\n" for n in range(1, 3_000)), "no boundary anywhere"])
def test_a_mail_that_cannot_be_taken_apart_is_not_called_clean(look, body: str) -> None:
    result = look(EmailModule, ("mail.eml", raw("From: jo@shop.example", text="--b0\r\n" + body, kind="multipart/mixed; boundary=" + ("b0" if "--" in body else "x"))))
    assert titles(result) == {"The parts of a mail cannot be told apart": "medium"}


def test_text_is_read_in_its_own_alphabet(look) -> None:
    mail = raw("From: jo@shop.example", kind="text/plain; charset=windows-1251")[:-5] + "Счёт".encode("cp1251")
    assert look(EmailModule, ("mail.eml", mail))["messages"][0]["text"] == "Счёт"
    assert look(EmailModule, ("mail.eml", raw("From: jo@shop.example", text="Rück", kind="text/plain; charset=nonsense")))["messages"][0]["text"] == "Rück"
