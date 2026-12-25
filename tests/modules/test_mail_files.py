from __future__ import annotations

import struct
from datetime import datetime

import pytest
from documents import ole

from eviforge.modules.base import Skip
from eviforge.modules.email import EmailModule
from eviforge.modules.outlook import unpack_rtf

NIGHT = int((datetime(2026, 3, 14, 2, 11) - datetime(1601, 1, 1)).total_seconds()) * 10_000_000


def outlook(texts: dict[int, str | bytes], numbers: dict[int, int] | None = None, *, home: str = "", head: int = 32) -> dict[str, bytes]:
    """The streams of an Outlook message. Letters are stored as text, bytes as data."""
    rows = b"".join(struct.pack("<HHIQ", 3, number, 6, value) for number, value in (numbers or {}).items())
    return {f"{home}__properties_version1.0": bytes(head) + rows} | {f"{home}__substg1.0_{number:04X}{'0102' if isinstance(value, bytes) else '001F'}": value if isinstance(value, bytes) else value.encode("utf-16-le") for number, value in texts.items()}


def titles(result: dict) -> dict[str, str]:
    return {item["title"]: item["severity"] for item in result["findings"]}


def test_an_outlook_message_is_read_like_any_other_mail(look, tmp_path) -> None:
    pytest.importorskip("olefile")
    streams = outlook({0x0037: "Grüße", 0x0042: "Jo", 0x5D02: "jo@shop.example", 0x1000: "Hello Sam", 0x1013: '<a href="https://stranger.example/in">www.bank.example</a>'.encode(), 0x801E: r"\\203.0.113.9\share\ring.wav"}, {0x0039: NIGHT})
    streams |= outlook({0x3001: "Sam", 0x39FE: "sam@bakery.example"}, {0x0C15: 1}, home="__recip_version1.0_#00000000/", head=8)
    streams |= outlook({0x3701: b"MZ", 0x3707: "Rechnung Mai.scr", 0x3704: "RECHNU~1.SCR"}, home="__attach_version1.0_#00000000/", head=8)
    streams |= outlook({}, home="__attach_version1.0_#00000001/", head=8)
    streams |= outlook({0x007D: "From: Eve <eve@far.example>\r\nSubject: Inner\r\nDate: Sat, 14 Mar 2026 02:11:00 +0000\r\n\r\n"}, home="__attach_version1.0_#00000001/__substg1.0_3701000D/", head=24)
    result = look(EmailModule, ("mail.msg", ole(streams)))
    outer, inner = result["messages"]
    assert (outer["subject"], outer["from_name"], outer["from_address"], outer["to"]) == ("Grüße", "Jo", "jo@shop.example", '"Sam" <sam@bakery.example>')
    assert outer["date"] == "2026-03-14T02:11:00+00:00" and "Hello Sam" in outer["text"]
    assert (inner["from_address"], inner["attached_to"]) == ("eve@far.example", "Grüße")
    assert titles(result) == {
        "The reminder of a mail loads its sound from another computer": "high",
        "A link says www.bank.example but opens stranger.example": "high",
        "The attachment Rechnung Mai.scr is a program": "high",
    }
    assert next(tmp_path.rglob("001-Rechnung_Mai.scr")).read_bytes() == b"MZ"


def test_old_messages_keep_their_alphabet(look) -> None:
    pytest.importorskip("olefile")
    streams = {"__properties_version1.0": bytes(32) + struct.pack("<HHIQ", 3, 0x3FF1, 6, 1049), "__substg1.0_0037001E": "Счёт".encode("cp1251")}
    assert look(EmailModule, ("mail.msg", ole(streams)))["messages"][0]["subject"] == "Счёт"


def test_text_that_outlook_compressed(look) -> None:
    # The first line is an example from Microsoft's own description of the format.
    assert unpack_rtf(bytes.fromhex("1a0000001c0000004c5a4675e2d44b51410004205758595a0d6e7d010eb0")) == rb"{\rtf1 WXYZWXYZWXYZWXYZWXYZ}"
    pytest.importorskip("olefile")
    rich = rb"{\rtf1\ansi\fromhtml1 {\*\htmltag64 <a href=\'22https://stranger.example/in\'22>}\htmlrtf {\b only for Word\htmlrtf0 www.bank.example\htmlrtf }\htmlrtf0 {\*\htmltag72 </a>} \u228?}"
    result = look(EmailModule, ("mail.msg", ole(outlook({0x1009: struct.pack("<II4sI", len(rich) + 12, len(rich), b"MELA", 0) + rich}))))
    assert result["messages"][0]["text"] == "www.bank.example ä"
    assert titles(result) == {"A link says www.bank.example but opens stranger.example": "high"}


@pytest.mark.parametrize("mark", ["From jo@shop.example Sat Mar 14 02:11:00 2026", "From - Sat Mar 14 02:11:00 2026", "From 1756373463987654@xxx Sat Mar 14 02:11:00 +0000 2026", "From "])
def test_a_mailbox_is_cut_where_a_mail_begins(look, mark: str) -> None:
    text = "Hello\r\n\r\nFrom now on: we bake at night.\r\nNote: bring flour.\r\n\r\n>From Monday: rye.\r\n"
    mails = [f"{mark}\r\nFrom: jo@shop.example\r\nSubject: {number}\r\nDate: Sat, 14 Mar 2026 02:11:00 +0000\r\n\r\n{text}\r\n" for number in range(3)]
    result = look(EmailModule, ("Inbox", "".join(mails).encode()))
    assert [item["subject"] for item in result["messages"]] == ["0", "1", "2"]
    assert result["messages"][0]["text"].endswith("From Monday: rye.") and ">From" not in result["messages"][0]["text"]
    assert titles(look(EmailModule, ("Inbox", "".join(mails).encode()), max_messages=2)) == {"Only the first 2 mails in Inbox were read": "low"}


def test_a_mail_as_apple_stores_it(look) -> None:
    mail = b"From: jo@shop.example\nSubject: Rye\nDate: Sat, 14 Mar 2026 02:11:00 +0000\n\nHello\n"
    result = look(EmailModule, ("7.emlx", b"%d\n" % len(mail) + mail + b"<?xml version='1.0'?><plist><dict/></plist>"))
    assert (result["messages"][0]["subject"], result["messages"][0]["text"]) == ("Rye", "Hello")


def test_a_file_that_only_outlook_can_read_says_so(look) -> None:
    with pytest.raises(Skip, match="readpst"):
        look(EmailModule, ("mail.pst", b"!BDN" + bytes(600)))
