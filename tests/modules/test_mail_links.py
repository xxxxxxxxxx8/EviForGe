from __future__ import annotations

import pytest

from eviforge.modules.email import EmailModule


def titles(look, *headers: str, page: str = "Hello") -> dict[str, str]:
    mail = "\r\n".join([*headers, "Subject: Your account", "Date: Sat, 14 Mar 2026 02:11:00 +0000", "Content-Type: text/html; charset=utf-8", "", f"<html>{page}"])
    return {item["title"]: item["severity"] for item in look(EmailModule, ("mail.eml", mail.encode()))["findings"]}


@pytest.mark.parametrize(("line", "copy"), [
    ("Service <info@paypa1.example>", "paypal.example"),
    ("Service <info@login.rnicrosoft.example>", "login.microsoft.example"),
    ("Service <info@xn--mazon-3ve.example>", "amazon.example"),
    ("Flour & Co. <billing@fl0ur-and-co.example>", "flour-and-co.example"),
    ("Müller <info@xn--mller-kva.example>", None),
    ("W3Schools <news@w3schools.example>", None),
    ("Bakery 4you <info@neo4jam.example>", None),
])
def test_a_domain_that_imitates_another(look, line: str, copy: str | None) -> None:
    assert titles(look, f"From: {line}") == ({f"The sender's domain imitates {copy}": "high"} if copy else {})


@pytest.mark.parametrize(("address", "shown", "expected"), [
    ("https://stranger.example/in", "www.bank.example", {"A link says www.bank.example but opens stranger.example": "high"}),
    ("https://stranger.example/in", "invoice.pdf", {}),
    ("https://sap.de/a", "https://www.sap.de/a", {}),
    ("https://click.shop.example/?n=7", "www.bank.example", {}),
    ("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.bank.example%2Fin&amp;data=1", "www.bank.example", {}),
    ("https://urldefense.proofpoint.com/v2/url?u=https-3A__stranger.example_in&amp;d=x", "www.bank.example", {"A link says www.bank.example but opens stranger.example": "high"}),
    ("https://urldefense.com/v3/__https://stranger.example/in__;!!x", "www.bank.example", {"A link says www.bank.example but opens stranger.example": "high"}),
    ("http://203.0.113.9/in", "Sign in", {"A link goes to the bare address 203.0.113.9": "medium"}),
    ("http://192.168.0.9/", "The printer", {}),
])
def test_links_that_open_something_else(look, address: str, shown: str, expected: dict[str, str]) -> None:
    assert titles(look, "From: Jo <jo@shop.example>", page=f'<a href="{address}">{shown}</a>') == expected


def test_a_mailing_list_is_not_treated_like_a_fraud(look) -> None:
    lines = ['From: "news@shop.example" <news@mail.shop.example>', "Reply-To: talk@list.example", "List-Id: Bread <bread.list.example>"]
    link = '<a href="https://count.example/7">www.bank.example</a>'
    assert titles(look, *lines, page=link) == {"Answers go to someone else": "low", "A link says www.bank.example but opens count.example": "medium"}
    assert titles(look, *lines, "To: Bread lovers <Talk@list.example>") == {}


@pytest.mark.parametrize(("reports", "expected"), [
    (["mx.bakery.example; spf=softfail; dkim=pass; dmarc=pass"], {}),
    (["mx.bakery.example; spf=fail"], {"The mail server could not confirm the sender": "medium"}),
    # The second line was already in the mail when it arrived.
    (["mx.bakery.example; dmarc=fail", "mx.bank.example; dmarc=pass"], {"The mail server could not confirm the sender": "medium"}),
])
def test_what_the_receiving_server_said_about_the_sender(look, reports: list[str], expected: dict[str, str]) -> None:
    assert titles(look, *(f"Authentication-Results: {report}" for report in reports), "From: Jo <jo@shop.example>") == expected
