from __future__ import annotations

import base64

import pytest

from eviforge.modules.bulk import BulkModule

KEY = base64.b64encode(bytes(range(120))).decode()


def kinds(result: dict) -> dict[str, list[str]]:
    return {kind: [item["value"] for item in found] for kind, found in result["values"].items() if kind in ("card", "bank account", "secret")}


@pytest.mark.parametrize("text", [
    "a long table 4539578763621486 5425233430109903 2223000048410010 of numbers", "4539 5787 6362 1486 5425 2334 3010 9903", "0x4539578763621486ab", "4539-5787 6362-1486", "7539578763621481",
    # Printed in every manual.
    "4111 1111 1111 1111", "4242424242424242", "DE89 3704 0044 0532 0130 00", "GB82 WEST 1234 5698 7654 32",
    # The check digits are right, but no account in Germany has this length.
    "DE51 5001 0517 0123",
])
def test_numbers_that_only_look_like_an_account(look, text: str) -> None:
    result = look(BulkModule, ("a.txt", text.encode()))
    assert (kinds(result), result["findings"]) == ({}, [])


@pytest.mark.parametrize(("text", "kind", "value"), [
    ("card: 4539 5787 6362 1486, valid 12/27", "card", "4539••••••••1486"), ("4539578763621486", "card", "4539••••••••1486"), ("sam;5425-2334-3010-9903;12/27", "card", "5425••••••••9903"), ("3714 567890 12346", "card", "371•••••••••346"),
    ("Pay to NL02 ABNA 0123 4567 89 today", "bank account", "NL02••••••••••6789"),
])
def test_real_accounts_are_found(look, text: str, kind: str, value: str) -> None:
    result = look(BulkModule, ("a.txt", b"\n\n" + text.encode()))
    assert kinds(result) == {kind: [value]}
    assert [item["severity"] for item in result["findings"]] == ["high"]


@pytest.mark.parametrize("text", [
    "password = getpass()", "self.password = password", "password=None,", "$password = $_POST['password'];", 'password: "your-password"', "if password == '12345678':", "Password: ********", "the password: updated successfully",
    "password := os.Getenv(x)", "-----BEGIN RSA PRIVATE KEY-----", "expected -----BEGIN PRIVATE KEY----- here",
])
def test_words_about_passwords_are_no_password(look, text: str) -> None:
    assert kinds(look(BulkModule, ("a.txt", text.encode()))) == {}


@pytest.mark.parametrize(("text", "value"), [
    ("db_password = 'tulip-Garden'", "password tul••••••den"), ("password: geheim", "password g•••••"), ("https://a.example.org/?user=sam&pwd=S0mmer26", "password S0••••26"),
    (f"-----BEGIN RSA PRIVATE KEY-----\n{KEY[:64]}\n", "private key"), (f'{{"key": "-----BEGIN PRIVATE KEY-----\\n{KEY}"}}', "private key"),
])
def test_real_secrets_are_found(look, text: str, value: str) -> None:
    assert kinds(look(BulkModule, ("a.txt", text.encode()))) == {"secret": [value]}
