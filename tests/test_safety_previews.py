"""A file from evidence can say anything. The page about it opens all the same."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "a-long-password"


@pytest.fixture()
def look(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        case = client.post("/api/cases", json={"name": "Odd files"}).json()["id"]
        folder = tmp_path / "vault" / case / "artifacts" / "carve"
        folder.mkdir(parents=True)

        def look(name: str, text: str):
            (folder / name).write_text(text, encoding="utf-8")
            return client.get(f"/api/cases/{case}/artifacts/file", params={"path": f"carve/{name}"})

        look.ask = lambda what, path: client.get(f"/api/cases/{case}/artifacts/{what}", params={"path": path})
        yield look


@pytest.mark.parametrize("text", ["[" * 100_000, "[" * 5000 + "]" * 5000, "[" * 150 + "]" * 150, '{"a": NaN}', "[1e999]", "[-Infinity]"])
def test_json_that_no_browser_reads_is_shown_as_text(look, text: str) -> None:
    answer = look("odd.json", text)
    assert answer.status_code == 200, answer.text[:200]
    assert (answer.json()["kind"], answer.json()["text"]) == ("text", text)


def test_an_odd_line_does_not_spoil_the_others(look) -> None:
    odd = ["[" * 100_000, '{"a": Infinity}', "not json"]
    answer = look("odd.jsonl", "\n".join(['{"n": 1}', *odd, '{"n": 2}']))
    assert answer.status_code == 200, answer.text[:200]
    assert answer.json()["data"] == [{"n": 1}, *({"_raw": line} for line in odd), {"n": 2}]


def test_half_a_character_is_no_obstacle(look) -> None:
    for name, wanted in (("half.json", {"a": "\ud83d"}), ("half.jsonl", [{"a": "\ud83d"}])):
        answer = look(name, '{"a": "\\ud83d"}')
        assert (answer.status_code, json.loads(answer.text)["data"]) == (200, wanted)


def test_a_huge_field_is_shown_as_text(look) -> None:
    answer = look("wide.csv", "a,b\n" + "x" * 200_000 + ",2\n")
    assert (answer.status_code, answer.json()["kind"]) == (200, "text")
    assert look("small.csv", "a,b\n1,2\n").json()["rows"] == [["a", "b"], ["1", "2"]]


def test_a_path_with_a_zero_byte_is_no_path(look) -> None:
    assert [look.ask(what, "carve/\0").status_code for what in ("tree", "file")] == [400, 400]
