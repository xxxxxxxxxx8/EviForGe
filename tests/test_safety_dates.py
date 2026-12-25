"""Logs hold dates like 9999-12-31 and requests hold dates like abc. Neither stops the scale."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "a-long-password"


@pytest.fixture()
def ask(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        case = client.post("/api/cases", json={"name": "Odd dates"}).json()["id"]
        yield lambda method, path, **more: client.request(method, f"/api/cases/{case}{path}", **more)


@pytest.mark.parametrize("time", ["0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"])
def test_the_scale_reaches_the_ends_of_the_calendar(ask, time: str) -> None:
    ask("POST", "/findings", json={"title": "A strange date", "severity": "high", "time": time}).raise_for_status()
    ask("POST", "/timeline", json={"what": "A strange date", "time": time}).raise_for_status()
    for path in ("/scale", "/scale?everything=true"):
        answer = ask("GET", path)
        assert answer.status_code == 200, path
        assert [(piece["count"], piece["worst"]) for piece in answer.json()["pieces"] if piece["count"]] == [(1, "high")], path


def test_dates_from_other_centuries_do_not_push_the_others_off_the_scale(ask) -> None:
    for time in ("1601-01-01T00:00:00Z", "2026-03-14T02:11:09Z", "2026-03-14T02:12:00Z", "2026-03-15T08:00:00Z", "9999-12-31T23:59:59Z"):
        ask("POST", "/timeline", json={"what": "Something", "time": time}).raise_for_status()
    seen = ask("GET", "/scale?everything=true").json()
    assert (sum(piece["count"] for piece in seen["pieces"]), seen["earlier"], seen["later"]) == (3, 1, 1)
    for time in ("0001-01-01T00:00:00Z", "2026-03-14T02:11:09Z", "9999-12-31T23:59:59Z"):
        ask("POST", "/findings", json={"title": "Something", "severity": "high", "time": time}).raise_for_status()
    assert {piece["at"][:10] for piece in ask("GET", "/scale").json()["pieces"] if piece["worst"]} == {"2026-03-14"}


@pytest.mark.parametrize("wrong", ["abc", "2026-13-45", "0000", "2026-03-14 02:20", "20260314", "\0"])
@pytest.mark.parametrize("route", ["/scale", "/timeline"])
def test_something_that_is_no_time_is_called_that(ask, route: str, wrong: str) -> None:
    for start, end in ((wrong, "2027"), ("2026", wrong)):
        answer = ask("GET", route, params={"start": start, "end": end})
        assert (answer.status_code, answer.json()["detail"]) == (422, f"{wrong} is not a time. Write it like 2026-03-14T02:20, or shorter")


def test_every_beginning_of_a_time_is_one(ask) -> None:
    time = "2026-03-14T02:11:09"
    ask("POST", "/timeline", json={"what": "A call", "time": time + "Z"}).raise_for_status()
    for length in (4, 7, 10, 13, 15, 16, 18, 19):
        part = {"start": time[:length], "end": time[:length]}
        assert ask("GET", "/timeline", params=part).json()["total"] == 1, part
        assert sum(piece["count"] for piece in ask("GET", "/scale", params=part).json()["pieces"]) == 1, part


def test_nothing_lies_between_an_end_and_a_later_start(ask) -> None:
    ask("POST", "/timeline", json={"what": "A call", "time": "2026-03-14T02:11:09Z"}).raise_for_status()
    backwards = {"start": "2027", "end": "2025-01"}
    assert ask("GET", "/timeline", params=backwards).json()["events"] == []
    assert ask("GET", "/scale", params=backwards).json()["pieces"] == []


def test_a_time_that_does_not_exist_in_utc_is_refused(ask) -> None:
    for path, new in (("/findings", {"title": "Too early"}), ("/timeline", {"what": "Too early"})):
        answer = ask("POST", path, json={**new, "time": "0001-01-01T00:00:00+14:00"})
        assert answer.status_code == 422 and "before the year 1" in answer.json()["detail"], path
    assert ask("GET", "/findings").json()["findings"] == ask("GET", "/timeline").json()["events"] == []
