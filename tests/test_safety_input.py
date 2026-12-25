"""An entry without a name is refused, and so is a limit that would quietly mean something else."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "a-long-password"
KNOWN = {"provider": "A website", "action_type": "Takedown", "time": "2026-03-14T02:11:09Z"}


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        yield client


@pytest.mark.parametrize("nothing", ["   ", "\t\n ", "\u200b\u200b\u200b", "\u200b \u2060 \ufeff", "\0\0\0"])
def test_a_name_has_to_show_something(client: TestClient, nothing: str) -> None:
    place = f"/api/cases/{client.post('/api/cases', json={'name': 'Seen'}).json()['id']}"
    answers = {
        "a new case": client.post("/api/cases", json={"name": nothing}),
        "a renamed case": client.patch(place, json={"name": nothing}),
        "a finding": client.post(f"{place}/findings", json={"title": nothing}),
        "an event": client.post(f"{place}/timeline", json={**KNOWN, "what": nothing}),
        "a watched value": client.post(f"{place}/iocs/", json={"value": nothing}),
        "a website": client.post(f"{place}/osint/actions", json={**KNOWN, "provider": nothing}),
        "a kind of request": client.post(f"{place}/osint/actions", json={**KNOWN, "action_type": nothing}),
    }
    assert {what: answer.status_code for what, answer in answers.items()} == {**dict.fromkeys(answers, 422), "a website": 400, "a kind of request": 400}
    assert all(isinstance(answer.json()["detail"], str) for answer in answers.values())
    assert [case["name"] for case in client.get("/api/cases").json()] == ["Seen"]
    assert not client.get(f"{place}/findings").json()["findings"] and not client.get(f"{place}/timeline").json()["events"]
    assert not client.get(f"{place}/iocs/").json() and not client.get(f"{place}/osint/actions").json()


@pytest.mark.parametrize("name", ["می\u200cخواهم", "👩\u200d🔬", "क्\u200dष", ".", "证据"])
def test_every_script_may_be_used(client: TestClient, name: str) -> None:
    assert client.post("/api/cases", json={"name": name}).json()["name"] == name


@pytest.mark.parametrize("name", ["max_upload_bytes", "max_artifact_preview_bytes"])
def test_a_limit_is_at_least_one_byte(client: TestClient, name: str) -> None:
    def change(value: int | None) -> int:
        return client.patch("/api/admin/settings", json={"values": {name: value}}).status_code

    assert [change(value) for value in (5000, 0, -1)] == [200, 422, 422]
    assert client.get("/api/admin/settings").json()["values"][name] == 5000
    assert change(None) == 200 and client.get("/api/admin/settings").json()["values"][name] is None
