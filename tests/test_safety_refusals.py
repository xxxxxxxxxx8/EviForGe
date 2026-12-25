"""A request may hold NaN or half a character. The answer says what is wrong with it, and does not fail itself."""
from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "a-long-password"
ODD = {"NaN": "NaN", "Infinity": "-Infinity", "an endless number": "1e400", "half a character": '"ab\\ud800cdefghijklmnop"', "half a name": '{"\\ud800": 1}'}
USUAL = {"string": "abcdefghijklmnop", "integer": 1, "boolean": True, "object": {}}


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        yield client


def _fields(schema: dict[str, Any]) -> Iterator[tuple[str, str, str, dict[str, Any]]]:
    """Every field in every JSON body that the API takes, together with the other fields that have to be there."""
    parts = schema["components"]["schemas"]

    def whole(part: dict[str, Any]) -> dict[str, Any]:
        part = part.get("anyOf", [part])[0]
        return parts[part["$ref"].rpartition("/")[2]] if "$ref" in part else part

    for path, ways in schema["paths"].items():
        for method, way in ways.items():
            if body := way.get("requestBody", {}).get("content", {}).get("application/json"):
                model = whole(body["schema"])
                fields = {name: whole(part) for name, part in model["properties"].items()}
                needed = {name: "2026-03-14T02:11:09Z" if fields[name].get("format") == "date-time" else USUAL[fields[name]["type"]] for name in model.get("required", [])}
                yield from ((method, path, name, needed) for name in fields)


def test_no_route_fails_over_something_that_json_can_say(client: TestClient) -> None:
    case = client.post("/api/cases", json={"name": "Odd requests"}).json()["id"]
    evidence = client.post(f"/api/cases/{case}/evidence/upload", files={"file": ("a.txt", b"hello")}).json()["id"]
    finding = client.post(f"/api/cases/{case}/findings", json={"title": "A finding"}).json()["id"]
    action = client.post(f"/api/cases/{case}/osint/actions", json={"provider": "A website", "action_type": "Takedown"}).json()["id"]
    user = client.post("/api/admin/users", json={"username": "second", "password": PASSWORD}).json()["id"]
    known, tried = {"case_id": case, "evidence_id": evidence, "finding_id": finding, "action_id": action, "user_id": user}, 0
    for method, path, name, needed in _fields(client.app.openapi()):
        for what, value in ODD.items():
            body = json.dumps({**needed, name: "@"}).replace('"@"', value)
            answer = client.request(method, path.format(**known), content=body, headers={"Content-Type": "application/json"})
            assert answer.status_code < 500 and answer.json(), f"{method} {path} with {what} as {name}"
            tried += 1
    assert tried > 150


def test_the_answer_names_the_field_and_does_not_repeat_it(client: TestClient) -> None:
    answer = client.post("/api/admin/users", content='{"username": NaN, "password": ["my old password"]}', headers={"Content-Type": "application/json"})
    assert answer.status_code == 422 and "my old password" not in answer.text
    assert [(fault["loc"], fault["msg"]) for fault in answer.json()["detail"]] == [(["body", "username"], "Input should be a valid string"), (["body", "password"], "Input should be a valid string")]


def test_a_note_on_a_privacy_request_has_the_limit_of_every_other_note(client: TestClient) -> None:
    place = f"/api/cases/{client.post('/api/cases', json={'name': 'Long notes'}).json()['id']}/osint/actions"
    known = {"provider": "A website", "action_type": "Takedown"}
    assert [client.post(place, json={**known, "notes": "x" * size}).status_code for size in (20_000, 20_001)] == [200, 422]
