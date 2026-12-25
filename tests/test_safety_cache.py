"""A browser keeps no evidence, so every download reaches the custody log. A redirect stays at the address that the visitor used."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "a-long-password"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        yield client


def test_a_browser_may_not_keep_what_the_server_tells(client: TestClient) -> None:
    case = client.post("/api/cases", json={"name": "Not for the cache"}).json()["id"]
    exhibit = client.post(f"/api/cases/{case}/evidence/upload", files={"file": ("note.txt", b"evidence")}).json()["id"]
    paths = ("/api/cases", f"/api/cases/{case}/evidence/{exhibit}/download", f"/api/cases/{case}/report", f"/api/cases/{case}/export", "/api/cases/missing")
    assert {path: client.get(path).headers.get("cache-control") for path in paths} == dict.fromkeys(paths, "no-store")
    assert {client.get(path).headers["cache-control"] for path in ("/web", "/static/app.css")} == {"no-cache"}
    client.cookies.clear()
    refused = client.get(paths[1])
    assert (refused.status_code, refused.headers["cache-control"]) == (401, "no-store")


@pytest.mark.parametrize("address", ["http://elsewhere.example", "https://cases.example:8443"])
def test_a_redirect_does_not_name_another_address(client: TestClient, address: str) -> None:
    client.base_url = address
    for path, there in (("/api/cases/?open=1", "/api/cases?open=1"), ("/api/cases//", "/api/cases"), ("/", "/web")):
        answer = client.get(path, follow_redirects=False)
        assert (answer.status_code, answer.headers["location"]) == (307, there)
    assert client.get("/api/health/").json() == client.get("/api/health").json()
