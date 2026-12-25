"""Another website can make a browser send requests with our cookie. Nothing may change because of them."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "test-password-12345"


@pytest.fixture()
def admin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app()) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.headers["X-EviForge"] = "1"
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        client.case = client.post("/api/cases", json={"name": "Test"}).json()["id"]
        del client.headers["X-EviForge"]
        yield client


def _upload(client: TestClient, **headers: str) -> int:
    return client.post(f"/api/cases/{client.case}/evidence/upload", files={"file": ("planted.txt", b"planted")}, headers=headers).status_code


@pytest.mark.parametrize("origin", ["http://evil.example", "null", "http://testserver.evil.example", "http://testserver:8081", "http://", ""])
def test_another_website_changes_nothing_over_plain_http(admin: TestClient, origin: str) -> None:
    assert _upload(admin, origin=origin) == 403
    for path in ("/api/auth/logout", f"/api/cases/{admin.case}/examine"):
        assert admin.post(path, headers={"origin": origin}).status_code == 403
    assert admin.get(f"/api/cases/{admin.case}/evidence").json() == []


def test_a_cookie_alone_is_not_enough(admin: TestClient) -> None:
    answer = admin.post(f"/api/cases/{admin.case}/examine")
    assert answer.status_code == 403 and "X-EviForge: 1" in answer.json()["detail"]


def test_our_own_pages_and_scripts_go_on_working(admin: TestClient) -> None:
    assert _upload(admin, origin="http://testserver") == 200
    assert _upload(admin, **{"origin": "https://evidence.example", "host": "evidence.example"}) == 200
    # Behind a proxy that changes the Host, the header of the pages still helps.
    assert _upload(admin, **{"origin": "https://evidence.example", "x-eviforge": "1"}) == 200
    token = admin.cookies["access_token"].strip('"')
    admin.cookies.clear()
    assert _upload(admin, authorization=token) == 200
