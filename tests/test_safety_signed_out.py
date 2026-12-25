"""After signing out, the button "Back" of the browser must not show the case again. Browsers keep whole pages in memory unless they are told not to."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "test-password-12345"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        yield client


def test_no_page_of_a_signed_in_user_is_kept(client: TestClient) -> None:
    case = client.post("/api/cases", json={"name": "Hidden matter"}).json()["id"]
    job = client.post(f"/api/cases/{case}/jobs", json={"module": "timeline"}).json()["id"]
    assert "Hidden matter" in client.get(f"/web/cases/{case}").text
    for page in ("/web", f"/web/cases/{case}", f"/web/jobs/{job}", "/web/osint", "/web/admin", "/web/help", "/web/nowhere"):
        answer = client.get(page)
        assert "admin" in answer.text and answer.headers["cache-control"] == "no-store", page
