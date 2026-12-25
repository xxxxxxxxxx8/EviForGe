"""Whoever confirms the authorisation takes responsibility, so it has to be somebody that EviForge knows."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT
from eviforge.core.workspace import Workspace

PASSWORD = "test-password-12345"


@pytest.fixture()
def visitor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), headers={"Origin": "http://testserver"}) as client:
        yield client


def _sign_in(client: TestClient, name: str = "admin") -> TestClient:
    client.post("/api/auth/token", data={"username": name, "password": PASSWORD}).raise_for_status()
    return client


def _confirm(client: TestClient, **more: str) -> int:
    return client.post("/api/auth/ack", json={"text": ACK_TEXT, **more}).status_code


def _who(client: TestClient) -> str:
    """The name that stands in a report."""
    case = client.post("/api/cases", json={"name": "Test"}).json()["id"]
    return re.search(r"Authorisation</dt><dd>\s*(.+?) confirmed", client.get(f"/api/cases/{case}/report").text)[1]


def test_a_visitor_cannot_confirm(visitor: TestClient) -> None:
    assert _confirm(visitor) == 401
    assert visitor.get("/api/auth/ack/status").json()["acknowledged"] is False


def test_the_name_comes_from_the_account(visitor: TestClient) -> None:
    admin = _sign_in(visitor)
    assert _confirm(admin, actor="Judge Dredd") == 200
    assert _who(admin) == "admin"


def test_the_first_confirmation_stays_and_the_others_are_kept(visitor: TestClient) -> None:
    admin = _sign_in(visitor)
    assert _confirm(admin) == 200
    admin.post("/api/admin/users", json={"username": "ana", "password": PASSWORD, "role": "analyst"}).raise_for_status()
    ana = _sign_in(TestClient(visitor.app, headers={"Origin": "http://testserver"}), "ana")
    assert _confirm(ana) == _confirm(ana) == 200
    assert _who(ana) == "admin"
    page = re.sub(r"\s+", " ", admin.get("/web/admin").text)
    assert re.search(r"Confirmed by admin on [\d-]+, later also ana on [\d-]+</dd>", page)
    assert page.count("Confirmed the authorisation") == 3


def test_the_command_line_can_correct_the_name(visitor: TestClient) -> None:
    admin = _sign_in(visitor)
    workspace = Workspace(user="sam")
    workspace.authorise()
    workspace.authorise()
    assert _who(admin) == "sam"
    workspace.authorise("Jane Doe")
    assert _who(admin) == "Jane Doe"
    assert "Confirmed by Jane Doe on" in (page := admin.get("/web/admin").text) and "later also sam on" in page
