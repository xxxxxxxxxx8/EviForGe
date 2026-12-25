"""When somebody signs out, gets a new password or loses a right, their old sign-ins end at that moment."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.auth import hash_new
from eviforge.core.db import create_session_factory
from eviforge.core.models import User

PASSWORD = "test-password-12345"


@pytest.fixture()
def admin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        client.post("/api/admin/users", json={"username": "ana", "password": PASSWORD, "role": "analyst"}).raise_for_status()
        yield client


@pytest.fixture()
def computer(admin: TestClient) -> Callable[[], TestClient]:
    """Another computer on which Ana signs in."""
    def arrive() -> TestClient:
        client = TestClient(admin.app, headers={"Origin": "http://testserver"})
        client.post("/api/auth/token", data={"username": "ana", "password": PASSWORD}).raise_for_status()
        return client

    return arrive


def _works(client: TestClient) -> bool:
    return client.get("/api/auth/me").status_code == 200


def _change(admin: TestClient, **change: object) -> None:
    ana = next(user["id"] for user in admin.get("/api/admin/users").json() if user["username"] == "ana")
    if "password" in change:
        admin.post(f"/api/admin/users/{ana}/reset-password", json=change).raise_for_status()
    else:
        admin.patch(f"/api/admin/users/{ana}", json=change).raise_for_status()


def test_signing_out_ends_the_token(computer: Callable[[], TestClient]) -> None:
    here, there = computer(), computer()
    copied = here.cookies["access_token"].strip('"')
    here.post("/api/auth/logout").raise_for_status()
    assert here.get("/api/auth/me", headers={"Authorization": copied}).status_code == 401
    assert _works(there)


@pytest.mark.parametrize("change", [{"password": "another-password-1"}, {"role": "viewer"}, {"is_active": False}])
def test_changing_an_account_ends_its_sign_ins(admin: TestClient, computer: Callable[[], TestClient], change: dict) -> None:
    here, there = computer(), computer()
    _change(admin, **change)
    assert not _works(here) and not _works(there)
    assert _works(admin)


def test_a_password_from_the_command_line_counts_as_well(computer: Callable[[], TestClient]) -> None:
    here = computer()
    with create_session_factory(load_settings().database_url)() as session:
        session.query(User).filter_by(username="ana").one().hashed_password = hash_new("another-password-1")
        session.commit()
    assert not _works(here)


def test_a_locked_account_cannot_sign_in(admin: TestClient, computer: Callable[[], TestClient]) -> None:
    _change(admin, is_active=False)
    answer = TestClient(admin.app).post("/api/auth/token", data={"username": "ana", "password": PASSWORD})
    assert answer.status_code == 403 and "locked" in answer.json()["detail"]
    assert "access_token" not in answer.cookies
    _change(admin, is_active=True)
    assert _works(computer())


def test_a_restart_leaves_everybody_signed_in(admin: TestClient) -> None:
    kept = dict(admin.cookies)
    with TestClient(create_app(), cookies=kept) as again:
        assert _works(again)
