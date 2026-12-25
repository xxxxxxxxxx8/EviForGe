"""The limit for passwords and the audit log are worth nothing when everybody can choose their own address."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.api.routes import auth
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.models import AuditLog

PASSWORD = "test-password-12345"


@pytest.fixture()
def visitor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "ADMIN_PASSWORD": PASSWORD, "REDIS_URL": "redis://127.0.0.1:0/0", "LOGIN_RATE_LIMIT": 5, "LOGIN_RATE_WINDOW_SECONDS": 10**9, "TRUST_PROXY": 1}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.setattr(auth, "_MEM_RATE_LIMIT", {})
    with TestClient(create_app(), headers={"Origin": "http://testserver"}) as client:
        yield client


def _wrong(client: TestClient, number: int, headers) -> list[int]:
    return [client.post("/api/auth/token", data={"username": "admin", "password": "wrong"}, headers=headers(turn)).status_code for turn in range(number)]


@pytest.mark.parametrize("made_up", [
    lambda turn: {"X-Forwarded-For": f"10.0.0.{turn}, 203.0.113.7"},
    lambda turn: [("X-Forwarded-For", f"10.0.0.{turn}"), ("X-Forwarded-For", "203.0.113.7")],
])
def test_a_made_up_address_does_not_avoid_the_limit(visitor: TestClient, made_up) -> None:
    assert _wrong(visitor, 8, made_up) == [401] * 5 + [429] * 3
    assert _wrong(visitor, 1, lambda _: {"X-Forwarded-For": "203.0.113.8"}) == [401]


def test_without_a_proxy_the_header_means_nothing(visitor: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIFORGE_TRUST_PROXY", "0")
    assert _wrong(visitor, 6, lambda turn: {"X-Forwarded-For": f"10.0.0.{turn}"}) == [401] * 5 + [429]


def test_the_audit_log_keeps_the_real_address_and_a_short_browser_name(visitor: TestClient) -> None:
    proxy = {"X-Forwarded-For": "8.8.8.8, 203.0.113.7", "User-Agent": "u" * 60_000}
    visitor.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}, headers=proxy).raise_for_status()
    visitor.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
    with create_session_factory(load_settings().database_url)() as session:
        row = session.query(AuditLog).filter_by(action="auth.login").one()
    assert (row.ip, len(row.user_agent)) == ("203.0.113.7", 300)
