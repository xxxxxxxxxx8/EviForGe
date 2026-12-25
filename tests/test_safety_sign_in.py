"""Failed sign-ins leave a trace, and they tell nobody which names exist."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from passlib.handlers import pbkdf2

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.audit import write_audit_log
from eviforge.core.db import create_session_factory
from eviforge.core.models import AuditLog

PASSWORD = "a-long-password"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        sign_in(client, "admin", PASSWORD).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        yield client


def sign_in(client: TestClient, name: str, password: str):
    return client.post("/api/auth/token", data={"username": name, "password": password})


def log_on_the_page(client: TestClient) -> list[str]:
    table = client.get("/web/admin").text.partition('id="audit"')[2].partition("</table>")[0]
    return [re.sub(r"<.*?>", " ", row) for row in table.split("<tr")[2:]]


def test_failed_sign_ins_are_written_down(client: TestClient) -> None:
    assert sign_in(client, "admin", "not-the-password").status_code == sign_in(client, "my-secret-password", "return").status_code == 401
    unknown, wrong = log_on_the_page(client)[:2]
    assert "somebody" in unknown and "Tried to sign in with a name that nobody has" in unknown
    assert "somebody" in wrong and "Typed a wrong password for admin" in wrong
    with create_session_factory(load_settings().database_url)() as session:
        assert "my-secret" not in "".join(f"{row.actor} {row.details_json}" for row in session.query(AuditLog))


def test_many_failures_do_not_hide_the_rest_of_the_log(client: TestClient) -> None:
    with create_session_factory(load_settings().database_url)() as session:
        for _ in range(150):
            write_audit_log(session, action="auth.refused", actor="somebody", details={"username": "admin"})
        session.commit()
    rows = log_on_the_page(client)
    assert sum("Typed a wrong password for admin" in row for row in rows) == 20 and any("Signed in" in row for row in rows)


@pytest.mark.parametrize(("password", "hashed"), [("not-the-password", True), ("x" * 5000, False)])
def test_every_name_costs_the_same_work(client: TestClient, monkeypatch: pytest.MonkeyPatch, password: str, hashed: bool) -> None:
    """Otherwise the time of an answer would tell which names exist."""
    rounds: list[int] = []

    def counted(digest, secret, salt, number, *more):
        rounds.append(number)
        return hash_it(digest, secret, salt, number, *more)

    hash_it = pbkdf2.pbkdf2_hmac
    monkeypatch.setattr(pbkdf2, "pbkdf2_hmac", counted)

    def work(name: str) -> int:
        rounds.clear()
        assert sign_in(client, name, password).status_code == 401
        return sum(rounds)

    work("nobody")  # The first unknown name also makes the hash that all later ones are compared with.
    known, unknown = work("admin"), work("nobody")
    assert known == unknown and (known > 0) == hashed


def test_a_password_can_be_too_long(client: TestClient) -> None:
    answer = client.post("/api/admin/users", json={"username": "ana", "password": "x" * 5000})
    assert (answer.status_code, answer.json()["detail"]) == (400, "Password too long (max 4096 chars)")
    ana = client.post("/api/admin/users", json={"username": "ana", "password": "x" * 4096}).json()["id"]
    assert sign_in(client, "ana", "x" * 4096).status_code == 200
    sign_in(client, "admin", PASSWORD)
    assert client.post(f"/api/admin/users/{ana}/reset-password", json={"password": "x" * 5000}).status_code == 400
