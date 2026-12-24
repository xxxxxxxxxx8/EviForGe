"""A new person starts the server without any settings and still gets in, and nobody else does."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import load_settings
from eviforge.core.auth import new_user, setup_code
from eviforge.core.db import create_session_factory
from eviforge.core.models import User

ACCOUNT = {"username": "mara", "password": "correct horse battery"}


@pytest.fixture(autouse=True)
def fresh_computer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for name in ("ADMIN_USERNAME", "ADMIN_PASSWORD", "SETUP_TOKEN", "SETUP_ENABLED", "SECRET_KEY", "REDIS_URL", "DATABASE_URL", "VAULT_DIR", "BIND_HOST", "BIND_PORT"):
        monkeypatch.delenv(f"EVIFORGE_{name}", raising=False)
    monkeypatch.setenv("EVIFORGE_DATA_DIR", str(tmp_path / "data"))


def printed(capsys) -> str:
    lines = [line for line in capsys.readouterr().err.splitlines() if line.startswith("First start")]
    assert len(lines) <= 1
    return lines[0] if lines else ""


def code_in(line: str) -> str:
    return re.search(r"http://127\.0\.0\.1:8000/web/setup\?token=([\w-]{32})$", line).group(1)


def test_the_printed_address_makes_the_first_account_once(capsys) -> None:
    with TestClient(create_app()) as client:
        code = code_in(printed(capsys))
        assert client.get("/web", follow_redirects=False).headers["location"] == "/web/setup"
        status = client.get("/api/auth/bootstrap/status").json()
        assert status["setup_required"] and status["setup_token_required"] and code not in str(status)
        assert client.post("/api/auth/token", data=ACCOUNT).status_code == 503

        for wrong in (None, "", "guess", "ключ", code[:-1], code.swapcase()):
            answer = client.post("/api/auth/bootstrap", json={**ACCOUNT, "setup_token": wrong})
            assert (answer.status_code, answer.json()["detail"]["error"]) == (403, "invalid_setup_token")
        assert client.post("/api/auth/bootstrap", json={**ACCOUNT, "password": "short", "setup_token": code}).status_code == 400

        assert client.post("/api/auth/bootstrap", json={**ACCOUNT, "setup_token": code}).json() == {"ok": True, "username": "mara", "role": "admin"}
        again = client.post("/api/auth/bootstrap", json={"username": "eve", "password": "correct horse battery", "setup_token": code})
        assert again.status_code == 409 and setup_code() is None
        assert client.post("/api/auth/token", data=ACCOUNT).status_code == 200
    with TestClient(create_app()):
        assert not printed(capsys)


def test_every_start_has_its_own_code_and_the_whole_address_fits_too(capsys, monkeypatch) -> None:
    with TestClient(create_app()):
        old = code_in(printed(capsys))
    with TestClient(create_app()) as client:
        line = printed(capsys)
        assert code_in(line) != old
        assert client.post("/api/auth/bootstrap", json={**ACCOUNT, "setup_token": old}).status_code == 403
        assert client.post("/api/auth/bootstrap", json={**ACCOUNT, "setup_token": line.rsplit(" ", 1)[-1]}).status_code == 200


def test_the_address_follows_the_settings(capsys, monkeypatch) -> None:
    monkeypatch.setenv("EVIFORGE_BIND_HOST", "0.0.0.0")
    monkeypatch.setenv("EVIFORGE_BIND_PORT", "8143")
    with TestClient(create_app()):
        assert "http://127.0.0.1:8143/web/setup?token=" in printed(capsys)
    monkeypatch.setenv("EVIFORGE_BIND_HOST", "::1")
    assert load_settings().address == "http://[::1]:8143"
    for wrong in ("http", "0", "70000", "80.0"):
        monkeypatch.setenv("EVIFORGE_BIND_PORT", wrong)
        with pytest.raises(ValueError, match="EVIFORGE_BIND_PORT has to be a number"):
            load_settings()


def test_a_chosen_code_is_never_printed(capsys, monkeypatch) -> None:
    monkeypatch.setenv("EVIFORGE_SETUP_TOKEN", "chosen-by-the-owner")
    with TestClient(create_app()) as client:
        line = printed(capsys)
        assert "EVIFORGE_SETUP_TOKEN" in line and line.endswith("/web/setup") and "chosen-by" not in line
        assert client.post("/api/auth/bootstrap", json={**ACCOUNT, "setup_token": "chosen-by-the-owner"}).status_code == 200


def test_with_a_password_from_outside_there_is_nothing_to_set_up(capsys, monkeypatch) -> None:
    monkeypatch.setenv("EVIFORGE_ADMIN_PASSWORD", "from the environment")
    with TestClient(create_app()) as client:
        assert not printed(capsys) and setup_code() is None
        assert client.post("/api/auth/token", data={"username": "admin", "password": "from the environment"}).status_code == 200


def test_an_account_from_the_command_line_ends_the_setup(capsys) -> None:
    with TestClient(create_app()) as client:
        code = code_in(printed(capsys))
        with create_session_factory(load_settings().database_url)() as session:
            new_user(session, "admin", "correct horse battery", "viewer")
            session.commit()
        assert client.post("/api/auth/bootstrap", json={**ACCOUNT, "setup_token": code}).status_code == 409
        assert client.get("/web", follow_redirects=False).headers["location"].startswith("/web/login")
    with TestClient(create_app()), create_session_factory(load_settings().database_url)() as session:
        assert session.query(User).filter_by(username="admin").one().role == "viewer", "without a configured password no account changes at a start"
