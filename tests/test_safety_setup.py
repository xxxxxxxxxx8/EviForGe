"""The page for the first account is of no use to anybody who comes later."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import load_settings
from eviforge.core.auth import new_user
from eviforge.core.db import create_session_factory


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "SETUP_TOKEN": "a-code-for-the-first-one"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.delenv("EVIFORGE_ADMIN_PASSWORD", raising=False)
    with TestClient(create_app()) as client:
        yield client


def test_the_setup_page_closes_behind_the_first_account(client: TestClient) -> None:
    link = "/web/setup?token=a-code-for-the-first-one"
    assert 'id="setUp"' in client.get(link).text
    client.post("/api/auth/bootstrap", json={"username": "mara", "password": "a-long-password", "setup_token": "a-code-for-the-first-one"}).raise_for_status()
    page = client.get(link).text
    assert 'id="signIn"' in page and 'id="setUp"' not in page and "a-code-for" not in page


def test_an_account_from_the_command_line_opens_the_pages(client: TestClient) -> None:
    assert client.get("/web").url.path == "/web/setup"
    with create_session_factory(load_settings().database_url)() as session:
        new_user(session, "mara", "a-long-password", "admin")
        session.commit()
    assert 'id="signIn"' in client.get("/web").text
    assert client.get("/web").url.path == "/web/login"
