from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jose import jwt

from eviforge.api.main import create_app
from eviforge.core.auth import PUBLIC_KEYS, secret_key


@pytest.fixture(autouse=True)
def clean_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("EVIFORGE_DATA_DIR", str(tmp_path / "data"))
    # Set first so that whatever the .env loader adds is undone after the test.
    monkeypatch.setenv("EVIFORGE_SECRET_KEY", "")
    monkeypatch.delenv("EVIFORGE_SECRET_KEY")


def test_key_from_dotenv_is_used(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("EVIFORGE_SECRET_KEY=written-in-the-env-file\n")
    assert secret_key() == "written-in-the-env-file"


@pytest.mark.parametrize("value", ["", *sorted(PUBLIC_KEYS)])
def test_missing_or_public_key_is_replaced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    monkeypatch.setenv("EVIFORGE_SECRET_KEY", value)
    key = secret_key()
    assert key not in PUBLIC_KEYS and len(key) >= 32
    assert key == secret_key() == (tmp_path / "data" / "secret.key").read_text()
    assert (tmp_path / "data" / "secret.key").stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("public_key", sorted(PUBLIC_KEYS))
def test_token_signed_with_a_public_key_is_refused(monkeypatch: pytest.MonkeyPatch, public_key: str) -> None:
    monkeypatch.setenv("EVIFORGE_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("EVIFORGE_ADMIN_PASSWORD", "test-password-12345")
    monkeypatch.setenv("EVIFORGE_LOGIN_RATE_LIMIT", "0")
    forged = jwt.encode({"sub": "admin", "exp": 4102444800}, public_key, algorithm="HS256")
    with TestClient(create_app()) as client:
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401
        page = client.get("/web/admin", cookies={"access_token": forged}, follow_redirects=False)
        assert page.status_code != 200
        login = client.post("/api/auth/token", data={"username": "admin", "password": "test-password-12345"})
        good = {"Authorization": f"Bearer {login.json()['access_token']}"}
        assert client.get("/api/auth/me", headers=good).status_code == 200
