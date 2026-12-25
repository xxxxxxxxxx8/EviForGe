from __future__ import annotations

import os
from pathlib import Path

from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT


def test_dotenv_bootstraps_admin_login(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "data"
    vault_dir = tmp_path / "vault"
    db_path = tmp_path / "eviforge.sqlite"

    dotenv = "\n".join(
        [
            f"EVIFORGE_DATA_DIR={data_dir.as_posix()}",
            f"EVIFORGE_VAULT_DIR={vault_dir.as_posix()}",
            f"EVIFORGE_DATABASE_URL=sqlite:///{db_path.as_posix()}",
            "EVIFORGE_REDIS_URL=redis://127.0.0.1:0/0",
            "EVIFORGE_LOGIN_RATE_LIMIT=0",
            "EVIFORGE_ADMIN_USERNAME=admin",
            "EVIFORGE_ADMIN_PASSWORD=admin",
        ]
    )
    (tmp_path / ".env").write_text(dotenv + "\n", encoding="utf-8")

    for key in [
        "EVIFORGE_DATA_DIR",
        "EVIFORGE_VAULT_DIR",
        "EVIFORGE_DATABASE_URL",
        "EVIFORGE_REDIS_URL",
        "EVIFORGE_LOGIN_RATE_LIMIT",
        "EVIFORGE_ADMIN_USERNAME",
        "EVIFORGE_ADMIN_PASSWORD",
    ]:
        # Set and removed again, so that pytest also takes back what the file sets.
        monkeypatch.setenv(key, "")
        monkeypatch.delenv(key)
    monkeypatch.chdir(tmp_path)

    app = create_app()
    with TestClient(app) as client:
        r = client.post(
            "/api/auth/token",
            data={"username": "admin", "password": "admin"},
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert r.status_code == 200

        assert client.get("/web/admin", follow_redirects=False).headers["location"] == "/web/ack?next=/web/admin"
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        r = client.get("/web/admin")
        assert r.status_code == 200
        assert "<h1>Settings</h1>" in r.text


def test_nothing_of_that_is_left_for_the_next_test() -> None:
    assert "EVIFORGE_VAULT_DIR" not in os.environ and "EVIFORGE_REDIS_URL" not in os.environ
