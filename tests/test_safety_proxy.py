"""Nobody chooses their own address by sending X-Forwarded-For, except through a proxy that we were told to trust."""
from __future__ import annotations

from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from eviforge import cli, serving
from eviforge.api.main import create_app
from eviforge.api.routes import auth


class Started(BaseException):
    """Ends a command where its server would begin to listen. The commands turn every ordinary error into a sentence."""


@pytest.fixture(params=["api", "serve"])
def options(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """What the command tells uvicorn."""
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "ADMIN_PASSWORD": "a-long-password", "REDIS_URL": "redis://127.0.0.1:0/0",
                        "LOGIN_RATE_LIMIT": 5, "LOGIN_RATE_WINDOW_SECONDS": 10**9, "BIND_HOST": "127.0.0.1", "BIND_PORT": 8000}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
    monkeypatch.setattr(auth, "_MEM_RATE_LIMIT", {})
    monkeypatch.setattr(cli, "_assert_bind_available", lambda *_: None)
    monkeypatch.setattr(serving, "assert_bind_available", lambda *_: None)

    def start(_app, **more):
        raise Started(more)

    def told() -> dict:
        with monkeypatch.context() as patch, pytest.raises(Started) as stopped:
            patch.setattr(uvicorn, "run", start)
            patch.setattr(uvicorn, "Config", start)
            CliRunner().invoke(cli.app, [request.param], catch_exceptions=False)
        return {name: value for name, value in stopped.value.args[0].items() if "proxy" in name or "forwarded" in name}

    return told


@pytest.mark.parametrize(("proxy", "last"), [(None, 429), ("0", 429), ("1", 401)])
def test_only_a_proxy_that_we_trust_names_the_visitor(options, monkeypatch: pytest.MonkeyPatch, proxy: str | None, last: int) -> None:
    monkeypatch.delenv("EVIFORGE_TRUST_PROXY", raising=False)
    if proxy:
        monkeypatch.setenv("EVIFORGE_TRUST_PROXY", proxy)
    server = uvicorn.Config(create_app(), log_config=None, **options())
    server.load()
    with TestClient(server.loaded_app, client=("127.0.0.1", 50000), headers={"Origin": "http://testserver"}) as client:
        tried = [client.post("/api/auth/token", data={"username": "admin", "password": "wrong"}, headers={"X-Forwarded-For": f"203.0.113.{turn}"}).status_code for turn in range(6)]
    assert tried == [401] * 5 + [last]
