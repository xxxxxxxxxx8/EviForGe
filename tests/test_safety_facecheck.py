"""The key for FaceCheck goes to the address that somebody entered and to no other, and nobody gets to see it."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app

PASSWORD, KEY = "test-password-12345", "the-key-of-the-owner"


@pytest.fixture()
def service():
    """Two servers of our own. The first one answers as the test wants, and both remember who sent the key."""
    asked: list[tuple[str, str | None]] = []
    first = SimpleNamespace(status=200, asked=asked)

    class Second(BaseHTTPRequestHandler):
        name = "second"

        def do_GET(self) -> None:
            asked.append((self.name, self.headers.get("X-API-Key")))
            self.send_response(first.status if self.name == "first" else 200)
            self.send_header("Location", f"http://127.0.0.1:{servers[1].server_port}/taken")
            self.end_headers()

        def log_message(self, *_) -> None:
            pass

    servers = [ThreadingHTTPServer(("127.0.0.1", 0), kind) for kind in (type("First", (Second,), {"name": "first"}), Second)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    first.address = f"127.0.0.1:{servers[0].server_port}/health"
    yield first
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def ask(service: SimpleNamespace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0,
                        "ENABLE_FACECHECK_SERVICE": 1, "FACECHECK_API_URL": f"http://owner:secret@{service.address}?token=secret", "FACECHECK_API_KEY": KEY}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        yield lambda: client.get("/web/osint/tools-data")


def test_the_service_counts_when_it_answers(ask, service: SimpleNamespace) -> None:
    [found] = ask().json()["services"]
    assert (found["available"], found["url"], found["details"]) == (True, f"http://{service.address}", "HTTP 200")
    assert service.asked == [("first", KEY)]


def test_the_key_does_not_follow_a_redirect(ask, service: SimpleNamespace) -> None:
    service.status = 302
    [found] = ask().json()["services"]
    assert service.asked == [("first", KEY)]
    assert found["available"] is False and "sends us to another address" in found["details"]


def test_nobody_reads_the_secrets_in_the_address(ask, monkeypatch: pytest.MonkeyPatch) -> None:
    assert "secret" not in ask().text
    monkeypatch.setenv("EVIFORGE_FACECHECK_API_URL", "http://owner:secret@127.0.0.1:1/health?token=secret")
    answer = ask()
    assert answer.json()["services"][0]["reason"] == "probe_failed" and "secret" not in answer.text and KEY not in answer.text
