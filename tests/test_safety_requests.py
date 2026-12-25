"""How much the server reads, and from whom."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "test-password-12345"
MB = 1 << 20
UPLOAD = "multipart/form-data; boundary=b"
A_FILE = b'--b\r\nContent-Disposition: form-data; name="file"; filename="long.bin"\r\n\r\n'


@pytest.fixture()
def admin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app()) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        yield client


@pytest.fixture()
def case_id(admin: TestClient) -> str:
    return admin.post("/api/cases", json={"name": "Test"}).json()["id"]


def _send(client: TestClient, path: str, kind: str, start: bytes = b"", megabytes: int = 50, length: bool = True) -> tuple[int, int]:
    """Send a long request piece by piece. Returns the status and how many pieces the server took."""
    taken, status = 0, 0
    headers = [(b"host", b"testserver"), (b"origin", b"http://testserver"), (b"content-type", kind.encode())]
    headers += [(b"cookie", f"{name}={value}".encode()) for name, value in client.cookies.items()]
    headers += [(b"content-length", str(megabytes * MB).encode())] if length else []

    async def receive() -> dict:
        nonlocal taken
        taken += 1
        return {"type": "http.request", "body": (start if taken == 1 else b"").ljust(MB, b"x"), "more_body": taken < megabytes}

    async def send(message: dict) -> None:
        nonlocal status
        status = message.get("status", status)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "headers": headers, "client": ("127.0.0.1", 50000), "server": ("testserver", 80), "state": {}}
    asyncio.run(client.app(scope, receive, send))
    return status, taken


def test_nothing_is_read_before_somebody_signs_in(admin: TestClient, case_id: str) -> None:
    visitor = TestClient(admin.app)
    assert _send(visitor, "/api/cases", "application/json") == (401, 0)
    assert _send(visitor, f"/api/cases/{case_id}/evidence/upload", UPLOAD, A_FILE) == (401, 0)
    assert _send(visitor, "/api/cases", "application/json", length=False) == (401, 0)


def test_only_files_may_be_long(admin: TestClient) -> None:
    for path, kind in (("/api/cases", "application/json"), ("/api/auth/token", "application/x-www-form-urlencoded")):
        assert _send(admin, path, kind) == (413, 0)
        status, taken = _send(admin, path, kind, length=False)
        assert status == 413 and taken <= 2


def test_a_viewer_cannot_send_files(admin: TestClient, case_id: str) -> None:
    admin.post("/api/admin/users", json={"username": "reader", "password": PASSWORD, "role": "viewer"}).raise_for_status()
    viewer = TestClient(admin.app)
    viewer.post("/api/auth/token", data={"username": "reader", "password": PASSWORD}).raise_for_status()
    assert _send(viewer, f"/api/cases/{case_id}/evidence/upload", UPLOAD, A_FILE) == (403, 0)


def test_files_have_the_limit_from_the_settings(admin: TestClient, case_id: str, tmp_path: Path) -> None:
    admin.patch("/api/admin/settings", json={"values": {"max_upload_bytes": 3 * MB}}).raise_for_status()
    upload = f"/api/cases/{case_id}/evidence/upload"
    assert admin.post(upload, files={"file": ("fits.bin", b"x" * 3 * MB)}).status_code == 200
    answer = admin.post(upload, files={"file": ("long.bin", b"x" * 5 * MB)})
    assert answer.status_code == 413 and "3,145,728" in answer.json()["detail"]
    status, taken = _send(admin, upload, UPLOAD, A_FILE, length=False)
    assert status == 413 and taken <= 5
    assert not list((tmp_path / "uploads").iterdir())
