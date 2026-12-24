from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT, load_settings


@pytest.fixture()
def look(tmp_path: Path) -> Callable[..., dict]:
    """Runs one module on one file, given as a path or as a name with its contents."""

    def run(module: type, file: Path | tuple[str, bytes], **options) -> dict:
        if isinstance(file, tuple):
            name, content = file
            file = tmp_path / name
            file.write_bytes(content)
        return module().look(file, tmp_path / "found" / file.name, **options)

    return run


class Case:
    """A case on a server of its own, used the way the pages use it."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.id = client.post("/api/cases", json={"name": "Test"}).json()["id"]
        self.folder = load_settings().vault_dir / self.id / "artifacts"

    def add(self, name: str, content: bytes) -> str:
        return self.client.post(f"/api/cases/{self.id}/evidence/upload", files={"file": (name, content)}).json()["id"]

    def run(self, module: str, evidence_id: str | None = None, **params) -> dict:
        job = self.client.post(f"/api/cases/{self.id}/jobs", json={"module": module, "evidence_id": evidence_id, "params": params}).json()
        for _ in range(200):
            job = self.client.get(f"/api/jobs/{job['id']}").json()
            if job["status"] in {"COMPLETED", "FAILED"}:
                return job
            time.sleep(0.05)
        raise AssertionError(f"{module} did not finish")

    def result(self, module: str, evidence_id: str) -> dict:
        return json.loads((self.folder / module / f"{evidence_id}.json").read_text(encoding="utf-8"))

    def recovered(self, module: str, evidence_id: str) -> list[str]:
        return sorted(path.name for path in (self.folder / module / evidence_id).rglob("*") if path.is_file())


@pytest.fixture()
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("EVIFORGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EVIFORGE_JOB_EXECUTION", "inline")
    monkeypatch.setenv("EVIFORGE_LOGIN_RATE_LIMIT", "0")
    monkeypatch.setenv("EVIFORGE_ADMIN_PASSWORD", "test-password-12345")
    with TestClient(create_app()) as client:
        client.post("/api/auth/ack", json={"text": ACK_TEXT, "actor": "pytest"})
        client.post("/api/auth/token", data={"username": "admin", "password": "test-password-12345"})
        yield Case(client)
