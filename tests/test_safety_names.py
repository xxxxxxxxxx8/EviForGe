"""An uploaded file keeps its name. What is invisible in it may be a trick, and then somebody has to say so."""
from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "a-long-password"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        yield client


def _upload(client: TestClient, name: str) -> tuple[str, dict]:
    place = f"/api/cases/{client.post('/api/cases', json={'name': 'Names'}).json()['id']}"
    answer = client.post(f"{place}/evidence/upload", files={"file": (name, b"plain text")})
    answer.raise_for_status()
    return place, answer.json()


@pytest.mark.parametrize("name", [
    "Screenshot 2026-03-14 at 2.11.09\u202fPM.png",
    "報告\u3000書.pdf",
    "می\u200cخواهم.txt",
    "👩\u200d🔬.png",
    "Bericht\u00a02026.pdf",
])
def test_an_uploaded_file_keeps_its_name(client: TestClient, name: str) -> None:
    place, exhibit = _upload(client, name)
    assert exhibit["name"] == name
    download = client.get(f"{place}/evidence/{exhibit['id']}/download")
    assert download.content == b"plain text" and download.headers["content-disposition"].isascii()


def test_a_name_that_reads_backwards_is_noticed(client: TestClient) -> None:
    place, exhibit = _upload(client, "invoice\u202efdp.exe")
    job = client.post(f"{place}/jobs", json={"module": "triage", "evidence_id": exhibit["id"]}).json()["id"]
    for _ in range(1200):
        if client.get(f"/api/jobs/{job}").json()["status"] in {"COMPLETED", "FAILED"}:
            break
        time.sleep(0.05)
    found = [(item["severity"], item["title"], item["why"]) for item in client.get(f"{place}/findings").json()["findings"]]
    assert found == [("high", "invoice<U+202E>fdp.exe hides what it is", "Look closely at the name: a hidden character makes part of the name read backwards.")]


def test_characters_that_steer_a_terminal_go(client: TestClient) -> None:
    assert _upload(client, "a\x1b[31m\x7f\x85b.txt")[1]["name"] == "a[31mb.txt"
