"""The page about the API comes from this server alone, and it knows every address."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app()) as client:
        yield client


def test_nothing_on_the_page_comes_from_elsewhere(client: TestClient) -> None:
    answer = client.get("/api/docs")
    assert answer.status_code == 200 and "default-src 'self'" in answer.headers["content-security-policy"]
    assert not re.findall(r"""(?:src|href|url)\s*[=(]\s*["']?(?:https?:)?//""", answer.text)
    assert client.get("/api/redoc").status_code == 404


def test_every_address_is_explained(client: TestClient) -> None:
    page, api = client.get("/api/docs").text, client.get("/api/openapi.json").json()
    known = [f"<code>{method.upper()} {path}</code>" for path, methods in api["paths"].items() for method in methods]
    assert len(known) > 50 and [call for call in known if call not in page] == []


def test_a_request_says_what_it_takes(client: TestClient) -> None:
    fields = dict(re.findall(r"<dt><code>(.*?)</code></dt><dd>(.*?)</dd>", client.get("/api/docs").text.partition("POST /api/cases/{case_id}/findings</code>")[2].partition("</dl>")[0]))
    assert fields == {"title": "text, at most 500 characters, needed", "severity": "low or medium or high or critical", "why": "text, at most 20,000 characters", "evidence_id": "text", "time": "time"}
    assert "<dt><code>file</code></dt><dd>file, needed</dd>" in client.get("/api/docs").text
