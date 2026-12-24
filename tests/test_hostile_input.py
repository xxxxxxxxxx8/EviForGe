from __future__ import annotations

import resource
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

TRAP = "<img src=x onerror=alert(1)>.txt"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("EVIFORGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EVIFORGE_JOB_EXECUTION", "inline")
    monkeypatch.setenv("EVIFORGE_LOGIN_RATE_LIMIT", "0")
    monkeypatch.setenv("EVIFORGE_ADMIN_PASSWORD", "test-password-12345")
    with TestClient(create_app()) as c:
        c.post("/api/auth/ack", json={"text": ACK_TEXT, "actor": "pytest"})
        c.post("/api/auth/token", data={"username": "admin", "password": "test-password-12345"})
        yield c


@pytest.mark.parametrize("page", ["/web/login", "/web/ack"])
@pytest.mark.parametrize(
    ("asked", "used"),
    [
        ("/web/cases/1?tab=jobs", "/web/cases/1?tab=jobs"),
        ("javascript:alert(1)", "/web"),
        ("https://evil.example", "/web"),
        ("//evil.example", "/web"),
        ("/\\evil.example", "/web"),
        ("/\t/evil.example", "/web"),
        ("", "/web"),
    ],
)
def test_next_page_stays_on_this_site(client: TestClient, page: str, asked: str, used: str) -> None:
    html = client.get(page, params={"next": asked}).text
    assert f'data-next="{used}"' in html
    assert "evil.example" not in html
    assert "alert(1)" not in html


def _run(client: TestClient, case_id: str, module: str, evidence_id: str | None = None) -> dict:
    job = client.post(f"/api/cases/{case_id}/jobs", json={"module": module, "evidence_id": evidence_id}).json()
    for _ in range(50):
        found = client.get(f"/api/jobs/{job['id']}").json()
        if found["status"] in {"COMPLETED", "FAILED"}:
            return found
        time.sleep(0.1)
    raise AssertionError(f"{module} did not finish")


def test_report_shows_a_hostile_file_name_as_text(client: TestClient) -> None:
    case_id = client.post("/api/cases", json={"name": "<script>alert(1)</script>"}).json()["id"]
    client.post(f"/api/cases/{case_id}/evidence/upload", files={"file": (TRAP, b"x")}).raise_for_status()

    job = _run(client, case_id, "report")
    assert job["status"] == "COMPLETED"
    report = client.get(f"/api/artifacts/{case_id}/{job['output_files'][0]}").text
    assert "&lt;img src=x onerror=alert(1)&gt;.txt" in report
    assert "<img" not in report
    assert "<script" not in report


def test_a_job_does_not_limit_the_server(client: TestClient) -> None:
    before = resource.getrlimit(resource.RLIMIT_CPU), resource.getrlimit(resource.RLIMIT_AS)
    case_id = client.post("/api/cases", json={"name": "Limits"}).json()["id"]
    evidence = client.post(f"/api/cases/{case_id}/evidence/upload", files={"file": ("a.txt", b"a")}).json()

    assert _run(client, case_id, "verify", evidence["id"])["status"] == "COMPLETED"
    assert before == (resource.getrlimit(resource.RLIMIT_CPU), resource.getrlimit(resource.RLIMIT_AS))
