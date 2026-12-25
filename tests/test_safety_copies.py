"""A result is worth nothing when the file it came from is not the one that was added."""
from __future__ import annotations

import os
import time
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.models import Evidence
from eviforge.core.verify import check_export
from eviforge.core.workspace import Workspace

PASSWORD = "test-password-12345"


@pytest.fixture()
def exhibit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        case = client.post("/api/cases", json={"name": "Copies"}).json()["id"]
        number = client.post(f"/api/cases/{case}/evidence/upload", files={"file": ("mail.txt", b"write to honest@bakery.example")}).json()["id"]
        yield SimpleNamespace(client=client, case=f"/api/cases/{case}", id=number, copy=tmp_path / "vault" / case / "evidence" / number / "mail.txt")


def _plant(exhibit: SimpleNamespace) -> None:
    exhibit.copy.chmod(0o600)
    exhibit.copy.write_bytes(b"write to planted@evil.example")


def _run(exhibit: SimpleNamespace, module: str) -> dict:
    number = exhibit.client.post(f"{exhibit.case}/jobs", json={"module": module, "evidence_id": exhibit.id}).json()["id"]
    for _ in range(200):
        job = exhibit.client.get(f"/api/jobs/{number}").json()
        if job["status"] in {"COMPLETED", "FAILED"}:
            return job
        time.sleep(0.05)
    raise AssertionError(f"{module} did not finish")


def _changes(exhibit: SimpleNamespace) -> list[dict]:
    return [entry for entry in exhibit.client.get(f"{exhibit.case}/custody").json()["entries"] if entry["action"] == "evidence.changed"]


def _findings(exhibit: SimpleNamespace) -> list[tuple[str, str]]:
    return [(item["severity"], item["title"]) for item in exhibit.client.get(f"{exhibit.case}/findings").json()["findings"]]


def _remember(exhibit: SimpleNamespace, checked: str | None) -> None:
    with create_session_factory(load_settings().database_url)() as session:
        session.get(Evidence, exhibit.id).checked = checked
        session.commit()


def test_a_changed_copy_is_reported_and_not_examined(exhibit: SimpleNamespace) -> None:
    _plant(exhibit)
    for module in ("bulk", "strings"):
        job = _run(exhibit, module)
        assert job["status"] == "FAILED" and "is not the file that was added" in job["error"]
    assert _findings(exhibit) == [("critical", "mail.txt is not the file that was added")]
    assert len(_changes(exhibit)) == 1
    assert exhibit.client.get(f"{exhibit.case}/custody").json()["whole"]
    assert not exhibit.client.get(f"{exhibit.case}/search?q=planted@evil").json()["values"]


def test_a_changed_copy_is_not_handed_out(exhibit: SimpleNamespace) -> None:
    download = f"{exhibit.case}/evidence/{exhibit.id}/download"
    assert exhibit.client.get(download).status_code == 200
    _plant(exhibit)
    answer = exhibit.client.get(download)
    assert answer.status_code == 409 and b"planted" not in answer.content
    assert len(_changes(exhibit)) == 1


def test_a_copy_is_only_read_again_when_something_touched_it(exhibit: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    from eviforge.core import copies

    read = []
    monkeypatch.setattr(copies, "calculate_hashes", lambda path, hashes=copies.calculate_hashes: read.append(path) or hashes(path))
    assert _run(exhibit, "bulk")["status"] == "COMPLETED" and not read
    os.utime(exhibit.copy, (0, 0))
    assert _run(exhibit, "bulk")["status"] == _run(exhibit, "strings")["status"] == "COMPLETED" and len(read) == 1
    # Evidence from an older version was never looked at in this way.
    _remember(exhibit, None)
    assert _run(exhibit, "bulk")["status"] == _run(exhibit, "strings")["status"] == "COMPLETED" and len(read) == 2
    assert not _findings(exhibit) and not _changes(exhibit)


def test_verify_finds_what_the_file_system_did_not_notice(exhibit: SimpleNamespace) -> None:
    from eviforge.core.ingest import state_of

    with create_session_factory(load_settings().database_url)() as session:
        sha256 = session.get(Evidence, exhibit.id).sha256
    _plant(exhibit)
    _remember(exhibit, f"{state_of(exhibit.copy)} {sha256}")
    assert _run(exhibit, "verify")["result_preview"]["integrity_ok"] is False
    assert len(_changes(exhibit)) == 1
    assert _run(exhibit, "bulk")["status"] == "FAILED"


def test_an_export_with_a_changed_copy_says_so(exhibit: SimpleNamespace, tmp_path: Path) -> None:
    _plant(exhibit)
    pack = Workspace(user="sam").export(exhibit.case.rsplit("/", 1)[1], tmp_path / "case.zip", evidence=True)["path"]
    with zipfile.ZipFile(pack) as files:
        assert "mail.txt is not the file that was added" in files.read("report.html").decode()
        assert files.read("chain_of_custody.log").count(b'"action":"evidence.changed"') == 1
    files, log, exhibits = check_export(pack)
    assert not files.problems and not log.problems
    assert exhibits.problems == ["Exhibit 1, mail.txt, is not the file that was added to the case"]


def test_a_missing_copy_is_told_as_well(exhibit: SimpleNamespace) -> None:
    exhibit.copy.unlink()
    assert exhibit.client.post(f"{exhibit.case}/examine").status_code == 200
    assert "gone" in _run(exhibit, "inventory")["error"]
