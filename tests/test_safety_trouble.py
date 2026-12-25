"""When something does not work, the answer says what and not where on the server it lies."""
from __future__ import annotations

import errno
import shutil
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "test-password-12345"
FULL = "The disk of the server is full. Make room on it and try again"


@pytest.fixture()
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.setattr("eviforge.api.routes.cases.execute_job_inline", lambda job, **_: None)
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        number = client.post("/api/cases", json={"name": "Trouble"}).json()["id"]
        yield SimpleNamespace(client=client, id=number, place=f"/api/cases/{number}", data=tmp_path, folder=tmp_path / "vault" / number,
                              upload=lambda name="mail.txt": client.post(f"/api/cases/{number}/evidence/upload", files={"file": (name, b"hello")}))


def _no_room(source, target, *_, **__):
    raise OSError(errno.ENOSPC, "No space left on device", str(source), None, str(target))


def test_a_full_disk_is_called_that(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "copyfile", _no_room)
    answer = case.upload()
    assert answer.status_code == 507 and answer.json()["detail"] == f"The file could not be added. {FULL}"
    assert not list((case.data / "uploads").iterdir()) and case.client.get(f"{case.place}/evidence").json() == []


@pytest.mark.parametrize(("words", "status", "told"), [("database or disk is full", 507, FULL), ("database is locked", 503, "The database does not answer")])
def test_a_database_that_cannot_write_says_why(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, words: str, status: int, told: str) -> None:
    def refuse(*_, **__):
        raise OperationalError("INSERT INTO findings …", {}, sqlite3.OperationalError(words))

    with monkeypatch.context() as patch:
        patch.setattr("eviforge.api.routes.findings.note_down", refuse)
        answer = case.client.post(f"{case.place}/findings", json={"title": "Late"})
        page = case.client.post(f"{case.place}/findings", json={"title": "Late"}, headers={"Accept": "text/html"})
    assert answer.status_code == page.status_code == status
    assert answer.json()["detail"].startswith(told) and page.text.startswith(told)


def test_without_redis_the_answer_says_so(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIFORGE_JOB_EXECUTION", "queue")
    for address in ("redis://127.0.0.1:1/0", ""):
        monkeypatch.setenv("EVIFORGE_REDIS_URL", address)
        answer = case.client.post(f"{case.place}/jobs", json={"module": "timeline"})
        assert (answer.status_code, answer.json()["detail"]) == (503, "Redis does not answer, so no module can start. Start Redis and try it again")
    assert case.client.get(f"{case.place}/jobs").json() == []


def test_an_error_names_the_file_but_not_its_folder(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_, **__):
        raise PermissionError(errno.EACCES, "Permission denied", str(case.folder / "artifacts" / "report.html"))

    monkeypatch.setattr("eviforge.modules.reports.ReportModule.run", refuse)
    answer = case.client.get(f"{case.place}/report")
    assert (answer.status_code, answer.json()["detail"]) == (500, "The server could not use one of its files. Permission denied: report.html")


def test_a_job_tells_viewers_no_paths_and_administrators_everything(case: SimpleNamespace) -> None:
    from eviforge.worker import execute_module_task

    client = case.client
    evidence = case.upload().json()["id"]

    def run(module: str) -> str:
        job = client.post(f"{case.place}/jobs", json={"module": module, "evidence_id": evidence}).json()["id"]
        execute_module_task(job)
        return job

    fine = client.get(f"/api/jobs/{run('strings')}")
    assert str(case.data) not in fine.text and fine.json()["output_files"] == [f"strings/{evidence}.json"]
    shutil.rmtree(case.folder / "evidence" / evidence)
    failed = run("strings")
    client.post("/api/admin/users", json={"username": "vic", "password": PASSWORD, "role": "viewer"}).raise_for_status()
    viewer = TestClient(client.app, headers={"Origin": "http://testserver"})
    viewer.post("/api/auth/token", data={"username": "vic", "password": PASSWORD}).raise_for_status()
    seen, whole = viewer.get(f"/api/jobs/{failed}"), client.get(f"/api/jobs/{failed}").json()
    assert seen.json()["error"] == whole["error"] == "The stored copy is gone: mail.txt"
    assert str(case.data) not in seen.text and seen.json()["stderr"] is None and "Traceback" in whole["stderr"]
    assert str(case.data) not in client.get(f"{case.place}/jobs").text + client.get(f"{case.place}/custody").text


def test_an_attachment_is_complete_or_not_there(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    def attach(name: str):
        return case.client.post(f"{case.place}/osint/actions/{action}/attachments", files={"file": (name, b"a picture")})

    def half(source, target):
        target.write(source.read(3))
        raise OSError(errno.ENOSPC, "No space left on device")

    action = case.client.post(f"{case.place}/osint/actions", json={"provider": "写" * 100, "action_type": "delete"}).json()["id"]
    with monkeypatch.context() as patch:
        patch.setattr(shutil, "copyfileobj", half)
        assert (attach("photo.png").status_code, attach("photo.png").json()["detail"]) == (507, FULL)
    assert [attach("photo.png").json()["filename"] for _ in range(2)] == ["photo.png", "2-photo.png"]
    long = attach("写" * 200 + ".png").json()["filename"]
    assert long.endswith("写.png") and len(long.encode()) <= 255
    assert sorted(path.name for path in (case.folder / "artifacts" / "osint").glob("*/*")) == sorted(["photo.png", "2-photo.png", long])
