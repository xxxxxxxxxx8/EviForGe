"""When a case is deleted, nothing of it stays behind: no file, no row, and no word in the database or in the log."""
from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.jobs import enqueue_job
from eviforge.core.models import Case, JobStatus

PASSWORD = "test-password-12345"


@pytest.fixture()
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A case where every place that takes words got the word zebra4711."""
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.setattr("eviforge.api.routes.cases.execute_job_inline", lambda job, **_: None)
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        number = client.post("/api/cases", json={"name": "Over and done"}).json()["id"]
        place = f"/api/cases/{number}"
        client.post(f"{place}/evidence/upload", files={"file": ("zebra4711.txt", b"write to zebra4711@bakery.example")}).raise_for_status()
        for path, body in (("/findings", {"title": "zebra4711"}), ("/timeline", {"what": "zebra4711", "time": "2026-01-01T10:00:00Z"}), ("/iocs/", {"value": "zebra4711.example"}),
                           ("/osint/actions", {"provider": "zebra4711", "action_type": "delete"})):
            client.post(place + path, json=body).raise_for_status()
        yield SimpleNamespace(client=client, id=number, place=place, vault=tmp_path / "vault", data=tmp_path, delete=lambda: client.request("DELETE", place, json={"name": "Over and done"}))


def _job(case: SimpleNamespace, status: JobStatus) -> str:
    with create_session_factory(load_settings().database_url)() as session:
        job = enqueue_job(session, load_settings(), case.id, "timeline", {"actor": "admin"})
        job.status = status
        session.commit()
        return job.id


def test_no_word_of_the_case_is_left(case: SimpleNamespace) -> None:
    assert any(b"zebra4711" in path.read_bytes() for path in case.data.glob("eviforge.db*"))
    assert case.delete().json() == {"deleted": case.id, "left_over": False}
    assert not any(b"zebra4711" in path.read_bytes().lower() for path in case.data.rglob("*") if path.is_file())
    assert not [path for path in case.data.rglob("*") if case.id in path.name]
    page = case.client.get("/web/admin").text
    assert "Deleted the case “Over and done”" in page and "zebra4711" not in page


def test_a_case_that_is_being_examined_stays_whole(case: SimpleNamespace) -> None:
    _job(case, JobStatus.RUNNING)
    waiting = _job(case, JobStatus.PENDING)
    assert case.delete().status_code == 409
    assert case.client.get(f"/api/jobs/{waiting}").json()["status"] == "PENDING"
    assert len(case.client.get(f"{case.place}/evidence").json()) == 1 and (case.vault / case.id).is_dir()


def test_a_waiting_job_cannot_begin_while_its_case_goes(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    from eviforge.worker import ensure_modules_registered, execute_module_task

    ensure_modules_registered()
    job, rename, said = _job(case, JobStatus.PENDING), Path.rename, []
    worker = threading.Thread(target=lambda: said.append(execute_module_task(job)["status"]))

    def renamed(path: Path, target: Path) -> Path:
        worker.start()
        time.sleep(0.3)
        return rename(path, target)

    monkeypatch.setattr(Path, "rename", renamed)
    assert case.delete().status_code == 200
    worker.join()
    assert said == ["taken"] and not list(case.vault.iterdir())


def test_the_next_start_finishes_what_a_killed_server_began(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    other = case.client.post("/api/cases", json={"name": "Still needed"}).json()["id"]
    with monkeypatch.context() as patch:
        patch.setattr("eviforge.core.removal.shutil.rmtree", lambda *_, **__: None)
        assert case.delete().json()["left_over"] is True
    (case.vault / other).rename(case.vault / f"deleted-{other}")
    with TestClient(create_app()):
        assert [path.name for path in case.vault.iterdir()] == [other]


def test_nothing_is_lost_when_the_database_refuses(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    from eviforge.core.removal import remove_case

    def full() -> None:
        raise OSError("database or disk is full")

    with create_session_factory(load_settings().database_url)() as session:
        monkeypatch.setattr(session, "commit", full)
        with pytest.raises(OSError):
            remove_case(session, load_settings(), session.get(Case, case.id))
    evidence = case.client.get(f"{case.place}/evidence").json()
    assert case.client.get(f"{case.place}/evidence/{evidence[0]['id']}/download").content == b"write to zebra4711@bakery.example"
