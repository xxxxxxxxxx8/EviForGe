"""A job that waits is not forgotten, even when Redis is."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from redis import RedisError

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core import jobs
from eviforge.core.db import create_session_factory
from eviforge.core.models import Job

PASSWORD = "test-password-12345"


class Queue:
    """As much of the queue in Redis as we ask for."""

    def __init__(self) -> None:
        self.waiting, self.started = {}, {}
        self.started_job_registry = SimpleNamespace(get_job_ids=lambda: list(self.started))

    def get_job_ids(self) -> list[str]:
        return list(self.waiting)

    def enqueue(self, _task: str, job_id: str, job_timeout: str) -> SimpleNamespace:
        number = f"rq-{len(self.waiting) + len(self.started) + 1}-{job_id}"
        self.waiting[number] = job_id
        return SimpleNamespace(id=number)


@pytest.fixture()
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        number = client.post("/api/cases", json={"name": "Waiting"}).json()["id"]
        monkeypatch.setenv("EVIFORGE_JOB_EXECUTION", "queue")
        redis = Queue()
        monkeypatch.setattr(jobs, "_queue", lambda settings, mode: redis)
        yield SimpleNamespace(client=client, redis=redis, start=lambda: client.post(f"/api/cases/{number}/jobs", json={"module": "timeline"}).json()["id"])


def test_what_redis_forgot_is_handed_over_again(case: SimpleNamespace) -> None:
    forgotten, waiting, started = (case.start() for _ in range(3))
    for number, job in list(case.redis.waiting.items()):
        if job == forgotten:
            del case.redis.waiting[number]
        if job == started:
            case.redis.started[number] = case.redis.waiting.pop(number)
    jobs.hand_over()
    jobs.hand_over()
    assert sorted(case.redis.waiting.values()) == sorted([forgotten, waiting]) and list(case.redis.started.values()) == [started]


def test_a_job_that_never_reached_redis_is_handed_over(case: SimpleNamespace) -> None:
    job = case.start()
    case.redis.waiting.clear()
    with create_session_factory(load_settings().database_url)() as session:
        session.get(Job, job).rq_job_id = None
        session.commit()
    jobs.resume()
    assert list(case.redis.waiting.values()) == [job]


def test_without_redis_our_own_process_takes_over(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    from eviforge.worker import run_waiting

    job = case.start()
    monkeypatch.setenv("EVIFORGE_JOB_EXECUTION", "inline")
    monkeypatch.setattr(jobs, "_queue", lambda settings, mode: None)
    monkeypatch.setattr(jobs, "execute_job_inline", lambda job_id: run_waiting())
    jobs.resume()
    assert case.client.get(f"/api/jobs/{job}").json()["status"] == "COMPLETED"


def test_jobs_wait_while_redis_does_not_answer(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    def silent(*_):
        raise RedisError("Connection refused")

    job = case.start()
    monkeypatch.setattr(jobs, "_queue", silent)
    jobs.resume()
    assert case.client.get(f"/api/jobs/{job}").json()["status"] == "PENDING"
    assert "The jobs have to wait. Connection refused" in caplog.text
