"""A job whose process died does not stay "running" for ever, and one that is still being worked on is left alone."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core import jobs
from eviforge.core.db import create_session_factory
from eviforge.core.models import Job, JobStatus

PASSWORD = "test-password-12345"
SLOW = """
import sys, time
from pathlib import Path
from eviforge import worker
from eviforge.modules.base import ForensicModule

class Slow(ForensicModule):
    name, description, requires_evidence = "slow", "Waits until somebody lets it go on", False

    def run(self, case_id, evidence_id, **options):
        Path(sys.argv[2], "busy").touch()
        while not Path(sys.argv[2], "go on").exists():
            time.sleep(0.02)
        return {"status": "success", "summary": "Done", "findings": []}

worker.ensure_modules_registered()
worker.register_module(Slow)
print(worker.execute_module_task(sys.argv[1])["status"].value)
"""


@pytest.fixture()
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        number = client.post("/api/cases", json={"name": "Busy"}).json()["id"]
        log = tmp_path / "vault" / number / "chain_of_custody.log"
        yield SimpleNamespace(client=client, id=number, folder=tmp_path, entries=lambda: [json.loads(line) for line in log.read_text().splitlines()])


def _job(case: SimpleNamespace, status: JobStatus = JobStatus.PENDING) -> str:
    with create_session_factory(load_settings().database_url)() as session:
        job = jobs.enqueue_job(session, load_settings(), case.id, "slow", {"actor": "admin"})
        job.status = status
        session.commit()
        return job.id


def _wait_for(there) -> None:
    for _ in range(6000):
        if there():
            return
        time.sleep(0.02)
    raise AssertionError("Nothing happened for two minutes")


@pytest.fixture()
def process(case: SimpleNamespace):
    """A process of its own that works on a job until somebody creates the file "go on"."""
    pytest.importorskip("fcntl")
    job = _job(case)
    child = subprocess.Popen([sys.executable, "-c", SLOW, job, str(case.folder)], stdout=subprocess.PIPE, text=True)
    _wait_for((case.folder / "busy").exists)
    yield SimpleNamespace(child=child, job=job, state=lambda: case.client.get(f"/api/jobs/{job}").json())
    child.kill()
    child.communicate()


def test_a_killed_process_is_noticed_and_written_down(case: SimpleNamespace, process: SimpleNamespace) -> None:
    from eviforge.core.running import close_lost

    assert close_lost() == 0 and process.state()["status"] == "RUNNING"
    assert case.client.request("DELETE", f"/api/cases/{case.id}", json={"name": "Busy"}).status_code == 409
    process.child.send_signal(signal.SIGKILL)
    process.child.wait()
    assert (close_lost(), close_lost()) == (1, 0)
    assert process.state()["status"] == "FAILED" and "stopped before it was done" in process.state()["error"]
    last = case.entries()[-1]
    assert (last["actor"], last["action"], last["details"]["job_id"]) == ("admin", "job.failed", process.job)
    assert case.client.request("DELETE", f"/api/cases/{case.id}", json={"name": "Busy"}).json()["left_over"] is False


def test_a_restart_leaves_a_process_that_lives_on_alone(case: SimpleNamespace, process: SimpleNamespace) -> None:
    jobs.resume()
    assert process.state()["status"] == "RUNNING"
    (case.folder / "go on").touch()
    assert process.child.communicate(timeout=120)[0].strip() == "COMPLETED"
    assert process.state()["status"] == "COMPLETED" and process.state()["error"] is None
    assert [entry["action"] for entry in case.entries()].count("job.failed") == 0


def test_the_server_looks_by_itself(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    from eviforge.api import main

    pytest.importorskip("fcntl")
    lost, watch = _job(case, JobStatus.RUNNING), jobs.watch
    monkeypatch.setattr(main, "resume", lambda: None)
    monkeypatch.setattr(main, "watch", lambda: watch(every=0.02))
    with TestClient(case.client.app):
        _wait_for(lambda: case.client.get(f"/api/jobs/{lost}").json()["status"] == "FAILED")


def test_nothing_is_added_to_a_job_that_was_given_up(case: SimpleNamespace) -> None:
    from eviforge.core.running import give_up
    from eviforge.modules.base import ForensicModule
    from eviforge.worker import MODULE_REGISTRY, ensure_modules_registered, execute_module_task

    job = _job(case)

    class Slow(ForensicModule):
        name, description, requires_evidence = "slow", "Is given up while it works", False

        def run(self, case_id, evidence_id, **options):
            with create_session_factory(load_settings().database_url)() as session:
                give_up(session, load_settings(), session.get(Job, job), "Somebody stopped this. Start it again.")
            return {"status": "success", "summary": "Done", "findings": []}

    ensure_modules_registered()
    MODULE_REGISTRY["slow"] = Slow
    try:
        execute_module_task(job)
    finally:
        del MODULE_REGISTRY["slow"]
    state = case.client.get(f"/api/jobs/{job}").json()
    assert (state["status"], state["error"], state["result_preview"]) == ("FAILED", "Somebody stopped this. Start it again.", None)
    assert [entry["action"] for entry in case.entries()][-1] == "job.failed"


def test_a_crash_that_redis_reports_ends_the_job(case: SimpleNamespace) -> None:
    from eviforge.worker import _lost

    job = _job(case)
    _lost(SimpleNamespace(args=[job]), os.getpid(), signal.SIGKILL, None)
    state = case.client.get(f"/api/jobs/{job}").json()
    assert state["status"] == "FAILED" and "ran out of memory" in state["error"]


def test_a_system_without_locks_closes_its_own_jobs_after_a_restart(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    from eviforge.core.running import close_lost

    job = _job(case, JobStatus.RUNNING)
    monkeypatch.setitem(sys.modules, "fcntl", None)
    assert close_lost() == 0
    jobs.resume()
    assert case.client.get(f"/api/jobs/{job}").json()["error"] == "The server stopped while this was running. Start it again."
