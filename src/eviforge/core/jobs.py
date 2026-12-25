"""Hands jobs to whoever runs them: Redis when it is there, otherwise a process of our own."""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
import uuid
from typing import Any

from redis import Redis
from rq import Queue
from sqlalchemy.orm import Session

from eviforge.config import Settings, load_settings
from eviforge.core.db import create_session_factory, utcnow
from eviforge.core.models import Job, JobStatus

logger = logging.getLogger(__name__)

MODES = {"queue", "process", "inline", "auto"}
OURS = "inline:"

_no_redis_until = 0.0
_wake = threading.Event()
_starting = threading.Lock()
_runner: threading.Thread | None = None


def _serverless() -> bool:
    return os.getenv("VERCEL") == "1" or bool(os.getenv("VERCEL_ENV"))


def _execution_mode() -> str:
    """queue: only Redis. process: a process next to the server. inline: a thread of the server. auto: Redis if it answers, else a process."""
    mode = os.getenv("EVIFORGE_JOB_EXECUTION", "").strip().lower()
    if mode in MODES:
        return mode
    return "inline" if _serverless() else "auto"


def _queue(settings: Settings, mode: str) -> Queue | None:
    global _no_redis_until
    if mode in {"inline", "process"} or mode == "auto" and time.monotonic() < _no_redis_until:
        return None
    try:
        connection = Redis.from_url(settings.redis_url, socket_connect_timeout=2, socket_timeout=2)
        connection.ping()
        return Queue(connection=connection)
    except Exception as error:
        if mode == "queue":
            from eviforge.core.problem import Problem

            raise Problem("Redis does not answer, so no module can start. Start Redis and try it again") from error
        logger.info("Redis does not answer, so jobs run without it: %s", error)
        _no_redis_until = time.monotonic() + 60
        return None


def enqueue_job(session: Session, settings: Settings, case_id: str, tool_name: str, params: dict[str, Any] | None = None) -> Job:
    """Write a job down and give it to Redis. Without Redis its rq_job_id starts with "inline:" and execute_job_inline has to follow."""
    params = params or {}
    number = str(uuid.uuid4())
    queue = _queue(settings, _execution_mode())
    now = utcnow()
    job = Job(id=number, case_id=case_id, evidence_id=params.get("evidence_id"), tool_name=tool_name, status=JobStatus.PENDING, queued_at=now, created_at=now,
              params_json=json.dumps(params, sort_keys=True), rq_job_id=None if queue else OURS + number)
    session.add(job)
    session.commit()
    if queue:
        job.rq_job_id = queue.enqueue("eviforge.worker.execute_module_task", number, job_timeout="2h").id
        session.commit()
    return job


def execute_job_inline(job_id: str, *, async_mode: bool = True) -> None:
    """Run a job without Redis: here and now, or in the background, one after another."""
    from eviforge.worker import execute_module_task

    if not async_mode or _serverless():
        execute_module_task(job_id)
        return
    global _runner
    with _starting:
        if _runner is None or not _runner.is_alive():
            _runner = threading.Thread(target=_keep_running, daemon=True, name="eviforge-jobs")
            _runner.start()
    _wake.set()


def _keep_running() -> None:
    while True:
        _wake.wait()
        _wake.clear()
        try:
            if _execution_mode() == "inline":
                from eviforge.worker import run_waiting

                run_waiting()
                continue
            code = subprocess.run([sys.executable, "-m", "eviforge.worker", "--waiting"], check=False).returncode
            if code:
                close_unfinished(f"The process that examined this file stopped (code {code}). The file may need more memory than there is.")
                if waiting():
                    time.sleep(1)
                    _wake.set()
        except Exception:
            logger.exception("The jobs in the background stopped")


def _ours(session: Session, status: JobStatus):
    return session.query(Job).filter(Job.status == status, Job.rq_job_id.like(OURS + "%"))


def waiting() -> int:
    with create_session_factory(load_settings().database_url)() as session:
        return _ours(session, JobStatus.PENDING).count()


def close_unfinished(reason: str) -> None:
    with create_session_factory(load_settings().database_url)() as session:
        for job in _ours(session, JobStatus.RUNNING):
            job.status, job.error_message, job.completed_at = JobStatus.FAILED, reason, utcnow()
        session.commit()


def resume() -> None:
    """After a restart: what was running is lost, what was waiting goes on."""
    if _execution_mode() == "queue":
        return
    close_unfinished("The server stopped while this was running. Start it again.")
    if waiting():
        execute_job_inline("")


def update_job_status(session: Session, job_id: str, status: JobStatus, result: dict | None = None, error: str | None = None) -> None:
    job = session.get(Job, job_id)
    if not job:
        return
    job.status = status
    if result is not None:
        job.result_json = json.dumps(result)
    if error is not None:
        job.error_message = error
    if status in (JobStatus.COMPLETED, JobStatus.FAILED):
        job.completed_at = utcnow()
    session.commit()
