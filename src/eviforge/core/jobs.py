"""Hands jobs to whoever runs them: Redis when it is there, otherwise a process of our own."""
from __future__ import annotations

import asyncio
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
from sqlalchemy import func
from sqlalchemy.orm import Session

from eviforge.config import Settings, load_settings
from eviforge.core.db import create_session_factory, utcnow
from eviforge.core.models import Job, JobStatus
from eviforge.core.running import close_lost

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
        job.rq_job_id = _give(queue, number)
        session.commit()
    return job


def _give(queue: Queue, job_id: str) -> str:
    return queue.enqueue("eviforge.worker.execute_module_task", job_id, job_timeout=_patience()).id


def _patience() -> int:
    """After so many seconds the worker of Redis kills a job, and -1 means never. The limit of the module comes first. The two hours are for the rest: reading the file and writing down the results."""
    try:
        limit = int(os.getenv("EVIFORGE_JOB_TIMEOUT_SECONDS", "900"))
    except ValueError:
        limit = 900
    return limit + 2 * 60 * 60 if limit > 0 else -1


def hand_over() -> None:
    """Redis can lose its queue, and somebody can stop using Redis. What still waits then goes to whoever runs jobs now. A job that is handed over twice runs once."""
    settings, mode = load_settings(), _execution_mode()
    with create_session_factory(settings.database_url)() as session:
        left = session.query(Job).filter(Job.status == JobStatus.PENDING)
        if mode != "queue":
            left = left.filter(func.coalesce(Job.rq_job_id, "").notlike(OURS + "%"))
        if not left.count():
            return
        try:
            queue = _queue(settings, mode)
            known = {*queue.get_job_ids(), *queue.started_job_registry.get_job_ids()} if queue else set()
        except Exception as error:
            logger.warning("The jobs have to wait. %s", error)
            return
        for job in left.order_by(Job.created_at, Job.id):
            if job.rq_job_id not in known:
                job.rq_job_id = _give(queue, job.id) if queue else OURS + job.id
        session.commit()
    if not queue:
        execute_job_inline("")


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
    from eviforge.core.crew import why

    pause = 1
    while True:
        _wake.wait()
        _wake.clear()
        try:
            if _execution_mode() == "inline":
                from eviforge.worker import run_waiting

                run_waiting()
                continue
            code = subprocess.run([sys.executable, "-m", "eviforge.worker", "--waiting"], check=False).returncode
            lost = close_lost(why(code), nobody_left=True) if code else 0
            # A process that stops before it even has a job will not do better a second later.
            pause = min(60, pause * 2) if code and not lost else 1
            if code and waiting():
                _wake.wait(pause)
                _wake.set()
        except Exception:
            logger.exception("The jobs in the background stopped")


def waiting() -> int:
    with create_session_factory(load_settings().database_url)() as session:
        return session.query(Job).filter(Job.status == JobStatus.PENDING, Job.rq_job_id.like(OURS + "%")).count()


def resume() -> None:
    """After a restart: what was running is lost, unless its process lives on. What was waiting goes on."""
    close_lost("The server stopped while this was running. Start it again.", nobody_left=True)
    hand_over()
    if _execution_mode() != "queue" and waiting():
        execute_job_inline("")


async def watch(every: float = 10) -> None:
    """A process dies without a word, for example when the computer runs out of memory. So look now and then."""
    from anyio import to_thread

    while True:
        await asyncio.sleep(every)
        try:
            await to_thread.run_sync(close_lost)
            await to_thread.run_sync(hand_over)
        except Exception:
            logger.exception("Could not look after the jobs")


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
