"""Runs the modules. One job is one module looking at one piece of evidence."""
from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from typing import Any

from sqlalchemy import update

from eviforge.config import Settings, load_settings
from eviforge.core import running
from eviforge.core.db import create_session_factory, utcnow
from eviforge.core.models import Evidence, Job, JobStatus
from eviforge.core.sanitize import sanitize_text
from eviforge.core.trouble import FULL, disk_is_full, in_words
from eviforge.modules.base import ForensicModule
from eviforge.modules.kinds import Kind

logger = logging.getLogger(__name__)

# In the order in which an analyst would look.
CLASSES = (
    "inventory.InventoryModule", "triage.TriageModule", "email.EmailModule", "browser.BrowserModule", "logs.LogsModule", "pcap.PcapModule",
    "evtx.EvtxModule", "registry.RegistryModule", "disk.DiskModule", "program.ProgramModule", "macros.MacrosModule", "parse_text.ParseTextModule",
    "exif.ExifModule", "strings.StringsModule", "bulk.BulkModule", "yara.YaraModule", "carve.CarveModule", "verification.VerifyModule",
    "timeline.TimelineModule", "reports.ReportModule",
)
ON_REQUEST = {"verify"}
PREVIEW = ("status", "summary", "reason", "error", "count", "file_count", "integrity_ok")

MODULE_REGISTRY: dict[str, type[ForensicModule]] = {}


def register_module(module: type[ForensicModule]) -> None:
    MODULE_REGISTRY[module().name] = module


def ensure_modules_registered() -> None:
    if not MODULE_REGISTRY:
        for place in CLASSES:
            file, name = place.split(".")
            register_module(getattr(import_module(f"eviforge.modules.{file}"), name))


def plan(kind: Kind) -> list[str]:
    """The modules that have something to say about such a file."""
    ensure_modules_registered()
    modules = [module() for module in MODULE_REGISTRY.values()]
    return [module.name for module in modules if module.requires_evidence and module.name not in ON_REQUEST and module.fits(kind)]


class TooSlow(Exception):
    pass


class _Stop(BaseException):
    """What the alarm raises. Modules forgive a damaged page or record with "except Exception", and this must not be forgiven."""


# Some libraries catch even that, so the alarm rings again after so many seconds.
AGAIN = 5


@contextmanager
def _time_limit(seconds: int) -> Iterator[None]:
    if not hasattr(signal, "setitimer") or sys.platform == "emscripten" or threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(_number, _frame):
        raise _Stop

    before = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, max(0, seconds), AGAIN)
    try:
        try:
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    except _Stop:
        limit = f"{seconds // 60} minutes" if seconds >= 120 else f"{seconds} seconds"
        raise TooSlow(f"Stopped after {limit}. EVIFORGE_JOB_TIMEOUT_SECONDS sets the limit.") from None
    finally:
        signal.signal(signal.SIGALRM, before)


def _limit_memory() -> None:
    """A hostile file should not take the whole computer down with it. Only for processes that do nothing but run modules."""
    try:
        import resource

        most = int(os.getenv("EVIFORGE_JOB_MAX_MB") or 2048) << 20
        resource.setrlimit(resource.RLIMIT_DATA, (most, most))
    except (ImportError, OSError, ValueError):
        pass


def _output_files(result: dict[str, Any], root: Path) -> list[str]:
    found = []
    for file in [result.get("output_file"), *(result.get("output_files") or [])]:
        try:
            found.append(Path(file).resolve().relative_to(root.resolve()).as_posix())
        except (TypeError, ValueError):
            continue
    return list(dict.fromkeys(found))


def _claim(session, job_id: str) -> bool:
    """Two workers may see the same waiting job. Only one of them gets it."""
    changed = session.execute(update(Job).where(Job.id == job_id, Job.status == JobStatus.PENDING).values(status=JobStatus.RUNNING, started_at=utcnow()))
    session.commit()
    return changed.rowcount == 1


def execute_module_task(job_id: str) -> dict[str, Any]:
    """Run one job and write down how it went. A module that fails makes the job fail, never the worker."""
    ensure_modules_registered()
    settings = load_settings()
    open_session = create_session_factory(settings.database_url)
    with open_session() as session:
        job = session.get(Job, job_id)
    if not job:
        # Its case was deleted while it waited.
        return {"job_id": job_id, "status": "gone"}
    with running.at_work(settings, job) as free:
        return {"job_id": job_id, "status": "taken"} if free is False else _examine(settings, open_session, job_id)


def _examine(settings: Settings, open_session, job_id: str) -> dict[str, Any]:
    with open_session() as session:
        if not _claim(session, job_id):
            return {"job_id": job_id, "status": "taken"}
        job = session.get(Job, job_id, populate_existing=True)
        case_id, name, options = job.case_id, job.tool_name, json.loads(job.params_json or "{}")
        evidence_id = job.evidence_id or options.get("evidence_id")
    actor = str(options.pop("actor", None) or "worker")
    for key in ("case_id", "evidence_id"):
        options.pop(key, None)

    result, problem, details = {}, None, None
    try:
        if name not in MODULE_REGISTRY:
            raise ValueError(f"There is no module called {name}")
        # The module "verify" says itself what is wrong with a copy.
        if evidence_id and name != "verify":
            problem = _changed(settings, open_session, evidence_id, actor)
        if not problem:
            with _time_limit(int(os.getenv("EVIFORGE_JOB_TIMEOUT_SECONDS", "900"))):
                result = MODULE_REGISTRY[name]().run(case_id, evidence_id, **options)
            if result.get("status") in {"failed", "error"}:
                problem = str(result.get("error") or "The module gave up without a reason")
            if result.get("integrity_ok") is False:
                _changed(settings, open_session, evidence_id, actor, read_again=True)
    except MemoryError:
        problem = "This file needs more memory than the limit allows. EVIFORGE_JOB_MAX_MB raises it."
    except Exception as error:
        problem, details = in_words(error), traceback.format_exc()
    return _finish(settings, open_session, job_id, case_id, evidence_id, name, actor, result, problem, details)


def _changed(settings: Settings, open_session, evidence_id: str, actor: str, read_again: bool = False) -> str | None:
    from eviforge.core.copies import what_changed

    with open_session() as session:
        evidence = session.get(Evidence, evidence_id)
        there = evidence and (settings.vault_dir / evidence.path).is_file()
        return what_changed(session, settings, evidence, actor, read_again=read_again) if there else None


def _finish(settings: Settings, open_session, job_id, case_id, evidence_id, name, actor, result, problem, details) -> dict[str, Any]:
    from eviforge.core.custody import append_entry
    from eviforge.core.indexer import remember

    files = _output_files(result, settings.vault_dir / case_id / "artifacts")
    with open_session() as session:
        if session.query(Job.status).filter_by(id=job_id).scalar() != JobStatus.RUNNING:
            # Somebody gave the job up in the meantime. What was said about it stays as it is.
            return {"job_id": job_id, "status": "gone"}
        if not problem and result.get("status") != "skipped":
            try:
                remember(session, case_id, evidence_id, name, result.get("output_file"))
                session.commit()
            except Exception as error:
                session.rollback()
                problem, details = FULL if disk_is_full(error) else "The result was written, but it could not be added to the case", traceback.format_exc()
        job = session.get(Job, job_id)
        job.status = JobStatus.FAILED if problem else JobStatus.COMPLETED
        job.completed_at = utcnow()
        job.error_message, job.stderr_text = sanitize_text(problem), sanitize_text(details)
        job.output_files_json = json.dumps(files)
        preview = {key: result[key] for key in PREVIEW if key in result} | {"findings": len(result.get("findings") or [])}
        job.result_preview_json = json.dumps(preview, sort_keys=True, default=str)
        job.result_json = json.dumps({key: value for key, value in result.items() if not key.startswith("output_file")}, sort_keys=True, default=str)
        session.commit()
    what = {"job_id": job_id, "module": name, "evidence_id": evidence_id}
    append_entry(settings.vault_dir / case_id / "chain_of_custody.log", actor=actor, action="job.failed" if problem else "job.complete",
                 details={**what, "error": problem} if problem else {**what, "status": "SKIPPED" if result.get("status") == "skipped" else "COMPLETED", "output_files": files})
    return {"job_id": job_id, "status": JobStatus.FAILED if problem else JobStatus.COMPLETED, "output_files": files, "preview": preview}


def _lost(task, _process, status: int | None, _usage) -> None:
    """Redis tells us that the process of a job crashed or was killed."""
    from eviforge.core.crew import why

    settings = load_settings()
    open_session = create_session_factory(settings.database_url)
    with open_session() as session:
        if job := session.get(Job, task.args[0]):
            running.give_up(session, settings, job, why(os.waitstatus_to_exitcode(status) if status else status))
    # The next job is a fork of this process, and an open connection must not go along.
    open_session.kw["bind"].dispose()


def run_waiting() -> int:
    """Work through the jobs that Redis does not know about, oldest first, until none is left."""
    open_session = create_session_factory(load_settings().database_url)
    done = 0
    while True:
        with open_session() as session:
            row = session.query(Job.id).filter(Job.status == JobStatus.PENDING, Job.rq_job_id.like("inline:%")).order_by(Job.created_at, Job.id).first()
        if not row:
            return done
        execute_module_task(row.id)
        done += 1


def _ask_redis() -> None:
    """Say in one sentence what is missing. Otherwise a library says it in a hundred lines."""
    from redis import Redis

    address = load_settings().redis_url
    if not address:
        sys.exit("This worker gets its jobs from Redis. Set EVIFORGE_REDIS_URL, for example to redis://localhost:6379/0. Without Redis the server runs the jobs itself and needs no worker")
    try:
        Redis.from_url(address, socket_connect_timeout=5, socket_timeout=5).ping()
    except Exception as error:
        sys.exit(f"The worker cannot reach Redis: {error}. Start Redis or correct EVIFORGE_REDIS_URL")


def main() -> None:
    _limit_memory()
    ensure_modules_registered()
    if "--waiting" in sys.argv[1:]:
        run_waiting()
        return
    _ask_redis()

    from redis import Redis
    from rq import Queue, Worker

    connection = Redis.from_url(load_settings().redis_url)
    Worker([Queue("default", connection=connection)], connection=connection, work_horse_killed_handler=_lost).work(with_scheduler=False)


if __name__ == "__main__":
    # Ctrl+C in the terminal of the server gets here too. There is nothing to tidy up, so just go.
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    main()
