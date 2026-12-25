"""Which jobs are really being worked on.

A process that gets killed cannot write down how its job ended. So whoever works on a job holds a lock on a small file next to the evidence,
and the system lets go of it however that process ends. A job that counts as running while its lock is free has lost its process.
"""
from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import update
from sqlalchemy.orm import Session

from eviforge.config import Settings, load_settings
from eviforge.core.custody import append_entry
from eviforge.core.db import create_session_factory, utcnow
from eviforge.core.models import Job, JobStatus

STOPPED = "The process that worked on this stopped before it was done. Start it again. If it stops every time, the file may need more memory than there is."


@contextmanager
def at_work(settings: Settings, job: Job) -> Iterator[bool | None]:
    """Hold the lock of a job. Yields False when another process has it, and None where the system has no such locks."""
    try:
        import fcntl
    except ImportError:
        yield None
        return
    place = settings.vault_dir / job.case_id / "running" / job.id
    place.parent.mkdir(parents=True, exist_ok=True)
    with place.open("a") as file:
        try:
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            free = True
        except BlockingIOError:
            free = False
        except OSError:
            free = None
        try:
            yield free
        finally:
            if free is not False:
                place.unlink(missing_ok=True)


def give_up(session: Session, settings: Settings, job: Job, reason: str) -> bool:
    """Close a job that nobody will finish, in the case and in its custody log. False means that it had ended before."""
    open_still = Job.id == job.id, Job.status.in_((JobStatus.PENDING, JobStatus.RUNNING))
    ended = session.execute(update(Job).where(*open_still).values(status=JobStatus.FAILED, error_message=reason, completed_at=utcnow())).rowcount == 1
    if ended:
        actor = json.loads(job.params_json or "{}").get("actor") or "worker"
        append_entry(settings.vault_dir / job.case_id / "chain_of_custody.log", actor=actor, action="job.failed",
                     details={"job_id": job.id, "module": job.tool_name, "evidence_id": job.evidence_id, "error": reason}, session=session)
    session.commit()
    return ended


def close_lost(reason: str = STOPPED, *, nobody_left: bool = False) -> int:
    """Give up every running job whose process is gone, and return how many there were. nobody_left is the word of the caller for systems without locks: no process of ours can be left."""
    settings, lost = load_settings(), 0
    with create_session_factory(settings.database_url)() as session:
        for job in session.query(Job).filter(Job.status == JobStatus.RUNNING).all():
            with at_work(settings, job) as free:
                if free or free is None and nobody_left and (job.rq_job_id or "").startswith("inline:"):
                    lost += give_up(session, settings, job, reason)
    return lost
