"""Deleting a case so that nothing of it stays behind."""
from __future__ import annotations

import shutil
from contextlib import suppress
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.orm import Session

from eviforge.config import Settings
from eviforge.core.models import AuditLog, Case, ChainOfCustody, Entity, Event, Evidence, Finding, IOC, IOCMatch, Job, JobStatus, Note, OSINTAction
from eviforge.core.problem import Problem

GOING = "deleted-"


def remove_case(session: Session, settings: Settings, case: Case) -> bool:
    """Delete the rows and the files of a case. True means that no file is left."""
    number = case.id
    # Without its waiting jobs nobody can start anything in this case any more, and the rest can go in peace.
    session.query(Job).filter_by(case_id=number, status=JobStatus.PENDING).delete()
    if session.query(Job).filter_by(case_id=number, status=JobStatus.RUNNING).count():
        session.rollback()
        raise Problem("A module is still working on this case. Wait until it is done")
    for table in (IOCMatch, Entity, IOC, Finding, Event, Note, OSINTAction, Job, ChainOfCustody, Evidence):
        session.query(table).filter_by(case_id=number).delete()
    session.delete(case)
    # The audit log keeps who did something and when. What it was about belonged to the case.
    session.query(AuditLog).filter_by(case_id=number).update({"details_json": "{}"})
    session.flush()
    folder, going = settings.vault_dir / number, settings.vault_dir / f"{GOING}{number}"
    if folder.exists():
        folder.rename(going)
    try:
        session.commit()
    except Exception:
        going.rename(folder)
        raise
    if session.get_bind().dialect.name == "sqlite":
        # The file next to the database still has the pages as they were before.
        session.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
    return _erase(going)


def _erase(folder: Path) -> bool:
    for file in (folder / "evidence").glob("*/*"):
        with suppress(OSError):
            # Windows does not delete a file that is read-only.
            file.chmod(0o600)
    shutil.rmtree(folder, ignore_errors=True)
    return not folder.exists()


def finish_removals(session: Session, settings: Settings) -> None:
    """A server that was killed while it deleted a case goes on with that at the next start."""
    for going in settings.vault_dir.glob(f"{GOING}*"):
        number = going.name.removeprefix(GOING)
        if not session.get(Case, number):
            _erase(going)
            continue
        with suppress(OSError):
            going.rename(settings.vault_dir / number)
