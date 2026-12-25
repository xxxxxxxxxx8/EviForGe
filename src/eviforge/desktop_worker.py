"""The process that runs the modules for the desktop app.

It says which job it takes before it begins, so the window can take back exactly this one when it closes. A server may work in the same folder.
"""
from __future__ import annotations

import os
import sys

from eviforge import worker
from eviforge.config import load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.jobs import OURS
from eviforge.core.models import Job, JobStatus

TAKES = "takes job "


def main() -> None:
    """Oldest first, until nothing is left or until nobody listens any more, because then the window is gone."""
    worker._limit_memory()
    open_session = create_session_factory(load_settings().database_url)
    while True:
        with open_session() as db:
            row = db.query(Job.id).filter(Job.status == JobStatus.PENDING, Job.rq_job_id.like(OURS + "%")).order_by(Job.created_at, Job.id).first()
        if not row:
            return
        try:
            print(TAKES + row.id, flush=True)
        except OSError:
            # Python would write the same line once more on its way out, and fail again.
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return
        worker.execute_module_task(row.id)


if __name__ == "__main__":
    main()
