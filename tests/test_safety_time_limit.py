"""A module has to stop when its time is up, whatever it does with errors."""
from __future__ import annotations

import signal
import threading
import time
import zlib
from pathlib import Path
from typing import Any

import pytest

from eviforge import worker
from eviforge.config import load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.ingest import ingest_file
from eviforge.core.models import Case, Job

pytestmark = pytest.mark.skipif(not hasattr(signal, "SIGALRM") or threading.current_thread() is not threading.main_thread(), reason="No alarm reaches this thread")


@pytest.fixture()
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "JOB_TIMEOUT_SECONDS": 1}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.setattr(worker, "AGAIN", 0.3, raising=False)
    worker.ensure_modules_registered()

    def run(module: str, file: Path) -> tuple[str, str | None]:
        """How the job ended, and why."""
        settings = load_settings()
        with create_session_factory(settings.database_url)() as session:
            case = Case(name="Slow")
            session.add(case)
            session.commit()
            job = Job(case_id=case.id, evidence_id=ingest_file(session, settings, case.id, file).id, tool_name=module)
            session.add(job)
            session.commit()
            worker.execute_module_task(job.id)
            session.refresh(job)
            return job.status.value, job.error_message

    return run


class Stubborn:
    """Works on a hundred records for a tenth of a second each, and forgives whatever happens to one of them."""

    name = "stubborn"
    forgives: Any = Exception
    times = 100

    def run(self, case_id: str, evidence_id: str, **options: Any) -> dict[str, Any]:
        for _ in range(100):
            try:
                time.sleep(0.1)
            except self.forgives:
                self.times -= 1
                if not self.times:
                    raise
        return {"status": "success"}


class Deaf(Stubborn):
    """Like a library that catches everything, but not every time."""

    forgives, times = BaseException, 3


@pytest.mark.parametrize("module", [Stubborn, Deaf])
def test_nobody_talks_the_alarm_away(run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module: type) -> None:
    monkeypatch.setitem(worker.MODULE_REGISTRY, "stubborn", module)
    (tmp_path / "note.txt").write_text("hello")
    status, reason = run("stubborn", tmp_path / "note.txt")
    assert status == "FAILED" and reason.startswith("Stopped after 1 second")
    assert signal.getitimer(signal.ITIMER_REAL) == (0, 0)


def test_a_pdf_with_slow_pages_does_not_run_on(run, tmp_path: Path) -> None:
    pages, stream = 40, zlib.compress(b"BT /F1 9 Tf " + b"(word) Tj 1 0 0 1 9 9 Tm " * 15_000 + b" ET")
    parts = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Count %d/Kids[%s]>>" % (pages, b" ".join(b"%d 0 R" % (4 + 2 * page) for page in range(pages))), b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"]
    for page in range(pages):
        parts.append(b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Resources<</Font<</F1 3 0 R>>>>/Contents %d 0 R>>" % (5 + 2 * page))
        parts.append(b"<</Filter/FlateDecode/Length %d>>stream\n%s\nendstream" % (len(stream), stream))
    body, places = b"%PDF-1.4\n", []
    for number, part in enumerate(parts, 1):
        places.append(len(body))
        body += b"%d 0 obj%sendobj\n" % (number, part)
    table = b"xref\n0 %d\n0000000000 65535 f \n%strailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % (len(parts) + 1, b"".join(b"%010d 00000 n \n" % place for place in places), len(parts) + 1, len(body))
    (tmp_path / "slow.pdf").write_bytes(body + table)
    status, reason = run("parse_text", tmp_path / "slow.pdf")
    assert status == "FAILED" and reason.startswith("Stopped after 1 second")
