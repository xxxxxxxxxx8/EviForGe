"""An examination with holes never looks like one that found nothing."""
from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import pytest

from eviforge.core.db import utcnow
from eviforge.core.models import Job, JobStatus
from eviforge.desktop_backend import DesktopBackend

MEMORY, READER = "This file needs more memory than the limit allows.", "Outlook files need pypff. Install it with: pip install libpff-python"


@pytest.fixture
def backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> DesktopBackend:
    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{(tmp_path / 'data' / 'eviforge.db').as_posix()}"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.setattr(DesktopBackend, "go_on", lambda self: None)
    return DesktopBackend()


def note(backend: DesktopBackend, case: str, evidence: str, module: str, status: JobStatus, *, error: str | None = None, skipped: str | None = None) -> None:
    """What a worker left behind an hour ago. Every call is a minute later than the one before."""
    with backend.session() as db:
        at = utcnow() - timedelta(minutes=60 - db.query(Job).count())
        about = {"status": "skipped", "reason": skipped} if skipped else {"status": "success", "summary": "Fine."}
        db.add(Job(case_id=case, evidence_id=evidence, tool_name=module, status=status, error_message=error, created_at=at, completed_at=at, result_preview_json=json.dumps(about)))
        db.commit()


@pytest.fixture
def case(backend: DesktopBackend, tmp_path: Path) -> tuple[str, list[str]]:
    (tmp_path / "note.txt").write_text("Buy flour.\n")
    made = backend.new_case("Night shift")["id"]
    exhibits = [backend.add(made, tmp_path / "note.txt")["id"] for _ in range(3)]
    note(backend, made, exhibits[0], "strings", JobStatus.FAILED, error="The process that examined this file stopped.")
    note(backend, made, exhibits[0], "strings", JobStatus.COMPLETED)
    note(backend, made, exhibits[0], "yara", JobStatus.COMPLETED, skipped="No rule fits this kind of file.")
    note(backend, made, exhibits[1], "strings", JobStatus.COMPLETED)
    note(backend, made, exhibits[1], "strings", JobStatus.FAILED, error=MEMORY)
    note(backend, made, exhibits[1], "email", JobStatus.COMPLETED, skipped=READER)
    return made, exhibits


def test_only_the_last_word_of_a_module_counts(backend, case) -> None:
    case, exhibits = case
    assert [(job["number"], job["module"], job["error"] or job["gap"]) for job in backend.unfinished(case)] == [(2, "strings", MEMORY), (2, "email", READER)]
    assert [item["unfinished"] for item in backend.exhibits(case)] == [0, 2, 0] and backend.cases()[0]["unfinished"] == 2
    assert not backend.stand(case, exhibits[0])["unfinished"] and len(backend.stand(case, exhibits[1])["unfinished"]) == 2


def test_only_these_modules_run_again(backend, case) -> None:
    case, exhibits = case
    backend.try_again(case, backend.unfinished(case))
    with backend.session() as db:
        assert {(job.evidence_id, job.tool_name) for job in db.query(Job).filter(Job.status == JobStatus.PENDING)} == {(exhibits[1], "strings"), (exhibits[1], "email")}
    assert not backend.unfinished(case) and backend.exhibits(case)[1]["running"] == 2


def test_the_window_says_so(backend, case, monkeypatch) -> None:
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6.QtWidgets")
    from PySide6.QtWidgets import QApplication, QMessageBox

    from eviforge.ui.look import set_up
    from eviforge.ui.main_window import MainWindow, about, worst

    case, exhibits = case
    set_up(QApplication.instance() or QApplication([]))
    window = MainWindow(backend)
    window.show()
    window.case = case
    window.pages.setCurrentIndex(1)
    window._fill_case(backend.stand(case))
    assert [worst(item)[0] for item in window.shown["exhibits"]] == ["nothing found", "not finished", "not examined"]
    assert window.gap.isVisible() and window.gap_told.text() == "Not everything could be examined. 2 modules did not finish."
    window.show_why()
    box = window.findChild(QMessageBox)
    assert box.text() == f"Exhibit 2, strings: {MEMORY}\n\nExhibit 2, email: {READER}"
    box.close()
    window.evidence = exhibits[0]
    window._fill_case(backend.stand(case, exhibits[0]))
    assert not window.gap.isVisible()
    window.close()

    opened = f"opened {backend.cases()[0]['opened'][:10]}"
    assert about(backend.cases()[0]) == f"3 exhibits, 2 modules did not finish, 1 not examined, {opened}"
    calm = {"exhibits": 2, "examined": 2, "running": 0, "unfinished": 0, "levels": {}, "opened": "2026-03-14T02:00:00"}
    assert about(calm) == "2 exhibits, nothing found, opened 2026-03-14"
    assert about(calm | {"running": 3, "levels": {"high": 1}}) == "2 exhibits, 1 high, 3 modules to go, opened 2026-03-14"
    assert about(calm | {"examined": 0}) == "2 exhibits, not examined, opened 2026-03-14" and about(calm | {"exhibits": 0, "examined": 0}) == "0 exhibits, opened 2026-03-14"
