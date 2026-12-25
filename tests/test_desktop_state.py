"""The window shows the newest state of a case, and says once when there is none any more."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets")

from PySide6.QtWidgets import QApplication, QMessageBox  # noqa: E402

from eviforge.core.models import Case  # noqa: E402
from eviforge.desktop_backend import DesktopBackend  # noqa: E402


@pytest.fixture
def window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from eviforge.ui.look import set_up
    from eviforge.ui.main_window import MainWindow

    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{(tmp_path / 'data' / 'eviforge.db').as_posix()}"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    set_up(QApplication.instance() or QApplication([]))
    window = MainWindow(DesktopBackend())
    # The errands wait here until a test runs them, in the order it likes.
    window.waiting = []
    window.errands.ask = lambda question, then=lambda answer: None: window.waiting.append((question, then))
    window.show()
    yield window
    window.close()


def answer(errand: tuple[Callable, Callable]) -> None:
    question, then = errand
    then(question())


def test_a_case_that_is_gone_is_told_once(window) -> None:
    case = window.backend.new_case("Night shift")["id"]
    window.open_case(case)
    answer(window.waiting.pop())
    with window.backend.session() as db:
        db.delete(db.get(Case, case))
        db.commit()
    window.refresh()
    for _ in range(20):
        if window.waiting:
            answer(window.waiting.pop(0))
    assert [box.text() for box in window.findChildren(QMessageBox)] == ["This case is gone. Somebody deleted it"]
    assert window.pages.currentIndex() == 0 and not window.case and not window.cases.count() and not window.clock.isActive()


def test_a_busy_database_is_no_reason_for_messages(window, monkeypatch) -> None:
    window.open_case(window.backend.new_case("Night shift")["id"])
    answer(window.waiting.pop())
    calm = window.status.text()

    def busy(*_) -> None:
        raise OSError("database is locked")

    with monkeypatch.context() as for_now:
        for_now.setattr(DesktopBackend, "stand", busy)
        window.refresh()
        answer(window.waiting.pop())
    assert "database is locked" in window.status.text() and window.clock.isActive() and window.pages.currentIndex() == 1
    window.clock.timeout.emit()
    answer(window.waiting.pop())
    assert window.status.text() == calm and not window.clock.isActive() and not window.findChildren(QMessageBox)


def test_an_older_answer_does_not_replace_a_newer_one(window) -> None:
    case = window.backend.new_case("Night shift")["id"]
    window.open_case(case)
    answer(window.waiting.pop())
    window.refresh()
    question, then = window.waiting.pop()
    old = question()
    window.backend.change_case(case, note="Sam called.")
    window.refresh()
    answer(window.waiting.pop())
    then(old)
    assert window.shown["case"]["note"] == "Sam called."

    # While one question is open, the clock does not ask another one.
    window.clock.timeout.emit()
    window.clock.timeout.emit()
    assert len(window.waiting) == 1
    answer(window.waiting.pop())
    window.clock.timeout.emit()
    assert len(window.waiting) == 1


def test_the_text_beside_a_file_belongs_to_it(window, tmp_path) -> None:
    case = window.backend.new_case("Night shift")["id"]
    results = window.backend.folder(case) / "artifacts" / "email"
    results.mkdir(parents=True)
    for name in ("first", "second"):
        (results / f"{name}.txt").write_text(name)
    window.open_case(case)
    answer(window.waiting.pop())
    window.files.setCurrentRow(0)
    window.files.setCurrentRow(1)
    first, second = window.waiting
    answer(second)
    answer(first)
    assert window.inside.toPlainText() == "second"
