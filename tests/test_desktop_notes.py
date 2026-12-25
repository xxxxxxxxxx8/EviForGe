"""Whoever adds a line to a note keeps the old text."""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets")

from PySide6.QtCore import QEvent, Qt, QTimer  # noqa: E402
from PySide6.QtGui import QKeyEvent  # noqa: E402
from PySide6.QtWidgets import QApplication, QLineEdit, QPlainTextEdit, QPushButton  # noqa: E402

from eviforge.desktop_backend import DesktopBackend  # noqa: E402

LONG = "Sam found the laptop open at two in the morning. " * 30


@pytest.fixture
def window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from eviforge.ui.look import set_up
    from eviforge.ui.main_window import MainWindow

    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{(tmp_path / 'data' / 'eviforge.db').as_posix()}"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    set_up(QApplication.instance() or QApplication([]))
    backend = DesktopBackend()
    backend.authorise()
    window = MainWindow(backend)
    window.errands.ask = lambda question, then=lambda answer: None: then(question())
    window.show()
    yield window
    window.close()


def answer(button: str, typed: str, seen: list) -> None:
    """Types into the window that is open by then, and presses the button."""
    def work() -> None:
        asked = QApplication.activeModalWidget()
        field = asked.findChild(QPlainTextEdit) or asked.findChild(QLineEdit)
        for letter in typed:
            QApplication.sendEvent(field, QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_unknown, Qt.KeyboardModifier.NoModifier, letter))
        seen.append((field.lineWrapMode() == QPlainTextEdit.LineWrapMode.WidgetWidth and not field.horizontalScrollBar().maximum(), field.font().family()) if isinstance(field, QPlainTextEdit) else asked.width())
        next(choice for choice in asked.findChildren(QPushButton) if choice.text() == button).click()
    QTimer.singleShot(50, work)


def test_typing_goes_on_where_the_note_ends(window) -> None:
    seen: list = []
    window.change_note()  # Before a case is there, this has nothing to do.
    answer("Open the case", "Night shift", seen)
    window.new_case()
    case = window.backend.cases()[0]["id"]
    assert window.case == case and window.backend.cases()[0]["name"] == "Night shift" and seen == [460]

    window.backend.change_case(case, note=LONG)
    window.refresh()
    answer("Save the note", "And the stick.", seen)
    window.change_note()
    assert window.backend.cases()[0]["note"] == LONG.strip() + "And the stick." and seen[1] == (True, "Barlow")
    answer("Cancel", "Nothing of this stays.", seen)
    window.change_note()
    assert window.backend.cases()[0]["note"].endswith("And the stick.")


def test_a_finding_keeps_its_note_too(window) -> None:
    case = window.backend.new_case("Night shift")["id"]
    finding = window.backend.add_finding(case, "Somebody saw a stick")
    window.open_case(case)
    answer("Save the note", "It lay next to the flour.", [])
    window.write_note(finding)
    answer("Save the note", " It is blue.", [])
    window.write_note(window.shown["findings"][0])
    assert window.shown["findings"][0]["note"] == "It lay next to the flour. It is blue."
