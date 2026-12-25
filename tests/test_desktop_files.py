"""What happens to files that go into a case and to files that leave it."""
from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from eviforge.desktop_backend import DesktopBackend


@pytest.fixture
def backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> DesktopBackend:
    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{(tmp_path / 'data' / 'eviforge.db').as_posix()}"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    backend = DesktopBackend()
    backend.authorise()
    backend.examined = []
    monkeypatch.setattr(DesktopBackend, "examine", lambda self, case, ids, again=False: self.examined.extend(ids))
    return backend


@pytest.fixture
def files(tmp_path: Path) -> list[Path]:
    folder = tmp_path / "in"
    (folder / "photos").mkdir(parents=True)
    for name in ("a.log", "b.log"):
        (folder / name).write_text(name)
    return [folder / "a.log", folder / "photos", folder / "gone.log", folder / "b.log"]


def test_one_bad_file_does_not_stop_the_others(backend, files) -> None:
    case = backend.new_case("Night shift")["id"]
    problems = backend.add_all(case, files)
    assert [item["name"] for item in backend.exhibits(case)] == ["a.log", "b.log"] and backend.examined == [item["id"] for item in backend.exhibits(case)]
    assert problems == ["photos is a folder. Take the files in it, or pack it into an archive first.", f"There is no file {files[2]}"]


@pytest.fixture
def window(backend, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6.QtWidgets")
    from PySide6.QtWidgets import QApplication

    from eviforge.ui.look import set_up
    from eviforge.ui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    set_up(app)
    window = MainWindow(backend)
    # Every errand is done at once here, so a test sees what comes of it.
    window.errands.ask = lambda question, then=lambda answer: None: then(question())
    window.told = []
    window.tell = lambda title, text, sign=None: window.told.append((title, text))
    window.show()
    window.show_cases()
    yield window
    window.close()


def drag(window, *addresses: str, let_go: bool = True) -> bool:
    from PySide6.QtCore import QMimeData, QPoint, QPointF, Qt, QUrl
    from PySide6.QtGui import QDragEnterEvent, QDragLeaveEvent, QDropEvent
    from PySide6.QtWidgets import QApplication

    # File managers send the address as text too, and an input line would take that.
    data, how = QMimeData(), (Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    data.setUrls([QUrl(address) for address in addresses])
    data.setText("\n".join(addresses))
    window.tabs.setCurrentIndex(1)
    enter = QDragEnterEvent(QPoint(5, 5), Qt.DropAction.CopyAction, data, *how)
    enter.ignore()
    QApplication.sendEvent(window.search, enter)
    if not enter.isAccepted():
        return False
    drop = QDropEvent(QPointF(5, 5), Qt.DropAction.CopyAction, data, *how) if let_go else QDragLeaveEvent()
    drop.ignore()
    QApplication.sendEvent(window.search, drop)
    QApplication.processEvents()
    return not let_go or drop.isAccepted()


def test_files_can_be_dropped_anywhere(window, backend, files) -> None:
    window.open_case(backend.new_case("Night shift")["id"])
    calm = window.status.text()
    assert not drag(window, "https://example.net/page") and window.status.text() == calm
    assert drag(window, files[0].as_uri(), let_go=False) and window.status.text() == calm and not backend.exhibits(window.case)
    assert drag(window, files[0].as_uri(), files[2].as_uri(), files[3].as_uri())
    assert [item["name"] for item in window.shown["exhibits"]] == ["a.log", "b.log"] and not window.search.text()
    assert window.told == [("1 file not added", f"There is no file {files[2]}")]
    window.add([files[2]] * 9)
    assert window.told[1][0] == "9 files not added" and window.told[1][1].endswith("There are 4 more.")


def test_an_export_is_named_after_its_case(window, backend, files, monkeypatch) -> None:
    from PySide6.QtWidgets import QFileDialog, QMessageBox

    window.open_case(backend.new_case("Flour & yeast: March 2026")["id"])
    window.add([files[0]])
    proposed, answer = [], "With the evidence"

    def save(dialog) -> int:
        proposed.append(Path(dialog.selectedFiles()[0]).name)
        dialog.selectFile(str(files[0].parent / "for-the-lawyer"))
        return 1

    monkeypatch.setattr(QMessageBox, "exec", lambda box: next((button.click() for button in box.buttons() if button.text() == answer), None))
    monkeypatch.setattr(QFileDialog, "exec", save)
    window.export()
    written = files[0].parent / "for-the-lawyer.zip"
    assert proposed == ["Flour-yeast-March-2026.zip"] and "evidence/001-a.log" in zipfile.ZipFile(written).namelist()
    assert window.told[0][0] == "The export is ready" and str(written) in window.told[0][1] and "Writing" not in window.status.text()

    written.unlink()
    answer = "Cancel"
    window.export()
    assert not written.exists() and len(proposed) == 1


def test_a_copy_gets_a_name_that_says_what_it_is(window, backend, files, monkeypatch) -> None:
    from PySide6.QtWidgets import QFileDialog

    window.open_case(backend.new_case("Night shift")["id"])
    window.add([files[0]])
    results, evidence = backend.folder(window.case) / "artifacts" / "email", window.shown["exhibits"][0]["id"]
    (results / evidence).mkdir(parents=True)
    (results / f"{evidence}.json").write_text("{}")
    (results / evidence / "invoice\u202egpj.exe").write_text("x")
    window.refresh()
    proposed = []
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda parent, title, name: (proposed.append(name) or "", ""))
    for row in range(window.files.count()):
        window.files.setCurrentRow(row)
        window.save_copy()
    assert proposed == ["invoice_gpj.exe", "exhibit-1-email.json"]


def test_a_report_that_no_program_opens_is_not_lost(window, backend, monkeypatch) -> None:
    from eviforge.ui import main_window

    window.open_case(backend.new_case("Night shift")["id"])
    monkeypatch.setattr(main_window.QDesktopServices, "openUrl", lambda address: False)
    window.open_report()
    title, text = window.told[0]
    assert title == "The report is ready" and Path(text.split("It is in ")[1]).is_file() and "Writing" not in window.status.text()
    window.show_cases()
    assert window.status.text().startswith("Cases are kept in")
