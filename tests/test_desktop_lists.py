"""The lists of a case show everything, keep their place, and never take evidence for HTML."""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets")

from PySide6.QtCore import QEvent  # noqa: E402
from PySide6.QtWidgets import QApplication, QListWidget  # noqa: E402

from eviforge.core.models import Event, Finding, FindingSeverity, FindingStatus  # noqa: E402
from eviforge.desktop_backend import DesktopBackend  # noqa: E402

TRAP = "<b>Click</b> <img src=file:///etc/hostname>"


@pytest.fixture
def window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from eviforge.ui.look import set_up
    from eviforge.ui.main_window import MainWindow

    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{(tmp_path / 'data' / 'eviforge.db').as_posix()}"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    set_up(QApplication.instance() or QApplication([]))
    backend, begin = DesktopBackend(), datetime(2026, 3, 14, 2, 0)
    (tmp_path / "auth.log").write_text("x")
    case = backend.new_case("Night shift")["id"]
    evidence = backend.add(case, tmp_path / "auth.log")["id"]
    with backend.session() as db:
        for number in range(400):
            db.add(Finding(case_id=case, evidence_id=evidence, title=f"Finding {number:03d}", severity=FindingSeverity.HIGH, status=FindingStatus.OPEN, module="logs", time=(begin + timedelta(minutes=number)).isoformat()))
        db.add(Finding(case_id=case, evidence_id=evidence, title=TRAP, severity=FindingSeverity.CRITICAL, status=FindingStatus.OPEN, module="logs", description="Why it matters.", place="http://example.net/" + "a" * 600))
        for number in range(1500):
            db.add(Event(case_id=case, evidence_id=evidence, time=(begin + timedelta(minutes=number)).isoformat(), what=f"Event {number:04d}", kind="login", module="logs", detail="From 203.0.113.50", zone_known=number != 5))
        db.commit()
    window = MainWindow(backend)
    # Every errand is done at once here, so a test sees what comes of it.
    window.errands.ask = lambda question, then=lambda answer: None: then(question())
    window.show()
    window.open_case(case)
    QApplication.processEvents()
    yield window
    window.close()
    window.deleteLater()
    QApplication.sendPostedEvents(window, QEvent.Type.DeferredDelete)


def top(rows: QListWidget) -> str:
    QApplication.processEvents()
    return rows.itemAt(4, 4).text()


def test_every_finding_is_listed_and_the_chosen_one_told_in_full(window) -> None:
    assert window.findings.count() == 401 and window.findings.chosen()["title"] == TRAP
    text = window.finding_sheet.toPlainText()
    assert text.startswith(f"{TRAP}\nCritical\nWhy it matters.\nPlace: http://example.net/aaa") and "Exhibit 1, auth.log" in text and text.endswith("Found by logs")
    assert window.finding_sheet.document().idealWidth() <= window.finding_sheet.viewport().width() + 1
    window.findings.setCurrentRow(1)
    assert window.finding_sheet.toPlainText().startswith("Finding 000\nHigh\nExhibit 1, auth.log\n2026-03-14 02:00:00 UTC")


def test_lists_keep_their_place_when_something_new_arrives(window) -> None:
    window.findings.setCurrentRow(200)
    window.findings.scrollToItem(window.findings.item(180), QListWidget.ScrollHint.PositionAtTop)
    before, chosen = top(window.findings), window.findings.chosen()["id"]
    window.backend.add_finding(window.case, "Somebody saw this just now", "critical")
    window.refresh()
    assert window.findings.count() == 402 and top(window.findings) == before and window.findings.chosen()["id"] == chosen and window.findings.currentRow() == 201


def test_nothing_is_chosen_by_itself_while_worse_may_come(window) -> None:
    calm = window.shown
    window.findings.fill([], "id", str)
    busy = [calm["exhibits"][0] | {"running": 1}]
    window._fill_case(calm | {"exhibits": busy, "findings": calm["findings"][5:]})
    assert not window.findings.chosen() and not window.finding_sheet.toPlainText() and not window.add_note.isVisible()
    window._fill_case(calm | {"exhibits": busy})
    assert top(window.findings).startswith(TRAP)
    window._fill_case(calm)
    assert window.findings.chosen()["title"] == TRAP


def test_who_judges_stays_at_the_same_place(window) -> None:
    window.findings.setCurrentRow(3)
    first, second = window.findings.chosen()["title"], window.findings.rows[4]["title"]
    window.judge("confirmed")
    assert window.findings.chosen()["title"] == first and "High, confirmed" in window.finding_sheet.toPlainText()
    assert [name for name, step in window.steps.items() if step.isVisible()] == ["open"] and window.add_note.text() == "Add a note"
    window.change(window.findings.chosen()["id"], note="Sam was asleep.")
    assert window.finding_sheet.toPlainText().endswith("Note: Sam was asleep.") and window.add_note.text() == "Change the note"
    window.judge("open")
    window.judge("dismissed")
    assert window.findings.chosen()["title"] == second and window.findings.rows[-1]["title"] == first
    window.findings.setCurrentRow(400)
    window.judge("open")
    window.findings.setCurrentRow(400)
    window.judge("dismissed")
    assert window.findings.chosen()["status"] == "dismissed" and window.findings.currentRow() == 400


def test_the_scale_leads_to_any_moment(window) -> None:
    assert window.events.count() == 1001 and window.events.item(1000).text() == "There are 500 later events. Choose a time on the scale above, or search." and window.from_start.isHidden()
    window.scale.chosen.emit("2026-03-14T20:3")
    assert window.tabs.currentIndex() == 1 and window.events.rows[0]["what"] == "Event 1110" and window.events.count() == 390 and window.from_start.isVisible()
    window.refresh()
    assert window.events.rows[0]["what"] == "Event 1110"
    window.from_start.click()
    assert window.events.rows[0]["what"] == "Event 0000" and window.from_start.isHidden()
    window.events.setCurrentRow(5)
    assert window.event_sheet.toPlainText() == "Event 0005\n2026-03-14 02:05:00 in an unknown time zone\nFrom 203.0.113.50\nExhibit 1\nFound by logs"


def test_an_empty_list_says_what_it_means(window) -> None:
    def told(**about) -> str:
        window.shown = window.shown | {"exhibits": [window.shown["exhibits"][0] | about] if about else []}
        window.show_finding()
        return window.finding_sheet.toPlainText()

    window.findings.fill([], "id", str)
    assert told(examined=True, running=2).startswith("Nothing found so far") and told(examined=True, running=0).startswith("Nothing suspicious")
    assert told(examined=False, running=0).startswith("Nobody has examined") and told().startswith("No evidence yet") and window.findings.isHidden()


def test_the_text_of_a_file_goes_with_its_row(window) -> None:
    results = window.backend.folder(window.case) / "artifacts" / "email"
    results.mkdir(parents=True)
    (results / "letter.txt").write_text("Dear Sam")
    window.refresh()
    window.files.setCurrentRow(0)
    (results / "a second one.txt").write_text("Dear Ana")
    window.refresh()
    assert window.files.chosen()["name"] == "letter.txt" and window.inside.toPlainText() == "Dear Sam"
    (results / "letter.txt").unlink()
    window.refresh()
    assert not window.files.chosen() and not window.inside.toPlainText()


def test_the_colours_follow_the_light(window) -> None:
    from eviforge.ui.look import DARK, LIGHT, turn_light

    turn_light(True)
    window.show_finding()
    assert LIGHT["critical"] in window.finding_sheet.toHtml()
    window.switch_light()
    assert DARK["critical"] in window.finding_sheet.toHtml()
    window.switch_light()
