"""Long names, forty exhibits and a small window."""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets")

from PySide6.QtCore import QEvent, QPoint, QPointF, Qt  # noqa: E402
from PySide6.QtGui import QWheelEvent  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from eviforge.desktop_backend import DesktopBackend  # noqa: E402
from eviforge.ui.look import set_up  # noqa: E402
from eviforge.ui.main_window import Brief, Errands, MainWindow  # noqa: E402

LONG = "A name that somebody typed in without thinking about how wide a window can be. " * 2


@pytest.fixture
def window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{(tmp_path / 'data' / 'eviforge.db').as_posix()}"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    set_up(QApplication.instance() or QApplication([]))
    monkeypatch.setattr(Errands, "ask", lambda self, question, then=lambda answer: None: then(question()))
    window = MainWindow(DesktopBackend())
    window.show()
    window.resize(1000, 650)
    yield window
    window.close()


def fill(window, folder: Path, names: list[str]) -> str:
    case = window.backend.new_case(LONG, LONG * 40)["id"]
    for name in names:
        (folder / name).write_text(name)
        window.backend.add(case, folder / name)
    return case


def settle() -> None:
    for _ in range(3):
        QApplication.processEvents()


def test_the_window_keeps_its_size_whatever_the_names_are(window, tmp_path) -> None:
    names = ["a" * 180 + ".pdf.exe", "line\nbreak.exe", "<b>bold<br>.html"]
    window.open_case(fill(window, tmp_path, names))
    window.evidence = window.shown["exhibits"][0]["id"]
    window.refresh()
    settle()
    assert (window.width(), window.height()) == (1000, 650) and window.minimumSizeHint().width() < 1000
    assert window.title.text().endswith("…") and "\n" not in window.title.text() and window.title.accessibleName() == LONG.strip()
    assert window.note.text().count("\n") == 1 and window.note.text().endswith("…")
    markers = [window.bench.itemAt(place).widget() for place in range(3)]
    assert markers[1].name == "line break.exe" and markers[2].toolTip().startswith("<p>&lt;b&gt;bold&lt;br&gt;.html, ")

    window.show_cases()
    settle()
    assert not window.cases.horizontalScrollBar().maximum() and window.cases.item(0).text().startswith(LONG.strip()) and (window.width(), window.height()) == (1000, 650)


@pytest.mark.parametrize("text", ["\U0001f9fe receipt \U0001f35e " * 30, "http://example.net/" + "\U0001f35ea" * 200, "short", "", "one\ntwo"])
def test_a_brief_text_fits_and_loses_nothing(window, text) -> None:
    brief = Brief("quiet", 2)
    brief.resize(300, 40)
    brief.tell(text)
    whole, rows = " ".join(text.split()), brief.text().split("\n")
    assert len(rows) <= 2 and all(brief.fontMetrics().horizontalAdvance(row) <= 300 for row in rows) and "\ufffd" not in brief.text()
    assert whole.replace(" ", "").startswith("".join(rows).rstrip("…").replace(" ", "")) and brief.accessibleName() == whole
    assert bool(brief.toolTip()) == brief.text().endswith("…")


def test_forty_markers_stay_where_they_are(window, tmp_path) -> None:
    case = fill(window, tmp_path, [f"exhibit-{number:02d}.log" for number in range(1, 41)])
    window.open_case(case)
    settle()
    bar, middle = window.scene.horizontalScrollBar(), QPointF(200, 60)
    QApplication.sendEvent(window.scene.viewport(), QWheelEvent(middle, window.scene.viewport().mapToGlobal(middle), QPoint(), QPoint(0, -1200), Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False))
    settle()
    place, markers = bar.value(), dict(window.markers)
    assert place == 1200

    marker = window.bench.itemAt(12).widget()
    marker.setFocus()
    window.choose(marker.item["id"])
    (tmp_path / "one-more.log").write_text("x")
    window.backend.add(case, tmp_path / "one-more.log")
    window.refresh()
    settle()
    assert bar.value() == place and marker.hasFocus() and marker.chosen and window.markers.items() >= markers.items()
    assert [window.bench.itemAt(number).widget().name for number in (0, 39, 40, 41)] == ["exhibit-01.log", "exhibit-40.log", "one-more.log", "Add evidence"]

    window.open_case(window.backend.new_case("Another one")["id"])
    settle()
    assert [window.bench.itemAt(number).widget() and window.bench.itemAt(number).widget().name for number in range(window.bench.count())] == ["Add evidence", None]


def test_the_keyboard_starts_in_the_list(window) -> None:
    window.backend.new_case("Night shift")
    window.show_cases()
    window.activateWindow()
    settle()
    assert window.focusWidget() is window.cases
    QApplication.sendEvent(window, QEvent(QEvent.Type.WindowActivate))
    window.open_case(window.backend.cases()[0]["id"])
    assert window.focusWidget() is window.tabs.tabBar()
