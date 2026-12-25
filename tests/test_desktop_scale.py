"""The dates under the time scale, and the floor that the markers stand on."""
from __future__ import annotations

from datetime import datetime, timedelta
from itertools import pairwise

import pytest

from eviforge.api.scale import UNITS
from eviforge.ui.rule import PARTS, dates, in_words, parts


def stretch(start: str, step: timedelta, number: int, length: int) -> list[str]:
    return [(datetime.fromisoformat(start) + step * place).isoformat()[:length] for place in range(number)]


NIGHT = stretch("2026-03-14T01:49:00", timedelta(minutes=1), 130, 16)


@pytest.mark.parametrize("piece, words", [("2026-03-14T02:1", "14 March 2026, 02:10"), ("2026-03-14T02:27:1", "14 March 2026, 02:27:10"), ("2026-03-01T02", "1 March 2026, 02:00"), ("2026-03-14T02:27", "14 March 2026, 02:27"),
                                          ("2026-03-14", "14 March 2026"), ("2026-03", "March 2026"), ("2026", "2026"), ("199", "1990s")])
def test_pieces_of_time_are_told_in_words(piece, words) -> None:
    assert in_words(piece) == words


def test_the_rule_changes_colour_at_round_times() -> None:
    assert parts("minute", NIGHT)[:3] == [("2026-03-14T01:49", 1), ("2026-03-14T01:50", 10), ("2026-03-14T02:00", 10)]
    assert parts("10 seconds", stretch("2026-03-14T02:22:10", timedelta(seconds=10), 61, 18))[:2] == [("2026-03-14T02:22:1", 5), ("2026-03-14T02:23:0", 6)]
    assert parts("hour", stretch("2026-03-14T04:00:00", timedelta(hours=1), 40, 13))[:3] == [("2026-03-14T04", 2), ("2026-03-14T06", 6), ("2026-03-14T12", 6)]
    assert parts("day", ["2026-03-14"]) == [("2026-03-14", 1)] and set(PARTS) == {unit for unit, _, _ in UNITS}


@pytest.mark.parametrize("width", [60, 300, 944, 1124, 2500])
@pytest.mark.parametrize("unit, pieces", [("minute", NIGHT), ("10 seconds", stretch("2026-12-31T23:55:00", timedelta(seconds=10), 70, 18)), ("day", stretch("2025-11-20T00:00:00", timedelta(days=1), 150, 10)), ("year", [str(year) for year in range(1980, 2027)])])
def test_no_date_is_cut_and_none_touches_the_next(unit, pieces, width) -> None:
    def measure(text: str) -> float:
        return 7 * len(text)

    placed = dates(parts(unit, pieces), width, measure)
    assert all(x >= 0 and x + measure(text) <= width for x, text in placed)
    assert all(x + measure(text) + 20 <= after for (x, text), (after, _) in pairwise(placed))
    assert placed or width == 60


def test_a_date_says_only_what_is_new() -> None:
    assert [text for _, text in dates(parts("minute", NIGHT), 1124, lambda text: 7 * len(text))][:3] == ["14 Mar 2026, 01:49", "02:10", "02:20"]
    turn = stretch("2026-12-31T21:00:00", timedelta(minutes=10), 40, 15)
    assert [text for _, text in dates(parts("10 minutes", turn), 1124, lambda text: 7 * len(text))] == ["31 Dec 2026, 21:00", "22:00", "23:00", "1 Jan 2027, 00:00", "01:00", "02:00", "03:00"]


def test_one_floor_carries_all_markers(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6.QtWidgets")
    from PySide6.QtWidgets import QApplication

    from eviforge.desktop_backend import DesktopBackend
    from eviforge.ui.look import LIGHT, set_up, turn_light
    from eviforge.ui.main_window import MainWindow

    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{(tmp_path / 'data' / 'eviforge.db').as_posix()}"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    app = QApplication.instance() or QApplication([])
    set_up(app)
    turn_light(True)
    backend = DesktopBackend()
    (tmp_path / "note.txt").write_text("Buy flour.\n")
    case = backend.new_case("Night shift")["id"]
    for _ in range(3):
        backend.add(case, tmp_path / "note.txt")
    window = MainWindow(backend)
    window.show()
    window.case = case
    window.pages.setCurrentIndex(1)
    window._fill_case(backend.stand(case))
    # The markers stand side by side at once, not only after the layout had a second look at them.
    assert [window.bench.itemAt(number).geometry().x() for number in range(4)] == [0, 136, 272, 408]
    app.processEvents()
    picture = window.bench.parentWidget().grab().toImage()
    assert picture.width() > 1000 and {picture.pixelColor(x, 130).name() for x in range(picture.width())} == {LIGHT["floor"]}
    window.close()
