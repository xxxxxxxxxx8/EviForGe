"""The window without a display. It is skipped where PySide6 is not installed."""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6.QtWidgets")

from PySide6.QtCore import QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from eviforge.desktop_backend import DesktopBackend  # noqa: E402
from eviforge.ui.look import set_up  # noqa: E402
from eviforge.ui.main_window import MainWindow  # noqa: E402


def wait(app, done, seconds: float = 60) -> None:
    end = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < end, "the window waited too long"
        app.processEvents()
        time.sleep(0.005)


@pytest.fixture
def window(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'data' / 'eviforge.db'}", "JOB_EXECUTION": "process"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    app = QApplication.instance() or QApplication([])
    set_up(app)
    backend = DesktopBackend()
    backend.authorise()
    window = MainWindow(backend)
    window.show()
    yield app, window
    window.leaving = True
    window.close()
    window.finish()


def test_the_sample_is_examined_while_the_window_keeps_moving(window) -> None:
    app, window = window
    ticks = []
    timer = QTimer(interval=20)
    timer.timeout.connect(lambda: ticks.append(time.monotonic()))
    timer.start()
    window.open_sample()
    wait(app, lambda: window.shown and window.shown["exhibits"] and all(item["examined"] and not item["running"] for item in window.shown["exhibits"]))
    assert len(ticks) > 20 and window.tabs.tabText(0) == f"Findings {len(window.shown['findings'])}" and window.shown["findings"][0]["severity"] == "critical"
    first = window.shown["findings"][0]["id"]
    window.change(first, status="dismissed", note="That was me")
    wait(app, lambda: window.shown["findings"][-1]["id"] == first and window.shown["findings"][-1]["note"] == "That was me")
    window.choose(window.shown["exhibits"][0]["id"])
    wait(app, lambda: {row["number"] for row in window.shown["findings"]} == {1})
    assert window.files.count() and window.events.count()
