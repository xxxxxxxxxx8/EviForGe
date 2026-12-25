"""However the desktop app ends, no result is half-written, no job stays "running" and no process lives on."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest

from eviforge import desktop_backend
from eviforge.core.db import utcnow
from eviforge.core.models import Job, JobStatus
from eviforge.core.verify import check_case
from eviforge.desktop_backend import DesktopBackend

REAL = desktop_backend.WORKER
# The real worker with one module that saves something at once. Then it never comes to an end, or it dies. With the number of a job it is the worker of a server.
SLOW = """
import os, sys, time
from eviforge import desktop_worker, worker
from eviforge.modules.strings import StringsModule
from eviforge.modules.triage import TriageModule

def look(self, path, out, **options):
    out.mkdir(parents=True, exist_ok=True)
    (out / "half.bin").write_bytes(b"half")
    print("Modules may talk too")
    os._exit(9) if "dies" in sys.argv else time.sleep(120)

if "server" in sys.argv:
    StringsModule.look = look
    worker.execute_module_task(sys.argv[-1])
else:
    TriageModule.look = look
    desktop_worker.main()
"""


@pytest.fixture
def backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{(tmp_path / 'data' / 'eviforge.db').as_posix()}", "JOB_EXECUTION": "process"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    backend = DesktopBackend()
    yield backend
    backend.stop()


def wait(done, seconds: float = 60) -> None:
    end = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < end, "waited too long"
        time.sleep(0.02)


def jobs(backend: DesktopBackend, case: str | None = None) -> dict[str, Job]:
    """The jobs of the first case, or of the named one."""
    with backend.session() as db:
        return {job.tool_name: job for job in db.query(Job).filter_by(case_id=case or backend.cases()[-1]["id"])}


def exhibit(backend: DesktopBackend, folder: Path) -> tuple[str, str]:
    (folder / "note.txt").write_text("Buy flour.\n")
    case = backend.new_case("Night shift")["id"]
    return case, backend.add(case, folder / "note.txt")["id"]


@pytest.fixture
def server(backend, tmp_path):
    """A server works in the same folder. Called, it begins with a case of its own and takes its time."""
    processes = []

    def begin() -> tuple[str, Path]:
        case, evidence = exhibit(backend, tmp_path)
        number = backend.queue(case, evidence, ["strings"])[0]["id"]
        processes.append(subprocess.Popen([sys.executable, "-c", SLOW, "server", number], stdout=subprocess.DEVNULL))
        written = backend.folder(case) / "artifacts" / "strings" / evidence / "half.bin"
        wait(written.exists)
        return case, written

    yield begin
    for process in processes:
        process.kill()
        process.wait()


@pytest.mark.skipif(not hasattr(signal, "SIGSTOP"), reason="needs a system that can freeze a process")
def test_a_stopped_job_starts_over_the_next_time(backend, server, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(desktop_backend, "WORKER", [sys.executable, "-c", SLOW])
    case, evidence = exhibit(backend, tmp_path)
    half = backend.folder(case) / "artifacts" / "triage" / evidence / "half.bin"
    backend.examine(case, [evidence])
    wait(half.exists)
    other, written = server()
    backend.stop()
    assert backend._worker.poll() == -signal.SIGKILL and not half.exists()
    assert written.exists() and jobs(backend, other)["strings"].status == JobStatus.RUNNING
    now = jobs(backend)
    assert {name for name, job in now.items() if job.status == JobStatus.COMPLETED} == {"inventory"}
    assert now["triage"].status == JobStatus.PENDING and now["triage"].started_at is None and now["triage"].error_message is None
    assert not [check.problems for check in check_case(backend, case, lambda name: None) if check.problems]

    monkeypatch.setattr(desktop_backend, "WORKER", REAL)
    again = DesktopBackend()
    again.go_on()
    wait(lambda: not again._keeper)
    assert jobs(backend, other)["strings"].status == JobStatus.RUNNING
    log = (backend.folder(case) / "chain_of_custody.log").read_text()
    assert {job.status for job in jobs(again).values()} == {JobStatus.COMPLETED}
    assert log.count('"action":"job.complete"') == len(now) and "job.failed" not in log


def test_a_job_that_lost_its_worker_does_not_run_forever(backend, tmp_path) -> None:
    case, evidence = exhibit(backend, tmp_path)
    backend.queue(case, evidence, ["triage", "strings"])
    with backend.session() as db:
        for job in db.query(Job):
            # The second one may well belong to a server that works in the same folder.
            job.status, job.started_at = JobStatus.RUNNING, utcnow() - timedelta(minutes=60 if job.tool_name == "triage" else 5)
        db.commit()
    backend.go_on()
    now = jobs(backend)
    assert now["triage"].status == JobStatus.FAILED and "Start it again" in now["triage"].error_message
    assert now["strings"].status == JobStatus.RUNNING


def test_nothing_of_the_workspace_is_hidden(backend) -> None:
    assert not {name for name in vars(backend) if callable(getattr(DesktopBackend, name, None))}


def test_a_dead_worker_costs_only_its_own_job(backend, server, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(desktop_backend, "WORKER", [sys.executable, "-c", SLOW, "dies"])
    case, evidence = exhibit(backend, tmp_path)
    other, _ = server()
    backend.examine(case, [evidence])
    wait(lambda: not backend._keeper)
    now = jobs(backend)
    assert now.pop("triage").error_message == "The process that examined this file stopped (code 9). The file may need more memory than there is."
    assert {job.status for job in now.values()} == {JobStatus.COMPLETED} and jobs(backend, other)["strings"].status == JobStatus.RUNNING


def test_the_worker_ends_when_the_window_is_gone(backend, tmp_path) -> None:
    case, evidence = exhibit(backend, tmp_path)
    backend.queue(case, evidence, backend.to_do(case, evidence))
    worker = subprocess.Popen(REAL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    first = worker.stdout.readline().removeprefix(desktop_backend.TAKES).strip()
    worker.stdout.close()
    assert worker.wait(60) == 0 and not worker.stderr.read()
    done = {job.id for job in jobs(backend).values() if job.status == JobStatus.COMPLETED}
    assert first in done and len(done) < len(jobs(backend)) and not [job for job in jobs(backend).values() if job.status == JobStatus.RUNNING]


def test_a_worker_that_cannot_start_is_not_tried_forever(backend, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(desktop_backend, "WORKER", [sys.executable, "-c", "raise SystemExit(3)"])
    case, evidence = exhibit(backend, tmp_path)
    backend.examine(case, [evidence])
    wait(lambda: all(job.status == JobStatus.FAILED for job in jobs(backend).values()))
    assert {job.error_message for job in jobs(backend).values()} == {"The process that examines files cannot start (code 3). The terminal says more."}


DRIVER = """
import sys
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QMessageBox
from eviforge.ui import app, main_window

class Loud(main_window.MainWindow):
    def __init__(self, *args):
        super().__init__(*args)
        QTimer.singleShot(0, self.ready)

    def ready(self):
        QTimer.singleShot(200, lambda: print("ready", flush=True))
        if "dialog" in sys.argv:
            QMessageBox.question(self, "A question", "Nobody answers this.")

main_window.MainWindow = Loud
sys.exit(app.run_desktop_app())
"""


@pytest.mark.parametrize("name, dialog", [("SIGINT", ""), ("SIGINT", "dialog"), ("SIGTERM", ""), ("SIGHUP", "")])
def test_signals_end_the_window(backend, tmp_path, name, dialog) -> None:
    pytest.importorskip("PySide6.QtWidgets")
    app = subprocess.Popen([sys.executable, "-c", DRIVER, dialog], cwd=tmp_path, env={**os.environ, "QT_QPA_PLATFORM": "offscreen", "HOME": str(tmp_path)}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert app.stdout.readline().strip() == "ready"
        app.send_signal(getattr(signal, name))
        assert app.wait(30) == 0 and "Traceback" not in app.stderr.read()
    finally:
        app.kill()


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
    window.show()
    yield window
    window.leaving = True
    window.close()
    window.finish()


def test_short_errands_finish_and_long_ones_clean_up(window, backend, tmp_path, monkeypatch) -> None:
    def slowly(source, target) -> None:
        with open(target, "wb") as file:
            for _ in range(6000):
                file.write(b"half")
                file.flush()
                time.sleep(0.01)

    (tmp_path / "large.img").write_bytes(b"whole")
    backend.authorise()
    window.case = backend.new_case("Night shift")["id"]
    vault = backend.folder(window.case)
    monkeypatch.setattr("eviforge.core.ingest.shutil.copyfile", slowly)
    window.add([tmp_path / "large.img"])
    wait(lambda: list(vault.glob("evidence/*/large.img")))
    done = threading.Event()
    window.errands.ask(lambda: (time.sleep(0.3), done.set()))
    assert backend.losses() == ["Evidence is still being copied. What has not arrived yet will be missing in the case."]
    window.errands.stop(patience=1)
    assert done.is_set() and not backend.losses()
    assert not list((vault / "evidence").iterdir()) and not backend.exhibits(window.case) and "large.img" not in (vault / "chain_of_custody.log").read_text()


def test_closing_asks_when_something_would_be_lost(window, backend, tmp_path, monkeypatch) -> None:
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    asked, over = [], threading.Event()
    monkeypatch.setattr(desktop_backend.shutil, "copyfile", lambda source, target: over.wait(30))
    window.errands.ask(lambda: backend.save_copy("large.img", str(tmp_path / "copy.img")))
    wait(backend.losses)

    def answer(name: str) -> None:
        box = QApplication.activeModalWidget()
        asked.append(box.text())
        next(button for button in box.buttons() if button.text() == name).click()

    QTimer.singleShot(100, lambda: answer("Keep working"))
    assert not window.close() and window.isVisible()
    QTimer.singleShot(100, lambda: answer("Close anyway"))
    assert window.close() and not window.isVisible()
    over.set()
    assert asked == ["A copy is still being saved. It will not be finished."] * 2
