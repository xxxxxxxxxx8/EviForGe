"""Starts the window and makes sure that everything ends with it."""
from __future__ import annotations

import signal
import socket
import sys


def _end_on_signals(app, window) -> None:
    """Ctrl+C, a closed terminal and a shutdown close the window. A second Ctrl+C ends the program on the spot.

    Qt waits outside of Python, where no signal handler gets its turn. The byte that Python writes into the socket wakes it up.
    """
    from PySide6.QtCore import QSocketNotifier, QTimer

    def leave(number: int, _frame) -> None:
        signal.signal(number, signal.SIG_DFL)
        window.leaving = True  # nobody can answer a question now
        QTimer.singleShot(0, app.quit)

    reader, writer = window.bell = socket.socketpair()
    reader.setblocking(False)
    writer.setblocking(False)
    signal.set_wakeup_fd(writer.fileno(), warn_on_full_buffer=False)
    QSocketNotifier(reader.fileno(), QSocketNotifier.Type.Read, window).activated.connect(lambda *_: reader.recv(100))
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), leave)


def run_desktop_app() -> int:
    from PySide6.QtWidgets import QApplication

    from eviforge.desktop_backend import DesktopBackend
    from eviforge.ui.look import set_up
    from eviforge.ui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("EviForge")
    set_up(app)
    window = MainWindow(DesktopBackend())
    _end_on_signals(app, window)
    window.show()
    try:
        return app.exec()
    finally:
        window.finish()
