from __future__ import annotations

import sys


def run_desktop_app() -> int:
    from PySide6.QtWidgets import QApplication

    from eviforge.desktop_backend import DesktopBackend
    from eviforge.ui.look import set_up
    from eviforge.ui.main_window import MainWindow

    app = QApplication(sys.argv)
    app.setApplicationName("EviForge")
    set_up(app)
    window = MainWindow(DesktopBackend())
    window.show()
    return app.exec()
