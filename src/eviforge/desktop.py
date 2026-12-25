"""Starts the desktop app, or says in one sentence why it cannot."""
from __future__ import annotations

import os
import sys


def main() -> None:
    if sys.platform == "linux" and not any(os.getenv(name) for name in ("DISPLAY", "WAYLAND_DISPLAY", "QT_QPA_PLATFORM")):
        print("There is no display here. Use eviforge serve, or eviforge case for the command line.", file=sys.stderr)
        raise SystemExit(2)
    try:
        import PySide6.QtWidgets  # noqa: F401
    except ImportError:
        print('The desktop app needs PySide6. Install it with: pip install "eviforge[desktop]"', file=sys.stderr)
        raise SystemExit(2) from None
    from eviforge.ui.app import run_desktop_app

    raise SystemExit(run_desktop_app())


if __name__ == "__main__":
    main()
