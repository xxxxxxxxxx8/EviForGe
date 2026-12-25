"""Starts the server for a person at this computer, for real work or just to try it."""
from __future__ import annotations

import errno
import logging
import os
import secrets
import signal
import socket
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from eviforge.config import load_settings
from eviforge.core.problem import Problem

if TYPE_CHECKING:
    from eviforge.core.workspace import Workspace

WORDS = ("rye", "oven", "crust", "flour", "honey", "poppy", "sesame", "butter", "yeast", "barley", "malt", "almond", "raisin", "cinnamon", "walnut", "pretzel")


class BindInUseError(RuntimeError):
    pass


def assert_bind_available(host: str, port: int) -> None:
    """Find out before the server starts whether it can have this address, because it says so much less clearly."""
    usable, last = False, None
    for family, kind, protocol, _, address in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        try:
            with socket.socket(family, kind, protocol) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind(address)
                usable = True
        except OSError as error:
            if error.errno == errno.EADDRINUSE:
                raise BindInUseError(f"Address already in use: http://{host}:{port}") from None
            # A name like localhost has two addresses, and computers without IPv6 can only use one of them.
            last = error
    if last and not usable:
        raise last


def free_port(host: str, start: int) -> int | None:
    for port in range(start, min(start + 100, 65536)):
        try:
            assert_bind_available(host, port)
            return port
        except (BindInUseError, OSError):
            continue
    return None


def _claim(host: str, port: int, command: str) -> None:
    try:
        assert_bind_available(host, port)
    except BindInUseError:
        free = free_port(host, port + 1)
        advice = f"Take another one: eviforge {command} --port {free}" if free else "Stop the program that uses it, or choose another one with --port"
        raise Problem(f"Port {port} is busy{', EviForge already runs there' if _is_us(host, port) else ''}. {advice}") from None
    except PermissionError:
        raise Problem(f"Only an administrator may use port {port}. Take one above 1023: eviforge {command} --port 8000") from None
    except socket.gaierror:
        raise Problem(f"There is no computer called {host}. Use 127.0.0.1 for this computer alone, or 0.0.0.0 for everybody in the network") from None
    except OSError as error:
        raise Problem(f"The address {host} cannot be used here: {error.strerror or error}. Use 127.0.0.1 for this computer alone, or 0.0.0.0 for everybody in the network") from None


def _is_us(host: str, port: int) -> bool:
    from http.client import HTTPConnection, HTTPException

    connection = HTTPConnection({"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host), port, timeout=1)
    try:
        connection.request("GET", "/api/health")
        return b'"version"' in connection.getresponse().read(2000)
    except (OSError, HTTPException):
        return False
    finally:
        connection.close()


def has_display() -> bool:
    """Whether a browser window would open where the person sits."""
    if os.getenv("SSH_CONNECTION") or os.getenv("SSH_TTY"):
        return False
    return sys.platform in ("darwin", "win32") or bool(os.getenv("DISPLAY") or os.getenv("WAYLAND_DISPLAY"))


def _open(address: str) -> None:
    import webbrowser

    threading.Thread(target=webbrowser.open, args=(address,), daemon=True, name="browser").start()


def serve(host: str | None, port: int | None, browser: bool, tell: Callable[[str], None], command: str = "serve") -> None:
    """Run the server until somebody stops it. tell gets the lines for the terminal as soon as it answers."""
    settings = load_settings()
    host, port = host or settings.bind_host, port or settings.bind_port
    _claim(host, port, command)
    # The server prints its address on the first start, so it has to know the one that was asked for here.
    os.environ.update(EVIFORGE_BIND_HOST=host, EVIFORGE_BIND_PORT=str(port))
    settings = load_settings()

    import uvicorn

    from eviforge.api.main import app
    from eviforge.core.auth import setup_code
    from eviforge.core.workspace import Workspace

    settings.vault_dir.mkdir(parents=True, exist_ok=True)
    with Workspace().session() as db:
        db.connection()

    class Server(uvicorn.Server):
        async def startup(self, *args, **options) -> None:
            await super().startup(*args, **options)
            if self.started:
                tell(settings.address)
                if browser and has_display():
                    code = None if os.getenv("EVIFORGE_SETUP_TOKEN") else setup_code()
                    _open(f"{settings.address}/web/setup?token={code}" if code else f"{settings.address}/web")

    # Without this, uvicorn believes everybody on this computer who says in X-Forwarded-For that they are somebody else.
    server = Server(uvicorn.Config(app, host=host, port=port, proxy_headers=os.getenv("EVIFORGE_TRUST_PROXY") == "1", log_level="warning", access_log=False, timeout_graceful_shutdown=3))
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    if not server.started:
        raise Problem("The server could not start. The lines above say why")


@contextmanager
def demo() -> Iterator[tuple[Workspace, str]]:
    """A workspace with the examined sample case and one account, and the password of that account."""
    from eviforge.core.auth import new_user
    from eviforge.core.workspace import passing
    from eviforge.sample import open_sample

    password = "-".join([*(secrets.choice(WORDS) for _ in range(3)), str(secrets.randbelow(9000) + 1000)])
    nothing = dict.fromkeys(("ADMIN_USERNAME", "ADMIN_PASSWORD", "SECRET_KEY", "SETUP_TOKEN", "SETUP_ENABLED", "COOKIE_SECURE"), "")
    # A thread that looks after jobs may live a moment longer than the demo. It must never meet the real workspace.
    with passing("eviforge-demo-", come_back=False, **nothing) as workspace:
        workspace.user, workspace.settings = "demo", load_settings()
        workspace.authorise()
        with workspace.session() as db:
            new_user(db, "demo", password, "admin")
            case, exhibits = open_sample(db, workspace.settings, actor="demo")
            wanted = [(case.id, exhibit.id) for exhibit in exhibits]
        workspace.run([job for place in wanted for job in workspace.queue(*place, workspace.to_do(*place))])
        try:
            yield workspace, password
        finally:
            logging.getLogger("eviforge.core.jobs").disabled = True
            _stop_children()


def _stop_children() -> None:
    """A module that still works on something would write into a folder that is about to go."""
    for file in Path("/proc/self/task").glob("*/children"):
        try:
            for number in file.read_text().split():
                os.kill(int(number), signal.SIGTERM)
        except (OSError, ValueError):
            continue


@contextmanager
def tidy_end() -> Iterator[None]:
    """Without this, a closed terminal or a time limit would leave temporary folders behind."""
    def leave(number: int, _frame) -> None:
        sys.exit(128 + number)

    if threading.current_thread() is not threading.main_thread():
        yield
        return
    before = {signal.SIGTERM: signal.signal(signal.SIGTERM, leave)}
    if hasattr(signal, "SIGHUP"):
        before[signal.SIGHUP] = signal.signal(signal.SIGHUP, lambda *_: signal.raise_signal(signal.SIGTERM))
    try:
        yield
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
