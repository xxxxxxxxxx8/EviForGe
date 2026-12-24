"""Starting and stopping: a server for a person, a demo that vanishes, accounts and the check of this computer."""
from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from eviforge import cli, doctor, serving
from eviforge.core.auth import verify_password
from eviforge.core.models import AuditLog, User
from eviforge.core.workspace import Workspace

LONG = "correct horse battery"


@pytest.fixture(autouse=True)
def here(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "tmp").mkdir()
    monkeypatch.chdir(tmp_path)
    for name in [name for name in os.environ if name.startswith("EVIFORGE_")]:
        monkeypatch.delenv(name)
    return tmp_path


def run(*words: object, typed: str | None = None):
    return CliRunner().invoke(cli.app, [*map(str, words)], input=typed)


class Running:
    """The real program in a process of its own, without a display."""

    def __init__(self, folder: Path, *words: str) -> None:
        source = str(Path(cli.__file__).parent.parent)
        self.port = serving.free_port("127.0.0.1", 18100 + os.getpid() % 800)
        self.lines: list[str] = []
        self.process = subprocess.Popen(
            [sys.executable, "-m", "eviforge.cli", *words, "--port", str(self.port)], cwd=folder, text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env={"PATH": "/usr/bin", "HOME": str(folder), "TMPDIR": str(folder / "tmp"), "PYTHONPATH": source, "PYTHONDONTWRITEBYTECODE": "1"})
        threading.Thread(target=lambda: self.lines.extend(self.process.stdout), daemon=True).start()

    def wait_for(self, words: str) -> str:
        end = time.monotonic() + 60
        while time.monotonic() < end:
            if line := next((line for line in list(self.lines) if words in line), None):
                return line
            assert self.process.poll() is None, "".join(self.lines)
            time.sleep(0.05)
        raise AssertionError(f"never said {words}: {''.join(self.lines)}")

    def ask(self, path: str, body: bytes | None = None, **headers: str) -> bytes:
        return urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", body, headers), timeout=20).read()

    def stop(self, number: int) -> int:
        self.process.send_signal(number)
        return self.process.wait(20)


@pytest.fixture
def start(here):
    started = []

    def begin(*words: str) -> Running:
        started.append(Running(here, *words))
        return started[-1]

    yield begin
    for running in started:
        running.process.kill()
        running.process.wait()


def test_serve_greets_a_new_person_and_says_when_the_port_is_taken(start, here) -> None:
    server = start("serve")
    first = server.wait_for("First start. Create your account here: ")
    assert re.search(rf"http://127\.0\.0\.1:{server.port}/web/setup\?token=\S{{20,}}$", first.strip())
    assert f"EviForge runs at http://127.0.0.1:{server.port}" in server.wait_for("runs at")
    assert str(here / ".eviforge") in server.wait_for("Cases are kept in")
    assert b"setup" in server.ask(first.split(f":{server.port}")[1].strip())
    busy = run("serve", "--port", server.port, "--no-browser")
    assert busy.exit_code == 2 and f"Port {server.port} is busy, EviForge already runs there. Take another one: eviforge serve --port " in busy.stderr
    assert server.stop(signal.SIGINT) == 0


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_the_demo_is_ready_at_once_and_leaves_nothing(start, here, number) -> None:
    demo = start("demo", "--no-browser")
    password = demo.wait_for("Sign in as demo with the password ").split()[-1]
    demo.wait_for("Ctrl+C stops the server and removes everything")
    assert [path.name.startswith("eviforge-demo-") for path in (here / "tmp").iterdir()] == [True]
    if number == signal.SIGINT:
        token = json.loads(demo.ask("/api/auth/token", f"username=demo&password={password}".encode()))["access_token"]
        case, = json.loads(demo.ask("/api/cases", Authorization=f"Bearer {token}"))
        assert case["evidence"] == 6 and case["jobs_running"] == 0 and case["findings"]["critical"] == 1
    demo.stop(number)
    assert not list((here / "tmp").iterdir()) and not (here / ".eviforge").exists()


def test_an_address_that_cannot_be_used(here, monkeypatch) -> None:
    with socket.create_server(("127.0.0.1", 0)) as other:
        port = other.getsockname()[1]
        done = run("serve", "--port", port, "--no-browser")
    assert done.exit_code == 2 and f"Port {port} is busy. Take another one" in done.stderr

    for trouble, told in ((socket.gaierror(-2, "unknown"), "There is no computer called bakery"), (PermissionError(13, "no"), "Only an administrator may use port 443"), (OSError(99, "Cannot assign"), "The address bakery cannot be used here")):
        monkeypatch.setattr(serving, "assert_bind_available", Mock(side_effect=trouble))
        done = run("serve", "--host", "bakery", "--port", 443, "--no-browser")
        assert done.exit_code == 2 and told in done.stderr
    assert not (here / ".eviforge").exists()


def test_the_browser_opens_only_where_somebody_sits(monkeypatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "SSH_CONNECTION", "SSH_TTY"):
        monkeypatch.delenv(name, raising=False)
    assert not serving.has_display()
    monkeypatch.setenv("DISPLAY", ":0")
    assert serving.has_display()
    monkeypatch.setenv("SSH_CONNECTION", "192.0.2.1 5000 192.0.2.2 22")
    assert not serving.has_display()


def test_accounts(here) -> None:
    refused = run("user", "add", "mara", "--role", "viewer", "--password-stdin", typed=LONG + "\n")
    assert refused.exit_code == 2 and "The first account has to be an admin" in refused.stderr
    assert run("user", "add", "mara").exit_code == 2, "without a terminal nobody can type a password"
    assert run("user", "add", "mara", "--password-stdin", typed="short\n").exit_code == 2
    assert "cannot be a name here" in run("user", "add", "ma ra", "--password-stdin", typed=LONG + "\n").stderr
    assert run("user", "add", "mara", "--password-stdin", typed=LONG + "\n").stdout == "Added mara as admin.\n"
    assert run("user", "add", "ben", "--password-stdin", typed=LONG + "\n").stdout == "Added ben as analyst.\n"
    assert "There is an account mara already" in run("user", "add", "mara", "--password-stdin", typed=LONG + "\n").stderr
    assert [line.split("\t")[:2] for line in run("user", "list").stdout.splitlines()] == [["mara", "admin"], ["ben", "analyst"]]

    assert run("user", "password", "ben", "--password-stdin", typed="another long one\n").exit_code == 0
    assert "There is no account eve, only ben, mara" in run("user", "password", "eve", "--password-stdin", typed=LONG + "\n").stderr
    with Workspace().session() as db:
        ben = db.query(User).filter_by(username="ben").one()
        assert verify_password("another long one", ben.hashed_password) and not verify_password(LONG, ben.hashed_password)
        noted = [(row.action, json.loads(row.details_json)) for row in db.query(AuditLog)]
    assert ("admin.user.reset_password", {"username": "ben"}) in noted and LONG not in str(noted)


def test_doctor_tells_what_is_needed_from_what_is_optional(monkeypatch) -> None:
    done = run("doctor")
    rows = {line.split("\t")[0]: line.split("\t") for line in done.stdout.splitlines()}
    assert done.exit_code == 0 and rows["Python"][1] == "yes" and rows["Redis"][1] == "no" and "EVIFORGE_REDIS_URL" in rows["Redis"][3]
    monkeypatch.setitem(sys.modules, "pefile", None)
    done = run("doctor")
    assert done.exit_code == 1 and "EviForge needs pefile." in done.stderr and "pip install pefile" in done.stdout
    assert json.loads(run("doctor", "--json").stdout)["ok"] is False


def test_doctor_names_a_folder_that_cannot_be_written(monkeypatch) -> None:
    monkeypatch.setenv("EVIFORGE_DATA_DIR", "/proc/nowhere")
    folder = next(check for check in doctor.run_doctor()["checks"] if check["name"] == "Data folder")
    assert not folder["ok"] and "EVIFORGE_DATA_DIR sets another place" in folder["details"]


def test_problems_come_in_one_sentence(monkeypatch, here) -> None:
    monkeypatch.setenv("EVIFORGE_BIND_PORT", "many")
    done = run("serve", "--no-browser")
    assert done.exit_code == 2 and "EVIFORGE_BIND_PORT has to be a number from 1 to 65535, not 'many'" in done.stderr
    monkeypatch.delenv("EVIFORGE_BIND_PORT")
    (here / "broken.db").write_text("this is no database, and it is long enough to be read as one " * 20)
    monkeypatch.setenv("EVIFORGE_DATABASE_URL", f"sqlite:///{here / 'broken.db'}")
    done = run("case", "list")
    assert done.exit_code == 2 and "The database cannot be used: file is not a database" in done.stderr and "Traceback" not in done.stderr
    assert run("--version").stdout.startswith("EviForge ")
