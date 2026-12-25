"""Several processes are the first to use an empty folder, all at the same moment. The database is whole for each of them."""
from __future__ import annotations

import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest
from sqlalchemy.exc import OperationalError, ProgrammingError

from eviforge.core import db

START = """
import sys, time
import eviforge.core.models
from eviforge.core.db import create_session_factory
print("ready", flush=True)
for line in sys.stdin:
    url, moment = line.split()
    while time.time() < float(moment):
        pass
    try:
        create_session_factory(url)
        print("fine", flush=True)
    except Exception as error:
        print(type(error).__name__, " ".join(str(error).split()), flush=True)
"""


def _parts(file: Path) -> set[tuple[str, str]]:
    with sqlite3.connect(file) as connection:
        return set(connection.execute("SELECT type, name FROM sqlite_master"))


def test_several_processes_can_make_the_same_database(tmp_path: Path) -> None:
    db.create_session_factory(f"sqlite:///{tmp_path / 'alone.db'}")
    processes = [subprocess.Popen([sys.executable, "-c", START], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) for _ in range(3)]
    try:
        assert [process.stdout.readline() for process in processes] == ["ready\n"] * 3
        for turn in range(8):
            file, moment = tmp_path / f"{turn}.db", time.time() + 0.1
            for process in processes:
                process.stdin.write(f"sqlite:///{file} {moment}\n")
                process.stdin.flush()
            assert [process.stdout.readline() for process in processes] == ["fine\n"] * 3
            assert _parts(file) == _parts(tmp_path / "alone.db")
    finally:
        for process in processes:
            process.kill()
            process.communicate()


class _Known(Exception):
    """What PostgreSQL says when a table is there already."""
    sqlstate = "42P07"


@pytest.mark.parametrize(("error", "tries"), [
    (ProgrammingError("CREATE TABLE settings", {}, _Known("Relation »settings« existiert bereits")), 3),
    (OperationalError("PRAGMA journal_mode=WAL", {}, sqlite3.OperationalError("database is locked")), 3),
    (OperationalError("SELECT 1", {}, sqlite3.OperationalError("unable to open database file")), 1),
])
def test_only_a_database_in_the_making_is_worth_another_look(monkeypatch: pytest.MonkeyPatch, error: Exception, tries: int) -> None:
    seen = []

    def busy(url: str) -> str:
        seen.append(url)
        if len(seen) < 3:
            raise error
        return "ready"

    monkeypatch.setattr(db, "_open", busy)
    start = db.create_session_factory.__wrapped__
    if tries == 1:
        with pytest.raises(OperationalError, match="unable to open"):
            start("somewhere")
    else:
        assert start("somewhere") == "ready"
    assert len(seen) == tries
