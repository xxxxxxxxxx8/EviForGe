from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from eviforge.modules.base import FileModule, Skip
from eviforge.modules.browser import BrowserModule
from eviforge.modules.email import EmailModule
from eviforge.modules.kinds import recognise
from eviforge.modules.logs import LogsModule
from eviforge.modules.registry import file_time
from eviforge.modules.reports import MOST_EVENTS, closest
from eviforge.sample import write_files
from eviforge.worker import MODULE_REGISTRY, ensure_modules_registered

YEAR_10000 = 253_402_300_800
LAST_DAY = YEAR_10000 - 3600
BEFORE_YEAR_1 = -62_135_683_200
SHOP = "198.51.100.7"


@pytest.fixture()
def dated(monkeypatch: pytest.MonkeyPatch):
    """Lets every file claim a date. Most file systems cannot store the ones that matter here."""
    real = Path.stat

    def claim(seconds: float) -> None:
        def stat(path: Path, **options) -> SimpleNamespace:
            about = real(path, **options)
            return SimpleNamespace(**{name: getattr(about, name) for name in dir(about) if name.startswith("st_")} | {"st_mtime": seconds})

        monkeypatch.setattr(Path, "stat", stat)

    return claim


def break_in(day: str, year: str = "", hour: str = "03") -> bytes:
    """Nine wrong passwords, the right one and a command, a minute apart."""
    when = [f"{year}{day}{'T' if year else ' '}{hour}:{minute:02}:00{'Z' if year else ''}" for minute in range(11)]
    lines = [f"{time} shop sshd[{number}]: Failed password for root from {SHOP} port 40022 ssh2" for number, time in enumerate(when[:9], 900)]
    return "\n".join([*lines, f"{when[9]} shop sshd[909]: Accepted password for root from {SHOP} port 40022 ssh2", f"{when[10]} shop sudo: root : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", ""]).encode()


def history(path: Path, tables: str, *rows: tuple[str, tuple]) -> Path:
    with sqlite3.connect(path) as base:
        base.executescript(tables)
        for query, values in rows:
            base.execute(query, values)
    base.close()
    return path


@pytest.mark.parametrize("seconds", [BEFORE_YEAR_1, LAST_DAY, YEAR_10000, 1 << 55])
def test_no_module_stops_at_the_date_of_a_file(tmp_path: Path, dated, seconds: int) -> None:
    ensure_modules_registered()
    modules = [kind() for kind in MODULE_REGISTRY.values() if issubclass(kind, FileModule)]
    files = write_files(tmp_path / "files")
    dated(seconds)
    ran = set()
    for file in files:
        for module in modules:
            if module.fits(recognise(file)):
                try:
                    module.look(file, tmp_path / "found" / module.name)
                    ran.add(module.name)
                except Skip:
                    continue
    assert {"logs", "browser", "email", "inventory", "disk", "pcap"} <= ran


@pytest.mark.parametrize("seconds", [BEFORE_YEAR_1, YEAR_10000])
def test_a_log_without_any_year_says_that_it_is_a_guess(look, dated, seconds: int) -> None:
    dated(seconds)
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)
    result = look(LogsModule, ("auth.log", break_in(f"{yesterday:%b} {yesterday.day:2}")))
    found = {item["title"]: item for item in result["findings"]}
    assert found[f"{SHOP} got in as root after 9 wrong passwords"]["time"] == f"{yesterday:%Y-%m-%d}T03:09:00+00:00"
    assert found["The year in this log is a guess"]["severity"] == "low"


def test_a_log_with_years_or_with_a_date_of_its_own_is_no_guess(look, dated) -> None:
    dated(YEAR_10000)
    assert [item["severity"] for item in look(LogsModule, ("auth.log", break_in("-03-14", "2026")))["findings"]] == ["critical"]
    dated(datetime(2026, 3, 20, tzinfo=timezone.utc).timestamp())
    assert [item["time"] for item in look(LogsModule, ("auth.log", break_in("Mar 14")))["findings"]] == ["2026-03-14T03:09:00+00:00"]


@pytest.mark.parametrize(("day", "year"), [("Dec 31", ""), ("-12-31", "9999"), ("-01-01", "0001")])
def test_a_break_in_at_the_end_of_the_calendar_is_still_one(look, dated, day: str, year: str) -> None:
    dated(LAST_DAY)
    (found,) = look(LogsModule, ("auth.log", break_in(day, year, "22")))["findings"]
    assert (found["severity"], found["title"]) == ("critical", f"{SHOP} got in as root after 9 wrong passwords")
    assert "Then root ran as root: /usr/bin/id" in found["why"]


def test_one_line_with_an_impossible_date_does_not_hide_a_break_in(look) -> None:
    strange = f"9999-12-31T23:59:59-14:00 shop sshd[1]: Accepted password for root from {SHOP} port 22 ssh2\n"
    result = look(LogsModule, ("auth.log", strange.encode() + break_in("-03-14", "2026")))
    assert [item["title"] for item in result["findings"]] == [f"{SHOP} got in as root after 9 wrong passwords"]
    assert [item["time"] for item in result["system"]["logins"]] == [None, "2026-03-14T03:09:00+00:00"]


@pytest.mark.parametrize(("changed", "year"), [((2026, 12, 25), 2024), ((2024, 3, 1), 2024), ((2024, 1, 5), 2020), ((2023, 6, 1), 2020)])
def test_the_29th_of_february_belongs_to_a_leap_year(look, dated, changed: tuple[int, int, int], year: int) -> None:
    dated(datetime(*changed, tzinfo=timezone.utc).timestamp())
    (found,) = look(LogsModule, ("auth.log", break_in("Feb 29")))["findings"]
    assert (found["severity"], found["time"]) == ("critical", f"{year}-02-29T03:09:00+00:00")


@pytest.mark.parametrize("date", ["Fri, 31 Dec 99999999999999999999 10:00:00 +0000", "Fri, 31 Dec 2025 99999999999999999999:00:00 +0000", "Fri, 31 Dec 2025 10:00:00 +99999999999999", "Fri, 31 Dec 9999 23:59:59 -1400"])
def test_a_mail_with_an_impossible_date_is_read(look, date: str) -> None:
    mail = f"Received: from a.example.org by b.example.org; {date}\nFrom: Boss <boss@corp.example>\nReply-To: evil@stranger.example\nTo: sam@bakery.example\nSubject: Pay this\nDate: {date}\n\nHello\n"
    result = look(EmailModule, ("mail.eml", mail.encode()))
    assert [(item["subject"], item["date"]) for item in result["messages"]] == [("Pay this", None)]
    assert result["findings"]


CHROME = "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER); CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);"
FIREFOX = "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER); CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);"
SAFARI = "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER); CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);"


@pytest.mark.parametrize("strange", [-(1 << 62), 1 << 62, 1e300, -1e300, "yesterday", b"\xff"])
@pytest.mark.parametrize(("tables", "address", "visit", "good"), [
    (CHROME, "INSERT INTO urls VALUES (1, 'https://a.example.org/', 'A', 2, 0)", "INSERT INTO visits VALUES (NULL, 1, ?, 1)", 13_417_927_860_000_000),
    (FIREFOX, "INSERT INTO moz_places VALUES (1, 'https://a.example.org/', 'A', 2, 0)", "INSERT INTO moz_historyvisits VALUES (NULL, 1, ?)", 1_773_454_260_000_000),
    (SAFARI, "INSERT INTO history_items VALUES (1, 'https://a.example.org/', 2)", "INSERT INTO history_visits VALUES (NULL, 1, ?, 'A')", 795_147_060.0),
], ids=["Chrome", "Firefox", "Safari"])
def test_one_visit_without_a_real_date_does_not_hide_the_history(look, tmp_path: Path, tables: str, address: str, visit: str, good: float, strange) -> None:
    file = history(tmp_path / "History", tables, (address, ()), (visit, (strange,)), (visit, (good,)))
    assert [item["time"] for item in look(BrowserModule, file)["history"]] == [None, "2026-03-14T02:11:00+00:00"]


def test_the_registry_leaves_out_a_date_that_no_calendar_has() -> None:
    assert [file_time(value) for value in (134_179_278_600_000_000, 2_650_467_744_000_000_000, (1 << 62) - 1, 0)] == ["2026-03-14T02:11:00+00:00", None, None, None]


@pytest.mark.parametrize("time", ["9999-12-31T23:59:59+00:00", "0001-01-01T00:00:00+00:00"])
def test_a_large_report_survives_the_ends_of_the_calendar(time: str) -> None:
    events = [{"time": f"2026-03-14T{number // 60:02}:{number % 60:02}:00+00:00"} for number in range(MOST_EVENTS + 60)]
    assert closest(events, [{"time": time}, {"time": "2026-03-14T00:10:00+00:00"}]) == events[:21]
