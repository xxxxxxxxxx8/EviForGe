"""Whole cases without the browser: open, add, examine, read, export, and the proof that nobody changed anything."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eviforge import cli, sample
from eviforge.config import ACK_TEXT
from eviforge.core.custody import verify_chain
from eviforge.core.workspace import Workspace

# The threads belong to pytest-xdist. The program itself has none when it forks.
pytestmark = pytest.mark.filterwarnings("ignore:This process:DeprecationWarning")


@pytest.fixture(autouse=True)
def here(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("getpass.getuser", lambda: "mara")
    for name in [name for name in os.environ if name.startswith("EVIFORGE_")]:
        monkeypatch.delenv(name)
    sample.write_files("files")
    return tmp_path


def run(*words: object, typed: str | None = None):
    return CliRunner().invoke(cli.app, [*map(str, words)], input=typed)


@pytest.fixture
def case() -> str:
    assert run("ack-set", "--text", ACK_TEXT).exit_code == 0
    return run("case", "new", "Night shift", "--note", "Found at the bakery").stdout.strip()


def rows(done) -> list[list[str]]:
    return [line.split("\t") for line in done.stdout.splitlines()]


def test_nothing_happens_before_somebody_takes_responsibility(here) -> None:
    refused = run("case", "new", "Night shift")
    assert refused.exit_code == 2 and f'eviforge ack-set --text "{ACK_TEXT}"' in refused.stderr
    assert run("ack-set", "--text", "whatever").exit_code == 2
    assert json.loads(run("ack-status").stdout) == {"acknowledged": False, "required_text": ACK_TEXT}
    assert run("ack-set", "--text", ACK_TEXT).exit_code == 0
    assert json.loads(run("ack-status").stdout)["acknowledged"] is True


def test_reading_leaves_no_workspace_behind(here) -> None:
    for words in (["case", "list"], ["user", "list"], ["doctor"], ["ack-status"], ["case", "findings", "x"], ["verify", "x"]):
        run(*words)
    assert not (here / ".eviforge").exists()
    assert (run("case", "list").exit_code, run("case", "list", "--json").stdout.strip()) == (0, "[]")


def test_a_case_from_start_to_end(case, here) -> None:
    added = run("case", "add", "night", "files/auth.log", "files/overdue.eml", "files/none")
    assert added.exit_code == 2 and "There is no file files/none" in added.stderr
    assert [row[:3] for row in rows(added)] == [["1", "auth.log", "Log"], ["2", "overdue.eml", "E-mail"]]
    assert rows(added)[0][4] == hashlib.sha256(Path("files/auth.log").read_bytes()).hexdigest()
    assert "has the same contents as exhibit 1, auth.log" in run("case", "add", case, "files/auth.log").stderr
    assert "Not everything is examined yet" in run("case", "findings", case).stderr

    assert rows(run("case", "examine", case, "--exhibit", "overdue.eml")) == [["2", "overdue.eml", "E-mail", "3 high, 1 medium"]]
    done = run("case", "examine", case[:8])
    assert done.exit_code == 0 and rows(done)[0] == ["1", "auth.log", "Log", "1 critical"]
    assert "examined already" in run("case", "examine", case).stderr
    assert run("case", "examine", case, "--module", "strings", "-e", "1").exit_code == 0
    assert "There is no module called string." in run("case", "examine", case, "--module", "string").stderr

    found = rows(run("case", "findings", "NIGHT SHIFT", "--exhibit", "1"))
    assert found[0][:4] == ["critical", "1", "2026-03-14T02:27:11+00:00", "203.0.113.50 got in as sam after 35 wrong passwords"] and found[0][-1] == "open"
    assert {row["severity"] for row in json.loads(run("case", "findings", case, "--level", "high", "--json").stdout)} == {"critical", "high"}
    events = rows(run("case", "timeline", case, "--exhibit", "1", "--from", "2026-03-14 02:27", "--to", "2026-03-14T02:27", "--kind", "login,run"))
    assert [row[3] for row in events] == ["sam logged in from 203.0.113.50 with a password", "sam ran as root: /usr/bin/cp till.csv /tmp"]
    assert "yesterday is not a time" in run("case", "timeline", case, "--from", "yesterday").stderr
    assert len(rows(run("case", "timeline", case, "--important"))) < len(rows(run("case", "timeline", case)))
    assert rows(run("case", "list")) == [[case, "Night shift", "3", "2 critical, 3 high, 1 medium", rows(run("case", "list"))[0][4]]]

    log = next((here / ".eviforge" / "vault" / case).glob("*.log"))
    assert verify_chain(log)[0] and '"actor":"mara"' in log.read_text() and "worker" not in log.read_text()


def test_dismissed_findings_stay_out_unless_asked_for(case) -> None:
    run("case", "add", case, "files/auth.log", "--examine")
    workspace = Workspace()
    first = workspace.findings(case)[0]
    workspace.change_finding(case, first["id"], status="dismissed", note="That was me")
    done = run("case", "findings", case)
    assert done.stdout == "" and "1 dismissed finding left out" in done.stderr
    assert rows(run("case", "findings", case, "--all"))[0][-1] == "dismissed"
    assert rows(run("case", "list"))[0][3] == "nothing found"


def test_which_case_is_meant(case) -> None:
    second = run("case", "new", "Night  train").stdout.strip()
    assert "“night” fits 2 cases" in run("case", "findings", "night").stderr
    assert run("case", "findings", "night train").exit_code == 0
    assert f"{second[:8]} (Night train)" in run("case", "report", "night").stderr
    assert "There is no case “day”" in run("case", "findings", "day").stderr
    assert run("case", "new", "   ").exit_code == 2


def test_ctrl_c_leaves_a_case_that_can_go_on(case, monkeypatch) -> None:
    run("case", "add", case, "files/auth.log")

    def stop(*_, **__):
        raise KeyboardInterrupt
        yield

    with monkeypatch.context() as patch:
        patch.setattr("eviforge.core.crew.work", stop)
        assert run("case", "examine", case).exit_code == 130
    assert Workspace().cases()[0]["running"] == 0
    assert run("case", "examine", case).exit_code == 0 and rows(run("case", "list"))[0][3] == "1 critical"


@pytest.fixture
def export(case, here) -> Path:
    run("case", "add", case, "files/auth.log", "files/overdue.eml", "--examine")
    done = run("case", "export", case, "--evidence")
    assert (done.exit_code, done.stdout.strip()) == (0, "Night-shift.zip")
    return here / "Night-shift.zip"


def test_an_export_can_be_checked_with_and_without_eviforge(export, case) -> None:
    done = run("verify", export)
    assert done.exit_code == 0 and [row[:2] for row in rows(done)] == [["Files", "yes"], ["Custody log", "yes"], ["Exhibits", "yes"]] and "Everything fits." in done.stderr
    with zipfile.ZipFile(export) as pack:
        pack.extractall("unpacked")
        about = json.loads(pack.read("case.json"))
    assert about["by"] == "mara" and [item["file"] for item in about["exhibits"]] == ["auth.log", "overdue.eml"]
    assert run("verify", "unpacked").exit_code == 0
    if shutil.which("sha256sum"):
        assert subprocess.run(["sha256sum", "--check", "--strict", "--quiet", "SHA256SUMS"], cwd="unpacked").returncode == 0
    assert run("case", "export", case).exit_code == 2 and run("case", "export", case, "--force").exit_code == 0
    assert run("case", "report", case).stdout.strip() == "Night-shift.html" and run("case", "report", case).exit_code == 2


def changed(folder: Path, name: str, change) -> None:
    path = folder / name
    path.chmod(0o644)
    path.write_bytes(change(path.read_bytes()))


def without_line(number: int):
    return lambda data: b"".join(line for at, line in enumerate(data.splitlines(True), 1) if at != number)


LOG = "chain_of_custody.log"


@pytest.mark.parametrize("name, change, told", [
    ("report.html", lambda data: data + b" ", ["report.html was changed"]),
    ("results/new.json", None, ["results/new.json was not part of the export"]),
    ("findings.json", lambda data: b"", ["findings.json was changed"]),
    (LOG, lambda data: b"".join(data.splitlines(True)[:-2]), [f"{LOG} was changed", "but the export was made with"]),
    (LOG, without_line(3), [f"{LOG} was changed", "Entry 3 (", "does not follow the entry in front of it"]),
    (LOG, lambda data: data.replace(b'"actor":"mara"', b'"actor":"eve"', 1), ["Entry 1 (", "eve: Opened the case) was changed after it was written"]),
    (LOG, lambda data: data.replace(b"{", b'{"actor":"eve",', 1), ["contains something that its hash does not cover"]),
    (LOG, lambda data: data[:-30], ["is cut off in the middle"]),
    (LOG, lambda data: b"no log at all\n" + data, ["Entry 1 cannot be read"]),
    (LOG, lambda data: b"", ["The log is empty or missing", "Exhibit 1, auth.log, has no entry in the custody log"]),
    ("evidence/001-auth.log", lambda data: data + b"\n", ["Exhibit 1, auth.log, is not the file that was added to the case"]),
    ("case.json", lambda data: data.replace(b'"sha256": "', b'"sha256": "0', 1), ["Exhibit 1, auth.log, has another SHA-256 in the custody log than in case.json"]),
    ("case.json", lambda data: b"{", ["case.json is missing or damaged"]),
    ("SHA256SUMS", lambda data: data + b"hello\n", ["is not a checksum"]),
    ("SHA256SUMS", lambda data: b"", ["SHA256SUMS is missing or damaged"]),
])
def test_every_change_is_found_and_named(export, name, change, told) -> None:
    folder = Path("unpacked")
    with zipfile.ZipFile(export) as pack:
        pack.extractall(folder)
    if change:
        changed(folder, name, change)
    else:
        (folder / name).write_text("{}")
    done = run("verify", folder)
    assert done.exit_code == 1
    for words in told:
        assert words in done.stdout
    seen = json.loads(run("verify", folder, "--json").stdout)
    assert not seen["fits"] and sum(len(check["problems"]) for check in seen["checks"]) == len(rows(done)) - sum(row[1] == "yes" for row in rows(done))


def test_missing_damaged_and_foreign_archives(export, here) -> None:
    whole = export.read_bytes()
    with zipfile.ZipFile(export) as pack:
        at = pack.getinfo("report.html").header_offset + 3000
    Path("bit.zip").write_bytes(whole[:at] + bytes([whole[at] ^ 255]) + whole[at + 1:])
    assert "report.html is damaged and cannot be read to its end" in run("verify", "bit.zip").stdout
    Path("cut.zip").write_bytes(whole[:-3000])
    with zipfile.ZipFile("other.zip", "w") as pack:
        pack.writestr("hello.txt", "hello")
    with zipfile.ZipFile("evil.zip", "w") as pack:
        pack.writestr("SHA256SUMS", f"{hashlib.sha256(b'x').hexdigest()}  ../x\n")
        pack.writestr("../x", "x")
    for name, words in {"cut.zip": "cannot be read as a ZIP", "other.zip": "is not an export of EviForge", "none.zip": "There is no file or folder none.zip", "files": "is not an export", "": "There is no"}.items():
        done = run("verify", name or "nobody knows this")
        assert done.exit_code == 2 and words in done.stderr
    assert "../x would land outside the folder" in run("verify", "evil.zip").stdout


def test_a_case_knows_when_its_copies_or_its_log_were_touched(export, case, here) -> None:
    root = here / ".eviforge" / "vault" / case
    assert run("verify", "night shift").exit_code == 0
    log = (root / LOG).read_bytes()
    (root / LOG).write_bytes(b"".join(log.splitlines(True)[:4]))
    database = Workspace()
    with database.session() as db:
        from eviforge.core.models import Job

        for job in db.query(Job):
            job.completed_at = job.completed_at.replace(year=job.completed_at.year + 1)
        db.commit()
    done = run("verify", case)
    assert done.exit_code == 1 and "The entries after that are missing" in done.stdout and "Copies\tyes" in done.stdout
    copy = next(root.glob("evidence/*/auth.log"))
    copy.chmod(0o644)
    copy.write_text("nothing happened\n")
    next(root.glob("evidence/*/overdue.eml")).unlink()
    done = run("verify", case)
    assert "Exhibit 1, auth.log, is not the file that was added any more" in done.stdout and "Exhibit 2, overdue.eml, is missing" in done.stdout


def test_awkward_names_and_dates_survive_an_export(case, here) -> None:
    names = ["a\\b.txt", "two\nlines.txt", "-rf", "=1+1.csv", "ä ö.txt"]
    for name in names:
        Path("files", name).write_text(name)
        os.utime(Path("files", name), (0, 0))
    bad = os.fsdecode(b"files/caf\xe9.txt")
    Path(bad).write_text("latin")
    added = run("case", "add", case, *[f"files/{name}" for name in names], bad)
    assert added.exit_code == 0, added.output
    assert run("case", "export", case, "--evidence", "--out", "x.zip").exit_code == 0
    done = run("verify", "x.zip")
    assert done.exit_code == 0 and "6 copies of the evidence" in done.stdout, done.output
    with zipfile.ZipFile("x.zip") as pack:
        assert not [name for name in pack.namelist() if "\\" in name or "\n" in name]
        assert {"a\\b.txt", "two\nlines.txt"} <= {item["file"] for item in json.loads(pack.read("case.json"))["exhibits"]}
        pack.extractall("x")
    if shutil.which("sha256sum"):
        check = subprocess.run(["sha256sum", "--check", "--strict", "--quiet", "SHA256SUMS"], cwd="x", capture_output=True, text=True, errors="replace")
        assert check.returncode == 0, check.stdout + check.stderr
