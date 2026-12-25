"""The command line. Every command imports what it needs itself, so that a quick look stays quick."""
from __future__ import annotations

import errno
import functools
import os
import re
import sys
import traceback
from collections.abc import Callable
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from rich.text import Text

from eviforge import __version__
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.problem import Problem
from eviforge.serving import BindInUseError
from eviforge.serving import assert_bind_available as _assert_bind_available
from eviforge.terminal import Progress, add, clean, data, level, marker, pretty, say, table, text, when

if TYPE_CHECKING:
    from eviforge.core.workspace import Workspace

COULD_NOT = 2
STOPPED = 130

app = typer.Typer(add_completion=False, no_args_is_help=True, pretty_exceptions_enable=False, help="Looks into files, keeps cases, and proves what happened to the evidence.")
case_app = typer.Typer(no_args_is_help=True, help="Work on cases without the browser.")
user_app = typer.Typer(no_args_is_help=True, help="Manage the accounts for the web pages.")
app.add_typer(case_app, name="case", rich_help_panel="Cases")
app.add_typer(user_app, name="user", rich_help_panel="Server")


class Level(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Role(str, Enum):
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"


CaseName = Annotated[str, typer.Argument(metavar="CASE", help="Number, name, or the beginning of one.", show_default=False)]
AsJson = Annotated[bool, typer.Option("--json", help="Print JSON.")]
Exhibit = Annotated[str | None, typer.Option("--exhibit", "-e", metavar="NUMBER", help="Only this exhibit.", show_default=False)]


def count(number: int, thing: str, things: str | None = None) -> str:
    # The module base brings the whole database code with it, and --help should not have to wait for that.
    from eviforge.modules.base import count

    return count(number, thing, things)


def _command(group: typer.Typer, name: str, **more: Any) -> Callable:
    """A command whose problems end in one clear sentence and the exit code 2."""
    def register(function: Callable) -> Callable:
        @functools.wraps(function)
        def run(*args: Any, **options: Any) -> Any:
            try:
                return function(*args, **options)
            except (typer.Exit, typer.Abort):
                raise
            except KeyboardInterrupt:
                add("Stopped.")
                raise typer.Exit(STOPPED) from None
            except Exception as error:
                if isinstance(error, OSError) and error.errno == errno.EPIPE:
                    raise
                add(Text(_in_words(error)))
                raise typer.Exit(COULD_NOT) from None

        return group.command(name, **more)(run)

    return register


def _in_words(error: Exception) -> str:
    if isinstance(error, Problem):
        return clean(error)
    if os.getenv("EVIFORGE_DEBUG"):
        traceback.print_exception(error, file=sys.stderr)

    from sqlalchemy.exc import SQLAlchemyError

    if isinstance(error, SQLAlchemyError):
        return clean(f"The database cannot be used: {getattr(error, 'orig', None) or error}. It is at {_database()}")
    if isinstance(error, PermissionError):
        return clean(f"You are not allowed to use {error.filename or 'one of the files'}. The data folder is {load_settings().data_dir}, and EVIFORGE_DATA_DIR sets another one")
    if isinstance(error, OSError):
        return clean(f"That did not work: {error.strerror or error}{f' ({error.filename})' if error.filename else ''}")
    if isinstance(error, ValueError) and "EVIFORGE_" in str(error):
        return clean(error)
    return clean(f"Something went wrong inside EviForge: {type(error).__name__}: {error}. EVIFORGE_DEBUG=1 shows where")


def _database() -> str:
    from sqlalchemy.engine import make_url

    return make_url(load_settings().database_url).render_as_string(hide_password=True)


def _stop_with(problem: str, code: int = COULD_NOT) -> None:
    add(Text(clean(problem)))
    raise typer.Exit(code)


@app.callback(invoke_without_command=True)
def _main(version: Annotated[bool, typer.Option("--version", help="Print the version.")] = False) -> None:
    if version:
        print(f"EviForge {__version__}")
        raise typer.Exit()


# A quick look

@_command(app, "look", rich_help_panel="Start here")
def look_cmd(
    files: Annotated[list[Path], typer.Argument(metavar="FILE", readable=False, help="Mails, logs, captures, disk images, documents, programs: anything.", show_default=False)],
    as_json: AsJson = False,
    report: Annotated[Path | None, typer.Option("--report", metavar="FILE", readable=False, help="Also write a report for reading and printing.", show_default=False)] = None,
    lowest: Annotated[Level, typer.Option("--level", help="Leave out findings that are less serious.")] = Level.low,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Leave out the table. The exit code answers.")] = False,
):
    """Examine files at once. Nothing is kept.

    Exit code 0: nothing found. 1: at least one finding. 2: something could not be examined.
    """
    from eviforge.look import look, look_and_report
    from eviforge.serving import tidy_end

    with tidy_end(), Progress() as progress:
        tell = (lambda *_: None) if quiet else (lambda done, all, name: progress(f"Examining {count(len(files), 'file')}, {done} of {all} steps done: {name}"))
        seen = look_and_report(files, report, level=lowest.value, tell=tell) if report else look(files, level=lowest.value, first=quiet and not as_json, tell=tell)
    for problem in seen["problems"]:
        add(Text(clean(problem)))
    if as_json:
        data(seen)
    elif not quiet:
        _show_look(seen, lowest)
    if report and not quiet:
        add(f"The report is in {report}")
    if seen["findings"]:
        raise typer.Exit(1)
    if seen["problems"]:
        raise typer.Exit(COULD_NOT)


def _show_look(seen: dict[str, Any], lowest: Level) -> None:
    from eviforge.look import moments
    from eviforge.modules.reports import LEVELS

    files = _short_names([item["file"] for item in seen["files"]])
    findings = [row | {"file": files[item["file"]]} for item in seen["files"] for row in item["findings"]]
    findings.sort(key=lambda row: (LEVELS.index(row["severity"]), row["time"] or "9"))
    if pretty():
        if findings:
            table(["Level", "File", "Finding"], [(level(row["severity"]), row["file"], _with_reason(row)) for row in findings])
        events = moments(findings, [row | {"file": files[item["file"]]} for item in seen["files"] for row in item["events"]])
        _show_moments(events, "File", lambda row: row["file"])
        say()
    else:
        table([], [(row["severity"], row["file"], row["time"], row["title"], row["why"]) for row in findings])
    if seen["files"]:
        add("Nothing suspicious in what could be examined." if seen["problems"] and not findings else _in_short(seen["findings"], seen["levels"], len(seen["files"]), "file", lowest))
    if saved := sum(item["recovered"] for item in seen["files"]):
        add(f"Not kept: {count(saved, 'recovered file')}. A case keeps such files: eviforge case new NAME")


def _show_moments(events: list[dict[str, Any]], head: str, source: Callable[[dict[str, Any]], Any]) -> None:
    if not events:
        return
    say()
    rows = []
    for row in events:
        again = f", {row['times']} times until {when(row['until'])[11:]}" if row["times"] > 1 else ""
        rows.append((when(row["time"], row["zone_known"]), source(row), f"{row['what']}{again}"))
    table(["What happened, in UTC", head, ""], rows)
    if any(not row["zone_known"] for row in events):
        say(text("* This time was stored without its time zone.", "dim"))


def _with_reason(row: dict[str, Any]) -> Text:
    dismissed, about = row.get("status") == "dismissed", [clean(row["why"])] if row["why"] else []
    if row["time"]:
        about.append(when(row["time"]))
    if row.get("note"):
        about.append(f"Note: {clean(row['note'])}")
    return Text.assemble((clean(row["title"]), "dim strike" if dismissed else "bold"), (" confirmed", "green4") if row.get("status") == "confirmed" else "", *(("\n" + line, "dim") for line in about))


def _in_short(findings: int, levels: dict[str, int], sources: int, source: str, lowest: Level) -> str:
    if not findings:
        nothing = {Level.low: "Nothing suspicious", Level.critical: "Nothing critical"}.get(lowest, f"Nothing {lowest.value} or worse")
        return f"{nothing} in {count(sources, source)}."
    return f"{count(findings, 'finding')} in {count(sources, source)}: {', '.join(f'{number} {name}' for name, number in levels.items())}."


def _short_names(paths: list[str]) -> dict[str, str]:
    """On a terminal the file name is enough, unless two files share it."""
    names = [Path(path).name for path in paths]
    return {path: name if pretty() and names.count(name) == 1 else path for path, name in zip(paths, names, strict=True)}


# Cases

def _workspace(needed: str | None = None) -> Workspace:
    """The workspace of this folder. Anything that touches evidence needs the authorisation first."""
    from eviforge.core.workspace import Workspace

    workspace = Workspace()
    if needed:
        if not workspace.authorised():
            _authorise(workspace, needed)
    elif not workspace.exists():
        _stop_with(_nothing_yet(workspace))
    return workspace


def _nothing_yet(workspace: Workspace) -> str:
    return f"There is no case in {workspace.settings.data_dir} yet. Open one with: eviforge case new NAME"


def _authorise(workspace: Workspace, needed: str) -> None:
    if not sys.stdin.isatty():
        _stop_with(f'EviForge needs your word before {needed}. Say it once with: eviforge ack-set --text "{ACK_TEXT}"')
    add("Before you start, EviForge needs your word once:")
    add(Text(ACK_TEXT, "bold"))
    if not typer.confirm("Do you confirm this?", err=True):
        _stop_with("Nothing was changed.")
    workspace.authorise()


@_command(case_app, "new")
def case_new(
    name: Annotated[str, typer.Argument(help="What the case is called.", show_default=False)],
    note: Annotated[str | None, typer.Option("--note", help="What it is about.", show_default=False)] = None,
):
    """Open a case."""
    case = _workspace("a case is opened").new_case(name, note)
    if pretty():
        say(f"Opened “{clean(case['name'])}”. Add evidence with: eviforge case add {case['id'][:8]} FILE --examine")
    else:
        say(case["id"])


@_command(case_app, "list")
def case_list(as_json: AsJson = False):
    """Show all cases, the newest first."""
    from eviforge.core.workspace import Workspace

    workspace = Workspace()
    cases = workspace.cases() if workspace.exists() else []
    if as_json:
        data(cases)
        return
    table(["Number", "Name", "Exhibits", "Findings", "Opened, in UTC"],
          [(case["id"][:8] if pretty() else case["id"], Text(clean(case["name"]), "bold"), case["exhibits"], _levels(case), when(case["opened"])[:16]) for case in cases], right=["Exhibits"])
    add(f"{count(len(cases), 'case')} in {workspace.settings.data_dir}" if cases else _nothing_yet(workspace))


def _levels(item: dict[str, Any]) -> Text:
    from eviforge.modules.reports import LEVELS

    if item["running"]:
        return text(f"{count(item['running'], 'module')} to go", "dim")
    parts = [Text(f"{item['levels'][name]} {name}", "red3" if name in ("critical", "high") else "") for name in LEVELS if item["levels"].get(name)]
    if parts:
        return Text(", ").join(parts)
    return text("nothing found" if item["examined"] else "empty" if item.get("exhibits") == 0 else "not examined", "dim")


@_command(case_app, "add")
def case_add(
    case: CaseName,
    files: Annotated[list[Path], typer.Argument(metavar="FILE", readable=False, help="They are copied and hashed. The originals stay as they are.", show_default=False)],
    examine: Annotated[bool, typer.Option("--examine", "-x", help="Examine them right away.")] = False,
    note: Annotated[str | None, typer.Option("--note", help="Where they come from, or what matters about them.", show_default=False)] = None,
):
    """Add files as numbered exhibits."""
    from eviforge.core.workspace import readable

    workspace = _workspace("evidence is added")
    known, added, problems = workspace.find(case), [], 0
    with Progress() as progress:
        for file in files:
            progress(f"Copying and hashing {file}")
            try:
                readable(file)
                added.append(workspace.add(known["id"], file.absolute(), note=note))
                if twin := next((item for item in workspace.exhibits(known["id"]) if item["sha256"] == added[-1]["sha256"] and item["id"] != added[-1]["id"]), None):
                    progress("")
                    add(Text(clean(f"{file} has the same contents as exhibit {twin['number']}, {twin['name']}")))
            except Problem as problem:
                problems += 1
                progress("")
                add(Text(clean(problem)))
    if examine and added:
        _examine(workspace, known, added, again=False)
    elif added:
        table(["", "File", "Kind", "Size"], [(marker(item["number"]), Text(clean(item["name"]), "bold"), item["kind"], _size(item["size"]), *(() if pretty() else (item["sha256"],))) for item in added], right=["Size"])
        add(f"Added {count(len(added), 'file')} to “{clean(known['name'])}”. Examine with: eviforge case examine {known['id'][:8]}")
    if problems:
        raise typer.Exit(COULD_NOT)


def _size(size: int) -> str:
    from eviforge.modules.reports import bytes_in_words

    return bytes_in_words(size) if pretty() else str(size)


@_command(case_app, "examine")
def case_examine(
    case: CaseName, exhibit: Exhibit = None,
    module: Annotated[list[str] | None, typer.Option("--module", "-m", help="Run this module only, even if it ran before. Can be given several times.", show_default=False)] = None,
    again: Annotated[bool, typer.Option("--again", help="Also run what has finished before.")] = False,
):
    """Run every module that has something to say and has not said it yet."""
    workspace = _workspace("evidence is examined")
    known = workspace.find(case)
    exhibits = [workspace.exhibit(known["id"], exhibit)] if exhibit else workspace.exhibits(known["id"])
    if not exhibits:
        _stop_with(f"There is nothing in this case yet. Add a file with: eviforge case add {known['id'][:8]} FILE")
    _examine(workspace, known, exhibits, again, module)


def _examine(workspace: Workspace, case: dict[str, Any], exhibits: list[dict[str, Any]], again: bool, modules: list[str] | None = None) -> None:
    from eviforge.core.models import JobStatus
    from eviforge.serving import tidy_end
    from eviforge.worker import MODULE_REGISTRY, ensure_modules_registered

    ensure_modules_registered()
    if unknown := [name for name in modules or [] if name not in MODULE_REGISTRY]:
        _stop_with(f"There is no module called {unknown[0]}. There are {', '.join(sorted(MODULE_REGISTRY))}")
    names, done, failed = {item["id"]: item for item in exhibits}, 0, 0
    with tidy_end(), Progress() as progress:
        jobs = []
        for item in exhibits:
            wanted = modules or workspace.to_do(case["id"], item["id"], again)
            jobs += workspace.queue(case["id"], item["id"], wanted, chosen=bool(modules)) if wanted else []

        def tell(job: dict[str, Any]) -> None:
            nonlocal done, failed
            done, item = done + 1, names[job["evidence_id"]]
            if job["status"] == JobStatus.FAILED or job["gap"]:
                failed += 1
                progress("")
                add(Text(clean(f"{item['name']}: {job['gap'] or job['module'] + ' could not finish. ' + (job['error'] or '')}")))
            progress(f"Examining, {done} of {len(jobs)} modules done: {item['name']}, {job['module']}")

        progress(f"Examining with {count(len(jobs), 'module')}")
        workspace.run(jobs, tell)
    if not jobs:
        add("Everything here is examined already. --again runs the modules once more.")
    now = [item for item in workspace.exhibits(case["id"]) if item["id"] in names]
    table(["", "File", "Kind", "Result"], [(marker(item["number"]), Text(clean(item["name"]), "bold"), item["kind"], _levels(item)) for item in now])
    if pretty() and any(item["levels"] for item in now):
        add(f"Read the findings with: eviforge case findings {case['id'][:8]}")
    if failed:
        raise typer.Exit(COULD_NOT)


@_command(case_app, "findings")
def case_findings(
    case: CaseName, exhibit: Exhibit = None,
    lowest: Annotated[Level, typer.Option("--level", help="Leave out findings that are less serious.")] = Level.low,
    everything: Annotated[bool, typer.Option("--all", help="Also show the dismissed ones.")] = False,
    as_json: AsJson = False,
):
    """Show what the modules found, the worst first."""
    workspace = _workspace()
    known = workspace.find(case)
    one = workspace.exhibit(known["id"], exhibit) if exhibit else None
    rows = workspace.findings(known["id"], evidence_id=one["id"] if one else None, level=lowest.value)
    shown = [row for row in rows if everything or row["status"] != "dismissed"]
    if as_json:
        data(shown)
        return
    if pretty():
        table(["Level", "", "Finding"], [(level(row["severity"]), marker(row["number"]), _with_reason(row)) for row in shown])
        say()
    else:
        table([], [(row["severity"], row["number"], row["time"], row["title"], row["why"], row["status"]) for row in shown])
    exhibits = [one] if one else workspace.exhibits(known["id"])
    levels = {name.value: number for name in reversed(Level) if (number := sum(row["severity"] == name.value for row in shown))}
    add(_in_short(len(shown), levels, len(exhibits), "exhibit", lowest))
    if len(rows) > len(shown):
        add(f"{count(len(rows) - len(shown), 'dismissed finding')} left out. --all shows them.")
    if any(not item["examined"] for item in exhibits):
        add(f"Not everything is examined yet: eviforge case examine {known['id'][:8]}")


@_command(case_app, "timeline")
def case_timeline(
    case: CaseName, exhibit: Exhibit = None,
    important: Annotated[bool, typer.Option("--important", "-i", help="Only the few moments that explain the findings.")] = False,
    kind: Annotated[str | None, typer.Option("--kind", help="Only these kinds, such as login,web,mail.", show_default=False)] = None,
    words: Annotated[str | None, typer.Option("--search", "-s", metavar="TEXT", help="Only events with this text.", show_default=False)] = None,
    start: Annotated[str | None, typer.Option("--from", metavar="TIME", help="In UTC, as long or short as you like: 2026-03, 2026-03-14T02:20.", show_default=False)] = None,
    end: Annotated[str | None, typer.Option("--to", metavar="TIME", help="Up to and including this time.", show_default=False)] = None,
    as_json: AsJson = False,
):
    """Show what happened, in order."""
    from eviforge.look import moments

    workspace = _workspace()
    known = workspace.find(case)
    one = workspace.exhibit(known["id"], exhibit)["id"] if exhibit else None
    seen = workspace.timeline(known["id"], evidence_id=one, kinds=kind.split(",") if kind else None, words=words, start=_time(start), end=_time(end))
    events = seen["events"]
    if kind and (unknown := [name for name in kind.split(",") if name not in seen["kinds"]]):
        add(Text(clean(f"There are no events of the kind {', '.join(unknown)} here, only {', '.join(sorted(seen['kinds'])) or 'none at all'}")))
    if important:
        events = moments(workspace.findings(known["id"], evidence_id=one, dismissed=False), events)
    if as_json:
        data(events)
    elif important and pretty():
        _show_moments(events, "", lambda row: marker(row["number"]))
    else:
        table(["Time in UTC", "", "Kind", "What happened"] if pretty() else [],
              [(when(row["time"], row["zone_known"]) if pretty() else row["time"], marker(row["number"]), row["kind"], row["what"], *(() if pretty() else (row["detail"],))) for row in events])
        if pretty() and any(not row["zone_known"] for row in events):
            add("* This time was stored without its time zone.")
    if not as_json:
        add(f"{count(len(events), 'event')} out of {seen['total']:,}." if important and events else f"{count(len(events), 'event')}." if events else "No events.")


def _time(typed: str | None) -> str | None:
    """2026-03-14 02:20 means the same as 2026-03-14T02:20."""
    if typed is None:
        return None
    if not re.fullmatch(r"\d{4}(-\d\d(-\d\d([T ]\d\d(:\d\d(:\d\d(\.\d+)?)?)?)?)?)?", typed.strip()):
        _stop_with(f"{typed} is not a time. Write it like 2026-03-14T02:20, or shorter")
    return typed.strip().replace(" ", "T")


def _target(chosen: Path | None, name: str, force: bool) -> Path:
    path = chosen or Path(name)
    if path.is_dir():
        path = path / name
    if not path.absolute().parent.is_dir():
        _stop_with(f"There is no folder {path.parent}")
    if path.exists() and not force:
        _stop_with(f"{path} exists already. --force replaces it, --out takes another name")
    return path


@_command(case_app, "report")
def case_report(
    case: CaseName,
    target: Annotated[Path | None, typer.Option("--out", "-o", metavar="FILE", readable=False, help="Where to write it. By default here, named after the case.", show_default=False)] = None,
    force: Annotated[bool, typer.Option("--force", help="Replace a file that exists.")] = False,
):
    """Write a report for reading and printing, as one HTML file."""
    import shutil

    from eviforge.core.export import file_name

    workspace = _workspace()
    known = workspace.find(case)
    path = _target(target, file_name(known["name"]).removesuffix(".zip") + ".html", force)
    shutil.copyfile(workspace.report(known["id"]), path)
    say(f"The report is in {path}" if pretty() else str(path))


@_command(case_app, "export")
def case_export(
    case: CaseName,
    target: Annotated[Path | None, typer.Option("--out", "-o", metavar="FILE", readable=False, help="Where to write it. By default here, named after the case.", show_default=False)] = None,
    evidence: Annotated[bool, typer.Option("--evidence", help="Include the copies of the evidence.")] = False,
    force: Annotated[bool, typer.Option("--force", help="Replace a file that exists.")] = False,
):
    """Write everything about a case into one ZIP that others can check."""
    from eviforge.core.export import file_name
    from eviforge.core.ingest import calculate_hashes
    from eviforge.modules.reports import bytes_in_words
    from eviforge.serving import tidy_end

    workspace = _workspace()
    known = workspace.find(case)
    path = _target(target, file_name(known["name"]), force)
    with tidy_end(), Progress() as progress:
        progress(f"Writing {path}")
        made = workspace.export(known["id"], path, evidence)
    if not pretty():
        say(str(path))
        return
    say(f"Wrote {count(made['files'], 'file')} and their checksums into {path} ({bytes_in_words(made['size'])})")
    say(f"SHA-256  {calculate_hashes(path)[1]}")
    add("Keep this number apart from the ZIP. It proves later that nobody replaced the file as a whole.")
    add(f"Anybody can check it with: eviforge verify {path}")


# Proof

@_command(app, "verify", rich_help_panel="Cases")
def verify_cmd(
    what: Annotated[str, typer.Argument(metavar="EXPORT", help="An export, the folder it was unpacked into, a custody log, or a case in this workspace.", show_default=False)],
    as_json: AsJson = False,
):
    """Check that nobody changed an export or a case.

    Exit code 0: everything fits. 1: something does not. 2: it could not be checked.
    """
    from eviforge.core.verify import CannotCheck, check_case, check_export, check_log
    from eviforge.core.workspace import Workspace, readable

    place, workspace = Path(what), Workspace()
    checks = []
    with Progress() as progress:
        tell = lambda name: progress(f"Hashing {name}")  # noqa: E731
        try:
            if place.is_dir() or place.is_file():
                if place.is_file():
                    readable(place)
                found = check_log(place) if place.suffix == ".log" else check_export(place, tell)
            elif os.sep in what or place.suffix in (".zip", ".log") or not workspace.exists():
                raise CannotCheck(f"There is no file or folder {what}")
            else:
                found = check_case(workspace, workspace.find(what)["id"], tell)
            checks += found
        except (CannotCheck, Problem) as problem:
            _stop_with(str(problem))
    wrong = sum(len(check.problems) for check in checks)
    if as_json:
        data({"fits": not wrong, "checks": [{"what": check.what, "fits": not check.problems, "result": check.result if not check.problems else None, "problems": check.problems} for check in checks]})
    else:
        table(["Checked", "Fits", "Result"], [(check.what, Text("no", "bold red3") if check.problems else Text("yes", "green4"), line) for check in checks for line in check.problems or [check.result]])
        add("Everything fits." if not wrong else f"{count(wrong, 'thing does', 'things do')} not fit.")
    if wrong:
        raise typer.Exit(1)


# The server

@_command(app, "demo", rich_help_panel="Start here")
def demo_cmd(
    host: Annotated[str | None, typer.Option("--host", help="Address to listen on.", show_default="127.0.0.1")] = None,
    port: Annotated[int | None, typer.Option("--port", min=1, max=65535, help="By default the first free one from 8000 on.", show_default=False)] = None,
    no_browser: Annotated[bool, typer.Option("--no-browser", help="Do not open a browser window.")] = False,
):
    """Try EviForge with an invented case. Everything is gone when it stops."""
    from eviforge.serving import demo, free_port, serve, tidy_end

    host = host or "127.0.0.1"
    port = port or free_port(host, 8000)
    with tidy_end():
        if sys.stderr.isatty():
            add("Examining the sample case. This takes a few seconds.")
        with demo() as (_, password):
            def hello(address: str) -> None:
                print(f"EviForge runs at {address}", flush=True)
                print(f"Sign in as demo with the password {password}", flush=True)
                add("The sample case is examined and waiting. Ctrl+C stops the server and removes everything.")

            serve(host, port, not no_browser, hello, "demo")


@_command(app, "serve", rich_help_panel="Start here")
def serve_cmd(
    host: Annotated[str | None, typer.Option("--host", help="Address to listen on. 0.0.0.0 lets the whole network in.", show_default="127.0.0.1")] = None,
    port: Annotated[int | None, typer.Option("--port", min=1, max=65535, show_default="8000")] = None,
    no_browser: Annotated[bool, typer.Option("--no-browser", help="Do not open a browser window.")] = False,
):
    """Start the web pages and open them in the browser."""
    from eviforge.serving import serve, tidy_end

    def hello(address: str) -> None:
        print(f"EviForge runs at {address}", flush=True)
        add(f"Cases are kept in {load_settings().data_dir}. Ctrl+C stops the server.")

    with tidy_end():
        serve(host, port, not no_browser, hello)


@_command(app, "api", rich_help_panel="Server")
def run_api(
    host: Annotated[str | None, typer.Option("--host", help="Bind host (defaults to EVIFORGE_BIND_HOST).", show_default=False)] = None,
    port: Annotated[int | None, typer.Option("--port", min=1, max=65535, help="Bind port (defaults to EVIFORGE_BIND_PORT).", show_default=False)] = None,
):
    """Start the server with its log and without a browser, for scripts and services."""
    import uvicorn

    settings = load_settings()
    host, port = host or settings.bind_host, port or settings.bind_port
    settings.vault_dir.mkdir(parents=True, exist_ok=True)
    try:
        _assert_bind_available(host, port)
    except BindInUseError:
        add(f"Port busy: http://{host}:{port}")
        _stop_with("Use: `eviforge api --port 8001` or stop the existing process.", 1)
    os.environ.update(EVIFORGE_BIND_HOST=host, EVIFORGE_BIND_PORT=str(port))
    uvicorn.run("eviforge.api.main:app", host=host, port=port, proxy_headers=os.getenv("EVIFORGE_TRUST_PROXY") == "1", reload=False, log_level="info")


# Accounts

def _password(from_stdin: bool) -> str:
    if from_stdin or not sys.stdin.isatty():
        if not from_stdin:
            _stop_with("There is no terminal to type a password into. Send it with --password-stdin")
        return sys.stdin.readline().rstrip("\r\n")
    return typer.prompt("Password (at least 12 characters)", hide_input=True, confirmation_prompt=True, err=True)


FromStdin = Annotated[bool, typer.Option("--password-stdin", help="Read the password from standard input.")]
UserName = Annotated[str, typer.Argument(metavar="NAME", help="3 to 50 letters, digits, dots, hyphens or underscores.", show_default=False)]


@_command(user_app, "add")
def user_add(
    name: UserName,
    role: Annotated[Role | None, typer.Option("--role", help="admin does everything, analyst works on cases, viewer only reads. The first account is always admin.", show_default="analyst")] = None,
    password_stdin: FromStdin = False,
):
    """Add an account."""
    from eviforge.core.auth import USERNAME_RE, new_user
    from eviforge.core.models import User
    from eviforge.core.workspace import Workspace

    if not USERNAME_RE.fullmatch(name):
        raise Problem(f"{name} cannot be a name here. Use 3 to 50 letters, digits, dots, hyphens or underscores")
    workspace = Workspace()
    with workspace.session() as db:
        if db.query(User).filter_by(username=name).first():
            raise Problem(f"There is an account {name} already. eviforge user password {name} gives it a new password")
        first = db.query(User).count() == 0
        if first and role not in (None, Role.admin):
            raise Problem("The first account has to be an admin, or nobody could manage the others")
        chosen = Role.admin if first else role or Role.analyst
        try:
            new_user(db, name, _password(password_stdin), chosen.value)
        except ValueError as error:
            raise Problem(str(error)) from None
        db.commit()
        workspace.note_down(db, "admin.user.create", username=name, role=chosen.value)
    say(f"Added {name} as {chosen.value}.")


@_command(user_app, "list")
def user_list(as_json: AsJson = False):
    """Show all accounts."""
    from eviforge.core.auth import ROLES
    from eviforge.core.models import User
    from eviforge.core.workspace import Workspace

    workspace = Workspace()
    users = []
    if workspace.exists():
        with workspace.session() as db:
            users = [{"name": row.username, "role": row.role, "active": row.is_active, "created": row.created_at.isoformat()} for row in db.query(User).order_by(User.created_at)]
    if as_json:
        data(users)
        return
    table(["Name", "Role", "", "Made, in UTC"], [(Text(clean(row["name"]), "bold"), row["role"], ROLES.get(row["role"], "") if row["active"] else "switched off", when(row["created"])[:16]) for row in users])
    if not users:
        add("There is no account yet. Make one with: eviforge user add NAME")


@_command(user_app, "password")
def user_password(name: UserName, password_stdin: FromStdin = False):
    """Give an account a new password."""
    from eviforge.core.auth import hash_new
    from eviforge.core.models import User
    from eviforge.core.workspace import Workspace

    workspace = Workspace()
    if not workspace.exists():
        raise Problem("There is no account yet. Make one with: eviforge user add NAME")
    with workspace.session() as db:
        user = db.query(User).filter_by(username=name).first()
        if not user:
            known = ", ".join(row.username for row in db.query(User).order_by(User.username))
            raise Problem(f"There is no account {name}, only {known}" if known else "There is no account yet. Make one with: eviforge user add NAME")
        try:
            user.hashed_password = hash_new(_password(password_stdin))
        except ValueError as error:
            raise Problem(str(error)) from None
        db.commit()
        workspace.note_down(db, "admin.user.reset_password", username=name)
    say(f"{name} has a new password.")
    if os.getenv("EVIFORGE_ADMIN_PASSWORD") and name == (os.getenv("EVIFORGE_ADMIN_USERNAME") or "admin"):
        add("EVIFORGE_ADMIN_PASSWORD is set, so the server goes back to that password at its next start.")


# This computer

@_command(app, "doctor", rich_help_panel="Server")
def run_doctor_cmd(as_json: AsJson = False):
    """Check whether this computer has what EviForge needs."""
    from eviforge.doctor import run_doctor

    report = run_doctor()
    if as_json:
        data(report)
    else:
        def state(check: dict[str, Any]) -> Text:
            return Text("yes", "green4") if check["ok"] else Text("missing", "bold red3") if check["needed"] else Text("no", "dim")

        table(["", "There", "What for", "Details"], [(Text(check["name"], "bold"), state(check), check["why"], check["details"]) for check in report["checks"]])
        missing = [check["name"] for check in report["checks"] if check["needed"] and not check["ok"]]
        add(f"EviForge needs {' and '.join(missing)}. The table says what is wrong." if missing else "EviForge has everything it needs. The rest is optional.")
    if not report["ok"]:
        raise typer.Exit(1)


@_command(app, "ack", rich_help_panel="Server")
def ack_cmd(actor: Annotated[str, typer.Option(hidden=True)] = "local"):
    """Print the sentence that you confirm before you start."""
    print(ACK_TEXT)
    add(f'Confirm it with: eviforge ack-set --text "{ACK_TEXT}"')


@_command(app, "ack-set", rich_help_panel="Server")
def ack_set(
    sentence: Annotated[str, typer.Option("--text", help="The sentence, word for word.", show_default=False)],
    actor: Annotated[str | None, typer.Option("--actor", help="Who confirms it. By default the user of this computer.", show_default=False)] = None,
):
    """Confirm that you are allowed to examine the evidence."""
    from eviforge.core.workspace import Workspace

    if sentence.strip() != ACK_TEXT:
        raise Problem(f"That is not the sentence. It has to be: {ACK_TEXT}")
    Workspace().authorise(actor)
    say("Acknowledgement stored.")


@_command(app, "ack-status", rich_help_panel="Server")
def ack_status():
    """Say whether that has been confirmed, as JSON."""
    from eviforge.core.workspace import Workspace

    workspace = Workspace()
    data({"acknowledged": workspace.exists() and workspace.authorised(), "required_text": ACK_TEXT})


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    app()


if __name__ == "__main__":
    main()
