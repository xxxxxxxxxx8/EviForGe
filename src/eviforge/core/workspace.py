"""The cases in one data folder, for everything that is not a web page: the command line and the desktop app."""
from __future__ import annotations

import getpass
import json
import os
import re
import shutil
import tempfile
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, or_
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from eviforge.config import Settings, load_settings
from eviforge.core.authorisation import confirm
from eviforge.core.custody import append_entry
from eviforge.core.db import create_session_factory, get_setting, utcnow
from eviforge.core.models import AuditLog, Case, Event, Evidence, Finding, FindingSeverity, FindingStatus, Job, JobStatus
from eviforge.core.private import close_to_others
from eviforge.core.problem import Problem
from eviforge.core.running import at_work, close_lost, give_up
from eviforge.modules.base import moment
from eviforge.modules.kinds import recognise
from eviforge.modules.reports import LEVELS

STATUS = {"open": FindingStatus.OPEN, "confirmed": FindingStatus.TRIAGED, "dismissed": FindingStatus.CLOSED}
IN_WORDS = {status: word for word, status in STATUS.items()}
BUSY = (JobStatus.PENDING, JobStatus.RUNNING)
LONGEST_NAME = 200
# A module skips a file because it is none of its business, or because it cannot read it. Only the second reason leaves a gap that somebody should know about.
GAP = re.compile(r"Install it with|damaged|password|can be opened|cannot be listed")


def person() -> str:
    try:
        return getpass.getuser()
    except (KeyError, OSError, ImportError):
        return "local"


def storable(name: str) -> str:
    """Linux allows bytes in a file name that no database and no ZIP can keep."""
    name = name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    return name if len(name.encode()) <= 255 else name.encode()[-LONGEST_NAME:].decode("utf-8", "ignore")


def numbers_of(db: Session, case_id: str) -> dict[str, int]:
    """The number on the yellow marker of every exhibit: the order in which they were added."""
    rows = db.query(Evidence.id).filter_by(case_id=case_id).order_by(Evidence.ingested_at, Evidence.id)
    return {row.id: number for number, row in enumerate(rows, 1)}


def finding_in_words(row: Finding, numbers: dict[str, int]) -> dict[str, Any]:
    return {"id": row.id, "title": row.title, "severity": row.severity.value, "status": IN_WORDS[row.status], "why": row.description, "evidence_id": row.evidence_id, "number": numbers.get(row.evidence_id or ""),
            "module": row.module, "time": row.time, "place": row.place, "note": row.note, "author": row.author, "created_at": row.created_at.isoformat()}


@dataclass
class Workspace:
    """Whatever is changed here is written down in the name of this person, just as the server does it."""

    user: str = field(default_factory=person)
    through: str = "command line"
    settings: Settings = field(default_factory=load_settings)

    def session(self) -> Session:
        return create_session_factory(self.settings.database_url)()

    def exists(self) -> bool:
        """Whether anybody has worked here before. Just looking should not leave an empty workspace behind."""
        where = make_url(self.settings.database_url)
        return where.get_backend_name() != "sqlite" or bool(where.database) and Path(where.database).is_file()

    def folder(self, case_id: str) -> Path:
        return self.settings.vault_dir / case_id

    def note_down(self, db: Session, action: str, *, case_id: str | None = None, evidence_id: str | None = None, job_id: str | None = None, custody: bool = False, **details: Any) -> None:
        db.add(AuditLog(action=action, actor=self.user, case_id=case_id, evidence_id=evidence_id, job_id=job_id, user_agent=self.through, details_json=json.dumps(details, sort_keys=True)))
        db.commit()
        if custody and case_id:
            append_entry(self.folder(case_id) / "chain_of_custody.log", actor=self.user, action=action, details=details | ({"evidence_id": evidence_id} if evidence_id else {}))

    # The authorisation

    def authorised(self) -> bool:
        with self.session() as db:
            return bool(get_setting(db, "authorization_ack"))

    def authorise(self, actor: str | None = None) -> None:
        with self.session() as db:
            confirm(db, self.settings, actor or self.user, instead=actor is not None)
            self.note_down(db, "auth.ack", name=actor or self.user)

    # Cases

    def cases(self) -> list[dict[str, Any]]:
        with self.session() as db:
            exhibits = dict(db.query(Evidence.case_id, func.count()).group_by(Evidence.case_id).all())
            busy = dict(db.query(Job.case_id, func.count()).filter(Job.status.in_(BUSY)).group_by(Job.case_id).all())
            examined = dict(db.query(Job.case_id, func.count(func.distinct(Job.evidence_id))).group_by(Job.case_id).all())
            levels: dict[str, Counter] = defaultdict(Counter)
            for case_id, severity, number in db.query(Finding.case_id, Finding.severity, func.count()).filter(Finding.status != FindingStatus.CLOSED).group_by(Finding.case_id, Finding.severity):
                levels[case_id][severity.value] = number
            return [self._case(row) | {"exhibits": exhibits.get(row.id, 0), "examined": examined.get(row.id, 0), "levels": dict(levels[row.id]), "running": busy.get(row.id, 0)} for row in db.query(Case).order_by(Case.created_at.desc())]

    @staticmethod
    def _case(row: Case) -> dict[str, Any]:
        return {"id": row.id, "name": row.name, "note": row.note, "opened": row.created_at.isoformat(), "closed": row.closed_at.isoformat() if row.closed_at else None}

    def find(self, wanted: str) -> dict[str, Any]:
        """A case by its number, the beginning of it, its name, or a part of the name that only one case has."""
        with self.session() as db:
            known = [self._case(row) for row in db.query(Case).order_by(Case.created_at.desc())]
        words = " ".join(wanted.split()).casefold()
        for fits in (lambda case: case["id"] == words, lambda case: case["name"].casefold() == words, lambda case: len(words) > 3 and case["id"].startswith(words), lambda case: words in case["name"].casefold()):
            found = [case for case in known if words and fits(case)]
            if len(found) == 1:
                return found[0]
            if found:
                some = ", ".join(f"{case['id'][:8]} ({case['name']})" for case in found[:4])
                raise Problem(f"“{wanted}” fits {len(found)} cases. Use the number instead: {some}")
        raise Problem(f"There is no case “{wanted}”. See them all with: eviforge case list" if known else "There is no case here yet. Open one with: eviforge case new NAME")

    def new_case(self, name: str, note: str | None = None) -> dict[str, Any]:
        name = " ".join(storable(name).split())
        if not 0 < len(name) <= 200:
            raise Problem("Give the case a name of up to 200 characters")
        with self.session() as db:
            row = Case(name=name, note=(note or "").strip() or None)
            db.add(row)
            db.commit()
            for part in ("evidence", "artifacts", "manifests"):
                (self.folder(row.id) / part).mkdir(parents=True, exist_ok=True)
            self.note_down(db, "case.create", case_id=row.id, custody=True, name=row.name)
            return self._case(row)

    @staticmethod
    def _must_be_open(db: Session, case_id: str) -> None:
        row = db.get(Case, case_id)
        if row and row.closed_at:
            raise Problem(f"The case “{row.name}” is closed. Open it again on its page before you change something in it")

    def change_case(self, case_id: str, *, name: str | None = None, note: str | None = None, closed: bool | None = None) -> dict[str, Any]:
        with self.session() as db:
            if closed is not False:
                self._must_be_open(db, case_id)
            row, told = db.get(Case, case_id), {}
            if name is not None and " ".join(name.split()):
                row.name = told["name"] = " ".join(name.split())[:200]
            if note is not None:
                row.note, told["note"] = note.strip() or None, "changed"
            if closed is not None:
                row.closed_at, told["closed"] = utcnow() if closed else None, closed
            db.commit()
            self.note_down(db, "case.change", case_id=case_id, custody=True, **told)
            return self._case(row)

    # Exhibits

    def exhibits(self, case_id: str) -> list[dict[str, Any]]:
        close_lost()
        with self.session() as db:
            levels: dict[str, Counter] = defaultdict(Counter)
            for row in db.query(Finding).filter(Finding.case_id == case_id, Finding.status != FindingStatus.CLOSED):
                levels[row.evidence_id or ""][row.severity.value] += 1
            jobs: dict[str, Counter] = defaultdict(Counter)
            for evidence_id, status in db.query(Job.evidence_id, Job.status).filter(Job.case_id == case_id):
                jobs[evidence_id or ""][status] += 1
            rows = db.query(Evidence).filter_by(case_id=case_id).order_by(Evidence.ingested_at, Evidence.id)
            return [{"id": row.id, "number": number, "name": Path(row.path).name, "kind": row.kind or "File", "size": row.size_bytes, "added": row.ingested_at.isoformat(), "sha256": row.sha256, "md5": row.md5,
                     "note": row.note, "origin": row.origin, "path": str(self.settings.vault_dir / row.path), "levels": dict(levels[row.id]), "examined": row.id in jobs,
                     "running": sum(jobs[row.id][status] for status in BUSY)} for number, row in enumerate(rows, 1)]

    def exhibit(self, case_id: str, wanted: str) -> dict[str, Any]:
        """An exhibit by its number or by its file name."""
        known = self.exhibits(case_id)
        found = [item for item in known if str(item["number"]) == wanted.strip().lstrip("#")] or [item for item in known if item["name"].casefold() == wanted.casefold()]
        if not found:
            raise Problem(f"There is no exhibit {wanted} in this case. It has {len(known)}, starting with 1" if known else "There is nothing in this case yet. Add a file with: eviforge case add CASE FILE")
        if len(found) > 1:
            raise Problem(f"{len(found)} exhibits are called {wanted}. Use the number: {', '.join(str(item['number']) for item in found)}")
        return found[0]

    def add(self, case_id: str, source: Path, *, name: str | None = None, note: str | None = None, origin: str | None = None) -> dict[str, Any]:
        """Copy a file into the case."""
        from eviforge.core.ingest import ingest_file

        readable(source)
        close_to_others(self.settings)
        size, free = source.stat().st_size, shutil.disk_usage(self.settings.vault_dir).free
        if size > free:
            raise Problem(f"{source} does not fit. It has {size:,} bytes, and {self.settings.vault_dir} has room for {free:,}")
        with self.session() as db:
            self._must_be_open(db, case_id)
            try:
                row = ingest_file(db, self.settings, case_id, source, user=self.user, filename=storable(name or source.name), origin=origin)
                row.note = (note or "").strip() or None
                db.commit()
            except (OSError, ValueError) as error:
                db.rollback()
                raise Problem(f"{source} could not be added: {error}") from error
            self.note_down(db, "evidence.ingest", case_id=case_id, evidence_id=row.id, filename=Path(row.path).name, sha256=row.sha256, md5=row.md5, size=row.size_bytes)
            evidence_id = row.id
        return next(item for item in self.exhibits(case_id) if item["id"] == evidence_id)

    def note_on_exhibit(self, case_id: str, evidence_id: str, note: str) -> None:
        with self.session() as db:
            self._must_be_open(db, case_id)
            row = db.get(Evidence, evidence_id)
            row.note = note.strip() or None
            db.commit()
            self.note_down(db, "evidence.note", case_id=case_id, evidence_id=evidence_id, custody=True, filename=Path(row.path).name)

    # Examining

    def to_do(self, case_id: str, evidence_id: str, again: bool = False) -> list[str]:
        """The modules that fit this exhibit and have not finished with it yet. What a killed command left waiting is among them."""
        from eviforge.worker import plan

        close_lost()
        with self.session() as db:
            row = db.get(Evidence, evidence_id)
            copy = self.settings.vault_dir / row.path
            if not copy.is_file():
                raise Problem(f"The stored copy is gone: {copy}")
            done = (*BUSY, *(() if again else (JobStatus.COMPLETED,)))
            known = {name for (name,) in db.query(Job.tool_name).filter(Job.evidence_id == evidence_id, Job.status.in_(done))} - self._left(db, case_id, evidence_id).keys()
        return [name for name in plan(recognise(copy)) if name not in known]

    def _left(self, db: Session, case_id: str, evidence_id: str | None) -> dict[str, Job]:
        """Jobs that wait for a process of ours. The command that wrote them down may have been killed, so whoever comes next takes them along. If it is still alive, the two share the work, and every job runs once."""
        from eviforge.core.jobs import OURS

        rows = db.query(Job).filter(Job.case_id == case_id, Job.evidence_id == evidence_id, Job.status == JobStatus.PENDING, Job.rq_job_id.startswith(OURS))
        return {row.tool_name: row for row in rows if json.loads(row.params_json or "{}").keys() <= {"actor", "evidence_id"}}

    def queue(self, case_id: str, evidence_id: str | None, modules: list[str], options: dict[str, Any] | None = None, *, chosen: bool = False) -> list[dict[str, Any]]:
        """Write jobs down. The ones without Redis have ours=True and somebody has to run them."""
        from eviforge.core.jobs import OURS, enqueue_job

        with self.session() as db:
            self._must_be_open(db, case_id)
            more = {"evidence_id": evidence_id} if evidence_id else {}
            left = {} if options else self._left(db, case_id, evidence_id)
            jobs = [left.get(name) or enqueue_job(db, self.settings, case_id, name, {**(options or {}), **more, "actor": self.user}) for name in modules]
            # Their first owner may still be there. The mark tells it that somebody else counts on them, too.
            db.query(Job).filter(Job.id.in_([left[name].id for name in modules if name in left])).update({Job.rq_job_id: OURS + "shared:" + Job.id}, synchronize_session=False)
            db.commit()
            if chosen:
                for job in jobs:
                    self.note_down(db, "job.enqueue", case_id=case_id, evidence_id=evidence_id, job_id=job.id, custody=True, module=job.tool_name)
            elif jobs:
                self.note_down(db, "evidence.examine", case_id=case_id, evidence_id=evidence_id, custody=True, modules=modules)
            return [{"id": job.id, "module": job.tool_name, "evidence_id": evidence_id, "ours": (job.rq_job_id or "").startswith(OURS)} for job in jobs]

    def run(self, jobs: list[dict[str, Any]], tell: Callable[[dict[str, Any]], None] = lambda job: None) -> list[dict[str, Any]]:
        """Run jobs here, several at once, and come back when all of them are done. Every job is passed on with its status, summary and error."""
        from eviforge.core.crew import work
        from eviforge.worker import execute_module_task

        done: dict[str, dict[str, Any]] = {}

        def finish(wanted: list[dict[str, Any]], problem: str | None = None) -> None:
            for job in self._stand(wanted, problem):
                if job["status"] not in BUSY and job["id"] not in done:
                    done[job["id"]] = job
                    tell(job)

        ours = [job for job in jobs if job["ours"]]
        try:
            # No connection may be open while a process splits off, because SQLite would share it with the child.
            with closing(work([lambda job=job: execute_module_task(job["id"])["status"] for job in ours], before=self._let_go)) as results:
                for number, _, problem in results:
                    finish([ours[number]], problem)
            # What is left was given to Redis, or the worker of a running server was faster.
            while left := [job for job in jobs if job["id"] not in done]:
                close_lost()
                finish(left)
                time.sleep(0.5 if len(done) < len(jobs) else 0)
        except BaseException:
            self._give_up(ours)
            raise
        return [done[job["id"]] for job in jobs]

    def _let_go(self) -> None:
        create_session_factory(self.settings.database_url).kw["bind"].dispose()

    def _stand(self, jobs: list[dict[str, Any]], problem: str | None = None) -> list[dict[str, Any]]:
        with self.session() as db:
            rows = {row.id: row for row in db.query(Job).filter(Job.id.in_([job["id"] for job in jobs]))}
            for row in rows.values():
                if problem:
                    give_up(db, self.settings, row, problem)
            gone = {"status": JobStatus.FAILED, "skipped": False, "summary": None, "gap": None, "error": "Somebody deleted this job.", "findings": 0, "output_files": []}
            return [job | (self._job(rows[job["id"]]) if job["id"] in rows else gone) for job in jobs]

    @staticmethod
    def _job(row: Job) -> dict[str, Any]:
        about = json.loads(row.result_preview_json or "null") or {}
        skipped, summary = about.get("status") == "skipped", about.get("summary") or about.get("reason")
        gap = summary if summary and (skipped or row.tool_name == "inventory") and GAP.search(summary) else None
        return {"id": row.id, "module": row.tool_name, "evidence_id": row.evidence_id, "status": row.status, "skipped": skipped, "summary": summary, "gap": gap,
                "error": row.error_message, "findings": about.get("findings", 0), "output_files": json.loads(row.output_files_json or "[]")}

    def _give_up(self, jobs: list[dict[str, Any]]) -> None:
        """After Ctrl+C nobody works on these any more. What had not begun is taken back, so that examining goes on there later. What another command shares or works on stays."""
        from eviforge.core.jobs import OURS

        with self.session() as db:
            listed = db.query(Job).filter(Job.id.in_([job["id"] for job in jobs]))
            listed.filter(Job.status == JobStatus.PENDING, Job.rq_job_id == OURS + Job.id).delete(synchronize_session=False)
            db.commit()
            for row in listed.filter(Job.status == JobStatus.RUNNING).all():
                with at_work(self.settings, row) as free:
                    if free is not False:
                        give_up(db, self.settings, row, "Somebody stopped this. Start it again.")
            db.commit()

    def results(self, evidence_id: str) -> list[dict[str, Any]]:
        """The latest word of every module that looked at an exhibit."""
        with self.session() as db:
            return list({row.tool_name: self._job(row) for row in db.query(Job).filter_by(evidence_id=evidence_id).order_by(Job.created_at)}.values())

    # Findings and events

    def findings(self, case_id: str, *, evidence_id: str | None = None, level: str = "low", dismissed: bool = True) -> list[dict[str, Any]]:
        """The worst first, dismissed ones at the end. level is the least serious one that still counts."""
        with self.session() as db:
            rows = db.query(Finding).filter(Finding.case_id == case_id, Finding.severity.in_([FindingSeverity(word) for word in LEVELS[:LEVELS.index(level) + 1]]))
            if evidence_id:
                rows = rows.filter(Finding.evidence_id == evidence_id)
            if not dismissed:
                rows = rows.filter(Finding.status != FindingStatus.CLOSED)
            numbers = numbers_of(db, case_id)
            found = [finding_in_words(row, numbers) for row in rows]
        found.sort(key=lambda item: (item["status"] == "dismissed", LEVELS.index(item["severity"]), item["time"] or "9", item["number"] or 0, item["title"]))
        return found

    def change_finding(self, case_id: str, finding_id: str, *, status: str | None = None, note: str | None = None) -> dict[str, Any]:
        with self.session() as db:
            self._must_be_open(db, case_id)
            row = db.get(Finding, finding_id)
            if not row:
                raise Problem("This finding is gone. Another run of the module no longer reports it")
            if status:
                row.status = STATUS[status]
            if note is not None:
                row.note = note.strip() or None
            db.commit()
            self.note_down(db, "finding.change", case_id=case_id, custody=True, title=row.title, status=IN_WORDS[row.status])
            return finding_in_words(row, numbers_of(db, case_id))

    def add_finding(self, case_id: str, title: str, severity: str = "medium", why: str | None = None, evidence_id: str | None = None, time: datetime | None = None) -> dict[str, Any]:
        """A finding that a person writes down by hand."""
        with self.session() as db:
            self._must_be_open(db, case_id)
            row = Finding(case_id=case_id, evidence_id=evidence_id, title=title.strip()[:500], severity=FindingSeverity(severity), status=FindingStatus.TRIAGED, description=(why or "").strip() or None, time=moment(time), author=self.user)
            db.add(row)
            db.commit()
            self.note_down(db, "finding.add", case_id=case_id, custody=True, title=row.title)
            return finding_in_words(row, numbers_of(db, case_id))

    def _events(self, db: Session, case_id: str, evidence_id: str | None, words: str | None):
        rows = db.query(Event).filter(Event.case_id == case_id)
        if evidence_id:
            rows = rows.filter(Event.evidence_id == evidence_id)
        if words:
            rows = rows.filter(or_(Event.what.icontains(words, autoescape=True), Event.detail.icontains(words, autoescape=True)))
        return rows

    def timeline(self, case_id: str, *, evidence_id: str | None = None, kinds: list[str] | None = None, words: str | None = None, start: str | None = None, end: str | None = None, limit: int | None = None, offset: int = 0) -> dict[str, Any]:
        """Events in order. start and end may be as short as 2026-03, and end is still included."""
        with self.session() as db:
            rows = self._events(db, case_id, evidence_id, words)
            known = dict(rows.with_entities(Event.kind, func.count()).group_by(Event.kind).all())
            if kinds:
                rows = rows.filter(Event.kind.in_(kinds))
            if start:
                rows = rows.filter(Event.time >= start)
            if end:
                rows = rows.filter(Event.time < end + "~")
            numbers, total = numbers_of(db, case_id), rows.count()
            page = rows.order_by(Event.time, Event.id).offset(offset)
            return {"total": total, "kinds": known, "events": [
                {"id": row.id, "time": row.time, "what": row.what, "kind": row.kind, "module": row.module, "evidence_id": row.evidence_id, "number": numbers.get(row.evidence_id or ""), "detail": row.detail,
                 "zone_known": row.zone_known is not False, "author": row.author} for row in (page.limit(limit) if limit else page)]}

    def scale(self, case_id: str, evidence_id: str | None = None, start: str | None = None, end: str | None = None, everything: bool = False, most: int = 150) -> dict[str, Any]:
        from eviforge.api.scale import scale

        with self.session() as db:
            findings = db.query(Finding).filter(Finding.case_id == case_id, Finding.status != FindingStatus.CLOSED)
            if evidence_id:
                findings = findings.filter(Finding.evidence_id == evidence_id)
            return scale(self._events(db, case_id, evidence_id, None), findings.all(), start, end, everything, most)

    # What leaves the workspace

    def report(self, case_id: str) -> Path:
        from eviforge.modules.reports import ReportModule

        path = Path(ReportModule().run(case_id)["output_file"])
        with self.session() as db:
            self.note_down(db, "case.report", case_id=case_id)
        return path

    def export(self, case_id: str, target: Path, evidence: bool = False) -> dict[str, Any]:
        from eviforge.core.export import write_export

        with self.session() as db:
            self.note_down(db, "case.export", case_id=case_id, custody=True, with_evidence=evidence)
            return write_export(db, self.settings, db.get(Case, case_id), target, by=self.user, evidence=evidence)


def readable(path: Path) -> None:
    """Say clearly why a file cannot be examined."""
    try:
        if path.is_dir():
            raise Problem(f"{path} is a folder. Name the files in it, for example: {path}{os.sep if not str(path).endswith(os.sep) else ''}*")
        if not path.exists():
            raise Problem(f"There is no file {path}")
        if not path.is_file():
            raise Problem(f"{path} is not an ordinary file")
        with path.open("rb"):
            pass
    except PermissionError:
        raise Problem(f"You are not allowed to read {path}") from None
    except OSError as error:
        raise Problem(f"{path} cannot be read: {error.strerror or error}") from None


@contextmanager
def passing(prefix: str, come_back: bool = True, **more: str) -> Iterator[Workspace]:
    """A workspace in a temporary folder. It replaces the real one for this process, and afterwards it is gone."""
    folder = Path(tempfile.mkdtemp(prefix=prefix))
    own = {"DATA_DIR": str(folder), "VAULT_DIR": str(folder / "vault"), "DATABASE_URL": f"sqlite:///{(folder / 'eviforge.db').as_posix()}", "REDIS_URL": "", "JOB_EXECUTION": "process", **more}
    before = {name: os.environ.get(f"EVIFORGE_{name}") for name in own}
    os.environ.update({f"EVIFORGE_{name}": value for name, value in own.items()})
    workspace = Workspace()
    try:
        yield workspace
    finally:
        workspace._let_go()
        if come_back:
            for name, value in before.items():
                os.environ.pop(f"EVIFORGE_{name}")
                if value is not None:
                    os.environ[f"EVIFORGE_{name}"] = value
        for _ in range(3):
            shutil.rmtree(folder, ignore_errors=True)
            if not folder.exists():
                break
            time.sleep(0.2)
