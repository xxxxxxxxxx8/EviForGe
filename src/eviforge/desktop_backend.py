"""What the desktop app asks for. Nothing in here knows about windows, so it can be tried without one."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from eviforge.core.db import utcnow
from eviforge.core.jobs import OURS
from eviforge.core.models import Case, Evidence, Job, JobStatus
from eviforge.core.problem import Problem
from eviforge.core.workspace import Workspace, numbers_of
from eviforge.desktop_worker import TAKES

LONGEST_LOOK = 200_000
WORKER = [sys.executable, "-m", "eviforge.desktop_worker"]


@dataclass
class DesktopBackend(Workspace):
    through: str = "desktop app"

    def __post_init__(self) -> None:
        self._turn, self._keeper, self._worker, self._taken, self._leaving, self._losses = threading.Lock(), None, None, None, False, []

    # The worker

    def go_on(self) -> None:
        """Jobs that were still waiting when the window closed begin now."""
        if self.exists():
            self._forget_lost()
            self._begin()

    def _begin(self) -> None:
        with self._turn:
            if not self._keeper or not self._keeper.is_alive():
                self._keeper = threading.Thread(target=self._keep_working, daemon=True, name="eviforge-jobs")
                self._keeper.start()

    def _keep_working(self) -> None:
        """One worker at a time takes all waiting jobs. It has a session of its own, so that Ctrl+C in the terminal only reaches the window, which knows how to stop it."""
        while True:
            with self._turn:
                left = [] if self._leaving else self._ours(JobStatus.PENDING)
                if not left:
                    self._keeper = None
                    return
                self._taken, self._worker = None, subprocess.Popen(WORKER, start_new_session=True, stdout=subprocess.PIPE, text=True, errors="replace")
            for line in self._worker.stdout:
                if line.startswith(TAKES):
                    self._taken = line.removeprefix(TAKES).strip()
            code = self._worker.wait()
            if code and not self._leaving:
                if self._taken:
                    self._close([self._taken], f"The process that examined this file stopped (code {code}). The file may need more memory than there is.")
                else:
                    self._close(left, f"The process that examines files cannot start (code {code}). The terminal says more.")

    def stop(self, patience: float = 10) -> None:
        """End the worker. The job it was working on starts from the beginning the next time, and nothing half-written stays."""
        with self._turn:
            self._leaving, worker = True, self._worker
        if not worker or not hasattr(signal, "SIGSTOP"):
            # Windows cannot freeze a process. There the worker finishes its job, notices that the window is gone, and ends.
            return
        end = time.monotonic() + patience
        try:
            while worker.poll() is None and time.monotonic() < end:
                # Frozen, it cannot finish a job between the look and the end. Without a job it may still owe the custody log an entry, so let it go on then.
                worker.send_signal(signal.SIGSTOP)
                if self._taken in self._ours(JobStatus.RUNNING):
                    worker.kill()
                    worker.wait()
                    self._take_back(self._taken)
                else:
                    worker.send_signal(signal.SIGCONT)
                    time.sleep(0.02)
        finally:
            if worker.poll() is None:
                worker.send_signal(signal.SIGCONT)

    def _ours(self, status: JobStatus, before: timedelta | None = None) -> list[str]:
        """The jobs without Redis in this state, or only those that began longer ago than before."""
        with self.session() as db:
            rows = db.query(Job.id).filter(Job.status == status, Job.rq_job_id.like(OURS + "%"))
            return [row.id for row in (rows.filter(Job.started_at < utcnow() - before) if before else rows)]

    def _take_back(self, number: str) -> None:
        with self.session() as db:
            job = db.get(Job, number)
            begun, results = job.started_at.timestamp() - 1, self.folder(job.case_id) / "artifacts" / job.tool_name
            for path in [*(results / str(job.evidence_id)).rglob("*"), results / f"{job.evidence_id}.json"]:
                if path.is_file() and path.stat().st_ctime >= begun:
                    path.unlink()
            job.status, job.started_at, job.completed_at, job.error_message = JobStatus.PENDING, None, None, None
            db.commit()

    def _forget_lost(self) -> None:
        """A job that runs longer than any job may has lost its worker, for example because the computer was switched off."""
        self._close(self._ours(JobStatus.RUNNING, timedelta(seconds=int(os.getenv("EVIFORGE_JOB_TIMEOUT_SECONDS", "900")) + 60)), "EviForge ended while this was running. Start it again.")

    def _close(self, jobs: list[str], reason: str) -> None:
        if not jobs:
            return
        with self.session() as db:
            for job in db.query(Job).filter(Job.id.in_(jobs), Job.status.in_((JobStatus.PENDING, JobStatus.RUNNING))):
                job.status, job.error_message, job.completed_at = JobStatus.FAILED, reason, utcnow()
            db.commit()

    # What takes long

    @contextmanager
    def _losing(self, loss: str) -> Iterator[None]:
        """Whoever closes the window in the meantime should know what gets lost."""
        self._losses.append(loss)
        try:
            yield
        finally:
            self._losses.remove(loss)

    def losses(self) -> list[str]:
        return list(dict.fromkeys(self._losses))

    def add(self, *args: Any, **more: Any) -> dict[str, Any]:
        with self._losing("Evidence is still being copied. What has not arrived yet will be missing in the case."):
            return super().add(*args, **more)

    def export(self, *args: Any, **more: Any) -> dict[str, Any]:
        with self._losing("The export is still being written. It will not be finished."):
            return super().export(*args, **more)

    # What the window shows

    def stand(self, case_id: str, evidence_id: str | None = None, words: str | None = None) -> dict[str, Any]:
        """Everything the page of a case shows, in one answer."""
        with self.session() as db:
            row = db.get(Case, case_id)
            if not row:
                raise Problem("This case is gone. Somebody deleted it")
            case = self._case(row)
        self._forget_lost()
        return {"case": case, "exhibits": self.exhibits(case_id), "findings": self.findings(case_id, evidence_id=evidence_id), "scale": self.scale(case_id, evidence_id),
                "timeline": self.timeline(case_id, evidence_id=evidence_id, words=words, limit=1000), "files": self.files(case_id, evidence_id), "unfinished": self.unfinished(case_id, evidence_id)}

    def examine(self, case_id: str, evidence_ids: list[str], again: bool = False) -> int:
        """Queue every module that fits and come back at once. The work happens in a process of its own."""
        jobs = [job for evidence_id in evidence_ids for job in self.queue(case_id, evidence_id, self.to_do(case_id, evidence_id, again))]
        if any(job["ours"] for job in jobs):
            self._begin()
        return len(jobs)

    def unfinished(self, case_id: str | None = None, evidence_id: str | None = None) -> list[dict[str, Any]]:
        """Modules that failed or could not read an exhibit, judged by the last time each of them looked at it."""
        from eviforge.core.models import Job, JobStatus

        with self.session() as db:
            rows = db.query(Job).filter(Job.evidence_id == evidence_id if evidence_id else Job.evidence_id.is_not(None))
            if case_id:
                rows = rows.filter(Job.case_id == case_id)
            latest = {(row.evidence_id, row.tool_name): self._job(row) | {"case_id": row.case_id} for row in rows.order_by(Job.created_at, Job.id)}
            numbers = numbers_of(db, case_id) if case_id else {}
        return [job | {"number": numbers.get(job["evidence_id"])} for job in latest.values() if job["status"] == JobStatus.FAILED or job["gap"]]

    def try_again(self, case_id: str, jobs: list[dict[str, Any]]) -> None:
        """Queue exactly these modules once more."""
        for job in jobs:
            self.queue(case_id, job["evidence_id"], [job["module"]])
        self.go_on()

    def exhibits(self, case_id: str) -> list[dict[str, Any]]:
        missing = self.unfinished(case_id)
        return [item | {"unfinished": sum(job["evidence_id"] == item["id"] for job in missing)} for item in super().exhibits(case_id)]

    def cases(self) -> list[dict[str, Any]]:
        missing = self.unfinished()
        return [case | {"unfinished": sum(job["case_id"] == case["id"] for job in missing)} for case in super().cases()]

    def open_sample(self) -> dict[str, Any]:
        from eviforge.sample import open_sample

        with self.session() as db:
            case, _ = open_sample(db, self.settings, actor=self.user)
            return self._case(case)

    def add_all(self, case_id: str, files: list[Path]) -> list[str]:
        """Add and examine every file that can be read. The answer says what is wrong with the others."""
        added, problems = [], []
        try:
            for path in files:
                try:
                    if path.is_dir():
                        raise Problem(f"{path.name} is a folder. Take the files in it, or pack it into an archive first.")
                    added.append(self.add(case_id, path)["id"])
                except Problem as problem:
                    problems.append(str(problem))
        finally:
            self.examine(case_id, added)
        return problems

    def files(self, case_id: str, evidence_id: str | None = None) -> list[dict[str, Any]]:
        """What the modules wrote: recovered files first, then their results."""
        root, found = self.folder(case_id) / "artifacts", []
        with self.session() as db:
            numbers = numbers_of(db, case_id)
        for path in sorted(root.rglob("*")) if root.is_dir() else []:
            place = path.relative_to(root)
            owner = next((part.removesuffix(".json") for part in place.parts[1:] if part.removesuffix(".json") in numbers), None)
            if path.is_file() and (not evidence_id or owner == evidence_id):
                recovered = len(place.parts) > 2 and owner is not None
                found.append({"path": str(path), "name": path.name if recovered or not owner else f"{place.parts[0]}.json", "number": numbers.get(owner or ""), "recovered": recovered, "size": path.stat().st_size})
        return sorted(found, key=lambda item: (not item["recovered"], item["name"], item["number"] or 0))

    def look_inside(self, path: str) -> str:
        """The beginning of a file as text, or as bytes when it is not text."""
        with open(path, "rb") as file:
            data = file.read(LONGEST_LOOK)
        if b"\0" not in data[:4096]:
            return data.decode("utf-8", "replace")
        return "\n".join(f"{at:08x}  {data[at:at + 16].hex(' '):<47}  {''.join(chr(byte) if 32 <= byte < 127 else '.' for byte in data[at:at + 16])}" for at in range(0, min(len(data), 8192), 16))

    def save_copy(self, source: str, target: str) -> None:
        part = Path(target + ".part")
        with self._losing("A copy is still being saved. It will not be finished."):
            try:
                shutil.copyfile(source, part)
                part.replace(target)
            finally:
                part.unlink(missing_ok=True)

    def path_of(self, evidence_id: str) -> Path:
        with self.session() as db:
            return self.settings.vault_dir / db.get(Evidence, evidence_id).path
