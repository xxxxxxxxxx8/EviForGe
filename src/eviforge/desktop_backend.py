"""What the desktop app asks for. Nothing in here knows about windows, so it can be tried without one."""
from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eviforge.core.jobs import execute_job_inline, waiting
from eviforge.core.models import Case, Evidence
from eviforge.core.problem import Problem
from eviforge.core.workspace import Workspace, numbers_of

LONGEST_LOOK = 200_000


@dataclass
class DesktopBackend(Workspace):
    through: str = "desktop app"

    def go_on(self) -> None:
        """Jobs that were still waiting when the window closed begin now."""
        if self.exists() and waiting():
            execute_job_inline("")

    def stand(self, case_id: str, evidence_id: str | None = None, words: str | None = None) -> dict[str, Any]:
        """Everything the page of a case shows, in one answer."""
        with self.session() as db:
            row = db.get(Case, case_id)
            if not row:
                raise Problem("This case is gone. Somebody deleted it")
            case = self._case(row)
        return {"case": case, "exhibits": self.exhibits(case_id), "findings": self.findings(case_id, evidence_id=evidence_id), "scale": self.scale(case_id, evidence_id),
                "timeline": self.timeline(case_id, evidence_id=evidence_id, words=words, limit=1000), "files": self.files(case_id, evidence_id), "unfinished": self.unfinished(case_id, evidence_id)}

    def examine(self, case_id: str, evidence_ids: list[str], again: bool = False) -> int:
        """Queue every module that fits and come back at once. The work happens in a process of its own."""
        jobs = [job for evidence_id in evidence_ids for job in self.queue(case_id, evidence_id, self.to_do(case_id, evidence_id, again))]
        for job in jobs:
            if job["ours"]:
                execute_job_inline(job["id"], async_mode=True)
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
        shutil.copyfile(source, target)

    def path_of(self, evidence_id: str) -> Path:
        with self.session() as db:
            return self.settings.vault_dir / db.get(Evidence, evidence_id).path
