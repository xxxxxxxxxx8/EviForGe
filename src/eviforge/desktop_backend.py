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
                "timeline": self.timeline(case_id, evidence_id=evidence_id, words=words, limit=1000), "files": self.files(case_id, evidence_id)}

    def examine(self, case_id: str, evidence_ids: list[str], again: bool = False) -> int:
        """Queue every module that fits and come back at once. The work happens in a process of its own."""
        jobs = [job for evidence_id in evidence_ids for job in self.queue(case_id, evidence_id, self.to_do(case_id, evidence_id, again))]
        for job in jobs:
            if job["ours"]:
                execute_job_inline(job["id"], async_mode=True)
        return len(jobs)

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
        shutil.copyfile(source, target)

    def path_of(self, evidence_id: str) -> Path:
        with self.session() as db:
            return self.settings.vault_dir / db.get(Evidence, evidence_id).path
