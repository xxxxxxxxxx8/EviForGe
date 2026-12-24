from __future__ import annotations

from typing import Any

from eviforge.config import load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.ingest import calculate_hashes
from eviforge.core.models import Evidence
from eviforge.modules.base import ForensicModule, evidence_file, finding, write_result


class VerifyModule(ForensicModule):
    name = "verify"
    description = "Proof that the stored copy still matches its hashes"

    def run(self, case_id: str, evidence_id: str | None, **options) -> dict[str, Any]:
        if not evidence_id:
            raise ValueError("Pick a piece of evidence first")
        path, case = evidence_file(evidence_id)
        with create_session_factory(load_settings().database_url)() as session:
            evidence = session.get(Evidence, evidence_id)
            stored = {"md5": evidence.md5, "sha256": evidence.sha256}
        md5, sha256 = calculate_hashes(path)
        current = {"md5": md5, "sha256": sha256}
        same = current == stored
        findings = [] if same else [finding(
            f"{path.name} is not the file that was added", "critical",
            "The stored copy changed after it was hashed. Do not rely on any result for it until you know why.", where=path.name)]
        summary = "The copy matches its hashes" if same else "The copy does NOT match its hashes"
        result = case / "artifacts" / "verification" / f"{evidence_id}.json"
        write_result(result, {"module": self.name, "evidence_id": evidence_id, "file": path.name, "summary": summary,
                              "integrity_ok": same, "stored": stored, "current": current, "findings": findings})
        return {"status": "success", "summary": summary, "integrity_ok": same, "findings": findings, "output_file": str(result)}
