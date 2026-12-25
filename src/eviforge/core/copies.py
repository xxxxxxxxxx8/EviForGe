"""Whether the stored copies are still the files that were added."""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import update
from sqlalchemy.orm import Session

from eviforge.config import Settings
from eviforge.core.custody import append_entry
from eviforge.core.indexer import remember
from eviforge.core.ingest import calculate_hashes, state_of
from eviforge.core.models import Evidence


def what_changed(session: Session, settings: Settings, evidence: Evidence, actor: str, *, read_again: bool = False) -> str | None:
    """None as long as the stored copy is the file that was added. Otherwise a sentence that says so.

    Whoever sees a change first writes it into the custody log and makes a finding of it. The file is only read when something touched it since the last time.
    """
    path = settings.vault_dir / evidence.path
    known, now = evidence.checked, state_of(path)
    state, _, sha256 = (known or "").rpartition(" ")
    if read_again or not now or now != state:
        earlier, sha256 = sha256, calculate_hashes(path)[1]
        first = session.execute(update(Evidence).where(Evidence.id == evidence.id, Evidence.checked.is_not_distinct_from(known)).values(checked=f"{now} {sha256}")).rowcount == 1
        if first and sha256 not in (earlier, evidence.sha256 or sha256):
            _write_down(session, settings, evidence, sha256, actor)
        session.commit()
    if sha256 == (evidence.sha256 or sha256):
        return None
    return f"The stored copy is not the file that was added any more, so nothing was done with it. It was added with the SHA-256 {evidence.sha256}, and now it has {sha256}"


def _write_down(session: Session, settings: Settings, evidence: Evidence, sha256: str, actor: str) -> None:
    from eviforge.modules.verification import VerifyModule

    append_entry(settings.vault_dir / evidence.case_id / "chain_of_custody.log", actor=actor, action="evidence.changed", session=session,
                 details={"evidence_id": evidence.id, "filename": Path(evidence.path).name, "sha256": evidence.sha256, "sha256_now": sha256, "error": "The stored copy is not the file that was added any more"})
    result = VerifyModule().run(evidence.case_id, evidence.id)
    remember(session, evidence.case_id, evidence.id, "verify", result["output_file"])
