from __future__ import annotations

import hashlib
import os
import shutil
import uuid
from pathlib import Path

from sqlalchemy.orm import Session

from eviforge.config import Settings
from eviforge.core.custody import append_entry, log_action
from eviforge.core.indexer import remember_values, watch
from eviforge.core.models import Evidence
from eviforge.core.workspace import storable
from eviforge.modules.kinds import recognise

BLOCK = 1 << 20


def calculate_hashes(file_path: Path) -> tuple[str, str]:
    """MD5 and SHA-256 of a file."""
    md5, sha256 = hashlib.md5(), hashlib.sha256()
    with file_path.open("rb") as file:
        while block := file.read(BLOCK):
            md5.update(block)
            sha256.update(block)
    return md5.hexdigest(), sha256.hexdigest()


def state_of(path: Path) -> str:
    """Whoever writes to a file changes one of these numbers, and no ordinary program can set the last one back. Windows has no such number, so there is nothing to go by."""
    about = path.stat()
    return "" if os.name == "nt" else f"{about.st_ino}:{about.st_size}:{about.st_mtime_ns}:{about.st_ctime_ns}"


def remove_folder(folder: Path) -> None:
    """Windows does not delete read-only files, and stored copies are read-only."""
    for path in folder.rglob("*") if os.name == "nt" else []:
        path.chmod(0o600)
    shutil.rmtree(folder, ignore_errors=True)


def ingest_file(
    session: Session,
    settings: Settings,
    case_id: str,
    source_path: Path,
    user: str = "system",
    filename: str | None = None,
    origin: str | None = None,
) -> Evidence:
    """Copy a file into the vault, prove that the copy is identical, and write down who did it. If any of it fails, nothing stays behind."""
    if not source_path.exists():
        raise FileNotFoundError(f"Source file not found: {source_path}")
    filename = storable(filename or source_path.name)
    number = str(uuid.uuid4())
    folder = settings.vault_dir / case_id / "evidence" / number
    folder.mkdir(parents=True, exist_ok=True)
    try:
        return _store(session, settings, case_id, source_path, folder / filename, number, user, origin)
    except BaseException:
        session.rollback()
        remove_folder(folder)
        raise


def _store(session: Session, settings: Settings, case_id: str, source_path: Path, copy: Path, number: str, user: str, origin: str | None) -> Evidence:
    shutil.copyfile(source_path, copy)
    known = source_path.stat()
    os.utime(copy, (known.st_atime, known.st_mtime))
    try:
        copy.chmod(0o440)
    except OSError:
        pass
    state, before, after = state_of(copy), calculate_hashes(source_path), calculate_hashes(copy)
    if before != after:
        raise ValueError("The copy is not identical to the file. Nothing was added. Check the disk and try again.")

    md5, sha256 = after
    place = copy.relative_to(settings.vault_dir).as_posix()
    evidence = Evidence(id=number, case_id=case_id, path=place, size_bytes=known.st_size, md5=md5, sha256=sha256, checked=f"{state} {sha256}", kind=recognise(copy).name, origin=origin)
    session.add(evidence)
    session.flush()
    remember_values(session, case_id, number, "ingest", {("md5", md5), ("sha256", sha256)})
    watch(session, case_id)

    log_action(session, case_id, user, "Evidence Ingested", f"File: {copy.name}, SHA256: {sha256}, UUID: {number}")
    append_entry(
        settings.vault_dir / case_id / "chain_of_custody.log",
        actor=user,
        action="evidence.ingest",
        details={"evidence_id": number, "filename": copy.name, "source": origin or str(source_path), "vault_relpath": place, "size": known.st_size, "sha256": sha256, "md5": md5},
        session=session,
    )
    return evidence
