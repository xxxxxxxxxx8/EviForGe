from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from eviforge.config import load_settings
from eviforge.core.db import create_session_factory, utcnow
from eviforge.core.models import Case, ChainOfCustody

logger = logging.getLogger(__name__)


def calculate_entry_hash(
    case_id: str,
    user: str,
    action: str,
    details: str,
    timestamp: datetime,
    prev_hash: str | None
) -> str:
    """
    Calculate SHA256 hash for a custody entry to ensure tamper-evidence.
    Hash = SHA256(case_id + user + action + details + iso_timestamp + prev_hash)
    """
    payload = f"{case_id}{user}{action}{details}{timestamp.isoformat()}{prev_hash or ''}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_action(
    session: Session,
    case_id: str,
    user: str,
    action: str,
    details: str = ""
) -> ChainOfCustody:
    """
    Append a new entry to the chain of custody for a specific case.
    """
    # Find the last entry for this case to get the previous hash
    last_entry = session.execute(
         select(ChainOfCustody)
         .where(ChainOfCustody.case_id == case_id)
         .order_by(ChainOfCustody.timestamp.desc())
         .limit(1)
    ).scalar_one_or_none()

    prev_hash = last_entry.curr_hash if last_entry else None
    ts = utcnow()
    
    curr_hash = calculate_entry_hash(case_id, user, action, details, ts, prev_hash)

    entry = ChainOfCustody(
        case_id=case_id,
        user=user,
        action=action,
        details=details,
        timestamp=ts,
        prev_hash=prev_hash,
        curr_hash=curr_hash
    )
    
    session.add(entry)
    return entry


# --- File-based custody log (vault/<case_id>/chain_of_custody.log) ---


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class CustodyEntry:
    ts: str
    actor: str
    action: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


GENESIS_HASH = "0" * 64
LOG_CHANGED, UNREADABLE = "log.changed", "log.unreadable"
_same_process = threading.Lock()


def compute_entry_hash(payload: dict[str, Any]) -> str:
    return sha256(_canonical_json(payload).encode("utf-8", "replace")).hexdigest()


def _entry(actor: str, action: str, details: dict[str, Any], prev_hash: str) -> dict[str, Any]:
    payload = {"ts": _utc_now_iso(), "actor": actor, "action": action, "details": details, "prev_hash": prev_hash}
    return {**payload, "entry_hash": compute_entry_hash(payload)}


def _as_line(entry: dict[str, Any]) -> bytes:
    return _canonical_json(entry).encode("utf-8", "replace")


def _parse(line: bytes) -> CustodyEntry | None:
    try:
        found = json.loads(line)
        return CustodyEntry(found["ts"], found["actor"], found["action"], found.get("details", {}), found["prev_hash"], found["entry_hash"])
    except (ValueError, KeyError, TypeError, RecursionError):
        return None


def _case_of(log_path: Path) -> str | None:
    """The case whose log this is. A log outside the vault, for example an exported one, belongs to none."""
    return log_path.parent.name if log_path.parent.parent == load_settings().vault_dir else None


def _hold(file, alone: bool = True) -> None:
    """The server and the worker write to the same log. Without a lock two entries could claim the same place in the chain."""
    try:
        import fcntl

        fcntl.flock(file, fcntl.LOCK_EX if alone else fcntl.LOCK_SH)
    except (ImportError, OSError):
        pass


def _read(log_path: Path) -> tuple[list[bytes], bytes]:
    """The lines of a log, and the one that the database remembers as the newest."""
    case_id, newest = _case_of(log_path), None
    with create_session_factory(load_settings().database_url)() if case_id else nullcontext() as session:
        if session:
            # Whoever writes an entry has a connection already and waits for the lock, so get the connection first.
            session.connection()
        with _same_process, log_path.open("rb") if log_path.exists() else BytesIO() as file:
            _hold(file, alone=False)
            *lines, torn = file.read().split(b"\n")
            if session:
                newest = session.scalar(select(Case.custody_last).where(Case.id == case_id))
    newest = (newest or "").encode()
    lines = [line for line in lines if line.strip()]
    if _is_cut_off(lines[-1] if lines else b"", torn, newest):
        lines, torn = [*lines, newest], b""
    return [*lines, torn] if torn.strip() else lines, newest


def iter_entries(log_path: Path) -> Iterable[CustodyEntry]:
    for line in _read(log_path)[0]:
        yield _parse(line) or CustodyEntry("", "", UNREADABLE, {"text": line[:200].decode("utf-8", "replace")}, "", "")


def _hash_of(line: bytes) -> str | None:
    """The hash that the entry after this line has to name."""
    if not line:
        return GENESIS_HASH
    entry = _parse(line)
    return entry.entry_hash if entry else None


def _is_cut_off(last: bytes, torn: bytes, newest: bytes) -> bool:
    """A crash can leave the log without its newest line, or with half of it. Nothing is lost then, because the database has all of it."""
    known = _parse(newest)
    return bool(known and newest.startswith(torn) and _hash_of(last) == known.prev_hash)


def _end_of(file) -> tuple[bytes, bytes]:
    """The last whole line of a log, and what comes after it."""
    file.seek(0, 2)
    at, tail = file.tell(), b""
    while at and tail.strip(b"\n").count(b"\n") < 2:
        step = min(1 << 16, at)
        at -= step
        file.seek(at)
        tail = file.read(step) + tail
    *lines, torn = tail.split(b"\n")
    return next((line for line in reversed(lines) if line.strip()), b""), torn


def _write(file, line: bytes) -> None:
    file.write(line + b"\n")
    file.flush()
    os.fsync(file.fileno())


def _settle(file, newest: bytes) -> str:
    """Bring the log in line with the database before anything is added to it. Returns the hash that comes before the next entry."""
    last, torn = _end_of(file)
    if _is_cut_off(last, torn, newest):
        file.truncate(file.seek(0, 2) - len(torn))
        _write(file, newest)
        return _hash_of(newest)
    found = _hash_of(last)
    if torn:
        _write(file, b"")
    if not newest or not torn and found == _hash_of(newest):
        return found or GENESIS_HASH
    changed = _entry("EviForge", LOG_CHANGED, {"last_known": newest.decode()}, found or GENESIS_HASH)
    _write(file, _as_line(changed))
    return changed["entry_hash"]


def append_entry(log_path: Path, *, actor: str, action: str, details: dict[str, Any], session: Session | None = None) -> CustodyEntry:
    """Add an entry and commit the session, so that a change and its entry are saved together or not at all.

    The newest line goes to the database first. That way a crash loses nothing, and a log that somebody shortened does not fit any more.
    """
    case_id, newest, cases = _case_of(log_path), None, Case.__table__
    if case_id and session is None:
        with create_session_factory(load_settings().database_url)() as own:
            return append_entry(log_path, actor=actor, action=action, details=details, session=own)
    if case_id:
        session.flush()
        # Writing first, even without a change, keeps everybody else waiting until this entry is done.
        if not session.execute(update(cases).where(cases.c.id == case_id).values(custody_last=cases.c.custody_last)).rowcount:
            raise LookupError(f"There is no case {case_id}")
        newest = session.scalar(select(cases.c.custody_last).where(cases.c.id == case_id))
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with _same_process, log_path.open("a+b") as file:
        _hold(file)
        entry = _entry(actor, action, details, _settle(file, (newest or "").encode()))
        line = _as_line(entry)
        if case_id:
            session.execute(update(cases).where(cases.c.id == case_id).values(custody_last=line.decode()))
            session.commit()
        try:
            _write(file, line)
        except OSError:
            if not case_id:
                raise
            logger.exception("The newest entry of %s is only in the database. It goes to the log together with the next one", log_path)
    return CustodyEntry(**entry)


def verify_chain(log_path: Path) -> tuple[bool, str]:
    """Whether every entry fits to the one before it, and the log ends where the database says that it ends."""
    lines, newest = _read(log_path)
    prev = GENESIS_HASH
    for index, line in enumerate(lines, start=1):
        entry = _parse(line)
        if not entry:
            return False, f"entry {index} cannot be read"
        if entry.prev_hash != prev:
            return False, f"prev_hash mismatch at entry {index}"
        whole = asdict(entry)
        if compute_entry_hash({key: value for key, value in whole.items() if key != "entry_hash"}) != entry.entry_hash:
            return False, f"entry_hash mismatch at entry {index}"
        if _as_line(whole) != line:
            return False, f"entry {index} has parts that EviForge did not write"
        if entry.action == LOG_CHANGED:
            return False, f"somebody removed or added entries before entry {index}"
        prev = entry.entry_hash
    if newest and prev != _hash_of(newest):
        return False, "somebody removed or added entries at the end"
    if not lines and _case_of(log_path):
        return False, "the log is empty"
    return True, f"ok ({len(lines)} entries)"
