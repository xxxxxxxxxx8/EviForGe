from __future__ import annotations

import json
import shutil
from hashlib import sha256
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT, load_settings


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("EVIFORGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EVIFORGE_JOB_EXECUTION", "inline")
    monkeypatch.setenv("EVIFORGE_LOGIN_RATE_LIMIT", "0")
    monkeypatch.setenv("EVIFORGE_ADMIN_PASSWORD", "test-password-12345")
    with TestClient(create_app(), raise_server_exceptions=False) as c:
        c.post("/api/auth/ack", json={"text": ACK_TEXT, "actor": "pytest"})
        c.post("/api/auth/token", data={"username": "admin", "password": "test-password-12345"})
        yield c


@pytest.fixture()
def case(client: TestClient) -> str:
    number = client.post("/api/cases", json={"name": "Custody"}).json()["id"]
    for title in ("first", "second", "third"):
        assert client.post(f"/api/cases/{number}/findings", json={"title": title}).status_code == 200
    return number


def _log(case: str) -> Path:
    return load_settings().vault_dir / case / "chain_of_custody.log"


def _chained(entries: list[dict]) -> bytes:
    """What somebody with a text editor and some patience would write: every hash fits."""
    lines, before = [], "0" * 64
    for entry in entries:
        entry = {key: value for key, value in entry.items() if key != "entry_hash"} | {"prev_hash": before}
        before = sha256(json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
        lines.append(json.dumps(entry | {"entry_hash": before}, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() + b"\n")
    return b"".join(lines)


def _entries(lines: list[bytes]) -> list[dict]:
    return [json.loads(line) for line in lines]


TRICKS = {
    "the last two entries are gone": lambda lines: b"".join(lines[:-2]),
    "only the first one is left": lambda lines: lines[0],
    "the file is empty": lambda lines: b"",
    "one was added": lambda lines: _chained([*_entries(lines), _entries(lines)[-1] | {"action": "finding.add"}]),
    "one was changed and all hashes made anew": lambda lines: _chained([entry | {"actor": "somebody"} for entry in _entries(lines)]),
    "one has another field": lambda lines: b"".join(lines[:-1]) + lines[-1].replace(b'{"action"', b'{"aaa":1,"action"'),
}


@pytest.mark.parametrize("trick", TRICKS)
def test_verify_notices(client: TestClient, case: str, trick: str) -> None:
    assert client.get(f"/api/cases/{case}/custody").json()["whole"]
    _log(case).write_bytes(TRICKS[trick](_log(case).read_bytes().splitlines(keepends=True)))
    assert not client.get(f"/api/cases/{case}/custody").json()["whole"]
    assert client.post(f"/api/cases/{case}/findings", json={"title": "later"}).status_code == 200
    assert not client.get(f"/api/cases/{case}/custody").json()["whole"]


def test_verify_notices_a_missing_file(client: TestClient, case: str) -> None:
    _log(case).unlink()
    assert not client.get(f"/api/cases/{case}/custody").json()["whole"]


@pytest.mark.parametrize("left", [0, 40, -1])
def test_a_crash_while_writing_costs_nothing(client: TestClient, case: str, left: int) -> None:
    *before, last = _log(case).read_bytes().splitlines(keepends=True)
    _log(case).write_bytes(b"".join(before) + last[:left])
    assert client.get(f"/api/cases/{case}/custody").json()["whole"]
    assert client.post(f"/api/cases/{case}/findings", json={"title": "later"}).status_code == 200
    found = client.get(f"/api/cases/{case}/custody").json()
    assert found["whole"] and len(found["entries"]) == 5


def test_a_file_that_could_not_be_added_leaves_nothing(client: TestClient, case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    def half(source, copy):
        Path(copy).write_bytes(b"half")
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(shutil, "copyfile", half)
    assert client.post(f"/api/cases/{case}/evidence/upload", files={"file": ("mail.txt", b"hello")}).status_code == 507
    assert list((load_settings().vault_dir / case / "evidence").iterdir()) == []
    assert client.get(f"/api/cases/{case}/evidence").json() == []
