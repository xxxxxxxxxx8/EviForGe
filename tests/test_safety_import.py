"""Whatever the import folder lists can be added, however odd its name or its date is, and nothing outside of it can."""
from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "a-long-password"


@pytest.fixture()
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    folder = tmp_path / "import"
    folder.mkdir()
    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'data' / 'eviforge.db'}", "IMPORT_DIR": folder, "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        place = f"/api/cases/{client.post('/api/cases', json={'name': 'Import'}).json()['id']}"
        yield SimpleNamespace(folder=folder, listed=lambda: [file["name"] for file in client.get(f"{place}/import-files").json()["files"]], add=lambda name: client.post(f"{place}/evidence", json={"filename": name}))


@pytest.mark.parametrize(("raw", "listed", "stored"), [
    (b"caf\xe9.txt", "caf\\xe9.txt", "caf\N{REPLACEMENT CHARACTER}.txt"),
    (b"mail\\inbox.txt", "mail\\inbox.txt", "mail\\inbox.txt"),
    (b" first.txt", " first.txt", " first.txt"),
    (b"evidence ", "evidence ", "evidence "),
])
def test_a_listed_file_can_be_added(case: SimpleNamespace, raw: bytes, listed: str, stored: str) -> None:
    try:
        Path(os.fsdecode(os.fsencode(case.folder) + b"/" + raw)).write_bytes(b"found")
    except (OSError, ValueError):
        pytest.skip("This system does not allow such a name")
    (case.folder / "plain.txt").write_text("found, too")
    assert sorted(case.listed()) == sorted([listed, "plain.txt"])
    added = case.add(listed)
    assert (added.status_code, added.json()["name"], added.json()["size"]) == (200, stored, 5)


def test_a_date_in_a_far_future_does_not_hide_the_list(case: SimpleNamespace) -> None:
    late = case.folder / "late.txt"
    late.write_text("found")
    os.utime(late, (0, 300_000_000_000))
    assert case.listed() == ["late.txt"]
    assert case.add("late.txt").status_code == 200


@pytest.mark.parametrize(("name", "status"), [("", 400), ("..", 400), ("../secret.txt", 400), ("..\\secret.txt", 404), ("missing.txt", 404), ("a\0b", 404), ("folder", 404)])
def test_nothing_else_can_be_added(case: SimpleNamespace, name: str, status: int) -> None:
    (case.folder.parent / "secret.txt").write_text("not for you")
    (case.folder / "folder").mkdir()
    assert case.add(name).status_code == status


def test_a_link_leads_nowhere_outside(case: SimpleNamespace) -> None:
    secret = case.folder.parent / "secret.txt"
    secret.write_text("not for you")
    (case.folder / "link.txt").symlink_to(secret)
    assert case.add("link.txt").status_code == 403
