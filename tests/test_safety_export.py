"""The export through the pages: what is in it, who gets the evidence itself, and what stays behind when it fails."""
from __future__ import annotations

import errno
import io
import os
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT
from eviforge.core.verify import check_export

PASSWORD = "test-password-12345"


@pytest.fixture()
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        number = client.post("/api/cases", json={"name": "The harbour office"}).json()["id"]
        client.post(f"/api/cases/{number}/evidence/upload", files={"file": ("mail.txt", b"write to me@bakery.example")}).raise_for_status()
        yield SimpleNamespace(client=client, export=f"/api/cases/{number}/export", results=tmp_path / "vault" / number / "artifacts", uploads=tmp_path / "uploads")


def _names(answer) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(answer.content)) as pack:
        return pack.namelist()


def test_the_page_and_the_command_line_write_the_same_export(case: SimpleNamespace, tmp_path: Path) -> None:
    answer = case.client.get(case.export, params={"evidence": True})
    assert answer.status_code == 200 and 'filename="The-harbour-office.zip"' in answer.headers["content-disposition"]
    assert "evidence/001-mail.txt" in _names(answer)
    (tmp_path / "case.zip").write_bytes(answer.content)
    assert [check.problems for check in check_export(tmp_path / "case.zip")] == [[], [], []]
    with zipfile.ZipFile(tmp_path / "case.zip") as pack:
        assert b'"custody"' in pack.read("case.json")
    assert not list(case.uploads.iterdir())


def test_only_administrators_take_the_evidence_along(case: SimpleNamespace) -> None:
    case.client.post("/api/admin/users", json={"username": "ana", "password": PASSWORD, "role": "analyst"}).raise_for_status()
    ana = TestClient(case.client.app, headers={"Origin": "http://testserver"})
    ana.post("/api/auth/token", data={"username": "ana", "password": PASSWORD}).raise_for_status()
    refused = ana.get(case.export, params={"evidence": True})
    assert refused.status_code == 403 and "administrator" in refused.json()["detail"]
    allowed = ana.get(case.export)
    assert allowed.status_code == 200 and not [name for name in _names(allowed) if name.startswith("evidence/")]


def test_a_full_disk_leaves_nothing_behind(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    def full(*_args, **_options):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(zipfile.ZipFile, "open", full)
    assert case.client.get(case.export).status_code >= 500
    assert not list(case.uploads.iterdir())


def test_a_result_that_is_just_being_replaced_does_not_stop_the_export(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    (case.results / "bulk").mkdir(parents=True)
    for name in ("going.json", "staying.json"):
        (case.results / "bulk" / name).write_text("{}")
    read = Path.is_file

    def is_file(path: Path) -> bool:
        there = read(path)
        if there and path.name == "going.json":
            path.unlink()
        return there

    monkeypatch.setattr(Path, "is_file", is_file)
    answer = case.client.get(case.export)
    assert answer.status_code == 200
    assert "results/bulk/staying.json" in _names(answer) and "results/bulk/going.json" not in _names(answer)


def test_what_a_killed_server_left_goes_after_a_day(case: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    old, new = case.uploads / "old.upload", case.uploads / "new.upload"
    for path in (old, new):
        path.write_bytes(b"half a file")
    seen = Path.stat
    a_day_ago = seen(old).st_ctime - 90_000

    def stat(path: Path, **options):
        about = seen(path, **options)
        return SimpleNamespace(st_ctime=a_day_ago) if path == old else about

    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", stat)
        assert case.client.get(case.export).status_code == 200
    assert os.listdir(case.uploads) == ["new.upload"]
