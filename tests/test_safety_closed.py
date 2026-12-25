"""A closed case stays as it is until somebody opens it again."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT
from eviforge.core.problem import Problem
from eviforge.core.workspace import Workspace

PASSWORD = "test-password-12345"
A_FILE = {"files": {"file": ("late.txt", b"late")}}


@pytest.fixture()
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A closed case with one of everything."""
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "IMPORT_DIR": tmp_path / "import", "JOB_EXECUTION": "inline",
                        "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    (tmp_path / "import").mkdir()
    (tmp_path / "import" / "late.txt").write_text("late")
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        number = client.post("/api/cases", json={"name": "Finished"}).json()["id"]
        place = f"/api/cases/{number}"

        def new(path: str, **body) -> str:
            answer = client.post(place + path, **body)
            assert answer.status_code == 200, answer.text
            return answer.json()["id"]

        there = {"evidence": new("/evidence/upload", files={"file": ("mail.txt", b"hello")}), "finding": new("/findings", json={"title": "Early"}), "ioc": new("/iocs/", json={"value": "bakery.example"}),
                 "event": new("/timeline", json={"what": "A call", "time": "2026-01-01T10:00:00Z"}), "action": new("/osint/actions", json={"provider": "Shop", "action_type": "delete"})}
        client.patch(place, json={"closed": True}).raise_for_status()
        yield SimpleNamespace(client=client, id=number, place=place, **there)


CHANGES = [
    ("PATCH", "", {"json": {"name": "Other"}}), ("PATCH", "", {"json": {"note": "Other"}}), ("PATCH", "", {"json": {"closed": True}}),
    ("POST", "/evidence", {"json": {"filename": "late.txt"}}), ("POST", "/evidence/upload", A_FILE), ("POST", "/evidence/from-artifact", {"json": {"path": "bulk/x.json"}}),
    ("PATCH", "/evidence/{evidence}", {"json": {"note": "late"}}), ("POST", "/evidence/{evidence}/examine", {}), ("POST", "/examine", {}), ("POST", "/jobs", {"json": {"module": "timeline"}}),
    ("POST", "/findings", {"json": {"title": "Late"}}), ("PATCH", "/findings/{finding}", {"json": {"status": "dismissed"}}), ("POST", "/timeline", {"json": {"what": "Late", "time": "2026-01-01T10:00:00Z"}}),
    ("DELETE", "/timeline/{event}", {}), ("POST", "/iocs/", {"json": {"value": "late.example"}}), ("DELETE", "/iocs/{ioc}", {}),
    ("POST", "/osint/actions", {"json": {"provider": "Late", "action_type": "delete"}}), ("PATCH", "/osint/actions/{action}", {"json": {"notes": "late"}}), ("POST", "/osint/actions/{action}/attachments", A_FILE),
]


def _everything(case: SimpleNamespace) -> list:
    return [case.client.get(case.place + path).json() for path in ("", "/evidence", "/findings", "/timeline", "/iocs/", "/osint/actions", "/jobs", "/files", "/custody")]


@pytest.mark.parametrize(("method", "path", "body"), CHANGES)
def test_nothing_in_a_closed_case_changes(case: SimpleNamespace, method: str, path: str, body: dict) -> None:
    before = _everything(case)
    answer = case.client.request(method, case.place + path.format(**vars(case)), **body)
    assert answer.status_code == 409 and "closed" in answer.json()["detail"]
    assert _everything(case) == before


def test_a_closed_case_can_be_read_exported_opened_and_deleted(case: SimpleNamespace) -> None:
    for path in ("/report", "/export", f"/evidence/{case.evidence}/download"):
        assert case.client.get(case.place + path).status_code == 200
    assert case.client.patch(case.place, json={"closed": False, "note": "One more thing"}).status_code == 200
    assert case.client.post(f"{case.place}/findings", json={"title": "Late"}).status_code == 200
    case.client.patch(case.place, json={"closed": True}).raise_for_status()
    assert case.client.request("DELETE", case.place, json={"name": "Finished"}).status_code == 200


@pytest.mark.parametrize("change", [
    lambda work, case, tmp: work.add(case.id, tmp / "import" / "late.txt"), lambda work, case, tmp: work.queue(case.id, case.evidence, ["bulk"]), lambda work, case, tmp: work.add_finding(case.id, "Late"),
    lambda work, case, tmp: work.change_finding(case.id, case.finding, status="dismissed"), lambda work, case, tmp: work.note_on_exhibit(case.id, case.evidence, "late"), lambda work, case, tmp: work.change_case(case.id, name="Other"),
])
def test_the_command_line_and_the_desktop_leave_it_alone_too(case: SimpleNamespace, tmp_path: Path, change) -> None:
    before = _everything(case)
    with pytest.raises(Problem, match="“Finished” is closed"):
        change(Workspace(user="sam"), case, tmp_path)
    assert _everything(case) == before
    Workspace(user="sam").change_case(case.id, closed=False)
    assert case.client.get(case.place).json()["closed_at"] is None
