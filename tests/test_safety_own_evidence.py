"""A job looks at evidence of its own case and at nothing else."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

PASSWORD = "test-password-12345"


@pytest.fixture()
def cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD, "LOGIN_RATE_LIMIT": 0}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).raise_for_status()
        client.post("/api/auth/ack", json={"text": ACK_TEXT}).raise_for_status()
        mine, other = (client.post("/api/cases", json={"name": name}).json()["id"] for name in ("Mine", "Other"))
        foreign = client.post(f"/api/cases/{other}/evidence/upload", files={"file": ("mail.txt", b"hello")}).json()["id"]
        yield SimpleNamespace(client=client, mine=mine, foreign=foreign, log=tmp_path / "vault" / mine / "chain_of_custody.log")


def test_a_job_refuses_evidence_of_another_case(cases: SimpleNamespace) -> None:
    answer = cases.client.post(f"/api/cases/{cases.mine}/jobs", json={"module": "timeline", "evidence_id": cases.foreign})
    assert answer.status_code == 404


@pytest.mark.parametrize("smuggled", ["foreign", ["foreign"], {"id": "foreign"}])
def test_the_options_of_a_module_cannot_name_other_evidence(cases: SimpleNamespace, smuggled) -> None:
    wanted = cases.foreign if smuggled == "foreign" else smuggled
    answer = cases.client.post(f"/api/cases/{cases.mine}/jobs", json={"module": "timeline", "params": {"evidence_id": wanted, "case_id": "another", "actor": "somebody else"}})
    assert answer.status_code == 200
    assert cases.client.get(f"/api/jobs/{answer.json()['id']}").json()["evidence_id"] is None
    assert cases.foreign not in cases.log.read_text() and "somebody else" not in cases.log.read_text()
