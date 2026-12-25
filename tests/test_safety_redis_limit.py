"""With Redis a module may work as long as EVIFORGE_JOB_TIMEOUT_SECONDS says, too."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from rq.utils import parse_timeout

from eviforge.core import crew, jobs
from eviforge.core.workspace import Workspace


@pytest.fixture()
def limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "queue"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    given = []

    def enqueue(_task: str, job_id: str, job_timeout: int | str) -> SimpleNamespace:
        given.append(parse_timeout(job_timeout))
        return SimpleNamespace(id=job_id)

    monkeypatch.setattr(jobs, "_queue", lambda settings, mode: SimpleNamespace(enqueue=enqueue))
    desk = Workspace(user="ana")
    desk.authorise()
    case = desk.new_case("Slow")["id"]

    def ask(seconds: str) -> int:
        monkeypatch.setenv("EVIFORGE_JOB_TIMEOUT_SECONDS", seconds)
        desk.queue(case, None, ["timeline"])
        return given[-1]

    return ask


@pytest.mark.parametrize("seconds", [60, 900, 3 * 60 * 60, 24 * 60 * 60])
def test_redis_is_more_patient_than_the_module_may_be_slow(limit, seconds: int) -> None:
    assert limit(str(seconds)) >= seconds + 60 * 60


def test_without_a_limit_redis_waits_for_ever(limit) -> None:
    assert limit("0") == -1


def test_a_module_that_did_not_stop_is_not_called_a_crash() -> None:
    assert "its time was up" in crew.why(None) and "crash" in crew.why(1)


def test_a_limit_that_is_no_number_counts_as_the_usual_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVIFORGE_JOB_TIMEOUT_SECONDS", "2h")
    assert jobs._patience() == 900 + 2 * 60 * 60
