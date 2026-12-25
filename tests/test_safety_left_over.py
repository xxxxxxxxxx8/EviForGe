"""Whoever examines an exhibit takes along what a killed command left waiting, and takes nothing away from others."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from eviforge.core import crew
from eviforge.core.models import Job, JobStatus
from eviforge.core.running import at_work
from eviforge.core.workspace import Workspace


@pytest.fixture()
def desk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    for name, value in {"DATA_DIR": tmp_path / "data", "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'data' / 'eviforge.db'}", "JOB_EXECUTION": "inline"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    first, second = Workspace(user="ana"), Workspace(user="ben")
    first.authorise()
    case, file = first.new_case("Killed")["id"], tmp_path / "note.txt"
    file.write_text("write to honest@bakery.example")
    exhibit = first.add(case, file)["id"]

    def jobs() -> list[tuple[str, str]]:
        with first.session() as db:
            return sorted((job.tool_name, job.status.value) for job in db.query(Job))

    return SimpleNamespace(first=first, second=second, case=case, exhibit=exhibit, modules=sorted(first.to_do(case, exhibit)), jobs=jobs)


def test_the_next_run_takes_along_what_was_left_waiting(desk: SimpleNamespace) -> None:
    desk.first.queue(desk.case, desk.exhibit, desk.modules[:2])
    assert sorted(desk.second.to_do(desk.case, desk.exhibit)) == desk.modules
    desk.second.run(desk.second.queue(desk.case, desk.exhibit, desk.second.to_do(desk.case, desk.exhibit)))
    assert desk.jobs() == [(name, "COMPLETED") for name in desk.modules]
    assert desk.second.to_do(desk.case, desk.exhibit) == []


def test_two_that_want_the_same_job_run_it_once(desk: SimpleNamespace) -> None:
    mine = desk.first.queue(desk.case, desk.exhibit, desk.modules)
    theirs = desk.second.queue(desk.case, desk.exhibit, desk.modules)
    assert [job["id"] for job in mine] == [job["id"] for job in theirs]
    done = desk.second.run(theirs)
    again = desk.first.run(mine)
    assert {job["status"] for job in done + again} == {JobStatus.COMPLETED} and len(desk.jobs()) == len(desk.modules)
    assert (desk.first.folder(desk.case) / "chain_of_custody.log").read_text().count('"job.complete"') == len(desk.modules)


@pytest.fixture()
def stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    """Somebody presses Ctrl+C as soon as the work begins."""
    def work(*_, **__):
        raise KeyboardInterrupt
        yield

    monkeypatch.setattr(crew, "work", work)


def test_ctrl_c_takes_back_only_what_this_command_wrote_down(desk: SimpleNamespace, stopped: None) -> None:
    others = desk.modules[:2]
    desk.first.queue(desk.case, desk.exhibit, others)
    jobs = desk.second.queue(desk.case, desk.exhibit, desk.modules)
    with pytest.raises(KeyboardInterrupt):
        desk.second.run(jobs)
    assert desk.jobs() == [(name, "PENDING") for name in others]


def test_ctrl_c_leaves_what_another_command_counts_on(desk: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    mine = desk.first.queue(desk.case, desk.exhibit, desk.modules)
    theirs = desk.second.queue(desk.case, desk.exhibit, desk.modules[1:])
    with monkeypatch.context() as patch, pytest.raises(KeyboardInterrupt):
        patch.setattr(crew, "work", lambda *_, **__: (_ for _ in ()).throw(KeyboardInterrupt()))
        desk.first.run(mine)
    assert desk.jobs() == [(name, "PENDING") for name in desk.modules[1:]]
    assert {job["error"] for job in desk.second.run(theirs)} == {None}
    assert desk.jobs() == [(name, "COMPLETED") for name in desk.modules[1:]]


def test_ctrl_c_does_not_end_what_another_command_works_on(desk: SimpleNamespace, stopped: None) -> None:
    pytest.importorskip("fcntl")
    jobs = desk.second.queue(desk.case, desk.exhibit, desk.modules)
    with desk.first.session() as db:
        theirs, ours = (db.get(Job, job["id"]) for job in jobs[:2])
        theirs.status = ours.status = JobStatus.RUNNING
        db.commit()
        with at_work(desk.first.settings, theirs), pytest.raises(KeyboardInterrupt):
            desk.second.run(jobs)
        assert desk.jobs() == sorted([(theirs.tool_name, "RUNNING"), (ours.tool_name, "FAILED")])


def test_a_job_with_options_is_not_mistaken_for_an_ordinary_one(desk: SimpleNamespace) -> None:
    name = desk.modules[0]
    special = desk.first.queue(desk.case, desk.exhibit, [name], {"limit": 5}, chosen=True)
    ordinary = desk.second.queue(desk.case, desk.exhibit, [name])
    assert special[0]["id"] != ordinary[0]["id"]
