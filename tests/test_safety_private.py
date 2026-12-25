"""Nobody else on the computer can read the cases, and folders that belong to somebody else are left alone."""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.core.workspace import Workspace

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="Windows has other rights")


@pytest.fixture()
def data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data = tmp_path / "data"
    for name, value in {"DATA_DIR": data, "VAULT_DIR": data / "vault", "DATABASE_URL": f"sqlite:///{data / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": "test-password-12345"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.delenv("EVIFORGE_SECRET_KEY", raising=False)
    before = os.umask(0o002)
    yield data
    os.umask(before)


def _rights(*paths: Path) -> list[str]:
    return [oct(stat.S_IMODE(path.stat().st_mode)) for path in paths]


def _start() -> None:
    with TestClient(create_app()) as client:
        assert client.get("/api/health").status_code == 200


def test_a_new_data_folder_is_private(data: Path) -> None:
    _start()
    assert _rights(data, data / "vault", data / "uploads", data / "eviforge.db") == ["0o700", "0o700", "0o700", "0o600"]


def test_a_folder_from_an_older_version_becomes_private(data: Path) -> None:
    _start()
    for path, rights in ((data, 0o775), (data / "vault", 0o755), (data / "eviforge.db", 0o644)):
        path.chmod(rights)
    _start()
    assert _rights(data, data / "vault", data / "eviforge.db") == ["0o700", "0o700", "0o600"]


def test_a_folder_that_a_group_shares_stays_shared(data: Path) -> None:
    _start()
    for path in (data, data / "vault"):
        path.chmod(0o2770)
    _start()
    assert _rights(data, data / "vault") == ["0o2770", "0o2770"]


def test_a_folder_with_other_things_in_it_is_not_ours_to_close(data: Path) -> None:
    (data / "holiday pictures").mkdir(parents=True)
    data.chmod(0o755)
    (data / "holiday pictures").chmod(0o755)
    _start()
    assert _rights(data, data / "holiday pictures") == ["0o755", "0o755"]
    assert _rights(data / "vault", data / "eviforge.db") == ["0o700", "0o600"]


def test_the_command_line_keeps_it_private_too(data: Path, tmp_path: Path) -> None:
    (tmp_path / "mail.txt").write_text("hello")
    work = Workspace(user="sam")
    work.add(work.new_case("Private")["id"], tmp_path / "mail.txt")
    assert _rights(data, data / "vault") == ["0o700", "0o700"]
