"""A setting with a typing mistake is named at the start. Nobody has to find out later why no one can sign in."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eviforge.api.main import create_app
from eviforge.config import load_settings

PASSWORD = "test-password-12345"
NUMBERS = ["JOB_MAX_MB", "JOB_TIMEOUT_SECONDS", "LOGIN_RATE_LIMIT", "LOGIN_RATE_WINDOW_SECONDS", "MAX_ARTIFACT_PREVIEW_BYTES", "MAX_UPLOAD_BYTES"]


@pytest.fixture(autouse=True)
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}", "JOB_EXECUTION": "inline", "ADMIN_PASSWORD": PASSWORD}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize("name", NUMBERS)
def test_a_number_that_is_none_is_named_at_the_start(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    for chosen in ("0", "25", " 900 ", "-1"):
        monkeypatch.setenv(f"EVIFORGE_{name}", chosen)
        load_settings()
    monkeypatch.setenv(f"EVIFORGE_{name}", "4GB")
    with pytest.raises(ValueError, match=f"^EVIFORGE_{name} has to be a whole number, not '4GB'$"):
        load_settings()


@pytest.mark.parametrize("place", [".env", "environment"])
def test_an_empty_line_chooses_nothing(folder: Path, monkeypatch: pytest.MonkeyPatch, place: str) -> None:
    for name in NUMBERS:
        # Set first in both cases, so that everything is taken back after the test.
        monkeypatch.setenv(f"EVIFORGE_{name}", "")
        if place == ".env":
            monkeypatch.delenv(f"EVIFORGE_{name}")
    if place == ".env":
        (folder / ".env").write_text("".join(f"EVIFORGE_{name}=\n" for name in NUMBERS[:3]) + "".join(f'export EVIFORGE_{name}=""\n' for name in NUMBERS[3:]))
    with TestClient(create_app(), raise_server_exceptions=False, headers={"Origin": "http://testserver"}) as client:
        assert client.post("/api/auth/token", data={"username": "admin", "password": PASSWORD}).status_code == 200
    assert not [name for name in NUMBERS if f"EVIFORGE_{name}" in os.environ]


def test_an_empty_line_does_not_lift_the_limit_for_memory() -> None:
    pytest.importorskip("resource")
    ask = "import resource; from eviforge.worker import _limit_memory; _limit_memory(); print(resource.getrlimit(resource.RLIMIT_DATA)[0] >> 20)"
    done = subprocess.run([sys.executable, "-c", ask], capture_output=True, text=True, env={**os.environ, "EVIFORGE_JOB_MAX_MB": ""}, check=True)
    assert done.stdout.split() == ["2048"]
