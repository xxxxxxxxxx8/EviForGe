from __future__ import annotations

import time
from pathlib import Path

import pytest

from eviforge.desktop_backend import DesktopBackend


@pytest.fixture()
def backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> DesktopBackend:
    monkeypatch.setenv("EVIFORGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EVIFORGE_VAULT_DIR", str(tmp_path / "vault"))
    monkeypatch.setenv("EVIFORGE_DATABASE_URL", f"sqlite:///{(tmp_path / 'eviforge.sqlite').as_posix()}")
    monkeypatch.setenv("EVIFORGE_JOB_EXECUTION", "process")
    return DesktopBackend()


def test_a_case_from_the_desktop(backend: DesktopBackend, tmp_path: Path) -> None:
    source = tmp_path / "invoice.pdf.exe"
    source.write_bytes(b"MZ" + bytes(300))
    case = backend.new_case("Desktop case")
    exhibit = backend.add(case["id"], source)
    begun = time.monotonic()
    assert backend.examine(case["id"], [exhibit["id"]]) > 2 and time.monotonic() - begun < 5
    end = time.monotonic() + 60
    while any(item["running"] for item in backend.exhibits(case["id"])):
        assert time.monotonic() < end
        time.sleep(0.1)
    stand = backend.stand(case["id"])
    assert {job["error"] for job in backend.results(exhibit["id"])} == {None}
    assert stand["files"] and stand["timeline"]["total"] and stand["exhibits"][0]["examined"]
    assert "invoice.pdf.exe" in backend.look_inside(next(item["path"] for item in stand["files"] if item["name"] == "inventory.json"))
    assert backend.look_inside(str(source)).startswith("00000000  4d 5a")
