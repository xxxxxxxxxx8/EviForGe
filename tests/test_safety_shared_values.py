"""A big case shares many thousands of values. The page about them asks only for the ones that it shows."""
from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import event

from eviforge.core.indexer import threads
from eviforge.core.models import Case, Entity, Evidence
from eviforge.core.workspace import Workspace


@pytest.fixture()
def shared(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for name, value in {"DATA_DIR": tmp_path, "VAULT_DIR": tmp_path / "vault", "DATABASE_URL": f"sqlite:///{tmp_path / 'eviforge.db'}"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", str(value))
    with Workspace(user="ana").session() as db:
        db.add_all([Case(id="case", name="Shared"), *(Evidence(id=place, case_id="case", path=place, size_bytes=1) for place in "abc")])

        def ask(values: dict[tuple[str, str], str], limit: int) -> tuple[list[dict], int]:
            db.add_all(Entity(case_id="case", type=kind, value=value, source_module="logs", evidence_id=place) for (kind, value), places in values.items() for place in places)
            db.commit()
            asked = []
            count = lambda *_: asked.append(1)
            event.listen(db.get_bind(), "before_cursor_execute", count)
            try:
                return threads(db, "case", limit), len(asked)
            finally:
                event.remove(db.get_bind(), "before_cursor_execute", count)

        yield ask


def test_a_big_case_does_not_ask_for_every_value(shared) -> None:
    found, asked = shared({("ip", f"10.0.{number // 200}.{number % 200}"): "ab" for number in range(600)}, 5)
    assert [item["value"] for item in found] == [f"10.0.0.{number}" for number in (0, 1, 10, 100, 101)]
    assert asked <= 6


def test_the_most_telling_values_come_first(shared) -> None:
    values = {("ip", "10.0.0.1"): "abc", ("ip", "93.184.216.34"): "ab", ("ip", "8.8.4.4"): "a", ("domain", "bakery.example"): "ab", ("domain", "www.w3.org"): "abc",
              ("email", "honest@bakery.example"): "abc", ("email", "someone@debian.org"): "abc", ("url", "https://bakery.example/order"): "bc", ("url", "https://github.com/x"): "abc"}
    order = ["honest@bakery.example", "93.184.216.34", "bakery.example", "https://bakery.example/order", "10.0.0.1"]
    found, _ = shared(values, 200)
    assert [item["value"] for item in found] == order
    assert [(item["count"], sorted(item["evidence"]), item["outside"]) for item in found] == [(3, ["a", "b", "c"], True), (2, ["a", "b"], True), (2, ["a", "b"], True), (2, ["b", "c"], True), (3, ["a", "b", "c"], False)]
    for limit in range(1, 6):
        assert [item["value"] for item in shared({}, limit)[0]] == order[:limit]
