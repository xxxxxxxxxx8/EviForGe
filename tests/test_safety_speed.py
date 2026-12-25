from __future__ import annotations

from pathlib import Path

from sqlalchemy import text

from eviforge.core.db import add_missing_columns, create_session_factory


def test_an_old_database_gets_the_indexes(tmp_path: Path) -> None:
    make = create_session_factory(f"sqlite:///{tmp_path}/old.db")
    with make() as session:
        session.execute(text("DROP INDEX IF EXISTS ix_entities_shared"))
        session.commit()
        add_missing_columns(session.get_bind())
        plan = session.execute(text("EXPLAIN QUERY PLAN SELECT evidence_id FROM entities WHERE case_id = 'a' AND type = 'ip' AND value = 'b'")).all()
    assert "ix_entities_shared" in str(plan)
