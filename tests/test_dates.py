from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from eviforge.core.db import create_session_factory
from eviforge.core.models import Case


def test_dates_keep_their_time_zone(tmp_path: Path) -> None:
    Session = create_session_factory(f"sqlite:///{tmp_path / 'dates.db'}")
    with Session() as session:
        session.add(Case(id="1", name="Night shift"))
        session.commit()
    with Session() as session:
        created = session.get(Case, "1").created_at

    assert created.utcoffset() == timedelta(0)
    assert abs(datetime.now(timezone.utc) - created) < timedelta(minutes=1)
