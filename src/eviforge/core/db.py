from __future__ import annotations

from datetime import datetime, timezone
import json
import uuid
from pathlib import Path

from sqlalchemy import DateTime, String, Text, TypeDecorator
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UtcDateTime(TypeDecorator):
    """SQLite forgets time zones. Every date in here is UTC, so say so again when reading one."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value


class Base(DeclarativeBase):
    pass


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    value_json: Mapped[str] = mapped_column(Text(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime, default=utcnow, nullable=False)




def create_session_factory(database_url: str):
    connect_args = {}
    if database_url.startswith("sqlite:"):
        connect_args = {"check_same_thread": False}
        if database_url.startswith("sqlite:///"):
            db_path = database_url[len("sqlite:///") :]
            if db_path and db_path != ":memory:":
                Path(db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)

    engine = create_engine(database_url, future=True, connect_args=connect_args)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, class_=Session, expire_on_commit=False)


def get_setting(session: Session, key: str):
    row = session.get(Setting, key)
    if not row:
        return None
    return json.loads(row.value_json)


def set_setting(session: Session, key: str, value) -> None:
    row = Setting(key=key, value_json=json.dumps(value, sort_keys=True))
    session.merge(row)
    session.commit()
