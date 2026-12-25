from __future__ import annotations

import json
import re
import sys
import time
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from sqlalchemy import DateTime, String, Text, TypeDecorator, create_engine, event, inspect, text
from sqlalchemy.exc import DBAPIError, OperationalError, ProgrammingError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker
from sqlalchemy.schema import CreateIndex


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


@lru_cache(maxsize=16)
def create_session_factory(database_url: str):
    """One pool of connections for each database, with every table and column in place."""
    until = time.monotonic() + 30
    while True:
        try:
            return _open(database_url)
        except DBAPIError as error:
            if not _in_the_making(error) or time.monotonic() > until:
                raise
            time.sleep(0.05)


def _in_the_making(error: DBAPIError) -> bool:
    """Two processes can be the first to open a new database. What the other one has made is there at the next look. SQLite says it in words, PostgreSQL in numbers."""
    return getattr(error.orig, "sqlstate", None) in {"23505", "42710", "42P07"} or bool(re.search("already exists|is locked", str(error.orig)))


def _open(database_url: str):
    import eviforge.core.models  # noqa: F401  (its classes add the tables)

    options = {}
    if database_url.startswith("sqlite:"):
        options["connect_args"] = {"check_same_thread": False, "timeout": 30}
        path = database_url.removeprefix("sqlite:///")
        if path != database_url and path and path != ":memory:":
            Path(path).expanduser().resolve().parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    engine = create_engine(database_url, future=True, **options)
    if engine.dialect.name == "sqlite" and sys.platform != "emscripten":
        # Lets the pages read while a job writes.
        event.listen(engine, "connect", lambda connection, _: connection.execute("PRAGMA journal_mode=WAL"))
    if engine.dialect.name == "sqlite":
        # What gets deleted is overwritten. Not every build of SQLite does that on its own.
        event.listen(engine, "connect", lambda connection, _: connection.execute("PRAGMA secure_delete=ON"))
    Base.metadata.create_all(engine)
    add_missing_columns(engine)
    return sessionmaker(bind=engine, class_=Session, expire_on_commit=False)


def add_missing_columns(engine) -> None:
    """A database from an older version lacks some columns and indexes. The columns are added and stay empty."""
    tables = inspect(engine)
    for table in Base.metadata.sorted_tables:
        present = {column["name"] for column in tables.get_columns(table.name)}
        for column in table.columns:
            if column.name not in present:
                kind = column.type.compile(engine.dialect)
                try:
                    with engine.begin() as connection:
                        connection.execute(text(f"ALTER TABLE {table.name} ADD COLUMN {column.name} {kind}"))
                except (OperationalError, ProgrammingError):
                    # Another process was faster.
                    if column.name not in {known["name"] for known in inspect(engine).get_columns(table.name)}:
                        raise
        with engine.begin() as connection:
            for index in table.indexes:
                connection.execute(CreateIndex(index, if_not_exists=True))


def get_setting(session: Session, key: str):
    row = session.get(Setting, key)
    if not row:
        return None
    return json.loads(row.value_json)


def set_setting(session: Session, key: str, value) -> None:
    row = Setting(key=key, value_json=json.dumps(value, sort_keys=True))
    session.merge(row)
    session.commit()
