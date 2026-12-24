"""Looks whether this computer has what EviForge needs."""
from __future__ import annotations

import importlib
import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from typing import Any

import requests
from sqlalchemy import text

from eviforge.config import load_settings
from eviforge.core.db import create_session_factory

PACKAGES = {"evtx": "Windows event logs", "Registry": "Windows registry", "yara": "YARA rules", "pefile": "Windows programs", "olefile": "Office documents", "pypdf": "PDF files", "exifread": "photo details"}
LITTLE_SPACE = 5 << 30


def _python() -> str:
    if sys.version_info < (3, 11):
        raise RuntimeError(f"Python {sys.version.split()[0]} is too old, 3.11 or newer is needed")
    return sys.version.split()[0]


def _folder() -> str:
    folder = load_settings().data_dir
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile(dir=folder):
        pass
    return str(folder)


def _database() -> str:
    with create_session_factory(load_settings().database_url)() as session:
        session.execute(text("SELECT 1"))
    return session.get_bind().dialect.name


def _space() -> str:
    free = shutil.disk_usage(load_settings().data_dir).free
    if free < LITTLE_SPACE:
        raise RuntimeError(f"Only {free / 1e9:.1f} GB left. Every exhibit is copied, so disk images need room")
    return f"{free / 1e9:,.0f} GB free"


def _package(name: str) -> str:
    return getattr(importlib.import_module(name), "__version__", "installed")


def _redis() -> str:
    from redis import Redis

    Redis.from_url(load_settings().redis_url, socket_connect_timeout=1, socket_timeout=1).ping()
    return "answers"


def _program(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise RuntimeError("not installed")
    return path


def _tika() -> str:
    url = os.getenv("EVIFORGE_TIKA_URL", "").strip()
    if not url:
        raise RuntimeError("EVIFORGE_TIKA_URL is not set")
    requests.get(url, timeout=2).raise_for_status()
    return url


def _check(name: str, why: str, needed: bool, look: Callable[[], str]) -> dict[str, Any]:
    try:
        return {"name": name, "ok": True, "needed": needed, "details": look(), "why": why}
    except Exception as error:
        return {"name": name, "ok": False, "needed": needed, "details": str(error).splitlines()[0][:200] if str(error) else type(error).__name__, "why": why}


def run_doctor() -> dict[str, Any]:
    checks = [
        _check("Python", "runs EviForge", True, _python), _check("Data folder", "keeps the cases", True, _folder), _check("Database", "keeps findings and events", True, _database),
        *(_check(name, f"reads {what}", True, lambda name=name: _package(name)) for name, what in PACKAGES.items()),
        _check("Free space", "room for copies of the evidence", False, _space),
        _check("Redis", "spreads jobs over several computers", False, _redis),
        _check("ExifTool", "reads details of rare picture formats", False, lambda: _program("exiftool")),
        _check("Apache Tika", "gets text out of rare documents", False, _tika),
    ]
    return {"ok": all(check["ok"] for check in checks if check["needed"]), "checks": checks}
