"""Looks whether this computer has what EviForge needs."""
from __future__ import annotations

import importlib
import os
import shutil
import sys
import tempfile
from collections.abc import Callable
from importlib import metadata
from pathlib import Path
from typing import Any

import requests
from sqlalchemy import text

from eviforge.config import load_settings
from eviforge.core.db import create_session_factory
from eviforge.core.workspace import Workspace

# How a package is imported, what it is called when you install it, and what it reads.
PACKAGES = (
    ("evtx", "evtx", "Windows event logs"), ("Registry", "python-registry", "Windows registry"), ("yara", "yara-python", "YARA rules"), ("pefile", "pefile", "Windows programs"),
    ("olefile", "olefile", "Office documents"), ("pypdf", "pypdf", "PDF files"), ("exifread", "ExifRead", "photo details"),
)
LITTLE_SPACE = 5 << 30


def _python() -> str:
    if sys.version_info < (3, 11):
        raise RuntimeError(f"Python {sys.version.split()[0]} is too old, 3.11 or newer is needed")
    return sys.version.split()[0]


def _nearest(folder: Path) -> Path:
    """The folder, or the one it would be made in. A check should not leave folders behind."""
    while not folder.exists() and folder != folder.parent:
        folder = folder.parent
    return folder


def _folder() -> str:
    folder = load_settings().data_dir
    try:
        with tempfile.TemporaryFile(dir=_nearest(folder)):
            pass
    except OSError as error:
        raise RuntimeError(f"{folder} cannot be written: {error.strerror or error}. EVIFORGE_DATA_DIR sets another place") from None
    return str(folder) if folder.exists() else f"{folder}, made on first use"


def _database() -> str:
    if not Workspace().exists():
        return "sqlite, made on first use"
    with create_session_factory(load_settings().database_url)() as session:
        session.execute(text("SELECT 1"))
    return session.get_bind().dialect.name


def _space() -> str:
    free = shutil.disk_usage(_nearest(load_settings().vault_dir)).free
    if free < LITTLE_SPACE:
        raise RuntimeError(f"Only {free / 1e9:.1f} GB left. Every exhibit is copied, so disk images need room")
    return f"{free / 1e9:,.0f} GB free"


def _package(module: str, name: str) -> str:
    try:
        importlib.import_module(module)
    except ImportError:
        raise RuntimeError(f"not installed. Get it with: pip install {name}") from None
    return metadata.version(name)


def _redis() -> str:
    from redis import Redis

    address = load_settings().redis_url
    if not address:
        raise RuntimeError("not set up, so jobs run on this computer. EVIFORGE_REDIS_URL sets it")
    Redis.from_url(address, socket_connect_timeout=1, socket_timeout=1).ping()
    return "answers"


def _program(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise RuntimeError("not installed")
    return path


def _tika() -> str:
    url = os.getenv("EVIFORGE_TIKA_URL", "").strip()
    if not url:
        raise RuntimeError("not set up. EVIFORGE_TIKA_URL sets it")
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
        *(_check(name, f"reads {what}", True, lambda module=module, name=name: _package(module, name)) for module, name, what in PACKAGES),
        _check("Free space", "room for copies of the evidence", False, _space),
        _check("PySide6", "draws the desktop app", False, lambda: _package("PySide6", "PySide6-Essentials")),
        _check("Redis", "spreads jobs over several computers", False, _redis),
        _check("ExifTool", "reads details of rare picture formats", False, lambda: _program("exiftool")),
        _check("Apache Tika", "gets text out of rare documents", False, _tika),
    ]
    return {"ok": all(check["ok"] for check in checks if check["needed"]), "checks": checks}
