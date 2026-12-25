"""Says what went wrong in words that help. Where things lie on the server is for its log and not for a page."""
from __future__ import annotations

import errno
import os
import re
from pathlib import Path

from eviforge.config import load_settings

FULL = "The disk of the server is full. Make room on it and try again"


def disk_is_full(error: BaseException | None) -> bool:
    """SQLite has words of its own for this, and a library may have packed the error into another one."""
    while error:
        if isinstance(error, OSError) and error.errno in {errno.ENOSPC, getattr(errno, "EDQUOT", None)} or "disk is full" in str(error):
            return True
        error = error.__cause__ or error.__context__
    return False


def in_words(error: BaseException) -> str:
    if disk_is_full(error):
        return FULL
    if isinstance(error, OSError) and error.strerror:
        name = Path(os.fsdecode(error.filename)).name if isinstance(error.filename, (str, bytes)) else ""
        return f"{error.strerror}: {name}" if name else error.strerror
    text, settings, number = str(error), load_settings(), "[0-9a-f-]{36}"
    for folder in (settings.vault_dir, settings.data_dir):
        text = re.sub(rf"{re.escape(str(folder))}[\\/](?:{number}[\\/])?(?:evidence[\\/]{number}[\\/])?", "", text)
    return text or type(error).__name__
