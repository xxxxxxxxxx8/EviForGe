"""Evidence is nobody else's business, so what EviForge keeps is for its owner alone."""
from __future__ import annotations

import stat
from contextlib import suppress

from eviforge.config import Settings

KEPT = {"vault", "uploads", "rules", "tmp", "secret.key", "authorization.txt"}


def close_to_others(settings: Settings) -> None:
    """Close the folders and the database to everybody else on this computer. Where only a group has access, somebody wanted that, and it stays."""
    for folder in (settings.data_dir, settings.vault_dir, settings.data_dir / "uploads"):
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    inside = list(settings.data_dir.iterdir())
    ours = [path for path in inside if path.name in KEPT or path.name.startswith("eviforge.db")]
    # With other things in it, the data folder may be a home folder or /tmp, and those are not ours to close.
    whole = [settings.data_dir] if len(ours) == len(inside) else []
    for path in (*whole, settings.vault_dir, *(path for path in ours if not path.is_symlink())):
        with suppress(OSError):
            rights = stat.S_IMODE(path.stat().st_mode)
            if rights & 0o007:
                path.chmod(rights & 0o700)
