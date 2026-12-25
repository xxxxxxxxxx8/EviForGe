"""Who said that the evidence may be examined."""
from __future__ import annotations

from sqlalchemy.orm import Session

from eviforge.config import ACK_TEXT, Settings
from eviforge.core.db import get_setting, set_setting, utcnow


def confirm(session: Session, settings: Settings, actor: str, *, instead: bool = False) -> None:
    """The first confirmation is the one that reports show, because the work began with it. Later ones are kept beside it.

    With instead=True the new name goes in front. That is for the command line, where somebody may have to correct a name.
    """
    said = {"text": ACK_TEXT, "actor": actor, "ts": utcnow().isoformat()}
    first = get_setting(session, "authorization_ack") or {}
    others = first.pop("others", [])
    if not first:
        first = said
    elif instead:
        first, others = said, [*others, first]
    elif actor not in {known.get("actor") for known in (first, *others)}:
        others = [*others, said]
    set_setting(session, "authorization_ack", {**first, "others": others} if others else first)
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    (settings.data_dir / "authorization.txt").write_text(ACK_TEXT + "\n", encoding="utf-8")
