"""What people type in."""
from __future__ import annotations


def shows_something(text: str) -> bool:
    """Blanks and characters without a shape, such as U+200B, would leave an entry in a list without a name."""
    return any(char.isprintable() and not char.isspace() for char in text)
