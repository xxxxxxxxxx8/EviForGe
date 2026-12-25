"""The release workflow takes its notes from the changelog and stops when they are missing."""
import re
from pathlib import Path

from eviforge import __version__


def test_the_changelog_has_a_section_for_this_version():
    text = (Path(__file__).resolve().parent.parent / "CHANGELOG.md").read_text(encoding="utf-8")
    sections = dict(re.findall(r"^## (\S+)\n(.*?)(?=^## |\Z)", text, re.M | re.S))
    assert sections[__version__].strip()
