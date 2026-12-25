"""The scripts of the pages run in a browser. What can be told from reading them is checked here."""
from __future__ import annotations

import re
from pathlib import Path

import eviforge.api

SCRIPTS = {path.name: path.read_text(encoding="utf-8") for path in (Path(eviforge.api.__file__).parent / "static" / "js").rglob("*.js")}


def test_whatever_changes_something_says_that_it_comes_from_our_own_pages() -> None:
    """Two places write: api() for everything, and the upload, which has to tell how far it is."""
    assert "headers = method === 'GET' ? {} : { 'X-EviForge': '1' };" in SCRIPTS["base.js"]
    for name, script in SCRIPTS.items():
        assert script.count("new XMLHttpRequest") == script.count(".setRequestHeader('X-EviForge', '1')"), name
        others = [call for call in re.findall(r"fetch\(.*", script) if re.search(r"\bmethod\b", call) and "{ method, headers," not in call]
        assert not others, f"{name} has to write through api(): {others}"
        assert not re.search(r"sendBeacon|\.submit\(", script), name
