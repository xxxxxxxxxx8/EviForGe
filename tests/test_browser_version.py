"""web/browser.py replaces a few libraries, so it gets a Python process of its own here."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VISIT = r"""
import asyncio
import json
import re

import browser

ADDRESS = "/EviForGe/run/1a2b"


async def ask(method, path, body=b"", **headers):
    status, answered, content = await browser.answer(method, path, json.dumps(list(headers.items())), body)
    return status, json.loads(answered), content


async def visit():
    first = json.loads(await browser.start(ADDRESS))["page"].removeprefix(ADDRESS)
    case = first.rsplit("/", 1)[1]

    for page in ("/web", first, "/web/login", "/web/ack", "/web/osint", "/web/admin", "/web/setup"):
        status, _, html = await ask("GET", page)
        assert status == 200, (page, status)
        assert f'"{ADDRESS}/static/app.css"'.encode() in html, page
        assert not re.search(rb'''["'`]/(web|api|static)\b''', html), page

    status, answered, _ = await ask("GET", "/")
    assert (status, answered["location"]) == (307, f"{ADDRESS}/web")

    jobs = json.loads((await ask("GET", f"/api/cases/{case}/jobs"))[2])
    assert {job["module"]: job["status"] for job in jobs} == dict.fromkeys(["email", "browser", "strings", "triage"], "COMPLETED")

    result = next(job["output_files"][0] for job in jobs if job["module"] == "strings")
    preview = json.loads((await ask("GET", f"/api/cases/{case}/artifacts/file?path={result}"))[2])
    assert preview["download_url"] == f"{ADDRESS}/api/artifacts/{case}/{result}"
    _, _, download = await ask("GET", f"/api/artifacts/{case}/{result}")
    assert b"http://files.example.net/hello" in download


asyncio.run(visit())
"""


def test_visit_the_browser_version(tmp_path: Path) -> None:
    places = {"EVIFORGE_DATA_DIR": str(tmp_path / "data"), "EVIFORGE_IMPORT_DIR": str(tmp_path / "import")}
    paths = os.pathsep.join([str(ROOT / "web"), str(ROOT / "src")])
    env = os.environ | places | {"PYTHONPATH": paths, "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-c", VISIT], env=env, cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
