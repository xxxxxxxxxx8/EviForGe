"""web/browser.py replaces a few libraries, so it gets a Python process of its own here."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VISIT = r"""
import asyncio
import json
import re
import sys
from io import BytesIO
from zipfile import ZipFile


# These libraries reach the browser after the case is open. Until then nothing may ask for them.
class Late:
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in {"exifread", "olefile", "pefile", "pypdf", "Evtx", "Registry"}:
            raise ModuleNotFoundError(f"{name} has not arrived yet")


late = Late()
sys.meta_path.insert(0, late)

import browser

ADDRESS, FILES = "/EviForGe/run/1a2b", "/EviForGe/program"
EXHIBITS = ["overdue.eml", "History", "invoice-4471.bin", "auth.log", "night.pcap", "usb-stick.img"]
heard = []


# Stands in front of the program and writes down which requests reach it.
class Listening:
    def __init__(self, program):
        self.program = program

    def __getattr__(self, name):
        return getattr(self.program, name)

    async def __call__(self, scope, receive, send):
        heard.append((scope["path"], {name.decode(): value.decode() for name, value in scope["headers"]}))
        await self.program(scope, receive, send)


async def ask(method, path, body=b"", **headers):
    status, answered, content = await browser.answer(method, path, json.dumps(list(headers.items())), body)
    return status, json.loads(answered), content


async def tell(method, path, about=None):
    status, _, content = await ask(method, path, json.dumps(about).encode() if about is not None else b"", **{"content-type": "application/json"})
    assert status == 200, (path, status, content)
    return json.loads(content)


def finish():
    done = []
    while job := browser.waiting():
        browser.work(job[0])
        done.append((job[2], job[1]))
    return done


async def look_at_pages(first):
    for page in ("/web", first, "/web/login?next=/web/admin", "/web/osint", "/web/admin", "/web/setup", "/web/help"):
        status, _, html = await ask("GET", page)
        assert status == 200, (page, status)
        assert f'"{FILES}/static/app.css"'.encode() in html, page
        assert not re.search(rb'''(?<!next=)["'`]/(web|api|static)\b''', html), page
    assert b'data-next="/web/admin"' in (await ask("GET", "/web/login?next=/web/admin"))[2]
    assert b"this tab does one job after the other" in (await ask("GET", "/web/admin"))[2]
    status, answered, _ = await ask("GET", "/")
    assert (status, answered["location"]) == (307, f"{ADDRESS}/web")


async def examine(case):
    assert browser.waiting() is None, "nothing is examined before the visitor opens the case"
    assert (await tell("POST", f"/api/cases/{case}/examine"))["evidence"] == len(EXHIBITS)
    done = finish()
    assert list(dict.fromkeys(file for file, _ in done)) == EXHIBITS
    assert "yara" not in {module for _, module in done}
    jobs = await tell("GET", f"/api/cases/{case}/jobs")
    assert len(jobs) == len(done) and {(job["status"], job["error"]) for job in jobs} == {("COMPLETED", None)}
    findings = (await tell("GET", f"/api/cases/{case}/findings"))["findings"]
    assert {finding["number"] for finding in findings} >= {1, 3, 4, 5, 6}


async def use_everything(case):
    assert (await tell("GET", f"/api/cases/{case}/search?q=flour"))
    assert (await tell("GET", f"/api/cases/{case}/timeline"))
    assert "203.0.113.50 got in as sam" in (await ask("GET", f"/api/cases/{case}/report"))[2].decode()
    exported = ZipFile(BytesIO((await ask("GET", f"/api/cases/{case}/export?evidence=true"))[2]))
    assert exported.testzip() is None and any(name.endswith("night.pcap") for name in exported.namelist())


async def add_files(case):
    border = "frontier"
    body = f'--{border}\r\nContent-Disposition: form-data; name="file"; filename="note.txt"\r\n\r\nCall me at sam@corner-bakery.example\r\n--{border}--\r\n'.encode()
    status, _, content = await ask("POST", f"/api/cases/{case}/evidence/upload", body, **{"content-type": f"multipart/form-data; boundary={border}"})
    assert status == 200, content
    note = json.loads(content)["id"]
    await tell("POST", f"/api/cases/{case}/evidence/{note}/examine")
    assert {file for file, _ in finish()} == {"note.txt"}

    waiting = await tell("GET", f"/api/cases/{case}/import-files")
    assert [file["name"] for file in waiting["files"]] == ["price list.docx"]
    prices = (await tell("POST", f"/api/cases/{case}/evidence", {"filename": "price list.docx"}))["id"]
    await tell("POST", f"/api/cases/{case}/evidence/{prices}/examine")
    finish()
    assert any("letterhead.dotm" in json.dumps(finding) for finding in (await tell("GET", f"/api/cases/{case}/findings"))["findings"])
    return note


async def ask_for_yara(case, note):
    await tell("POST", f"/api/cases/{case}/jobs", {"module": "yara", "evidence_id": note})
    assert finish() == [("note.txt", "yara")]
    job = next(job for job in await tell("GET", f"/api/cases/{case}/jobs") if job["module"] == "yara")
    assert job["status"] == "FAILED" and "no version for browsers" in job["error"]


async def leave_and_come_back(first):
    await ask("POST", "/api/auth/logout")
    status, answered, _ = await ask("GET", first)
    assert (status, answered["location"]) == (302, f"{ADDRESS}/web/login?next={first}")
    assert (await ask("GET", "/api/cases"))[0] == 401
    form = {"content-type": "application/x-www-form-urlencoded"}
    assert (await ask("POST", "/api/auth/token", b"username=demo&password=guess", **form))[0] == 401
    assert (await ask("POST", "/api/auth/token", b"username=demo&password=demo", **form))[0] == 200
    assert (await ask("GET", first))[0] == 200


# Writes that are signed in by a cookie have to prove that they come from the pages of the program.
def check_what_was_heard():
    for path, headers in heard:
        assert headers["origin"] == f"http://{headers['host']}" and headers["x-eviforge"] == "1", path
    assert next(headers for path, headers in heard if path == "/api/auth/ack")["cookie"], "only signed-in people may confirm the authorisation"


async def visit():
    browser.app = Listening(browser.app)
    first = (await browser.start(ADDRESS, FILES)).removeprefix(ADDRESS)
    case = first.rsplit("/", 1)[1]
    await look_at_pages(first)
    sys.meta_path.remove(late)
    await examine(case)
    await use_everything(case)
    await ask_for_yara(case, await add_files(case))
    await leave_and_come_back(first)
    check_what_was_heard()


asyncio.run(visit())
"""


def test_visit_the_browser_version(tmp_path: Path) -> None:
    places = {"EVIFORGE_DATA_DIR": str(tmp_path / "data"), "EVIFORGE_IMPORT_DIR": str(tmp_path / "import")}
    paths = os.pathsep.join([str(ROOT / "web"), str(ROOT / "src")])
    env = os.environ | places | {"PYTHONPATH": paths, "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-c", VISIT], env=env, cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


PACKS = r"""
import sys
from importlib.util import find_spec
from types import SimpleNamespace

import pack
import unpack

place = sys.argv[1].strip("/")
files = [("tool/__init__.py", b"from tool.parts import number"), ("tool/parts.py", b"number = 42"), ("tool/tests/__init__.py", b""), ("tool/readme.txt", b""), ("eviforge/page.html", b"<p>42</p>")]
packed = pack.packed(pack.modules(files))
unpack.unpack(SimpleNamespace(to_py=lambda: packed), place)

import tool

assert (tool.number, tool.__file__) == (42, f"/{place}/tool/__init__.pyc")
assert find_spec("tool.tests") is None, "a pack carries no tests"
assert [path.name for path in pack.Path(f"/{place}").rglob("*.*")] == ["page.html"], "only what the program reads as a file gets onto the disk"
"""


@pytest.mark.skipif(sys.version_info < (3, 14), reason="the packs carry code for Python 3.14")
def test_a_pack_opens_again(tmp_path: Path) -> None:
    env = os.environ | {"PYTHONPATH": str(ROOT / "web"), "PYTHONDONTWRITEBYTECODE": "1"}
    done = subprocess.run([sys.executable, "-c", PACKS, str(tmp_path)], env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_publishing_shows_the_name_of_the_project(tmp_path: Path) -> None:
    """The commit on gh-pages is as public as all others, so a private address in the settings of this computer must not get into it."""
    here, there, settings = tmp_path / "here", tmp_path / "there.git", tmp_path / "settings"
    settings.write_text("[user]\n\tname = private\n\temail = private@example.org\n")
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "GIT_CONFIG_GLOBAL": str(settings), "GIT_CONFIG_NOSYSTEM": "1"}

    def run(*words: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(words, cwd=here, env=env, capture_output=True, text=True)

    (here / "web").mkdir(parents=True)
    shutil.copy(ROOT / "web/publish.sh", here / "web")
    run("git", "init", "--quiet", "--bare", str(there))
    run("git", "init", "--quiet")
    run("git", "remote", "add", "origin", str(there))
    run("git", "-c", "user.name=project", "-c", "user.email=project@example.org", "commit", "--quiet", "--allow-empty", "--message", "Start")
    missing = run("sh", "web/publish.sh")
    assert missing.returncode == 1 and "web/build.sh" in missing.stderr

    (here / "site").mkdir()
    (here / "site/index.html").write_text("ready")
    published = run("sh", "web/publish.sh")
    assert published.returncode == 0, published.stderr
    assert run("git", "--git-dir", str(there), "log", "--format=%an %ae %cn %ce", "gh-pages").stdout.split() == ["project", "project@example.org"] * 2
    assert run("git", "--git-dir", str(there), "ls-tree", "--name-only", "gh-pages").stdout.split() == [".nojekyll", "index.html"]


def test_the_front_page_finds_its_parts() -> None:
    """The front page borrows style, fonts and icon from the program, so a file that moves there must not go missing here."""
    page, script = ((ROOT / "web" / name).read_text("utf-8") for name in ("index.html", "page.js"))
    assert set(re.findall(r"find\('(\w+)'\)", script)) <= set(re.findall(r'id="(\w+)"', page))
    parts = set(re.findall(r'(?:href|src|srcset)="program/([^"]+)"', page + (ROOT / "web/404.html").read_text("utf-8").replace("/EviForGe/", ""))) - {"licences.txt"}
    assert parts and not [part for part in sorted(parts) if not any((folder / part).is_file() for folder in (ROOT / "web", ROOT / "src/eviforge/api"))]
