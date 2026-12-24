"""Signs in to a running EviForge, opens the sample case and checks what came out of it.

    python3 .github/sample_case.py http://127.0.0.1:8000 name password

It needs nothing but Python, so it can look at a server from a wheel, from a container or from the source folder.
"""
from __future__ import annotations

import hashlib
import io
import json
import ssl
import sys
import time
import zipfile
from collections import Counter
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

base, name, password = sys.argv[1].rstrip("/"), *sys.argv[2:4]
token = ""
# Caddy signs its own certificate for localhost.
trust = ssl._create_unverified_context() if base.startswith("https://localhost") else None


def ask(path: str, body: bytes | None = None, kind: str = "application/json") -> bytes:
    headers = {"Content-Type": kind} | ({"Authorization": f"Bearer {token}"} if token else {})
    try:
        with urlopen(Request(base + path, body, headers), timeout=60, context=trust) as answer:
            return answer.read()
    except HTTPError as error:
        sys.exit(f"{path} answered {error.code}: {error.read()[:500].decode(errors='replace')}")


def api(path: str, body: dict | None = None):
    return json.loads(ask(f"/api{path}", None if body is None else json.dumps(body).encode()))


def wait(what: str, ready, seconds: int = 120):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if found := ready():
                return found
        except (URLError, ConnectionError, TimeoutError):
            pass
        time.sleep(0.5)
    sys.exit(f"Gave up after {seconds} seconds: {what}")


version = wait("the server does not answer", lambda: api("/health"))["version"]
for page, words in {"/web/login": b"Sign in", "/static/app.css": b"@font-face", "/static/js/base.js": b"export"}.items():
    assert words in ask(page), page
api("/auth/ack", {"text": api("/auth/ack/status")["required_text"], "actor": name})
token = json.loads(ask("/api/auth/token", urlencode({"username": name, "password": password}).encode(), "application/x-www-form-urlencoded"))["access_token"]

case = api("/cases/sample", {})["id"]
exhibits = wait("some jobs never finished", lambda: (rows := api(f"/cases/{case}/evidence")) and not any(row["running"] for row in rows) and rows)
jobs = api(f"/cases/{case}/jobs")
states = Counter("skipped" if (job["result"] or {}).get("status") == "skipped" else job["status"].lower() for job in jobs)
for job in jobs:
    if job["status"] != "COMPLETED":
        print(job["module"], job["status"], job["error"])
findings = api(f"/cases/{case}/findings")
print(f"EviForge {version}: {len(exhibits)} exhibits, {len(jobs)} jobs ({', '.join(f'{number} {state}' for state, number in states.items())}), {len(findings['findings'])} findings, {api(f'/cases/{case}/timeline')['total']} events")
for item in findings["findings"]:
    if item["severity"] == "critical":
        print("  critical:", item["title"])

assert states["failed"] == 0, "a job failed"
assert any("got in as sam" in item["title"] for item in findings["findings"]), "the break-in was not found"
assert api(f"/cases/{case}/custody")["whole"], "the chain of custody is broken"
assert b"The invoice that came at night" in ask(f"/api/cases/{case}/report"), "the report is empty"
with zipfile.ZipFile(io.BytesIO(ask(f"/api/cases/{case}/export?evidence=true"))) as pack:
    sums = [line.split("  ", 1) for line in pack.read("SHA256SUMS").decode().splitlines()]
    assert all(hashlib.sha256(pack.read(file)).hexdigest() == digest for digest, file in sums), "the export does not match its own checksums"
print(f"The report opens, the chain of custody holds, and {len(sums)} exported files match their checksums")
