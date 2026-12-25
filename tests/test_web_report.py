from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import eviforge
from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT, load_settings
from eviforge.core.custody import append_entry


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("EVIFORGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EVIFORGE_JOB_EXECUTION", "inline")
    monkeypatch.setenv("EVIFORGE_LOGIN_RATE_LIMIT", "0")
    monkeypatch.setenv("EVIFORGE_ADMIN_PASSWORD", "test-password-12345")
    with TestClient(create_app()) as c:
        c.post("/api/auth/token", data={"username": "admin", "password": "test-password-12345"})
        c.post("/api/auth/ack", json={"text": ACK_TEXT})
        yield c


def _case(c: TestClient, name: str = "The harbour office") -> str:
    return c.post("/api/cases", json={"name": name}).json()["id"]


def _report(c: TestClient, case_id: str) -> str:
    reply = c.get(f"/api/cases/{case_id}/report")
    assert reply.status_code == 200
    return re.sub(r"\s+", " ", reply.text)


def test_the_report_of_an_empty_case_claims_nothing(client: TestClient) -> None:
    page = _report(client, _case(client))
    assert "This case has no evidence yet." in page
    assert "Nothing suspicious" not in page
    assert 'id="findings"' not in page


def test_a_log_that_was_shortened_extended_or_rewritten_is_called_broken(client: TestClient, tmp_path: Path) -> None:
    """The help page promises it."""
    case_id = _case(client)
    for title in ("A broken window", "A wet footprint", "An open safe"):
        client.post(f"/api/cases/{case_id}/findings", json={"title": title})
    log, elsewhere = load_settings().vault_dir / case_id / "chain_of_custody.log", tmp_path / "forged.log"
    honest = log.read_bytes()
    assert "The chain is whole." in _report(client, case_id)
    for start, more in ((b"".join(honest.splitlines(keepends=True)[:-2]), 0), (honest, 1), (b"", 4)):
        elsewhere.write_bytes(start)
        for _ in range(more):
            append_entry(elsewhere, actor="admin", action="case.change", details={})
        log.write_bytes(elsewhere.read_bytes())
        assert "The chain is broken." in _report(client, case_id) and "The chain is whole." not in _report(client, case_id)
    log.write_bytes(honest)
    assert "The chain is whole." in _report(client, case_id)


def test_the_report_tells_hints_from_judged_findings(client: TestClient) -> None:
    case_id = _case(client)
    ids = [client.post(f"/api/cases/{case_id}/findings", json={"title": title, "why": "", "severity": "high"}).json()["id"] for title in ("The door was open", "The lock was new", "The key was lost")]
    for number in ids:  # what a person writes down counts as confirmed at first
        client.patch(f"/api/cases/{case_id}/findings/{number}", json={"status": "open"}).raise_for_status()
    page = _report(client, case_id)
    assert "0 of 3 findings judged by a person" in page
    assert "read them as hints and not as results" in page

    client.patch(f"/api/cases/{case_id}/findings/{ids[0]}", json={"status": "confirmed"}).raise_for_status()
    client.patch(f"/api/cases/{case_id}/findings/{ids[1]}", json={"status": "dismissed"}).raise_for_status()
    page = _report(client, case_id)
    assert "2 of 3 findings judged by a person" in page
    assert "Read the other one as a hint" in page
    dismissed = page.split('id="dismissed"')[1].split("</section>")[0]
    assert "The lock was new" in dismissed
    assert "The door was open" not in dismissed


def test_no_browser_has_to_look_for_an_icon(client: TestClient) -> None:
    reply = client.get(f"/api/cases/{_case(client)}/report")
    assert '<link rel="icon" href="data:,">' in reply.text
    rules = reply.headers["content-security-policy"]
    assert rules.startswith("default-src 'none'; img-src data:;")
    assert "http" not in rules and "'self'" not in rules


def test_every_line_of_the_contents_leads_somewhere(client: TestClient) -> None:
    page = _report(client, _case(client))
    targets = re.findall(r'href="#(\w+)"', page)
    assert targets
    assert set(targets) <= set(re.findall(r'id="(\w+)"', page))


def test_a_case_name_cannot_leave_the_page_footer(client: TestClient) -> None:
    page = _report(client, _case(client, '"; } body { display: none } </style><script>alert(1)</script>'))
    assert "<script" not in page
    footer = re.search(r'@bottom-left \{ content: "([^"]*)"', page)[1]
    assert re.fullmatch(r"(\\[0-9a-f]{6})+", footer)
    assert "".join(chr(int(sign, 16)) for sign in footer.split("\\")[1:]).startswith('"; } body')


def test_no_font_is_named_that_kali_replaces_by_symbols() -> None:
    """Kali Linux answers to “Cascadia Mono” with a font of symbols. Firefox takes it, and hashes and addresses turn into empty lines."""
    for file in ("api/static/app.css", "modules/report.html"):
        assert "Cascadia" not in (Path(eviforge.__file__).parent / file).read_text(encoding="utf-8"), file
