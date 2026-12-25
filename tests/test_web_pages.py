from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import eviforge.api
from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

TRAP = '"><img src=x onerror=alert(1)>'


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("EVIFORGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("EVIFORGE_JOB_EXECUTION", "inline")
    monkeypatch.setenv("EVIFORGE_LOGIN_RATE_LIMIT", "0")
    monkeypatch.setenv("EVIFORGE_ADMIN_PASSWORD", "test-password-12345")
    with TestClient(create_app()) as c:
        yield c


def _sign_in(c: TestClient, name: str = "admin") -> None:
    c.post("/api/auth/ack", json={"text": ACK_TEXT, "actor": "pytest"}).raise_for_status()
    c.post("/api/auth/token", data={"username": name, "password": "test-password-12345"}).raise_for_status()


def _case(c: TestClient, name: str = "The harbour office") -> str:
    return c.post("/api/cases", json={"name": name}).json()["id"]


def test_help_is_open_to_everyone_and_linked_from_every_page(client: TestClient) -> None:
    page = client.get("/web/help")
    assert page.status_code == 200
    for question in ("How to begin", "What the levels mean", "What the custody chain proves"):
        assert question in page.text
    _sign_in(client)
    for address in ("/web", "/web/login", "/web/osint", "/web/admin", f"/web/cases/{_case(client)}", "/web/no-such-page"):
        assert 'href="/web/help"' in client.get(address).text


def test_help_contents_lead_somewhere(client: TestClient) -> None:
    page = client.get("/web/help").text
    targets = set(re.findall(r'href="#([\w-]+)"', page))
    assert len(targets) > 4
    assert targets <= set(re.findall(r'id="([\w-]+)"', page))


@pytest.mark.parametrize("address", ["/web/no-such-page", "/web/cases/unknown", "/web/jobs/unknown", "/web/cases/a/b/c"])
def test_a_wrong_address_leads_to_a_page_and_not_to_a_dead_end(client: TestClient, address: str) -> None:
    _sign_in(client)
    page = client.get(address)
    assert page.status_code == 404
    assert "There is no such" in page.text
    assert 'href="/web"' in page.text


def test_a_viewer_gets_no_controls(client: TestClient) -> None:
    _sign_in(client)
    case_id = _case(client)
    client.post("/api/admin/users", json={"username": "vera", "password": "test-password-12345", "role": "viewer"}).raise_for_status()
    _sign_in(client, "vera")
    page = client.get(f"/web/cases/{case_id}").text
    assert 'data-role="viewer"' in page
    for control in ("export", "change", "reopen"):
        assert f'id="{control}"' not in page
    settings = client.get("/web/admin")
    assert settings.status_code == 403
    assert "administrators" in settings.text


def test_a_closed_case_says_so(client: TestClient) -> None:
    _sign_in(client)
    case_id = _case(client)
    assert " data-closed" not in client.get(f"/web/cases/{case_id}").text
    client.patch(f"/api/cases/{case_id}", json={"closed": True}).raise_for_status()
    page = client.get(f"/web/cases/{case_id}").text
    assert " data-closed" in page
    assert "Closed on " in page
    assert 'id="reopen"' in page


def test_the_audit_log_speaks_in_sentences(client: TestClient) -> None:
    _sign_in(client)
    case_id = _case(client, "A case to throw away")
    client.request("DELETE", f"/api/cases/{case_id}", json={"name": "A case to throw away"}).raise_for_status()
    page = client.get("/web/admin").text
    assert "Deleted the case “A case to throw away”" in page
    assert "Signed in" in page


def test_pages_run_under_their_own_content_policy(client: TestClient) -> None:
    """The policy forbids scripts and styles inside a page, so one that slipped in would silently do nothing."""
    _sign_in(client)
    case_id = _case(client, TRAP)
    for address in ("/web", "/web/login", "/web/setup", "/web/ack", "/web/osint", "/web/admin", "/web/help", "/web/no-such-page", f"/web/cases/{case_id}"):
        page = client.get(address).text
        assert not re.search(r"<script(?![^>]*\ssrc=)", page), address
        assert not re.search(r"\sstyle=|\son\w+=\"", page), address
        assert "<img src=x" not in page, address


def test_a_password_never_goes_into_the_address(client: TestClient) -> None:
    """A browser sends a form by itself when the script of the page is late or missing."""
    folder = Path(eviforge.api.__file__).parent
    forms = [form for file in (folder / "templates").glob("*.html") if 'type="password"' in (text := file.read_text(encoding="utf-8")) for form in re.findall("<form[^>]*>", text)]
    assert len(forms) == 2 and all(' method="post"' in form for form in forms)
    head = client.get("/web/login").text.split("<body")[0]
    assert '<script src="/static/js/theme.js"></script>' in head
    assert "addEventListener('submit'" in client.get("/static/js/theme.js").text
