"""Opens every window in a real browser. It runs where Selenium, a browser and its driver are installed, and is skipped everywhere else."""
from __future__ import annotations

import shutil
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
import uvicorn

from eviforge.api.main import create_app
from eviforge.config import ACK_TEXT

webdriver = pytest.importorskip("selenium.webdriver")
WINDOWS = {
    "/web": ["Open a case"],
    "/web/cases/{case}": ["Export", "Change the case", "Add a finding", "Drop files here, or choose them"],
    "/web/cases/{case}#tab=timeline": ["Add an event"],
    "/web/osint": ["Write down a request"],
    "/web/admin": ["Add a person", "Change"],
}


@pytest.fixture()
def address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    for name, value in {"DATA_DIR": str(tmp_path / "data"), "JOB_EXECUTION": "inline", "LOGIN_RATE_LIMIT": "0", "ADMIN_PASSWORD": "test-password-12345"}.items():
        monkeypatch.setenv(f"EVIFORGE_{name}", value)
    server = uvicorn.Server(uvicorn.Config(create_app(), host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        assert thread.is_alive()
        time.sleep(0.05)
    yield f"http://127.0.0.1:{server.servers[0].sockets[0].getsockname()[1]}"
    server.should_exit = True
    thread.join(10)


@pytest.fixture(params=["chromium", "firefox"])
def browser(request: pytest.FixtureRequest) -> Iterator[webdriver.Remote]:
    names, driver = {"chromium": (("chromium", "google-chrome"), "chromedriver"), "firefox": (("firefox", "firefox-esr"), "geckodriver")}[request.param]
    program = next(filter(None, map(shutil.which, names)), None)
    if not program or not shutil.which(driver):
        pytest.skip(f"no {request.param} with {driver} on this computer")
    chromium = request.param == "chromium"
    options = webdriver.ChromeOptions() if chromium else webdriver.FirefoxOptions()
    options.binary_location = program
    for word in ("--headless=new", "--no-sandbox", "--window-size=1200,900") if chromium else ("-headless",):
        options.add_argument(word)
    service = (webdriver.ChromeService if chromium else webdriver.FirefoxService)(shutil.which(driver))
    opened = (webdriver.Chrome if chromium else webdriver.Firefox)(options=options, service=service)
    opened.set_script_timeout(20)
    yield opened
    opened.quit()


ASK = "const [path, json, done] = arguments; fetch(`/api${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: json }).then(reply => reply.json()).then(done);"
SIGN_IN = "const done = arguments[1]; fetch('/api/auth/token', { method: 'POST', body: new URLSearchParams({ username: 'admin', password: arguments[0] }) }).then(({ status }) => done(status));"
BUTTON = "return [...document.querySelectorAll('main button')].find(node => node.checkVisibility() && node.textContent.endsWith(arguments[0]));"


def soon(ask, longest: float = 20):
    """The pages fetch everything by themselves, so look again until it is there."""
    end = time.monotonic() + longest
    while not (found := ask()) and time.monotonic() < end:
        time.sleep(0.05)
    return found


def test_every_window_opens_and_gives_the_focus_back(address: str, browser: webdriver.Remote) -> None:
    browser.get(f"{address}/web/login")
    assert browser.execute_async_script(SIGN_IN, "test-password-12345") == 200
    browser.execute_async_script(ASK, "/auth/ack", f'{{"text": "{ACK_TEXT}", "actor": "admin"}}')
    case = browser.execute_async_script(ASK, "/cases", '{"name": "The harbour office"}')["id"]
    for page, names in WINDOWS.items():
        browser.get(address + page.format(case=case))
        for name in names:
            button = soon(lambda: browser.execute_script(BUTTON, name))
            assert button, f"no button {name} on {page}"
            button.click()
            title = soon(lambda: browser.execute_script("return document.querySelector('dialog[open] h2')?.textContent"), 5)
            assert title, f"{name} on {page} opens nothing"
            webdriver.ActionChains(browser).send_keys(webdriver.Keys.ESCAPE).perform()
            assert soon(lambda: not browser.execute_script("return document.querySelector('dialog')"), 5), f"{title} does not close"
            assert browser.execute_script("return document.activeElement.textContent").endswith(name)
