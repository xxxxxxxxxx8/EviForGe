"""A real browser for the tests that need one. Where Selenium, a browser or its driver is missing, they are skipped."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from eviforge.config import ACK_TEXT

webdriver = pytest.importorskip("selenium.webdriver")
PASSWORD = "test-password-12345"
SIGN_IN = "const [username, password, done] = arguments; fetch('/api/auth/token', { method: 'POST', body: new URLSearchParams({ username, password }) }).then(({ status }) => done(status));"
ASK = "const [path, body, done] = arguments; fetch(`/api${path}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body }).then(reply => reply.json()).then(done);"
BUTTON = r"return [...document.querySelectorAll('main button')].find(node => node.checkVisibility() && new RegExp(`^\\+?${arguments[0]}$`).test(node.textContent.trim()));"


@pytest.fixture()
def address(tmp_path: Path) -> Iterator[str]:
    """A server in a process of its own, because jobs that an earlier test left behind go on in this one."""
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    clean = {name: value for name, value in os.environ.items() if not name.startswith("EVIFORGE_")}
    wishes = {"EVIFORGE_DATA_DIR": str(tmp_path / "data"), "EVIFORGE_JOB_EXECUTION": "inline", "EVIFORGE_LOGIN_RATE_LIMIT": "0", "EVIFORGE_ADMIN_PASSWORD": PASSWORD}
    words = [sys.executable, "-m", "uvicorn", "eviforge.api.main:app", "--port", str(port), "--log-level", "error"]
    with subprocess.Popen(words, cwd=tmp_path, env={**clean, **wishes, "PYTHONPATH": os.pathsep.join(filter(None, sys.path))}) as server:
        try:
            assert soon(lambda: server.poll() is not None or _answers(port), 60) and server.poll() is None
            yield f"http://127.0.0.1:{port}"
        finally:
            server.terminate()


def _answers(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=5) as reply:
            return reply.status == 200
    except OSError:
        return False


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
    opened.set_script_timeout(90)
    yield opened
    opened.quit()


def ask(browser: webdriver.Remote, path: str, **body: Any) -> Any:
    return browser.execute_async_script(ASK, path, json.dumps(body))


def enter(browser: webdriver.Remote, address: str, name: str = "admin") -> None:
    browser.get(f"{address}/web/login")
    assert browser.execute_async_script(SIGN_IN, name, PASSWORD) == 200
    ask(browser, "/auth/ack", text=ACK_TEXT, actor="admin")


def soon(look: Callable[[], Any], longest: float = 20) -> Any:
    """The pages fetch everything by themselves, so look again until it is there."""
    end = time.monotonic() + longest
    while not (found := look()) and time.monotonic() < end:
        time.sleep(0.05)
    return found


def press(browser: webdriver.Remote, name: str) -> None:
    """Go to a button and press Enter, as somebody without a mouse does."""
    button = soon(lambda: browser.execute_script(BUTTON, name))
    assert button, f"no button {name} on {browser.current_url}"
    browser.execute_script("arguments[0].focus()", button)
    browser.switch_to.active_element.send_keys(webdriver.Keys.ENTER)
