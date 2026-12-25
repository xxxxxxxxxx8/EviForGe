"""What stands above the panel of a case and in its tabs has to be true."""
from __future__ import annotations

import pytest
from real_browser import address, ask, browser, enter, press, soon, webdriver

STRIP = "const strip = document.getElementById('only'); return document.querySelector('main [aria-busy=true]') ? null : [strip.hidden ? 'nothing' : strip.innerText.replace(/\\s+/g, ' ').trim()];"
NUMBER = "return document.querySelector('main [aria-busy=true]') ? 0 : Number(document.querySelector('#tab-findings b')?.textContent);"


@pytest.mark.parametrize(("tab", "words"), [
    ("timeline", "Only exhibit 4× 14 March 2026, 02:10 to 02:39×"), ("links", "Only exhibit 4×"), ("custody", "nothing"),
])
def test_the_strip_names_only_what_the_tab_leaves_out(address: str, browser: webdriver.Remote, tab: str, words: str) -> None:
    enter(browser, address)
    case = ask(browser, "/cases/sample")["id"]
    browser.get(f"{address}/web/cases/{case}#tab={tab}&exhibit=4&from=2026-03-14T02:1&to=2026-03-14T02:3")
    assert soon(lambda: browser.execute_script(STRIP)) == [words]


def test_watching_a_value_updates_the_numbers(address: str, browser: webdriver.Remote) -> None:
    enter(browser, address)
    case = ask(browser, "/cases/sample")["id"]
    browser.get(f"{address}/web/cases/{case}#tab=links")
    before = soon(lambda: browser.execute_script(NUMBER))
    press(browser, "Watch")
    assert soon(lambda: browser.execute_script(NUMBER) > before)
    assert browser.execute_script("return document.activeElement.textContent") == "Watched"
