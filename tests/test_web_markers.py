"""The yellow markers carry the number of the exhibit. Half a number is the number of another exhibit."""
from __future__ import annotations

import pytest
from real_browser import address, ask, browser, enter, soon, webdriver

READY = "return !document.querySelector('main [aria-busy=true]') && document.querySelector('#panel .marker')"
LINES = """return [...document.querySelectorAll('.marker')].filter(node => node.checkVisibility()).map(node => {
  node.textContent = arguments[0];
  const text = document.createRange();
  text.selectNodeContents(node);
  return [text.getClientRects().length, getComputedStyle(node).color];
});"""


@pytest.mark.parametrize("width", [1200, 480])
@pytest.mark.parametrize("page", ["#tab=timeline", "#q=example.net", ""])
def test_a_marker_shows_its_whole_number_in_black(address: str, browser: webdriver.Remote, page: str, width: int) -> None:
    enter(browser, address)
    case = ask(browser, "/cases/sample")["id"]
    browser.set_window_size(width, 900)
    browser.get(f"{address}/web/cases/{case}{page}")
    assert soon(lambda: browser.execute_script(READY))
    for number in ("40", "444"):
        assert set(map(tuple, browser.execute_script(LINES, number))) == {(1, "rgb(21, 25, 28)")}
