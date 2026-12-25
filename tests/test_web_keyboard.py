"""Whoever works without a mouse is thrown back to the top of a page when the focus gets lost."""
from __future__ import annotations

import pytest
from real_browser import address, ask, browser, enter, press, soon, webdriver

FOCUS = "return document.querySelector('[aria-disabled], [aria-busy=true]') ? 'still at work' : document.activeElement.tagName + ' ' + document.activeElement.textContent.trim();"


@pytest.mark.parametrize(("page", "before", "name", "after"), [
    ("/web/cases/{case}#exhibit=4", "Run a single module", "Run it", "BUTTON Run it"),
    ("/web/cases/{case}#tab=timeline&from=2026-03-14T02&to=2026-03-14T02", None, "Show all times", "BUTTON Show every event"),
])
def test_a_button_that_leaves_hands_the_focus_on(address: str, browser: webdriver.Remote, page: str, before: str | None, name: str, after: str) -> None:
    enter(browser, address)
    case = ask(browser, "/cases/sample")["id"]
    browser.get(address + page.format(case=case))
    if before:
        soon(lambda: browser.execute_script("const node = [...document.querySelectorAll('summary')].find(node => node.textContent === arguments[0]); node?.click(); return node", before))
    press(browser, name)
    assert soon(lambda: browser.execute_script(FOCUS).startswith(after), 30), browser.execute_script(FOCUS)


def test_the_rest_of_the_audit_log_takes_the_focus(address: str, browser: webdriver.Remote) -> None:
    enter(browser, address)
    for number in range(21):
        ask(browser, "/cases", name=f"Case {number}")
    browser.get(f"{address}/web/admin")
    press(browser, r"Show the last \d+")
    assert soon(lambda: browser.execute_script(FOCUS).startswith("TR ")), browser.execute_script(FOCUS)


def test_a_saved_note_leaves_the_focus_on_its_own_finding(address: str, browser: webdriver.Remote) -> None:
    enter(browser, address)
    case = ask(browser, "/cases", name="The harbour office")["id"]
    for title in ("The door was open", "The lock was new"):
        ask(browser, f"/cases/{case}/findings", title=title)
    browser.get(f"{address}/web/cases/{case}")
    second = soon(lambda: browser.execute_script("return document.querySelectorAll('.finding')[1]"))
    browser.execute_script("arguments[0].querySelector('[data-key=note]').focus()", second)
    for keys in (webdriver.Keys.ENTER, "Two people saw it", webdriver.Keys.TAB, webdriver.Keys.ENTER):
        browser.switch_to.active_element.send_keys(keys)
    assert soon(lambda: browser.execute_script("return arguments[0].contains(document.activeElement) && document.activeElement.textContent", second)) == "Change the note"


def test_a_note_stays_on_the_page_when_modules_finish_meanwhile(address: str, browser: webdriver.Remote) -> None:
    enter(browser, address)
    case = ask(browser, "/cases/sample")["id"]
    browser.get(f"{address}/web/cases/{case}")
    second = soon(lambda: browser.execute_script("return document.querySelectorAll('.finding')[1]?.dataset.id"))
    browser.execute_script("document.querySelector(`[data-id='${arguments[0]}'] [data-key=note]`).focus()", second)
    browser.switch_to.active_element.send_keys(webdriver.Keys.ENTER)
    browser.switch_to.active_element.send_keys("Two people saw it")
    soon(lambda: "is examined" in browser.execute_script("return document.getElementById('messages').textContent"), 60)
    for key in (webdriver.Keys.TAB, webdriver.Keys.ENTER):
        browser.switch_to.active_element.send_keys(key)
    assert soon(lambda: browser.execute_script("return document.querySelector(`[data-id='${arguments[0]}'] .remark`)?.textContent", second)) == "Two people saw it"
    assert browser.execute_script("return document.activeElement.closest('.finding')?.dataset.id") == second
