"""The windows offer only what the server accepts."""
from __future__ import annotations

from real_browser import PASSWORD, address, ask, browser, enter, press, soon, webdriver

WINDOW = "const node = document.querySelector('dialog[open]'); return node && [...node.querySelectorAll('h2, label, button')].map(node => node.innerText.split('\\n')[0].trim());"


def test_a_closed_case_can_only_be_opened_again_or_deleted(address: str, browser: webdriver.Remote) -> None:
    enter(browser, address)
    case = ask(browser, "/cases", name="The harbour office")["id"]
    browser.get(f"{address}/web/cases/{case}")
    press(browser, "Change the case")
    assert soon(lambda: browser.execute_script(WINDOW)) == ["Change the case", "Name", "What is it about?", "Save", "Close the case", "Delete the case", "Cancel"]
    browser.execute_script("[...document.querySelectorAll('dialog button')].find(node => node.textContent === 'Close the case').click()")
    assert soon(lambda: "Closed on" in browser.page_source)
    press(browser, "Change the case")
    assert soon(lambda: browser.execute_script(WINDOW)) == ["This case is closed", "Open the case again", "Delete the case", "Cancel"]
    browser.switch_to.active_element.send_keys(webdriver.Keys.ENTER)
    assert soon(lambda: "Closed on" not in browser.page_source)


def test_only_an_administrator_is_offered_the_evidence_files(address: str, browser: webdriver.Remote) -> None:
    enter(browser, address)
    case = ask(browser, "/cases", name="The harbour office")["id"]
    ask(browser, "/admin/users", username="vera", password=PASSWORD, role="analyst")
    for name, ticks in {"admin": 1, "vera": 0}.items():
        enter(browser, address, name)
        browser.get(f"{address}/web/cases/{case}")
        press(browser, "Export")
        assert soon(lambda: browser.execute_script(WINDOW))[0] == "Export the case"
        assert len(browser.find_elements("css selector", "dialog input")) == ticks
