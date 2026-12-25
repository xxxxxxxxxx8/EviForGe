"""The documents make promises about the program. These tests notice when one of them is no longer true."""
import re
from pathlib import Path

import pytest
from typer.main import get_command

from eviforge import worker
from eviforge.cli import app

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
SETTING = re.compile(r"\bEVIFORGE_[A-Z_]*[A-Z]\b")
DOCUMENTS = ["README.md", "CONTRIBUTING.md", "SECURITY.md"]


def table(heading):
    """The rows of the tables under a heading, each as its cells."""
    part = README.partition(f"\n## {heading}")[2].partition("\n## ")[0]
    assert part, heading
    return [row.strip("| ").split(" | ") for row in part.splitlines() if row.startswith("| `")]


def codes(cell):
    return re.findall(r"`([^`]+)`", cell)


def test_the_table_shows_every_module_in_the_order_of_the_program():
    worker.ensure_modules_registered()
    assert [codes(row[0])[0] for row in table("What it reads")] == list(worker.MODULE_REGISTRY)


def test_every_setting_is_explained_and_none_is_made_up():
    known = {name for file in (ROOT / "src/eviforge").rglob("*.py") for name in SETTING.findall(file.read_text(encoding="utf-8"))}
    assert {name for row in table("Settings") for name in SETTING.findall(row[0])} == known
    assert set(SETTING.findall((ROOT / ".env.example").read_text(encoding="utf-8"))) <= known


def test_every_command_is_explained_and_every_example_exists():
    commands = get_command(app).commands
    told = {name: codes(row[1]) for row in table("The command line") for name in codes(row[0])}
    assert set(told) == set(commands)
    assert set(told["case"]) == set(commands["case"].commands) and set(told["user"]) == set(commands["user"].commands)
    for name, inner in re.findall(r"^(?:\$ )?eviforge ([a-z-]+)(?: ([a-z]+)\b)?", README, re.M):
        assert name in commands and (name != "case" or inner in commands[name].commands), f"{name} {inner}"


@pytest.mark.parametrize("name", DOCUMENTS)
def test_every_link_and_picture_leads_somewhere(name):
    text = re.sub(r"^```.*?^```", "", (ROOT / name).read_text(encoding="utf-8"), flags=re.M | re.S)
    places = re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r'(?:src|srcset|href)="([^"]+)"', text)
    assert places
    for place in places:
        assert re.match(r"https?://", place) or (ROOT / place.partition("#")[0]).is_file(), place
