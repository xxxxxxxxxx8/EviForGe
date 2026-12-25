from __future__ import annotations

import re
from pathlib import Path

import pytest

import eviforge
from eviforge.api.routes.pages import AUDIT
from eviforge.core.custody import append_entry, iter_entries
from eviforge.modules.reports import WORDS, custody_in_words

ACTION = r'"([a-z_]+\.[a-z_.]+)"'


def test_every_action_has_a_sentence() -> None:
    source = "\n".join(path.read_text(encoding="utf-8") for path in Path(eviforge.__file__).parent.rglob("*.py"))
    written = set(re.findall(rf"\b(?:note_down|_add)\([^\n]*?{ACTION}", source)) | {name for line in re.findall(r"\baction=[^\n]*", source) for name in re.findall(ACTION, line)}
    assert len(written) > 25
    assert written - WORDS.keys() - AUDIT.keys() == set()
    # What goes into the custody log is printed in the report, which only knows its own table.
    assert set(re.findall(rf"note_down\([^\n]*?{ACTION}[^\n]*custody=True", source)) - WORDS.keys() == set()


@pytest.mark.parametrize(("action", "details", "sentence"), [
    ("evidence.note", {"evidence_id": "7"}, "Changed the note about till.csv"),
    ("evidence.changed", {"evidence_id": "7"}, "Noticed that the stored copy of till.csv is no longer the file that was added"),
    ("event.remove", {"what": "The shop closes"}, "Took “The shop closes” off the timeline"),
    ("privacy.change", {"provider": "example.org", "status": "in_review"}, "Marked the request to example.org as in review"),
    ("case.change", {"name": "Night shift", "note": "changed", "closed": True}, "Renamed the case to “Night shift” and changed the note of the case and closed the case"),
    ("case.change", {"closed": False}, "Opened the case again"),
    ("job.complete", {"module": "pcap", "evidence_id": "7", "status": "SKIPPED"}, "pcap had nothing to read in till.csv"),
    ("job.complete", {"module": "strings", "evidence_id": "7", "status": "COMPLETED"}, "strings finished with till.csv"),
    ("job.failed", {"module": "pcap", "evidence_id": "7", "error": "The file ends early\nTraceback"}, "pcap failed with till.csv: The file ends early"),
])
def test_the_custody_log_in_words(action: str, details: dict, sentence: str) -> None:
    assert custody_in_words(action, details, {"7": "till.csv"}) == sentence


def test_a_damaged_entry_keeps_its_place(tmp_path) -> None:
    log = tmp_path / "chain_of_custody.log"
    append_entry(log, actor="sam", action="case.create", details={})
    with log.open("a") as file:
        file.write("scribbled over\n")
    assert [custody_in_words(entry.action, entry.details, {}) for entry in iter_entries(log)] == ["Opened the case", "This entry cannot be read"]
