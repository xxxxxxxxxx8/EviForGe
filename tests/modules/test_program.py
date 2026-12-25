from __future__ import annotations

import pytest
from programs import pe

from eviforge.modules.program import ProgramModule

DAY = 1_700_000_000
IN_2063 = 2_950_000_000


@pytest.mark.parametrize(("program", "built", "note"), [
    (pe(date=DAY), "2023-11-14T22:13:20+00:00", ""),
    # Microsoft's linker and the C# compiler write a checksum into the date field, so that every build comes out the same.
    (pe(date=DAY, reproducible=True), None, "holds a checksum"),
    (pe(date=IN_2063, reproducible=True, net=True), None, "holds a checksum"),
    (pe(date=IN_2063, net=True), None, "holds a checksum"),
    (pe(date=IN_2063), None, "says 2063-06-25, which cannot be right"),
    (pe(date=0x2A425E19), None, "Delphi"),
    (pe(date=0), None, "is empty"),
])
def test_a_build_date_is_only_given_when_it_is_one(look, program: bytes, built: str | None, note: str) -> None:
    pytest.importorskip("pefile")
    result = look(ProgramModule, ("tool.exe", program))
    assert (result["built"], note in result["build_note"]) == (built, True)
    assert result["findings"] == []
    assert [event["time"] for event in result["events"]] == ([built] if built else [])
    assert ("built" in result["summary"]) == bool(built)
