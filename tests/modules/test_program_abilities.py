from __future__ import annotations

import random
import struct

import pytest
from programs import elf, pe

from eviforge.modules.program import ProgramModule

NOISE = random.Random(1).randbytes(8192)


@pytest.mark.parametrize(("functions", "level", "title"), [
    # Ordinary compilers put these into every program.
    ({"KERNEL32.dll": ["IsDebuggerPresent", "OutputDebugStringA", "SetThreadContext", "VirtualAlloc", "CreateProcessW"]}, None, None),
    # Drawing a window, a shortcut key and an update check are not spying.
    ({"USER32.dll": ["GetDC", "GetKeyState", "SetWindowsHookExW"], "GDI32.dll": ["BitBlt"], "WINHTTP.dll": ["WinHttpReadData"]}, None, None),
    ({"KERNEL32.dll": ["OpenProcess", "WriteProcessMemory", "CreateRemoteThread"]}, "medium", "tool.exe writes into other programs"),
    ({"USER32.dll": ["SetWindowsHookExW", "GetKeyNameTextW"]}, "medium", "tool.exe reads the keyboard"),
    ({"urlmon.dll": ["URLDownloadToFileW"], "SHELL32.dll": ["ShellExecuteW"]}, "medium", "tool.exe downloads files and starts other programs"),
    ({"CRYPT32.dll": ["CryptUnprotectData"], "KERNEL32.dll": ["WriteProcessMemory"]}, "high", "tool.exe reads saved passwords and writes into other programs"),
])
def test_only_unusual_functions_are_a_finding(look, functions: dict, level: str | None, title: str | None) -> None:
    pytest.importorskip("pefile")
    result = look(ProgramModule, ("tool.exe", pe(functions=functions)))
    assert [(item["severity"], item["title"]) for item in result["findings"]] == ([(level, title)] if level else [])


@pytest.mark.parametrize(("sections", "why"), [
    ({".rsrc": NOISE}, None),
    ({"UPX0": b"", "UPX1": NOISE}, "It is packed with UPX."),
    ({".code": NOISE}, "The code in .code is almost pure noise, so it is packed or encrypted."),
])
def test_hidden_code_is_not_confused_with_a_packed_picture(look, sections: dict[str, bytes], why: str | None) -> None:
    pytest.importorskip("pefile")
    findings = look(ProgramModule, ("tool.exe", pe(sections=sections)))["findings"]
    assert [item["title"] for item in findings] == (["tool.exe hides its code"] if why else [])
    assert not why or findings[0]["why"].startswith(why)


def test_details_of_other_compilers_are_read(look) -> None:
    pytest.importorskip("pefile")
    program = pe(net=True, machine=0x8664 ^ 0x7B79, sections={".gnu_debuglink": b"tool.debug"})
    result = look(ProgramModule, ("tool.dll", program))
    assert (result["machine"], result["system"], result["made_for_net"]) == ("64-bit Intel", "Linux", True)
    assert [part["name"] for part in result["sections"]] == [".text", ".gnu_debuglink"]


def test_a_signature_is_not_hidden_data(look) -> None:
    pytest.importorskip("pefile")
    program = bytearray(pe())
    struct.pack_into("<II", program, 64 + 24 + 112 + 4 * 8, len(program), 256)
    signed = look(ProgramModule, ("signed.exe", bytes(program) + bytes(256)))
    more = look(ProgramModule, ("more.exe", bytes(program) + bytes(256) + b"hidden behind the signature"))
    assert (signed["signature_inside"], signed["extra_data"], more["extra_data"]) == (True, 0, 27)


@pytest.mark.parametrize(("wide", "order", "machine", "name"), [(True, "<", 62, "64-bit Intel"), (False, "<", 3, "32-bit Intel"), (False, ">", 8, "MIPS"), (True, ">", 22, "IBM Z")])
def test_a_linux_program_without_a_table_of_sections_still_talks(look, wide: bool, order: str, machine: int, name: str) -> None:
    result = look(ProgramModule, ("tool", elf(libraries=("libcurl.so.4", "libc.so.6"), functions=("curl_easy_perform", "execve", "puts"), wide=wide, order=order, machine=machine)))
    assert (result["machine"], result["loader"], list(result["libraries"])) == (name, "/lib/ld.so", ["libcurl.so.4", "libc.so.6"])
    assert result["functions"] == ["curl_easy_perform", "execve", "puts"]
    assert result["abilities"] == {"downloads files": ["curl_easy_perform"], "starts other programs": ["execve"]}
    assert result["findings"] == []


@pytest.mark.parametrize(("name", "program"), [("tool.exe", pe(sections={".gnu_debuglink": b"tool.debug"})), ("tool", elf()), ("tool", elf(wide=False, order=">"))])
def test_half_a_program_ends_in_a_clean_message(look, name: str, program: bytes) -> None:
    pytest.importorskip("pefile")
    for size in [*range(72, 600, 41), *range(600, len(program), 211)]:
        try:
            look(ProgramModule, (name, program[:size]))
        except ValueError as error:
            assert str(error).startswith("The program is damaged")
