from __future__ import annotations

import codecs
import re
import struct
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, event, finding, moment, short
from eviforge.modules.evtx import STRANGE
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.strings import COMMAND

WINDOWS_ZERO = datetime(1601, 1, 1, tzinfo=timezone.utc)
RUN_KEYS = [r"Microsoft\Windows\CurrentVersion\Run", r"Microsoft\Windows\CurrentVersion\RunOnce", r"Microsoft\Windows\CurrentVersion\RunServices",
            r"Wow6432Node\Microsoft\Windows\CurrentVersion\Run", r"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"]
WINLOGON = r"Microsoft\Windows NT\CurrentVersion\Winlogon"
USUAL = {"shell": "explorer.exe", "userinit": "userinit.exe"}


def file_time(value: int) -> str | None:
    return moment(WINDOWS_ZERO + timedelta(microseconds=value // 10)) if 0 < value < 1 << 61 else None


class Hive:
    """A registry file that answers with None where a key or a value is missing."""

    def __init__(self, path: Path) -> None:
        from Registry import Registry

        self.file = Registry.Registry(str(path))
        self.top = {key.name().lower() for key in self.file.root().subkeys()}

    def key(self, path: str):
        try:
            return self.file.open(path)
        except Exception:
            return None

    def keys(self, path: str) -> Iterator[Any]:
        key = self.key(path)
        try:
            yield from key.subkeys() if key else ()
        except Exception:
            return

    def values(self, path_or_key) -> dict[str, Any]:
        key = self.key(path_or_key) if isinstance(path_or_key, str) else path_or_key
        found = {}
        try:
            for value in key.values() if key else ():
                try:
                    found[value.name()] = value.value()
                except Exception:
                    continue
        except Exception:
            pass
        return found


def changed(key) -> str | None:
    try:
        return moment(key.timestamp())
    except Exception:
        return None


def words(data: Any) -> str:
    """Text out of the raw bytes that Windows keeps in its lists of recent things."""
    if isinstance(data, bytes):
        end = next((at for at in range(0, len(data) - 1, 2) if data[at:at + 2] == b"\0\0"), len(data) // 2 * 2)
        return data[:end].decode("utf-16-le", "replace")
    return str(data)


def first(value: Any) -> str:
    return str(value[0] if isinstance(value, list) and value else value or "")


def kind_of_hive(hive: Hive) -> str:
    if "select" in hive.top or any(name.startswith("controlset") for name in hive.top):
        return "SYSTEM"
    if {"microsoft", "classes"} <= hive.top or "microsoft" in hive.top:
        return "SOFTWARE"
    if "software" in hive.top:
        return "user"
    if hive.key(r"SAM\Domains\Account\Users") or "sam" in hive.top:
        return "SAM"
    if "root" in hive.top and hive.key(r"Root\InventoryApplicationFile") or hive.key(r"Root\File"):
        return "Amcache"
    return "other"


class RegistryModule(FileModule):
    name = "registry"
    description = "Startup programs, USB sticks, typed addresses and accounts in Windows registry files"

    def fits(self, kind: Kind) -> bool:
        return kind.family == "registry"

    def look(self, path: Path, out: Path, **options) -> dict[str, Any]:
        if recognise(path).family != "registry":
            raise Skip("Not a Windows registry file")
        try:
            hive = Hive(path)
        except ImportError:
            raise Skip("The reader for registry files is missing. Install it with: pip install python-registry") from None
        except Exception as error:
            raise ValueError(f"The registry file is damaged: {error}") from None
        kind = kind_of_hive(hive)
        findings, events, seen = [], [], {}
        readers = {"SYSTEM": self.system, "SOFTWARE": self.software, "user": self.user, "SAM": self.accounts, "Amcache": self.programs_seen}
        if kind in readers:
            seen = readers[kind](hive, findings, events)
        else:
            seen = {"keys": sorted(hive.top)}
        parts = [count(len(value), name.replace("_", " ").rstrip("s"), name.replace("_", " ")) for name, value in seen.items() if isinstance(value, list) and value]
        label = {"user": "Settings of one user", "other": "Registry file"}.get(kind, f"{kind} registry")
        return {"summary": f"{label}: " + (", ".join(parts[:5]) or "nothing of interest"), "hive": kind, **seen, "findings": findings,
                "events": sorted((item for item in events if item["time"]), key=lambda item: item["time"])}

    @staticmethod
    def startup(hive: Hive, prefix: str, findings, events) -> list[dict[str, Any]]:
        found = []
        for name in RUN_KEYS:
            key = hive.key(prefix + name)
            for label, command in hive.values(key).items() if key else ():
                command = short(command, 500)
                found.append({"name": label, "command": command, "key": prefix + name, "time": changed(key)})
                if STRANGE.search(command) or COMMAND.search(command):
                    findings.append(finding(
                        f"{label or 'A program without a name'} starts with Windows from a strange place", "high",
                        f"It runs {command} at every logon. Real programs live in Program Files or System32.", time=changed(key), where=f"{prefix}{name}"))
        for name, usual in USUAL.items():
            value = {key.lower(): text for key, text in hive.values(prefix + WINLOGON).items()}.get(name)
            if value and usual not in str(value).lower().replace("/", "\\").rsplit("\\", 1)[-1] or value and str(value).strip(" ,").count(",") > 0:
                findings.append(finding(f"Windows starts something extra through {name.capitalize()}", "high", f"The setting says {short(value, 200)}. Normally it is only {usual}.", where=prefix + WINLOGON))
        if found:
            events.append(event(max((item["time"] or "" for item in found), default=None) or None, f"The list of startup programs last changed ({count(len(found), 'entry', 'entries')})", "windows"))
        return found

    def user(self, hive: Hive, findings, events) -> dict[str, Any]:
        explorer = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
        typed = [{"address": str(value)} for value in hive.values(r"Software\Microsoft\Internet Explorer\TypedURLs").values()]
        typed += [{"address": str(value)} for value in hive.values(explorer + r"\TypedPaths").values()]
        ran = [{"command": str(value).removesuffix("\\1")} for name, value in hive.values(explorer + r"\RunMRU").items() if name != "MRUList"]
        for item in ran:
            if COMMAND.search(item["command"]):
                findings.append(finding("A command was typed into the Run window", "medium", f"It was: {short(item['command'], 200)}. Some websites talk people into doing this.", time=changed(hive.key(explorer + r"\RunMRU")), where=explorer + r"\RunMRU"))
        searches = [{"text": words(value)} for name, value in hive.values(explorer + r"\WordWheelQuery").items() if name != "MRUListEx"]
        recent = [{"name": words(value)} for name, value in hive.values(explorer + r"\RecentDocs").items() if name != "MRUListEx"]
        used = []
        for guid in hive.keys(explorer + r"\UserAssist"):
            for name, data in hive.values(guid.path().split("\\", 1)[-1] + r"\Count").items():
                if isinstance(data, bytes) and len(data) >= 68:
                    times, last = struct.unpack_from("<I", data, 4)[0], file_time(struct.unpack_from("<Q", data, 60)[0])
                    program = re.sub(r"^\{[0-9A-F-]+\}\\", "", codecs.decode(name, "rot13"), flags=re.I)
                    if last and not program.startswith("UEME_"):
                        used.append({"program": program, "times": times, "last": last})
                        events.append(event(last, f"{program.rsplit(chr(92), 1)[-1]} was opened for the last time", "run", detail=program))
                        if STRANGE.search(program) and re.search(r"\.(exe|scr|bat|cmd|ps1|js|vbs|hta)$", program, re.I):
                            findings.append(finding(f"{program.rsplit(chr(92), 1)[-1]} was started from a strange place", "medium", f"Full path: {short(program, 200)}, opened {count(times, 'time')}.", time=last, where=program))
        remote = [{"computer": key.name(), "user": hive.values(key).get("UsernameHint")} for key in hive.keys(r"Software\Microsoft\Terminal Server Client\Servers")]
        return {"startup_programs": self.startup(hive, "Software\\", findings, events), "programs_used": sorted(used, key=lambda item: item["last"], reverse=True), "typed_addresses": typed,
                "commands_typed": ran, "searches": searches, "recent_files": recent, "remote_desktops": remote}

    def software(self, hive: Hive, findings, events) -> dict[str, Any]:
        info = hive.values(r"Microsoft\Windows NT\CurrentVersion")
        installed = info.get("InstallDate")
        windows = {"name": info.get("ProductName"), "version": info.get("DisplayVersion") or info.get("ReleaseId") or info.get("CSDVersion"), "build": info.get("CurrentBuild"),
                   "owner": info.get("RegisteredOwner"), "installed": moment(installed) if isinstance(installed, int) else None}
        if windows["installed"]:
            events.append(event(windows["installed"], f"{windows['name'] or 'Windows'} was installed", "windows"))
        programs = []
        for place in (r"Microsoft\Windows\CurrentVersion\Uninstall", r"Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
            for key in hive.keys(place):
                values = hive.values(key)
                if values.get("DisplayName"):
                    programs.append({"name": str(values["DisplayName"]), "version": str(values.get("DisplayVersion") or ""), "maker": str(values.get("Publisher") or ""), "time": changed(key)})
                    events.append(event(changed(key), f"{short(values['DisplayName'], 80)} was installed or changed", "windows"))
        networks = []
        for key in hive.keys(r"Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles"):
            values = hive.values(key)
            networks.append({"name": values.get("ProfileName"), "first": self.clock(values.get("DateCreated")), "last": self.clock(values.get("DateLastConnected"))})
        return {"windows": windows, "startup_programs": self.startup(hive, "", findings, events), "installed_programs": programs, "networks": networks}

    @staticmethod
    def clock(data: Any) -> str | None:
        """Windows keeps some dates as eight numbers: year, month, weekday, day, hour, minute, second, thousandth."""
        if not isinstance(data, bytes) or len(data) < 16:
            return None
        year, month, _, day, hour, minute, second, _ = struct.unpack_from("<8H", data)
        try:
            return datetime(year, month, day, hour, minute, second).isoformat()
        except ValueError:
            return None

    def system(self, hive: Hive, findings, events) -> dict[str, Any]:
        number = hive.values("Select").get("Current", 1)
        base = f"ControlSet{number:03d}" if isinstance(number, int) else "ControlSet001"
        stopped = hive.values(base + r"\Control\Windows").get("ShutdownTime")
        computer = {"name": hive.values(base + r"\Control\ComputerName\ComputerName").get("ComputerName"), "time_zone": hive.values(base + r"\Control\TimeZoneInformation").get("TimeZoneKeyName"),
                    "last_shutdown": file_time(int.from_bytes(stopped[:8], "little")) if isinstance(stopped, bytes) else None}
        events.append(event(computer["last_shutdown"], f"{computer['name'] or 'The computer'} was shut down", "windows"))
        sticks = []
        for model in hive.keys(base + r"\Enum\USBSTOR"):
            for device in model.subkeys():
                values = hive.values(device)
                name = str(values.get("FriendlyName") or model.name().replace("&", " "))
                sticks.append({"name": name, "serial": device.name(), "time": changed(device)})
                events.append(event(changed(device), f"The USB device {name} was plugged in", "usb", detail=device.name()))
        services = []
        for key in hive.keys(base + r"\Services"):
            values = hive.values(key)
            program = values.get("ImagePath")
            if isinstance(program, str) and values.get("Type") in (16, 32, 80, 96, 272, 288):
                services.append({"name": key.name(), "program": short(program, 300), "start": {2: "automatic", 3: "on demand", 4: "off"}.get(values.get("Start"), "at boot"), "time": changed(key)})
                if STRANGE.search(program) or COMMAND.search(program):
                    findings.append(finding(f"The service {key.name()} starts from a strange place", "high", f"It runs {short(program, 200)}. Real services live in Program Files or System32.", time=changed(key), where=f"{base}\\Services\\{key.name()}"))
        addresses = []
        for key in hive.keys(base + r"\Services\Tcpip\Parameters\Interfaces"):
            values = hive.values(key)
            address, router, server = (first(values.get("Dhcp" + name) or values.get(name)) for name in ("IPAddress", "DefaultGateway", "NameServer"))
            if address not in ("", "0.0.0.0"):
                addresses.append({"ip": address, "router": router, "dns": server})
        return {"computer": computer, "usb_devices": sticks, "network_addresses": addresses, "services": services}

    @staticmethod
    def accounts(hive: Hive, findings, events) -> dict[str, Any]:
        found = []
        names = {}
        for key in hive.keys(r"SAM\Domains\Account\Users\Names"):
            try:
                names[key.values()[0].value_type() if key.values() else 0] = key.name()
            except Exception:
                names[len(names)] = key.name()
        for key in hive.keys(r"SAM\Domains\Account\Users"):
            data = hive.values(key).get("F")
            if not isinstance(data, bytes) or len(data) < 72:
                continue
            number = int(key.name(), 16)
            last, reset = (file_time(value) for value in (struct.unpack_from("<Q", data, 8)[0], struct.unpack_from("<Q", data, 24)[0]))
            wrong, logins = struct.unpack_from("<HH", data, 64)
            name = names.get(number, f"account {number}")
            found.append({"name": name, "number": number, "last_login": last, "password_set": reset, "wrong_passwords": wrong, "logins": logins, "off": bool(data[56] & 1)})
            events.append(event(last, f"{name} logged in for the last time", "login"))
            events.append(event(reset, f"The password of {name} was set", "account"))
        return {"accounts": found or [{"name": name} for name in names.values()]}

    @staticmethod
    def programs_seen(hive: Hive, findings, events) -> dict[str, Any]:
        found = []
        for key in hive.keys(r"Root\InventoryApplicationFile"):
            values = hive.values(key)
            program = str(values.get("LowerCaseLongPath") or values.get("Name") or "")
            found.append({"program": program, "sha1": str(values.get("FileId") or "")[4:] or None, "maker": str(values.get("Publisher") or ""), "time": changed(key)})
            if STRANGE.search(program) and not values.get("Publisher"):
                findings.append(finding(f"{program.rsplit(chr(92), 1)[-1]} ran from a strange place", "medium", f"Full path: {short(program, 200)}. No maker is named.", time=changed(key), where=program))
        return {"programs_seen": found}
