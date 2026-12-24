from __future__ import annotations

import re
import xml.etree.ElementTree as ElementTree
from collections import Counter, defaultdict
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, event, finding, moment, short
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.strings import COMMAND, unpack_base64
from eviforge.modules.values import is_outside

SPACE = re.compile(r"\{http://schemas\.microsoft\.com/win/2004/08/events/event\}")
LOGON = {"2": "at the keyboard", "3": "over the network", "4": "as a scheduled task", "5": "as a service", "7": "by unlocking the screen", "8": "with a plain text password",
         "9": "with other credentials", "10": "with Remote Desktop", "11": "with a cached password"}
STRANGE = re.compile(r"\\(temp|tmp|public|perflogs|downloads|\$recycle\.bin)\\|\\(roaming|local|programdata|users)\\[^\\]+\.(exe|dll|scr|bat|cmd|ps1|js|vbs|hta|tmp)\b|^\\\\", re.I)
ENCODED = re.compile(r"-e(?:nc?|ncodedcommand)?\s+([A-Za-z0-9+/=]{20,})", re.I)
MEANING = {
    1100: "The event log service stopped", 1102: "The security log was cleared", 104: "A log was cleared",
    4624: "{TargetUserName} logged on {how}{where}", 4625: "A logon as {TargetUserName} failed{where}", 4634: "{TargetUserName} logged off", 4647: "{TargetUserName} logged off",
    4648: "{SubjectUserName} used the account {TargetUserName}", 4672: "{SubjectUserName} got administrator rights", 4688: "{SubjectUserName} started {program}",
    4697: "The service {ServiceName} was installed", 4698: "The task {TaskName} was scheduled", 4702: "The task {TaskName} was changed", 4699: "The task {TaskName} was deleted",
    4720: "The account {TargetUserName} was created", 4722: "The account {TargetUserName} was switched on", 4724: "The password of {TargetUserName} was reset",
    4725: "The account {TargetUserName} was switched off", 4726: "The account {TargetUserName} was deleted", 4728: "{member} joined the group {TargetUserName}", 4732: "{member} joined the group {TargetUserName}",
    4738: "The account {TargetUserName} was changed", 4740: "The account {TargetUserName} was locked", 4776: "{Workstation} checked the password of {TargetUserName}",
    5140: "{SubjectUserName} opened the share {ShareName}{where}", 5145: "{SubjectUserName} opened {RelativeTargetName} on {ShareName}{where}",
    7045: "The service {ServiceName} was installed", 7034: "The service {param1} crashed", 7036: "The service {param1} is now {param2}", 7040: "The start of the service {param1} was changed",
    6005: "Windows started", 6006: "Windows shut down", 6008: "Windows was switched off without shutting down", 6013: "Windows reports its running time", 1074: "{param7} asked for a restart", 41: "Windows restarted without shutting down",
    1149: "{Param1} opened Remote Desktop{where}", 21: "{User} signed in with Remote Desktop{where}", 4104: "PowerShell ran a script", 400: "PowerShell started", 1116: "Defender found {Threat Name}", 1117: "Defender dealt with {Threat Name}",
    1: "{User} started {program}", 3: "{program} connected to {DestinationIp}", 11: "{program} wrote {TargetFilename}", 13: "{program} changed {TargetObject}", 22: "{program} looked up {QueryName}",
}
SYSMON = {1, 3, 11, 13, 22}
LOUD = {1102, 104, 4624, 4625, 4648, 4697, 4698, 4720, 4724, 4726, 4728, 4732, 4740, 7045, 6005, 6006, 6008, 1149, 4104, 1116, 1117, 4688, 1, 21}


class Blank(dict):
    def __missing__(self, key):
        return "someone" if "User" in key else "something"


def flatten(xml: str) -> dict[str, Any] | None:
    try:
        root = ElementTree.fromstring(SPACE.sub("", xml.replace(' xmlns="http://schemas.microsoft.com/win/2004/08/events/event"', "")))
    except ElementTree.ParseError:
        return None
    system = root.find("System")
    if system is None:
        return None

    def text(name: str) -> str:
        return (system.findtext(name) or "").strip()

    created, provider = system.find("TimeCreated"), system.find("Provider")
    data = {}
    for number, item in enumerate(root.iterfind("./EventData/Data"), 1):
        data[item.get("Name") or f"param{number}"] = (item.text or "").strip()
    for item in root.iterfind("./UserData//*"):
        if item.text and item.text.strip():
            data[SPACE.sub("", item.tag).split("}")[-1]] = item.text.strip()
    stamp = (created.get("SystemTime") or "") if created is not None else ""
    return {"id": int(text("EventID") or 0), "record": int(text("EventRecordID") or 0), "time": when(stamp), "channel": text("Channel"),
            "provider": provider.get("Name") if provider is not None else None, "computer": text("Computer"), "data": data}


def when(text: str) -> str | None:
    text = text.replace(" ", "T").rstrip("Z")
    try:
        return moment(datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text)))
    except ValueError:
        return None


def told(entry: dict[str, Any]) -> str:
    """An event in words. Only the ones with a known number get a sentence."""
    data, number = entry["data"], entry["id"]
    pattern = MEANING.get(number)
    if not pattern or (number in SYSMON and "Sysmon" not in (entry["provider"] or "")) or (number == 21 and "TerminalServices" not in (entry["provider"] or "")):
        return f"Event {number} from {entry['provider'] or entry['channel'] or 'Windows'}"
    address = data.get("IpAddress") or data.get("Address") or data.get("Param3") or ""
    extra = {"where": f" from {address}" if address not in ("", "-", "::1", "127.0.0.1", "LOCAL") else "", "how": LOGON.get(data.get("LogonType", ""), "").strip(),
             "program": (data.get("NewProcessName") or data.get("Image") or "a program").rsplit("\\", 1)[-1],
             "member": data.get("MemberName") if data.get("MemberName", "-") != "-" else data.get("MemberSid", "someone")}
    known = {key: value.rsplit("\\", 1)[-1] if key == "User" else value for key, value in data.items() if value and value != "-"}
    return short(pattern.format_map(Blank(known | extra)), 160)


def is_person(name: str) -> bool:
    return bool(name) and not name.endswith("$") and name.upper() not in {"-", "SYSTEM", "ANONYMOUS LOGON", "LOCAL SERVICE", "NETWORK SERVICE"} and not name.upper().startswith(("DWM-", "UMFD-"))


def judge(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    found, wrong, good, scripts = [], defaultdict(list), defaultdict(list), []
    names = {entry["data"].get("TargetSid"): entry["data"].get("TargetUserName") for entry in entries if entry["id"] in (4720, 4722, 4738) or entry["id"] == 4624 and is_person(entry["data"].get("TargetUserName", ""))}
    for entry in entries:
        data, number, time = entry["data"], entry["id"], entry["time"]
        address = data.get("IpAddress", "-")
        if number in (1102, 104):
            who = data.get("SubjectUserName") or "someone"
            found.append(finding(f"{who} cleared the {entry['data'].get('Channel') or entry['channel'] or 'event'} log", "high", "Nobody needs to do that in normal work. Whatever happened before is missing here.", time=time, where=f"record {entry['record']}"))
        elif number == 4625:
            wrong[address if address not in ("-", "") else data.get("WorkstationName") or "this computer"].append(entry)
        elif number == 4624 and is_person(data.get("TargetUserName", "")):
            good[address if address not in ("-", "") else data.get("WorkstationName") or "this computer"].append(entry)
            if data.get("LogonType") == "10" and is_outside(address):
                found.append(finding(f"{data['TargetUserName']} came in with Remote Desktop from the internet", "high", f"The address was {address}. Remote Desktop should not be open to the world.", time=time, where=address))
        elif number in (4697, 7045):
            program = data.get("ImagePath") or data.get("ServiceFileName") or ""
            if re.search(r"psexe|\\ADMIN\$", program + data.get("ServiceName", ""), re.I):
                found.append(finding("Someone controlled this computer from another one", "high", f"The service {data.get('ServiceName', '?')} belongs to PsExec, a tool that runs commands on other computers.", time=time, where=short(program, 200)))
            elif STRANGE.search(program) or COMMAND.search(program):
                found.append(finding(f"The service {data.get('ServiceName', '?')} starts from a strange place", "high", f"It runs {short(program, 200)}. Real services live in Program Files or System32.", time=time, where=short(program, 200)))
        elif number == 4720:
            found.append(finding(f"The account {data.get('TargetUserName', '?')} was created", "medium", f"By {data.get('SubjectUserName', 'someone')}. Intruders add accounts to come back later.", time=time, where=data.get("TargetUserName")))
        elif number in (4728, 4732) and re.search(r"admin", data.get("TargetUserName", ""), re.I):
            member = names.get(data.get("MemberSid")) or data.get("MemberSid") or "Someone"
            found.append(finding(f"{member} joined the group {data['TargetUserName']}", "high", f"Added by {data.get('SubjectUserName', 'someone')}. Members of this group can change everything.", time=time, where=data.get("MemberSid")))
        elif number == 4698 and (COMMAND.search(data.get("TaskContent", "")) or STRANGE.search(data.get("TaskContent", ""))):
            found.append(finding(f"The scheduled task {data.get('TaskName', '?')} runs something odd", "high", f"It was made by {data.get('SubjectUserName', 'someone')}. Tasks survive a restart.", time=time, where=data.get("TaskName")))
        elif number == 1116:
            found.append(finding(f"Defender found {data.get('Threat Name', 'malware')}", "high", f"In {data.get('Path', 'an unknown place')}.", time=time, where=data.get("Path")))
        line = data.get("CommandLine") or data.get("ScriptBlockText") or (data.get("ProcessCommandLine") if number == 4688 else "") or ""
        if number in (1, 4688, 4104) and line:
            hidden = ENCODED.search(line)
            meaning = unpack_base64(hidden[1]) if hidden else None
            if hidden or re.search(r"DownloadString|FromBase64String|\bIEX\b|Net\.WebClient|-w(indowstyle)?\s+hidden", line, re.I):
                scripts.append((entry, meaning or line))
    if scripts:
        entry, line = scripts[0]
        found.append(finding(f"PowerShell or a program ran {count(len(scripts), 'hidden or downloaded command')}", "high", f"The first one says: {short(line, 300)}", time=entry["time"], where=f"record {entry['record']}"))
    for source, tries in wrong.items():
        if len(tries) < 8:
            continue
        users = Counter(item["data"].get("TargetUserName", "?") for item in tries)
        start = tries[0]["time"] or ""
        inside = next((item for item in good.get(source, []) if (item["time"] or "") >= start), None)
        whom = users.most_common(1)[0][0] if len(users) == 1 else count(len(users), "account")
        if inside:
            found.append(finding(f"{source} got in as {inside['data']['TargetUserName']} after {count(len(tries), 'wrong password')}", "critical", f"The guessing on {whom} started at {start[:19]}.", time=inside["time"], where=source))
        else:
            found.append(finding(f"{source} tried {count(len(tries), 'password')} on {whom}", "medium", f"From {start[:19]} to {(tries[-1]['time'] or '')[:19]}, without success in this log.", time=start or None, where=source))
    return found


def records(path: Path) -> Iterator[str | None]:
    """Every record as XML, or None for a damaged one. The slow reader is for places without the fast one, such as a browser."""
    try:
        from evtx import PyEvtxParser
    except ImportError:
        try:
            from Evtx.Evtx import Evtx
        except ImportError:
            raise Skip("The reader for event logs is missing. Install it with: pip install evtx") from None
        with Evtx(str(path)) as log:
            for record in log.records():
                try:
                    yield record.xml()
                except Exception:
                    yield None
        return
    log = PyEvtxParser(str(path)).records()
    while True:
        try:
            yield next(log)["data"]
        except StopIteration:
            return
        except RuntimeError:
            yield None


class EvtxModule(FileModule):
    name = "evtx"
    description = "Windows event logs in words: logons, services, cleared logs, PowerShell"

    def fits(self, kind: Kind) -> bool:
        return kind.family == "eventlog"

    def look(self, path: Path, out: Path, max_records: int = 200_000, **options) -> dict[str, Any]:
        if recognise(path).family != "eventlog":
            raise Skip("Not a Windows event log")
        entries, broken = [], 0
        for number, xml in enumerate(records(path)):
            if number >= int(max_records):
                break
            entry = flatten(xml) if xml else None
            if entry:
                entries.append(entry)
            else:
                broken += 1
        if not entries and not broken:
            raise Skip("The event log is empty")
        entries.sort(key=lambda entry: (entry["time"] or "", entry["record"]))
        for entry in entries:
            entry["text"] = told(entry)
        loud = [entry for entry in entries if entry["id"] in LOUD and not (entry["id"] == 4624 and not is_person(entry["data"].get("TargetUserName", "")))]
        findings = judge(entries)
        span = f", {entries[0]['time'][:10]} to {entries[-1]['time'][:10]}" if entries and entries[0]["time"] else ""
        return {"summary": f"{count(len(entries), 'event')}{span}", "events_count": len(entries), "unreadable": broken, "limit_reached": len(entries) + broken >= int(max_records),
                "computers": sorted({entry["computer"] for entry in entries if entry["computer"]}), "kinds": [{"id": number, "count": times, "text": told(next(e for e in entries if e["id"] == number))} for number, times in Counter(entry["id"] for entry in entries).most_common(60)],
                "records": entries[:20_000], "findings": findings, "events": [event(entry["time"], entry["text"], "windows") for entry in loud[:3000]]}
