from __future__ import annotations

import bz2
import gzip
import lzma
import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from eviforge.modules.base import FileModule, Skip, count, event, finding, moment, short
from eviforge.modules.kinds import Kind
from eviforge.modules.values import is_outside

MONTHS = {name: number for number, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
SYSLOG = re.compile(r"^(?:<\d+>\d? ?)?(?:([A-Z][a-z]{2}) +(\d+) (\d\d):(\d\d):(\d\d)|(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)) (\S+) ([\w./()-]+?)(?:\[\d+\])?: (.*)$")
ACCESS = re.compile(r'^(\S+) \S+ (\S+) \[(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-]\d\d)(\d\d)\] "([A-Z]+) (\S+)(?: [^"]*)?" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?')
FAILED = re.compile(r"(?:Failed (?:password|publickey|keyboard-interactive/pam)|Invalid user) ?(?:for )?(?:invalid user )?(\S*) from (\S+)|authentication failure;.*rhost=(\S+)(?:\s+user=(\S+))?")
ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+)")
SUDO = re.compile(r"^\s*(\S+) : (?:(.*?) ; )?TTY=.*?USER=(\S+) ;.*?COMMAND=(.*)$")
NEW_USER = re.compile(r"new user: name=([^,\s]+)")
GROUP = re.compile(r"add '([^']+)' to group '(sudo|wheel|admin|root|docker)'")
ATTACKS = {
    "SQL injection": re.compile(r"union(\s|/\*.*?\*/|\+)+(all\s+)?select|['\"]\s*(or|and)\s+['\"]?\w+['\"]?\s*(=|like)|;\s*(drop|insert|update)\s|sleep\s*\(\s*\d|benchmark\s*\(|information_schema|waitfor\s+delay|order\s+by\s+\d{2,}", re.I),
    "path traversal": re.compile(r"(\.\.[/\\]){2,}|/etc/(passwd|shadow)|win\.ini|/proc/self|\x00", re.I),
    "cross-site scripting": re.compile(r"<\s*script|javascript:|on(error|load|mouseover|focus)\s*=|<\s*(svg|iframe|img)\b[^>]*(on\w+|src)\s*=", re.I),
    "command injection": re.compile(r"[;|&`]\s*(id|cat|ls|wget|curl|nc|bash|sh|whoami|ping|uname)\b|\$\((id|cat|curl|wget|whoami)", re.I),
    "server-side request forgery": re.compile(r"[?&][\w-]*(url|uri|dest|target|proxy|feed|host|path|next)[\w-]*=\s*(https?:)?//(127\.|localhost|0\.0\.0\.0|169\.254\.|10\.|192\.168\.|\[::1\])", re.I),
    "Log4Shell": re.compile(r"\$\{(jndi|lower|upper|::-|env):", re.I),
}
SCANNERS = re.compile(r"sqlmap|nikto|nmap|gobuster|dirbuster|dirb\b|ffuf|wpscan|nuclei|masscan|zgrab|acunetix|nessus|openvas|feroxbuster|hydra|wfuzz|whatweb|arachni|w3af", re.I)
SHELLS = re.compile(r"/(uploads?|images?|files?|media|tmp|cache)/[^?]*\.(php\d?|phtml|jsp|aspx?)\b", re.I)
OPENERS = {b"\x1f\x8b": gzip.open, b"BZ": bz2.open, b"\xfd7": lzma.open}
WINDOW = timedelta(minutes=10)


def lines_of(path: Path) -> Iterator[str]:
    with path.open("rb") as file:
        start = file.read(2)
    try:
        with OPENERS.get(start, open)(path, "rb") as file:
            for raw in file:
                yield raw[:20_000].decode("utf-8", "replace").rstrip("\r\n")
    except (OSError, EOFError, lzma.LZMAError):
        return


def syslog_time(match: re.Match, last: datetime) -> datetime | None:
    """Old syslog leaves out the year. The newest one that has this day and is not after the file itself has to be right."""
    try:
        if match[6]:
            date = datetime.fromisoformat(match[6].replace(",", "."))
            return date.astimezone(timezone.utc) if date.tzinfo else date.replace(tzinfo=timezone.utc)
        parts = MONTHS[match[1]], int(match[2]), int(match[3]), int(match[4]), int(match[5])
        every = 4 if parts[:2] == (2, 29) else 1
        date = datetime(last.year - last.year % every, *parts, tzinfo=timezone.utc)
        return date if date - last <= timedelta(days=2) else date.replace(year=date.year - every)
    except (KeyError, OverflowError, ValueError):
        return None


class LogsModule(FileModule):
    name = "logs"
    description = "Break-in attempts in the logs of Linux and of web servers"

    def fits(self, kind: Kind) -> bool:
        return kind.family == "log"

    def look(self, path: Path, out: Path, max_lines: int = 5_000_000, **options) -> dict[str, Any]:
        changed = moment(path.stat().st_mtime)
        last = datetime.fromisoformat(changed) if changed else datetime.now(timezone.utc)
        system, web, total, guessed = [], [], 0, False
        for total, line in enumerate(lines_of(path), 1):
            if total > max_lines:
                break
            if match := ACCESS.match(line):
                web.append(match)
            elif match := SYSLOG.match(line):
                system.append((syslog_time(match, last), match[7], match[8], match[9]))
                guessed = guessed or not changed and bool(match[1])
        if not system and not web:
            raise Skip("No lines of a log that this module knows")
        findings, events, seen = [], [], {}
        if system:
            seen["system"] = self.system(system, findings, events)
        if web:
            seen["web"] = self.web(web, findings, events)
        if guessed:
            findings.append(finding("The year in this log is a guess", "low", "The lines leave out the year, and the date of the file, which would tell it, is impossible. "
                                    "So the newest year that fits was taken. Such a date means damage, or somebody who changed it.", where=path.name))
        known = len(system) + len(web)
        summary = f"{count(total, 'line')}, {count(len(findings), 'thing')} worth a look" if findings else f"{count(total, 'line')}, nothing unusual"
        return {"summary": summary, "lines": total, "understood": known, **seen, "findings": findings, "events": sorted(events, key=lambda item: item["time"] or "")}

    @staticmethod
    def system(lines, findings, events) -> dict[str, Any]:
        failed: dict[str, list[tuple[datetime | None, str]]] = defaultdict(list)
        logins, commands, programs = [], [], Counter()
        for time, host, program, text in lines:
            program = program.split("(")[0]
            programs[program] += 1
            if match := ACCEPTED.search(text):
                logins.append({"time": moment(time), "user": match[2], "from": match[3], "with": match[1], "at": time})
                events.append(event(moment(time), f"{match[2]} logged in from {match[3]} with a {match[1]}", "login"))
            elif match := FAILED.search(text):
                failed[match[2] or match[3] or "this computer"].append((time, match[1] or match[4] or "unknown"))
            elif program == "sudo" and (match := SUDO.match(text)):
                refused = bool(match[2] and ("incorrect" in match[2] or "NOT" in match[2]))
                commands.append({"time": moment(time), "user": match[1], "as": match[3], "command": match[4], "refused": refused, "at": time})
                events.append(event(moment(time), f"{match[1]} {'was refused' if refused else 'ran'} as {match[3]}: {short(match[4], 90)}", "run"))
            elif match := NEW_USER.search(text):
                events.append(event(moment(time), f"The account {match[1]} was created on {host}", "account"))
                findings.append(finding(f"The account {match[1]} was created", "medium", f"Check who asked for it. Intruders add accounts to come back later. Host: {host}.", time=moment(time), where=match[1]))
            elif match := GROUP.search(text):
                events.append(event(moment(time), f"{match[1]} joined the group {match[2]}", "account"))
                findings.append(finding(f"{match[1]} became an administrator", "high", f"The account was added to the group {match[2]}.", time=moment(time), where=match[1]))
        guessing = []
        for source, tries in failed.items():
            users = Counter(user for _, user in tries)
            times = sorted(time for time, _ in tries if time)
            entry = {"from": source, "wrong_passwords": len(tries), "accounts": [user for user, _ in users.most_common(10)],
                     "first": moment(times[0]) if times else None, "last": moment(times[-1]) if times else None}
            guessing.append(entry)
            if len(tries) >= 5:
                events.append(event(entry["first"], f"{source} starts guessing passwords", "attack"))
            if len(tries) < 8:
                continue
            whom = users.most_common(1)[0][0] if len(users) == 1 else count(len(users), "account")
            inside = next((login for login in logins if login["from"] == source and login["at"] and times and login["at"] >= times[0]), None)
            if inside:
                before = sum(1 for time, _ in tries if time and time <= inside["at"])
                after = [item for item in commands if item["user"] == inside["user"] and item["at"] and timedelta(0) <= item["at"] - inside["at"] <= timedelta(hours=6)]
                more = f" Then {inside['user']} ran as {after[0]['as']}: {short(after[0]['command'], 100)}" if after else ""
                findings.append(finding(
                    f"{source} got in as {inside['user']} after {count(before, 'wrong password')}", "critical",
                    f"The guessing started at {entry['first'][11:19]} and worked at {inside['time'][11:19]}.{more}", time=inside["time"], where=source))
            else:
                findings.append(finding(
                    f"{source} tried {count(len(tries), 'password')} on {whom}", "medium" if is_outside(source) else "high",
                    f"It never got in, at least not in this file. It went on from {entry['first']} to {entry['last']}." if times else "It never got in.", time=entry["first"], where=source))
        for item in logins + commands:
            item.pop("at")
        return {"logins": logins[:2000], "commands": commands[:2000], "guessing": sorted(guessing, key=lambda item: -item["wrong_passwords"])[:200], "programs": dict(programs.most_common(30))}

    @staticmethod
    def web(lines, findings, events) -> dict[str, Any]:
        visitors, answers, pages = Counter(), Counter(), Counter()
        attacks: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        missing: dict[str, list[datetime]] = defaultdict(list)
        tools: dict[tuple[str, str], int] = Counter()
        shells = {}
        first = last = None
        for match in lines:
            source, method, status = match[1], match[11], int(match[13])
            try:
                time = datetime(int(match[5]), MONTHS[match[4]], int(match[3]), int(match[6]), int(match[7]), int(match[8]), tzinfo=timezone(timedelta(hours=int(match[9]), minutes=int(match[9][0] + match[10]))))
            except (KeyError, ValueError):
                continue
            first, last = min(first or time, time), max(last or time, time)
            address = unquote_plus(unquote_plus(match[12]))
            visitors[source] += 1
            answers[status] += 1
            pages[match[12].split("?")[0]] += 1
            agent = match[16] or ""
            if tool := SCANNERS.search(agent):
                tools[source, tool.group().lower()] += 1
            for name, pattern in ATTACKS.items():
                if pattern.search(address) or pattern.search(agent) or pattern.search(match[15] or ""):
                    attacks[source, name].append({"time": moment(time), "status": status, "method": method, "address": short(address, 300)})
                    break
            if status == 404:
                missing[source].append(time)
            if status == 200 and SHELLS.search(address):
                shells.setdefault((source, address.split("?")[0]), {"time": moment(time), "method": method, "address": short(address, 300)})
        for (source, name), tries in attacks.items():
            worked = [item for item in tries if 200 <= item["status"] < 300]
            example = (worked or tries)[0]
            why = f"For example {example['method']} {example['address']}, answered with {example['status']}."
            why += f" {count(len(worked), 'attempt')} got a normal answer, so check those first." if worked else " None of them got a normal answer."
            findings.append(finding(f"{source} tried {name} {count(len(tries), 'time')}", "high" if worked else "medium", why, time=tries[0]["time"], where=example["address"]))
            events.append(event(tries[0]["time"], f"{source} starts trying {name}", "attack"))
        for (source, tool), times in tools.items():
            findings.append(finding(f"{source} scanned the site with {tool}", "medium", f"The tool gave its name in {count(times, 'request')}.", where=source))
        for source, times in missing.items():
            if len(times) >= 60 and times[min(len(times), 60) - 1] - times[0] <= WINDOW and not any(key[0] == source for key in tools):
                findings.append(finding(f"{source} searched for hidden pages", "medium", f"It asked for {count(len(times), 'page')} that do not exist.", time=moment(times[0]), where=source))
        for (source, address), item in shells.items():
            findings.append(finding(
                f"A script answers in an upload folder: {short(address, 60)}", "critical" if item["method"] == "POST" else "high",
                f"{source} sent {item['method']} {item['address']} and got a normal answer. Pictures belong in such a folder, programs do not.", time=item["time"], where=address))
        events.append(event(moment(first), "The web server log starts", "file"))
        events.append(event(moment(last), "The web server log ends", "file"))
        return {"requests": sum(visitors.values()), "first": moment(first), "last": moment(last), "visitors": visitors.most_common(100), "answers": sorted(answers.items()),
                "pages": pages.most_common(100), "attacks": [{"from": source, "what": name, "tries": len(tries), "examples": tries[:20]} for (source, name), tries in attacks.items()]}
