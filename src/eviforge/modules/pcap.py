from __future__ import annotations

import base64
import gzip
import hashlib
import re
import zlib
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
from typing import Any
from urllib.parse import parse_qsl

from eviforge.modules.base import FileModule, Skip, count, event, finding, moment, short
from eviforge.modules.bulk import masked
from eviforge.modules.kinds import Kind, recognise
from eviforge.modules.packets import (
    ACK, ARP, RST, SYN, TCP, TOTAL_LIMIT, UDP, NotACapture, Talk, arrived, client_hello, dns, ip_part, network_part, packets,
)
from eviforge.modules.values import is_outside

REQUEST = re.compile(rb"(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|PROPFIND) (\S{1,8000}) HTTP/1\.[01]\r\n")
ANSWER = re.compile(rb"HTTP/1\.[01] (\d{3})[^\r\n]*\r\n")
PASSWORDS = re.compile(r"pass|pwd|passwd|password|secret|pin", re.I)
PLAIN_LOGIN = re.compile(rb"USER ([^\r\n]{1,100})\r\n(?:.{0,200}?)PASS ([^\r\n]{1,100})\r\n", re.S | re.I)
IMAP_LOGIN = re.compile(rb"^\S+ LOGIN \"?([^\s\"]+)\"? \"?([^\s\"]+)\"?\r\n", re.M | re.I)
MAIL_LOGIN = re.compile(rb"AUTH (?:PLAIN ([A-Za-z0-9+/=]+)|LOGIN\r\n([A-Za-z0-9+/=]+)\r\n([A-Za-z0-9+/=]+))\r\n", re.I)
TELNET = re.compile(rb"\xff[\xfb-\xfe].|\xff\xfa.*?\xff\xf0|\xff.", re.S)
SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "mail", 53: "DNS", 80: "web", 110: "mail", 123: "time", 143: "mail", 443: "secure web", 445: "Windows files", 587: "mail",
            3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 8080: "web"}
WORTH_SAVING = {"program", "archive", "office", "pdf", "script", "shortcut", "disk", "image", "unknown", "database"}
FILE_LIMIT, SAVE_LIMIT = 300, 200 << 20
KNOCKS = 15


def headers_of(block: bytes) -> dict[str, str]:
    lines = block.decode("latin-1").split("\r\n")
    return {name.strip().lower(): value.strip() for name, _, value in (line.partition(":") for line in lines) if value}


def body_of(data: bytes, at: int, headers: dict[str, str], ends: bool) -> tuple[bytes, int]:
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = bytearray()
        while True:
            line = data.find(b"\r\n", at)
            try:
                size = int(data[at:line].split(b";")[0], 16) if 0 <= line < at + 100 else 0
            except ValueError:
                size = 0
            if not size:
                return bytes(body), max(line, at) + 4
            body += data[line + 2:line + 2 + size]
            at = line + 4 + size
    size = headers.get("content-length", "")
    if size.isdigit():
        return data[at:at + int(size)], at + int(size)
    return (data[at:], len(data)) if ends else (b"", at)


def unpacked(body: bytes, headers: dict[str, str]) -> bytes:
    try:
        if "gzip" in headers.get("content-encoding", ""):
            return zlib.decompressobj(31).decompress(body, SAVE_LIMIT)
        if "deflate" in headers.get("content-encoding", ""):
            return zlib.decompressobj().decompress(body, SAVE_LIMIT)
    except (zlib.error, gzip.BadGzipFile):
        pass
    return body


def read_web(talk: Talk) -> tuple[list[dict[str, Any]], list[tuple[dict[str, Any], bytes]]]:
    """The requests of a conversation with their answers, and the contents that were delivered."""
    asked, places, times = talk.out.joined()
    given, _, _ = talk.back.joined()
    found, contents, at = [], [], 0
    while match := REQUEST.search(asked, at):
        end = asked.find(b"\r\n\r\n", match.end() - 2)
        headers = headers_of(asked[match.end():end if end > 0 else len(asked)])
        body, at = body_of(asked, end + 4, headers, False) if end > 0 else (b"", len(asked))
        host = headers.get("host", talk.server)
        found.append({"time": moment(arrived(places, times, match.start())), "from": talk.client, "to": talk.server, "method": match[1].decode(), "host": host,
                      "address": f"http://{host}{match[2].decode('latin-1')}" if match[2].startswith(b"/") else match[2].decode("latin-1"),
                      "program": headers.get("user-agent"), "sent": len(body), "status": None, "type": None, "size": None, "headers": headers, "body": body[:4000]})
        at = max(at, match.end())
    at = 0
    for request in found:
        match = ANSWER.search(given, at)
        while match and match[1].startswith(b"1"):
            match = ANSWER.search(given, match.end())
        if not match:
            break
        end = given.find(b"\r\n\r\n", match.end() - 2)
        if end < 0:
            break
        headers = headers_of(given[match.end():end])
        empty = request["method"] == "HEAD" or match[1] in (b"204", b"304")
        body, at = (b"", end + 4) if empty else body_of(given, end + 4, headers, True)
        request.update(status=int(match[1]), type=headers.get("content-type"), size=len(body))
        if body:
            contents.append((request, unpacked(body, headers)))
    return found, contents


def logins_in(talk: Talk, requests: list[dict[str, Any]]) -> list[dict[str, str]]:
    found = []

    def add(service: str, user: bytes | str, password: bytes | str) -> None:
        user, password = (text.decode("latin-1") if isinstance(text, bytes) else text for text in (user, password))
        found.append({"service": service, "user": user, "password": masked(password), "from": talk.client, "to": talk.server, "time": moment(talk.first)})

    for request in requests:
        kind, _, value = request["headers"].get("authorization", "").partition(" ")
        if kind.lower() == "basic":
            try:
                user, _, password = base64.b64decode(value).decode("latin-1").partition(":")
                add(f"web ({request['host']})", user, password)
            except ValueError:
                pass
        if request["method"] == "POST" and b"=" in request["body"][:4000]:
            fields = dict(parse_qsl(request["body"].decode("latin-1")))
            secret = next((name for name in fields if PASSWORDS.search(name)), None)
            if secret:
                user = next((value for name, value in fields.items() if re.search(r"user|login|mail|name", name, re.I) and name != secret), "unknown")
                add(f"web ({request['host']})", user, fields[secret])
    if talk.server_port == 23 and b"assword:" in (screen := talk.back.joined()[0]):
        typed = TELNET.sub(b"", talk.out.joined()[0]).replace(b"\0", b"").replace(b"\n", b"\r")
        lines = [line for line in typed.split(b"\r") if line]
        if b"ogin:" in screen and len(lines) > 1:
            add("Telnet", lines[0], lines[1])
    if not requests and talk.server_port in {21, 25, 110, 143, 587, 2525}:
        text = talk.out.joined()[0][:100_000]
        for pattern in (PLAIN_LOGIN, IMAP_LOGIN):
            for match in pattern.finditer(text):
                add(SERVICES.get(talk.server_port, "mail"), match[1], match[2])
        for match in MAIL_LOGIN.finditer(text):
            try:
                if match[1]:
                    _, user, password = base64.b64decode(match[1]).split(b"\0", 2)
                else:
                    user, password = base64.b64decode(match[2]), base64.b64decode(match[3])
                add("mail", user, password)
            except ValueError:
                pass
    return found


def rhythm(times: list[float]) -> float | None:
    """The steady gap between calls in seconds, or None when a person seems to make them."""
    starts = sorted(times)
    gaps = [b - a for a, b in zip(starts, starts[1:]) if b - a > 0.5]
    if len(gaps) < 5:
        return None
    usual = median(gaps)
    steady = sum(abs(gap - usual) <= max(0.15 * usual, 0.5) for gap in gaps)
    return usual if usual >= 2 and steady >= 0.8 * len(gaps) else None


def spoken(seconds: float) -> str:
    return count(round(seconds), "second") if seconds < 120 else count(round(seconds / 60), "minute")


class PcapModule(FileModule):
    name = "pcap"
    description = "Who talked to whom, what was looked up, sent, downloaded or scanned"

    def fits(self, kind: Kind) -> bool:
        return kind.family == "capture"

    def look(self, path: Path, out: Path, max_packets: int = 3_000_000, **options) -> dict[str, Any]:
        talks: dict[tuple, Talk] = {}
        protocols, machines, lookups, answers = Counter(), Counter(), [], {}
        owners: dict[str, set[str]] = defaultdict(set)
        total = volume = kept = 0
        first = last = None
        try:
            for time, link, data in packets(path):
                if total >= max_packets:
                    break
                total += 1
                volume += len(data)
                if time:
                    first, last = min(first or time, time), max(last or time, time)
                kind, at = network_part(link, data)
                if kind == ARP and data[at + 6:at + 8] == b"\0\2" and len(data) >= at + 18:
                    owners[".".join(map(str, data[at + 14:at + 18]))].add(data[at + 8:at + 14].hex(":"))
                    protocols["ARP"] += 1
                    continue
                packet = ip_part(kind, data, at)
                if not packet:
                    protocols["ARP" if kind == ARP else "other"] += 1
                    continue
                source, target, protocol, content = packet
                machines[source] += len(data)
                machines[target] += len(data)
                if protocol not in (TCP, UDP) or len(content) < 8:
                    protocols[{1: "ICMP", 58: "ICMP", 2: "IGMP"}.get(protocol, f"IP {protocol}")] += 1
                    continue
                name = "TCP" if protocol == TCP else "UDP"
                protocols[name] += 1
                from_port, to_port = int.from_bytes(content[:2]), int.from_bytes(content[2:4])
                key, back = (name, source, from_port, target, to_port), (name, target, to_port, source, from_port)
                flags = content[13] if protocol == TCP and len(content) >= 20 else 0
                payload = content[(content[12] >> 4) * 4:] if protocol == TCP and len(content) >= 20 else content[8:]
                if back in talks and not (flags & SYN and not flags & ACK):
                    talk, forward = talks[back], False
                else:
                    talk, forward = talks.get(key), True
                    if talk is None:
                        turned = name == "TCP" and flags & SYN and flags & ACK or (not flags & SYN and from_port < 1024 <= to_port)
                        if turned:
                            talk, forward = Talk(name, target, to_port, source, from_port, time), False
                            talks[back] = talk
                        else:
                            talk = talks[key] = Talk(name, source, from_port, target, to_port, time)
                talk.last, talk.packets = time, talk.packets + 1
                if forward:
                    talk.sent += len(payload)
                    talk.asked |= bool(flags & SYN)
                else:
                    talk.received += len(payload)
                    talk.answered |= bool(flags & SYN) or bool(payload)
                    talk.refused |= bool(flags & RST)
                if protocol == TCP and payload and kept < TOTAL_LIMIT:
                    kept += len(payload)
                    (talk.out if forward else talk.back).add(int.from_bytes(content[4:8]), time, payload)
                elif protocol == UDP and 53 in (from_port, to_port) and (message := dns(payload)):
                    if message["answer"]:
                        answers[target, message["id"], message["name"]] = message
                    else:
                        lookups.append({"time": moment(time), "from": source, "name": message["name"], "id": message["id"]})
        except NotACapture as reason:
            raise Skip(str(reason)) from None
        if not total:
            raise Skip("The capture is empty")
        return self.report(path, out, talks, protocols, machines, lookups, answers, owners, total, volume, first, last)

    def report(self, path, out, talks, protocols, machines, lookups, answers, owners, total, volume, first, last) -> dict[str, Any]:
        names: dict[str, str] = {}
        for lookup in lookups:
            answer = answers.get((lookup["from"], lookup.pop("id"), lookup["name"]))
            lookup["found"], lookup["missing"] = (answer["found"], answer["missing"]) if answer else ([], False)
            for address in lookup["found"]:
                names.setdefault(address, lookup["name"])
        requests, hellos, logins, files, saved = [], [], [], [], 0
        for talk in talks.values():
            if talk.protocol != "TCP" or not talk.out.pieces:
                continue
            start = min(talk.out.pieces, key=lambda piece: piece[1])[2][:16]
            asked, contents = read_web(talk) if REQUEST.match(talk.out.joined()[0][:9000]) else ([], [])
            logins += logins_in(talk, asked)
            requests += asked
            if start[:1] == b"\x16" and (hello := client_hello(talk.out.joined()[0][:20_000])):
                hellos.append({"time": moment(talk.first), "from": talk.client, "to": talk.server, "port": talk.server_port, "name": hello["name"],
                               "ja3": hashlib.md5(hello["ja3"].encode(), usedforsecurity=False).hexdigest()})
                if hello["name"]:
                    names.setdefault(talk.server, hello["name"])
            for request, body in contents:
                if len(files) >= FILE_LIMIT or saved + len(body) > SAVE_LIMIT:
                    break
                out.mkdir(parents=True, exist_ok=True)
                target = out / f"{len(files):04d}.bin"
                target.write_bytes(body)
                kind = recognise(target)
                if kind.family not in WORTH_SAVING:
                    target.unlink()
                    continue
                saved += len(body)
                files.append({"time": request["time"], "address": request["address"], "said_to_be": request["type"], "kind": kind.name, "family": kind.family, "size": len(body),
                              "from": request["to"], "to": request["from"], "sha256": hashlib.sha256(body).hexdigest(), "saved_as": f"{out.name}/{target.name}"})
        for request in requests:
            request.pop("headers")
            request.pop("body")
        findings = self.judge(talks, names, lookups, requests, logins, files, owners)
        known = sorted(talks.values(), key=lambda talk: -(talk.sent + talk.received))
        events = self.story(lookups, requests, hellos, files)
        summary = (f"{count(total, 'packet')} between {count(len(machines), 'computer')}: {count(len({item['name'] for item in lookups}), 'name')} looked up, "
                   f"{count(len(requests), 'web request')}, {count(len(hellos), 'encrypted connection')}")
        return {
            "summary": summary, "packets": total, "bytes": volume, "first": moment(first), "last": moment(last), "protocols": dict(protocols.most_common()),
            "computers": [{"ip": ip, "name": names.get(ip), "bytes": size, "outside": is_outside(ip)} for ip, size in machines.most_common(500)],
            "dns": lookups[:5000], "http": requests[:5000], "tls": hellos[:5000], "logins": logins, "files": files,
            "connections": [{"protocol": t.protocol, "from": t.client, "to": t.server, "name": names.get(t.server), "port": t.server_port, "service": SERVICES.get(t.server_port),
                             "sent": t.sent, "received": t.received, "packets": t.packets, "first": moment(t.first), "last": moment(t.last)} for t in known[:2000]],
            "findings": findings, "events": events,
        }

    @staticmethod
    def story(lookups, requests, hellos, files) -> list[dict[str, Any]]:
        events, seen = [], set()
        for item in lookups:
            if (item["from"], item["name"]) not in seen:
                seen.add((item["from"], item["name"]))
                events.append(event(item["time"], f"{item['from']} looks up {item['name']}", "network", detail=", ".join(item["found"][:4]) or ("no such name" if item["missing"] else "no answer")))
        for item in requests[:3000]:
            events.append(event(item["time"], f"{item['from']} {'sends to' if item['method'] in ('POST', 'PUT') else 'asks for'} {short(item['address'], 90)}", "network", detail=f"answer {item['status'] or 'missing'}"))
        for item in hellos:
            if (item["from"], item["name"] or item["to"], "tls") not in seen:
                seen.add((item["from"], item["name"] or item["to"], "tls"))
                events.append(event(item["time"], f"{item['from']} opens an encrypted connection to {item['name'] or item['to']}", "network"))
        events += [event(item["time"], f"A {item['kind']} arrives from {short(item['address'], 90)}", "download", detail=item["sha256"]) for item in files if item["family"] != "unknown"]
        return sorted(events, key=lambda item: item["time"] or "")

    @staticmethod
    def judge(talks, names, lookups, requests, logins, files, owners) -> list[dict[str, Any]]:
        found = []

        def named(ip: str) -> str:
            return f"{names[ip]} ({ip})" if ip in names else ip

        for item in {(login["service"], login["user"], login["to"]): login for login in logins}.values():
            found.append(finding(f"The password of {item['user']} crossed the network in plain text", "high",
                                 f"Service: {item['service']}. Everyone on the way could read it: {item['password']}. It should be changed.", time=item["time"], where=item["to"]))
        for item in files:
            if item["family"] in {"program", "script", "shortcut"}:
                found.append(finding(f"A {item['kind']} was downloaded without encryption", "high", f"It came from {item['address']} and was saved for you. The server called it {item['said_to_be'] or 'nothing'}.",
                                     time=item["time"], where=item["address"]))
        knocks: dict[tuple[str, str], dict[int, Talk]] = defaultdict(dict)
        calls: dict[tuple[str, str, int], list[float]] = defaultdict(list)
        volume: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0])
        for talk in talks.values():
            if talk.protocol == "TCP" and talk.asked:
                knocks[talk.client, talk.server][talk.server_port] = talk
            if talk.server_port not in (53, 123, 5353, 1900, 67, 137, 138):
                calls[talk.client, talk.server, talk.server_port].append(talk.first)
            volume[talk.client, talk.server][0] += talk.sent
            volume[talk.client, talk.server][1] += talk.received
        for (source, target), ports in knocks.items():
            silent = [port for port, talk in ports.items() if not talk.sent]
            if len(ports) >= KNOCKS and len(silent) >= 0.6 * len(ports):
                open_ports = sorted(port for port, talk in ports.items() if talk.answered)
                text = f"It tried {count(len(ports), 'port')}. " + (f"These answered: {', '.join(map(str, open_ports[:20]))}." if open_ports else "None of them answered.")
                found.append(finding(f"{source} scanned the ports of {target}", "medium", text, time=moment(min(talk.first for talk in ports.values())), where=source))
        for (source, target, port), times in calls.items():
            gap = rhythm(times)
            if gap and is_outside(target):
                found.append(finding(f"{source} calls {named(target)} every {spoken(gap)}", "high",
                                     f"{count(len(times), 'call')} on port {port}, as regular as a clock. People do not click like that, but malware asks for its orders this way.", time=moment(min(times)), where=target))
        for (source, target), (sent, received) in volume.items():
            if is_outside(target) and sent > 50_000 and sent > 3 * received:
                found.append(finding(f"{source} sent {count(sent // 1000, 'kilobyte')} to {named(target)}", "medium", f"Only {count(received // 1000, 'kilobyte')} came back. Find out what left the network.", where=target))
        tunnels: dict[str, set[str]] = defaultdict(set)
        for item in lookups:
            name = item["name"].split(".")
            if len(name) > 2:
                tunnels[".".join(name[-2:])].add(".".join(name[:-2]))
        for domain, parts in tunnels.items():
            if len(parts) >= 20 and sum(map(len, parts)) / len(parts) >= 24:
                found.append(finding(f"Data may be leaving through DNS lookups of {domain}", "high", f"{count(len(parts), 'different name')} with long random parts, such as {short(max(parts, key=len), 60)}.{domain}.", where=domain))
        for ip, cards in owners.items():
            if len(cards) > 1:
                found.append(finding(f"{count(len(cards), 'computer')} claim to be {ip}", "high", f"Their hardware addresses are {', '.join(sorted(cards))}. This is how someone puts himself between two others.", where=ip))
        return found
