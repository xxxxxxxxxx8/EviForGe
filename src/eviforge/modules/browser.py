from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from eviforge.modules.base import FileModule, Skip, count, event, finding, moment, short
from eviforge.modules.kinds import Kind
from eviforge.modules.names import leaf, runs_when_opened, trick, visible
from eviforge.modules.values import host_of, is_ip

CHROME_ZERO = datetime(1601, 1, 1, tzinfo=timezone.utc)
APPLE_ZERO = datetime(2001, 1, 1, tzinfo=timezone.utc).timestamp()
HOW = {0: "clicked a link", 1: "typed the address", 2: "opened a bookmark", 3: "inside a page", 5: "from the address bar", 6: "start page", 7: "sent a form", 8: "reloaded", 9: "searched"}
ASKED = ("q", "query", "search_query", "p", "text", "wd")
TABLES = {"urls": "Chrome", "moz_places": "Firefox", "history_items": "Safari", "logins": "Chrome logins", "cookies": "Chrome cookies", "moz_cookies": "Firefox cookies"}


def chrome_time(value: Any) -> str | None:
    return moment(CHROME_ZERO + timedelta(microseconds=value)) if is_number(value) and 0 < value < 1 << 55 else None


def unix_time(value: Any) -> str | None:
    return moment(value / 1_000_000) if value and is_number(value) else None


def apple_time(value: Any) -> str | None:
    return moment(APPLE_ZERO + value) if value and is_number(value) else None


def is_number(value: Any) -> bool:
    """A damaged history, or one that somebody changed, can hold anything in the place of a date."""
    return isinstance(value, (int, float))


def searched(url: str) -> str | None:
    parts = urlsplit(url)
    if "search" not in parts.netloc + parts.path and not any(name in parts.netloc for name in ("google", "bing", "duckduckgo", "yahoo", "yandex", "ecosia", "qwant", "youtube")):
        return None
    fields = parse_qs(parts.query)
    return next((fields[name][0] for name in ASKED if name in fields), None)


class BrowserModule(FileModule):
    name = "browser"
    description = "Visits, searches, downloads and saved logins of Chrome, Firefox and Safari"

    def fits(self, kind: Kind) -> bool:
        return kind.family == "database"

    def look(self, path: Path, out: Path, limit: int = 20_000, **options) -> dict[str, Any]:
        try:
            base = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
        except sqlite3.Error as error:
            raise Skip(f"Not a database that can be opened: {error}") from None
        base.text_factory = lambda raw: raw.decode("utf-8", "replace")
        try:
            tables = {name for (name,) in base.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            kinds = [browser for table, browser in TABLES.items() if table in tables]
            if not kinds:
                raise Skip("A database, but not one of a browser")
            columns = {table: {row[1] for row in base.execute(f'PRAGMA table_info("{table}")')} for table in tables if '"' not in table}

            def rows(table: str, wanted: str, tail: str = "") -> list[tuple]:
                names = [name if name in columns.get(table, ()) else f"NULL AS {name}" for name in wanted.split()]
                return base.execute(f"SELECT {', '.join(names)} FROM {table} {tail} LIMIT ?", (limit,)).fetchall() if table in tables else []

            visits = self.visits(base, tables, rows, limit)
            downloads = self.downloads(base, tables, rows, limit)
            logins = [{"site": site, "user": user, "created": chrome_time(made)} for site, user, made in rows("logins", "origin_url username_value date_created")]
            sites = sorted({host for (host,) in rows("cookies", "host_key") + rows("moz_cookies", "host") if host})
        except sqlite3.DatabaseError as error:
            raise Skip(f"The database is damaged: {error}") from None
        finally:
            base.close()
        visits.sort(key=lambda visit: visit["time"] or "")
        searches = [{"time": visit["time"], "text": text} for visit in visits if (text := searched(visit["url"]))]
        events = [event(visit["time"], f"Searched for “{short(text, 90)}”" if (text := searched(visit["url"])) else f"Opened {short(visit['title'] or visit['url'], 90)}", "web", detail=visit["url"])
                  for visit in visits]
        events += [event(item["time"], f"Downloaded {item['name']} from {host_of(item['url'])}", "download", detail=item["url"]) for item in downloads]
        events += [event(item["created"], f"Saved a login for {item['site']}", "login") for item in logins]
        findings = self.judge(visits, downloads)
        parts = [count(len(visits), "visit"), count(len(searches), "search", "searches"), count(len(downloads), "download")]
        parts += [count(len(logins), "saved login")] if logins else []
        parts += [f"cookies of {count(len(sites), 'site')}"] if sites else []
        return {"summary": f"{kinds[0]}: " + ", ".join(parts), "browser": kinds[0], "history_count": len(visits), "history": visits, "searches": searches,
                "downloads": downloads, "logins": logins, "cookie_sites": sites, "findings": findings, "events": events}

    @staticmethod
    def visits(base, tables, rows, limit) -> list[dict[str, Any]]:
        found = []

        def add(url, title, time, count=1, how=None):
            found.append({"url": url or "", "title": title or "", "time": time, "visits": count or 1, "how": how})

        if {"urls", "visits"} <= tables:
            for url, title, total, time, how in base.execute(
                    "SELECT urls.url, urls.title, urls.visit_count, visits.visit_time, visits.transition FROM visits JOIN urls ON urls.id = visits.url ORDER BY visits.visit_time DESC LIMIT ?", (limit,)):
                add(url, title, chrome_time(time), total, HOW.get((how or 0) & 0xFF))
        if not found:
            for url, title, total, time in rows("urls", "url title visit_count last_visit_time", "ORDER BY last_visit_time DESC"):
                add(url, title, chrome_time(time), total)
        if {"moz_places", "moz_historyvisits"} <= tables:
            for url, title, total, time in base.execute(
                    "SELECT p.url, p.title, p.visit_count, v.visit_date FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date DESC LIMIT ?", (limit,)):
                add(url, title, unix_time(time), total)
        elif "moz_places" in tables:
            for url, title, total, time in rows("moz_places", "url title visit_count last_visit_date", "ORDER BY last_visit_date DESC"):
                add(url, title, unix_time(time), total)
        if {"history_items", "history_visits"} <= tables:
            for url, title, total, time in base.execute(
                    "SELECT i.url, v.title, i.visit_count, v.visit_time FROM history_visits v JOIN history_items i ON i.id = v.history_item ORDER BY v.visit_time DESC LIMIT ?", (limit,)):
                add(url, title, apple_time(time), total)
        return found

    @staticmethod
    def downloads(base, tables, rows, limit) -> list[dict[str, Any]]:
        found = []
        chain = {}
        if "downloads_url_chains" in tables:
            for number, url in base.execute("SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index"):
                chain[number] = url
        for number, target, time, size, danger, tab in rows("downloads", "id target_path start_time total_bytes danger_type tab_url"):
            found.append({"name": visible(leaf(target or "")) or "a file", "saved_to": target, "url": chain.get(number) or tab or "", "time": chrome_time(time), "size": size, "warned": bool(danger)})
        if {"moz_annos", "moz_anno_attributes", "moz_places"} <= tables:
            query = ("SELECT p.url, a.content, a.dateAdded FROM moz_annos a JOIN moz_places p ON p.id = a.place_id "
                     "JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id WHERE n.name = 'downloads/destinationFileURI' LIMIT ?")
            for url, target, time in base.execute(query, (limit,)):
                found.append({"name": visible(leaf(target or "")), "saved_to": target, "url": url, "time": unix_time(time), "size": None, "warned": False})
        return found

    @staticmethod
    def judge(visits, downloads) -> list[dict[str, Any]]:
        found = []
        for item in downloads:
            if trick(item["name"]) or runs_when_opened(item["name"]) or item["warned"]:
                why = f"It came from {item['url'] or 'an unknown address'}."
                if trick(item["name"]):
                    why += f" Look closely at the name: {trick(item['name'])}."
                if item["warned"]:
                    why += " The browser warned about it."
                found.append(finding(f"{item['name']} was downloaded and can run", "high" if trick(item["name"]) or item["warned"] else "medium", why, time=item["time"], where=item["url"]))
        bare = {}
        for visit in visits:
            host = host_of(visit["url"])
            if visit["url"].startswith("http") and is_ip(host):
                bare.setdefault(host, visit)
        for host, visit in list(bare.items())[:20]:
            found.append(finding(f"Someone opened the bare address {host}", "low", f"No name, just a number: {short(visit['url'])}", time=visit["time"], where=visit["url"]))
        return found
