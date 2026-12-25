"""The page that explains the API. FastAPI brings one of its own, but that one loads its program from other servers, and here it could do whatever the person in front of it may do."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from eviforge.api.routes.pages import show

router = APIRouter(include_in_schema=False)

PARTS = {"auth": "Signing in", "cases": "Cases", "evidence": "Evidence", "jobs": "Jobs", "findings": "Findings and timeline", "files": "Files", "iocs": "Watchlist", "osint": "Privacy requests",
         "modules": "Modules", "admin": "Settings", "health": "Health"}
TITLES = {
    "Ack": "Confirm the authorisation", "Ack Status": "See whether the authorisation was confirmed", "Login For Access Token": "Sign in", "Logout": "Sign out", "Read Users Me": "See who is signed in",
    "Bootstrap Admin": "Create the first account", "Bootstrap Status": "See whether there is an account", "Add Ioc": "Watch for a value", "List Iocs": "List the watched values", "Remove Ioc": "Stop watching for a value",
    "List Matches": "List where watched values turned up", "Promote Artifact": "Add a recovered file as evidence", "Ingest Evidence": "Add a file from the import folder", "Time Scale": "Count the events over time",
}
# The form for signing in follows a standard with more fields than anybody needs here.
UNUSED = {"grant_type", "scope", "client_id", "client_secret"}
KINDS = {"string": "text", "integer": "number", "number": "number", "boolean": "true or false", "array": "list", "object": "object"}


def _kind(schema: dict[str, Any], known: dict[str, Any]) -> str:
    """What a value looks like, in a few words."""
    if "$ref" in schema:
        return _kind(known[schema["$ref"].rpartition("/")[2]], known)
    if "anyOf" in schema:
        return next(_kind(part, known) for part in schema["anyOf"] if part.get("type") != "null")
    if options := schema.get("enum"):
        return " or ".join(map(str, options))
    if schema.get("format") == "binary" or "contentMediaType" in schema:
        return "file"
    kind = "time" if schema.get("format") == "date-time" else KINDS[schema.get("type", "object")]
    return f"{kind}, at most {schema['maxLength']:,} characters" if "maxLength" in schema else kind


def _fields(about: dict[str, Any], known: dict[str, Any]) -> list[dict[str, Any]]:
    """What a request takes, apart from the numbers in its address."""
    asked = [{"name": item["name"], "kind": _kind(item["schema"], known), "needed": item.get("required")} for item in about.get("parameters", []) if item["in"] == "query"]
    for body in about.get("requestBody", {}).get("content", {}).values():
        schema = known[body["schema"]["$ref"].rpartition("/")[2]]
        asked += [{"name": name, "kind": _kind(field, known), "needed": name in schema.get("required", [])} for name, field in schema.get("properties", {}).items() if name not in UNUSED]
    return asked


@router.get("/docs", response_class=HTMLResponse)
def reference(request: Request):
    api = request.app.openapi()
    parts: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for path, methods in api["paths"].items():
        for method, about in methods.items():
            parts[about.get("tags", ["files"])[0]].append({"method": method.upper(), "path": path, "title": TITLES.get(about["summary"], about["summary"].capitalize()), "why": about.get("description"), "fields": _fields(about, api["components"]["schemas"])})
    return show(request, "api.html", parts=[(name, title, parts[name]) for name, title in PARTS.items() if name in parts])
