"""Programs on this computer that can give a second opinion. EviForge itself needs none of them."""
from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import requests
from fastapi import APIRouter, Depends

from eviforge.api.routes.modules import catalog
from eviforge.core.auth import User, get_current_active_user, require_roles

router = APIRouter(include_in_schema=False)

FORENSIC_TOOLS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("file", {"category": "files"}),
    ("exiftool", {"version_checks": [["-ver"]], "category": "files"}),
    ("fls", {"version_checks": [["-V"]], "category": "disks"}),
    ("foremost", {"version_checks": [["-V"]], "category": "disks"}),
    ("bulk_extractor", {"version_checks": [["-V"]], "category": "disks"}),
    ("tshark", {"category": "network"}),
    ("tcpdump", {"category": "network"}),
    ("zeek", {"aliases": ["bro"], "category": "network"}),
    ("yara", {"category": "programs"}),
    ("vol", {"version_checks": [["--help"]], "aliases": ["volatility3", "vol.py"], "category": "memory", "python_module_fallback": "volatility3", "python_cmd_fallback": "python -m volatility3.cli"}),
)
LOOKUP_TOOLS: tuple[tuple[str, dict[str, Any]], ...] = (
    ("whois", {"category": "names"}),
    ("dig", {"version_checks": [["-v"]], "category": "names"}),
    ("curl", {"category": "web"}),
    ("tor", {"category": "web"}),
)
READING = [
    {"name": "Have I Been Pwned", "url": "https://haveibeenpwned.com/", "category": "Was this address in a leak?"},
    {"name": "Data protection authorities in Europe", "url": "https://www.edpb.europa.eu/about-edpb/about-edpb/members_en", "category": "Who helps when a website does not answer"},
    {"name": "Your right to erasure", "url": "https://gdpr-info.eu/art-17-gdpr/", "category": "Article 17 of the GDPR"},
]


def _find(names: list[str]) -> str | None:
    for name in names:
        if path := shutil.which(name):
            return path
    beside_python = Path(sys.executable).resolve().parent
    return next((str(beside_python / name) for name in names if os.access(beside_python / name, os.X_OK) and (beside_python / name).is_file()), None)


def _version(path: str, version_checks: list[list[str]]) -> str | None:
    for options in version_checks:
        try:
            done = subprocess.run([path, *options], capture_output=True, text=True, timeout=3)
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
            continue
        line = next((line.strip() for line in f"{done.stdout}\n{done.stderr}".splitlines() if line.strip()), "")
        if line and "cannot open file" not in line.lower():
            return line[:200]
    return None


def tool_status(name: str, version_checks: list[list[str]] | None = None, *, aliases: list[str] | None = None, category: str = "files", python_module_fallback: str | None = None,
                python_cmd_fallback: str | None = None) -> dict[str, Any]:
    if path := _find([name, *(aliases or [])]):
        return {"name": name, "enabled": True, "path": path, "version": _version(path, version_checks or [["--version"]]), "category": category}
    if python_module_fallback and importlib.util.find_spec(python_module_fallback):
        return {"name": name, "enabled": True, "path": python_cmd_fallback or f"python -m {python_module_fallback}", "version": f"python:{python_module_fallback}", "category": category}
    return {"name": name, "enabled": False, "path": None, "version": None, "category": category}


def statuses(tools: tuple[tuple[str, dict[str, Any]], ...]) -> list[dict[str, Any]]:
    if sys.platform == "emscripten":
        return [tool_status(name, **options) for name, options in tools]
    with ThreadPoolExecutor(8) as pool:
        return list(pool.map(lambda tool: tool_status(tool[0], **tool[1]), tools))


def _count(tools: list[dict[str, Any]]) -> dict[str, Any]:
    return {"tools_total": len(tools), "tools_enabled": sum(tool["enabled"] for tool in tools), "tools_missing": sorted(tool["name"] for tool in tools if not tool["enabled"]),
            "tools_by_category": Counter(tool["category"] for tool in tools), "tools_enabled_by_category": Counter(tool["category"] for tool in tools if tool["enabled"])}


@router.get("/admin/tools-data")
def admin_tools(user: User = Depends(require_roles("admin"))):
    tools, modules = statuses(FORENSIC_TOOLS), catalog()
    return {"tools": tools, "forensic_modules": modules, "analytics": _count(tools) | {"modules_total": len(modules)}}


def _switched_on(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _facecheck() -> dict[str, Any]:
    """The removal service of FaceCheck counts only when somebody set it up and it answers."""
    url, key = os.getenv("EVIFORGE_FACECHECK_API_URL", "").strip(), os.getenv("EVIFORGE_FACECHECK_API_KEY", "").strip()
    about = {"id": "facecheck_remove", "name": "FaceCheck, remove my photos", "category": "photo_removal", "provider": "facecheck", "action_type": "remove_my_photos",
             # Everybody who is signed in sees this. A password or a token in the address is not for them.
             "url": re.sub(r"(?<=//)[^/?#]*@|[?#].*", "", url) or None}
    if not _switched_on("EVIFORGE_ENABLE_FACECHECK_SERVICE"):
        return {**about, "available": False, "reason": "disabled"}
    if not url or not key:
        return {**about, "available": False, "reason": "missing_api_config"}
    try:
        # The key is for this address and not for one that the answer names.
        code = requests.get(url, headers={"Authorization": f"Bearer {key}", "X-API-Key": key}, timeout=4, allow_redirects=False).status_code
    except requests.RequestException as error:
        return {**about, "available": False, "reason": "probe_failed", "details": type(error).__name__}
    fine, moved = 200 <= code < 300, ". It sends us to another address. Enter that one, if it is right" if 300 <= code < 400 else ""
    return {**about, "available": fine, "reason": "ok" if fine else "probe_failed", "details": f"HTTP {code}{moved}"}


@router.get("/osint/tools-data")
def lookup_tools(user: User = Depends(get_current_active_user)):
    tools, services = statuses(LOOKUP_TOOLS), [_facecheck()]
    return {"tools": tools, "analytics": _count(tools), "services": services, "active_services": [service for service in services if service["available"]], "resources": READING, "role": user.role}
