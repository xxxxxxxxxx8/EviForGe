from __future__ import annotations

import csv
import json
import os
from contextlib import suppress
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, Response

from eviforge.api.deps import Db, TheCase, note_down, numbers_of
from eviforge.config import load_settings
from eviforge.core.auth import User, ack_dependency, get_current_active_user
from eviforge.core.db import get_setting

router = APIRouter(dependencies=[Depends(ack_dependency), Depends(get_current_active_user)])
LARGEST_PREVIEW = 1 << 20
MOST_ROWS = 200
MOST_LINES = 400
DEEPEST = 100
# Recovered files are evidence, and evidence can be hostile. Only our own reports may open as a page.
SHOWN_AS_PAGE = {"reports"}
REPORT_RULES = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; sandbox allow-modals allow-popups"


def safe_artifact_path(case_id: str, raw: str, *, allow_root: bool = False) -> Path:
    raw = (raw or "").strip()
    root = (load_settings().vault_dir / case_id / "artifacts").resolve()
    parts = [part for part in raw.split("/") if part]
    if not parts and allow_root:
        return root
    if not parts or raw.startswith("/") or "\\" in raw or "\0" in raw or any(part in {".", ".."} for part in parts):
        raise HTTPException(400, "Invalid path")
    target = root.joinpath(*parts).resolve()
    if root not in target.parents:
        raise HTTPException(403, "Access denied")
    return target


@router.get("/artifacts/{case_id}/{safe_path:path}")
def get_artifact(request: Request, case_id: str, safe_path: str, db: Db, user: User = Depends(get_current_active_user)):
    target = safe_artifact_path(case_id, safe_path)
    if not target.is_file():
        raise HTTPException(404, "File not found")
    note_down(db, request, user, "artifact.download", case_id=case_id, path=safe_path)
    if safe_path.split("/")[0] in SHOWN_AS_PAGE and target.suffix == ".html":
        return FileResponse(target, media_type="text/html", headers={"Content-Security-Policy": REPORT_RULES})
    return FileResponse(target, filename=target.name, media_type="application/octet-stream", headers={"Content-Security-Policy": "default-src 'none'; sandbox"})


@router.get("/cases/{case_id}/files")
def list_files(case: TheCase, db: Db):
    """Every file that the modules wrote, with the exhibit it came from."""
    root = safe_artifact_path(case.id, "", allow_root=True)
    numbers, files = numbers_of(db, case.id), []
    for path in sorted(root.rglob("*")) if root.is_dir() else []:
        if not path.is_file():
            continue
        place = path.relative_to(root)
        owner = next((part.removesuffix(".json") for part in place.parts[1:] if part.removesuffix(".json") in numbers), None)
        kind = "report" if place.parts[0] == "reports" else "recovered" if len(place.parts) > 2 and owner else "result"
        files.append({"path": place.as_posix(), "module": place.parts[0], "number": numbers.get(owner or ""), "kind": kind, "name": path.name if kind != "result" or not owner else f"{place.parts[0]}.json", "size": path.stat().st_size})
    return files


@router.get("/cases/{case_id}/artifacts/tree")
def list_artifacts_tree(case_id: str, path: str | None = None):
    root, target = safe_artifact_path(case_id, "", allow_root=True), safe_artifact_path(case_id, path or "", allow_root=True)
    if not target.exists():
        raise HTTPException(404, "Artifacts path not found")
    if not target.is_dir():
        raise HTTPException(400, "Not a directory")
    items = []
    for child in sorted(target.iterdir(), key=lambda child: (not child.is_dir(), child.name.lower())):
        about = child.stat()
        items.append({"name": child.name, "path": child.relative_to(root).as_posix(), "type": "dir" if child.is_dir() else "file", "size": None if child.is_dir() else about.st_size, "mtime": int(about.st_mtime)})
    return {"path": (path or "").strip(), "items": items}


def _looks_binary(sample: bytes) -> bool:
    readable = set(b"\n\r\t\b") | set(range(32, 127)) | set(range(128, 256))
    return b"\0" in sample or sum(byte not in readable for byte in sample) > len(sample) // 5


def _largest(db: Db) -> int:
    chosen = os.getenv("EVIFORGE_MAX_ARTIFACT_PREVIEW_BYTES") or get_setting(db, "max_artifact_preview_bytes")
    return int(chosen) if chosen and int(chosen) > 0 else LARGEST_PREVIEW


def _nested(data: Any, room: int = DEEPEST) -> bool:
    """Whether lists and objects lie in each other more deeply than a page can show."""
    inside = data.values() if isinstance(data, dict) else data
    return not room or any(_nested(item, room - 1) for item in inside if isinstance(item, (dict, list)))


def _from_json(text: str) -> Any:
    """What the text says, or a ValueError if no browser could read it. Files from evidence hold ten thousand lists in each other, or numbers that only Python knows, such as NaN."""
    try:
        data = json.loads(text)
        json.dumps(data, allow_nan=False)
    except RecursionError:
        raise ValueError("Nested too deeply") from None
    if isinstance(data, (dict, list)) and _nested(data):
        raise ValueError("Nested too deeply")
    return data


def _lines_as_json(text: str) -> list[Any]:
    rows = []
    for line in filter(str.strip, text.splitlines()[:MOST_ROWS]):
        try:
            rows.append(_from_json(line))
        except ValueError:
            rows.append({"_raw": line})
    return rows


def _as_json(shown: dict[str, Any]) -> Response:
    """The usual way to answer stumbles over half a character, such as \\ud800 alone."""
    return Response(json.dumps(shown), media_type="application/json")


@router.get("/cases/{case_id}/artifacts/file")
def preview_artifact_file(case: TheCase, path: str, db: Db):
    target = safe_artifact_path(case.id, path)
    if not target.is_file():
        raise HTTPException(404, "File not found")
    size = target.stat().st_size
    shown: dict[str, Any] = {"path": path.strip(), "size": size, "download_url": f"/api/artifacts/{quote(case.id)}/{quote(path.strip())}"}
    if size > _largest(db):
        return {**shown, "kind": "too_large"}
    raw = target.read_bytes()
    if _looks_binary(raw[:4096]):
        return {**shown, "kind": "binary"}
    text, lines = raw.decode("utf-8", "replace"), raw.count(b"\n")
    if target.suffix == ".json":
        with suppress(ValueError):
            return _as_json({**shown, "kind": "json", "data": _from_json(text or "null")})
    if target.suffix == ".jsonl":
        return _as_json({**shown, "kind": "jsonl", "data": _lines_as_json(text), "truncated": lines > MOST_ROWS})
    if target.suffix == ".csv":
        with suppress(csv.Error):
            return {**shown, "kind": "csv", "rows": list(csv.reader(text.splitlines()[:MOST_ROWS])), "truncated": lines > MOST_ROWS}
    return {**shown, "kind": "text", "text": "\n".join(text.splitlines()[:MOST_LINES]), "truncated": lines > MOST_LINES}
