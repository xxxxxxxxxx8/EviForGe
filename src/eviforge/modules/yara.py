from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from eviforge.config import load_settings
from eviforge.modules.base import FileModule, Skip, count, finding, short
from eviforge.modules.kinds import Kind

LEVELS = {"low", "medium", "high", "critical"}


def rule_folders() -> list[Path]:
    """The rules that come with EviForge, then those of the analyst."""
    folders = [Path(__file__).resolve().parents[1] / "rules", load_settings().data_dir / "rules"]
    if os.getenv("EVIFORGE_YARA_RULES_DIR"):
        folders.append(Path(os.environ["EVIFORGE_YARA_RULES_DIR"]).expanduser())
    return [folder for folder in folders if folder.is_dir()]


def rule_files() -> dict[str, str]:
    files = (file for folder in rule_folders() for file in sorted(folder.rglob("*.yar*")) if file.suffix in {".yar", ".yara"})
    return {f"{number:03d} {file.name}": str(file) for number, file in enumerate(files)}


def readable(data: bytes) -> str:
    text = data[::2] if data[1::2].count(0) * 2 >= len(data) - 1 else data
    return short("".join(chr(byte) if 32 <= byte < 127 else "." for byte in text[:160]))


class YaraModule(FileModule):
    name = "yara"
    description = "Known patterns of malware, web shells and ransom notes"

    def fits(self, kind: Kind) -> bool:
        return kind.family != "empty"

    def look(self, path: Path, out: Path, timeout: int = 120, **options) -> dict[str, Any]:
        try:
            import yara
        except ImportError:
            raise Skip("YARA is not available here. Install it with: pip install yara-python") from None
        files = rule_files()
        if not files:
            raise Skip("There are no rules")
        broken, working = [], {}
        for name, file in files.items():
            try:
                yara.compile(filepath=file)
                working[name] = file
            except yara.Error as error:
                broken.append({"file": Path(file).name, "error": str(error)})
        rules = yara.compile(filepaths=working)
        matches, findings = [], []
        for match in rules.match(str(path), timeout=int(timeout)):
            places = [{"name": text.identifier, "at": spot.offset, "text": readable(spot.matched_data)} for text in match.strings for spot in text.instances[:5]][:20]
            meta = {key: str(value) for key, value in match.meta.items()}
            matches.append({"rule": match.rule, "file": match.namespace[4:], "tags": list(match.tags), "meta": meta, "places": places})
            best = max(places, key=lambda place: len(place["text"]), default=None)
            severity = meta.get("severity", "medium").lower()
            why = meta.get("why") or meta.get("description") or f"The rule {match.rule} matches."
            findings.append(finding(
                f"{path.name}: {meta.get('title', match.rule.replace('_', ' '))}", severity if severity in LEVELS else "medium",
                why + (f" Found: {best['text']}" if best else ""), where=f"byte {best['at']:,}" if best else None))
        return {"summary": f"{count(len(matches), 'rule')} of {sum(1 for _ in rules)} matched" if matches else f"None of {sum(1 for _ in rules)} rules matched",
                "matches_count": len(matches), "matches": matches, "broken_rules": broken, "yara_version": yara.__version__, "findings": findings}
