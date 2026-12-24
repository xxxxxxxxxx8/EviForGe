from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, finding
from eviforge.modules.kinds import recognise
from eviforge.modules.names import suffixes, trick, visible

BLOCKS = 96
BLOCK = 256 << 10


def shannon_entropy(data: bytes) -> float:
    """Bits of surprise in a byte: 0 for one repeated byte, 8 for perfect noise."""
    if not data:
        return 0.0
    return -sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values()) + 0.0


def entropy_map(path: Path) -> list[float]:
    size = path.stat().st_size
    step = max(size // BLOCKS, 256)
    found = []
    with path.open("rb") as file:
        for at in range(0, size, step):
            file.seek(at)
            found.append(round(shannon_entropy(file.read(min(step, BLOCK))), 2))
    return found[: BLOCKS + 1]


def bar(levels: list[float]) -> str:
    return "".join(" ▁▂▃▄▅▆▇█"[min(8, round(level))] for level in levels)


class TriageModule(FileModule):
    name = "triage"
    description = "First impression: real type, honest name, packed or not"

    def look(self, path: Path, out: Path, **options) -> dict[str, Any]:
        kind, size = recognise(path), path.stat().st_size
        with path.open("rb") as file:
            sample = file.read(16 << 20)
        entropy, levels = shannon_entropy(sample), entropy_map(path)
        findings = []
        ending = (suffixes(path.name) or [""])[-1]
        dishonest = trick(path.name)
        if dishonest:
            findings.append(finding(f"{visible(path.name)} hides what it is", "high", f"Look closely at the name: {dishonest}.", where=visible(path.name)))
        elif kind.suffixes and ending and ending not in kind.suffixes and kind.family in {"program", "office", "pdf", "archive", "shortcut", "picture"}:
            serious = kind.family in {"program", "shortcut"}
            findings.append(finding(
                f"{visible(path.name)} is really a {kind.name}", "high" if serious else "medium",
                f"The name ends in {ending}, but the contents say {kind.name}." + (" That is how a program gets past a quick look." if serious else ""), where=visible(path.name)))
        noise = entropy > 7.5 and size > 2048
        if noise and kind.family == "unknown":
            findings.append(finding(
                f"{visible(path.name)} looks encrypted or packed", "medium",
                f"Its bytes are almost pure noise ({entropy:.2f} of 8 bits) and nothing at the start says which program made it.", where=visible(path.name)))
        return {"summary": f"{kind.name}, " + ("close to pure noise" if noise else "ordinary data") + f" ({entropy:.2f} of 8 bits)",
                "kind": kind.name, "family": kind.family, "size": size, "entropy": round(entropy, 3), "entropy_map": levels, "picture": bar(levels),
                "is_suspicious": bool(findings), "findings": findings}
