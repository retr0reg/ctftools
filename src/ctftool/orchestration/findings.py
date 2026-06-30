"""The ``Finding`` model and triage logic.

This is the heart of "run many tools but surface only what matters". Every
tool wrapper emits ``Finding`` objects with a severity; the aggregator dedupes
and sorts so the renderer can show the few high-signal results as panels and
bury the rest.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    FLAG = 100
    STEGO_PAYLOAD = 85
    EMBEDDED_FILE = 80
    PASSWORD = 75
    METADATA = 60
    HIGH_ENTROPY = 50
    SIGNATURE = 40
    STRING = 20
    INFO = 10


@dataclass
class Finding:
    source: str  # tool / module name that produced it
    kind: str  # "flag" | "embedded_file" | "metadata" | "string" | ...
    summary: str  # one-liner shown by default
    severity: int = Severity.INFO
    detail: str = ""  # full evidence, shown only with --verbose
    offset: int | None = None
    extra: dict = field(default_factory=dict)

    def dedupe_key(self) -> tuple:
        # Same content at the same place from any tool is one finding.
        return (self.kind, self.summary.strip(), self.offset)


def triage(findings: list[Finding]) -> list[Finding]:
    """De-duplicate and sort findings by severity (highest first).

    When duplicates collide, keep the one with the highest severity and merge
    the source names so the user sees corroboration ("binwalk, foremost").
    """
    best: dict[tuple, Finding] = {}
    for f in findings:
        key = f.dedupe_key()
        existing = best.get(key)
        if existing is None:
            best[key] = f
            continue
        if f.severity > existing.severity:
            f.extra.setdefault("also_from", []).append(existing.source)
            best[key] = f
        else:
            existing.extra.setdefault("also_from", [])
            if f.source not in existing.extra["also_from"] and f.source != existing.source:
                existing.extra["also_from"].append(f.source)

    return sorted(best.values(), key=lambda f: f.severity, reverse=True)


def flag_findings(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.kind == "flag"]
