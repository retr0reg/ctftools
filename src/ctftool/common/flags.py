"""Flag detection — the single highest-signal thing the tool can find.

A registry of regexes for common CTF flag formats plus a generic
``WORD{...}`` catch-all. Everything that surfaces a flag is ranked to the
top of the findings list.
"""

from __future__ import annotations

import re
from typing import Iterable

# Specific, well-known formats first (higher confidence), generic last.
FLAG_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ICO", re.compile(r"ICO\{[^}]{0,200}\}")),
    ("NCO", re.compile(r"NCO\{[^}]{0,200}\}")),
    ("picoCTF", re.compile(r"picoCTF\{[^}]{0,200}\}")),
    ("FLAG", re.compile(r"FLAG\{[^}]{0,200}\}", re.IGNORECASE)),
    ("CTF", re.compile(r"[A-Za-z0-9_]{2,16}CTF\{[^}]{0,200}\}")),
    # Generic: a short alnum tag followed by {...}. Lower confidence.
    ("generic", re.compile(r"\b[A-Za-z][A-Za-z0-9_]{1,15}\{[ -~]{1,200}?\}")),
]


def find_flags(data: str | bytes, *, include_generic: bool = True) -> list[str]:
    """Return de-duplicated flag-like substrings, most-specific format first.

    ``data`` may be text or bytes (decoded latin-1 so byte offsets line up).
    """
    if isinstance(data, bytes):
        text = data.decode("latin-1", errors="replace")
    else:
        text = data

    seen: set[str] = set()
    out: list[str] = []
    for name, pat in FLAG_PATTERNS:
        if name == "generic" and not include_generic:
            continue
        for m in pat.finditer(text):
            hit = m.group(0)
            if hit not in seen:
                seen.add(hit)
                out.append(hit)
    return out


def has_flag(data: str | bytes, *, include_generic: bool = False) -> bool:
    """Quick boolean: does the data contain a recognizable flag?

    Generic matching is off by default here to avoid false positives when used
    as a stop-condition in decode chains.
    """
    return bool(find_flags(data, include_generic=include_generic))


def flag_prefix() -> str:
    """The known flag prefix (e.g. ``ICO{``), configurable per competition."""
    from ctftool.config import CONFIG

    return CONFIG.flag_prefix


def contains_prefix(data: str | bytes) -> bool:
    """True if the configured flag prefix appears — a strong "you solved it"
    signal even when the closing brace isn't recovered yet."""
    prefix = flag_prefix()
    if isinstance(data, bytes):
        return prefix.encode("latin-1", "replace") in data
    return prefix in data


def crib() -> bytes:
    """The flag prefix as bytes, for use as a known-plaintext crib."""
    return flag_prefix().encode()


def best_flag(candidates: Iterable[str]) -> str | None:
    """Pick the most specific flag from an iterable of texts, if any."""
    for text in candidates:
        flags = find_flags(text, include_generic=False)
        if flags:
            return flags[0]
    return None
