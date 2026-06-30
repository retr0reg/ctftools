"""Shannon entropy and the index of coincidence.

Both are cheap statistical signals the heuristic engine leans on:
- Shannon entropy (bits/byte) separates random/compressed/encrypted blobs
  (~7.5-8.0) from natural text (~3.5-4.5) and base64 (~6.0).
- Index of coincidence distinguishes monoalphabetic ciphertext (English
  IoC ~0.066) from polyalphabetic/random text (~0.038).
"""

from __future__ import annotations

import math
from collections import Counter

ENGLISH_IOC = 0.0667
RANDOM_IOC = 0.0385


def shannon_entropy(data: str | bytes) -> float:
    """Return Shannon entropy in bits per symbol (0 for empty input)."""
    if not data:
        return 0.0
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def index_of_coincidence(text: str) -> float:
    """Index of coincidence over ASCII letters only (case-insensitive)."""
    letters = [c.lower() for c in text if c.isalpha() and c.isascii()]
    n = len(letters)
    if n < 2:
        return 0.0
    counts = Counter(letters)
    return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))
