"""Scoring helpers: judge how "interesting" a decoded result is.

Used to decide whether a decode produced something worth continuing with
(printable text, a flag, lower entropy) versus noise.
"""

from __future__ import annotations

from ctftool.common import encdec
from ctftool.common.entropy import shannon_entropy
from ctftool.common.flags import find_flags


def result_score(data: bytes) -> float:
    """Score a decoded byte string; higher = more likely meaningful."""
    if not data:
        return 0.0
    from ctftool.common.flags import contains_prefix

    score = 0.0
    if find_flags(data, include_generic=True):
        score += 1000  # a flag dominates everything
    elif contains_prefix(data):
        score += 500  # the known prefix (closing brace maybe not recovered yet)
    if encdec.is_mostly_printable(data, threshold=0.90):
        score += 40
    elif encdec.is_mostly_printable(data, threshold=0.75):
        score += 20
    # Natural-language entropy band is rewarded; random/binary penalized.
    ent = shannon_entropy(data)
    if 3.0 <= ent <= 5.0:
        score += 20
    elif ent > 7.5:
        score -= 10
    # Reward alphanumeric content, penalize all-punctuation noise (e.g. morse
    # source "... --- ..." should score below its decoded "SOS").
    n = len(data)
    alnum = sum(1 for b in data if chr(b).isalnum())
    punct = sum(1 for b in data if 32 < b < 127 and not chr(b).isalnum())
    score += 15 * (alnum / n)
    score -= 10 * (punct / n)
    # Recognizable magic bytes (we decoded into a file) is interesting.
    from ctftool.common.magic import sniff_bytes

    if sniff_bytes(data) != "unknown":
        score += 30
    return score
