"""The router ties detectors + scoring together.

Given an input it ranks candidate decoders, tries the best ones, and chains
decodes (base64 -> gunzip -> flag) up to a depth limit, stopping as soon as a
flag appears. Records the transform chain so the UI can show the path.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ctftool.common import encdec
from ctftool.common.flags import find_flags
from ctftool.config import CONFIG
from ctftool.heuristics import detectors, scoring
from ctftool.heuristics.features import extract


@dataclass
class DecodeStep:
    decoder: str
    output_preview: str


@dataclass
class RouteResult:
    chain: list[DecodeStep] = field(default_factory=list)
    final: bytes = b""
    flag: str | None = None
    score: float = 0.0

    @property
    def solved(self) -> bool:
        return self.flag is not None


def _preview(data: bytes, limit: int = 80) -> str:
    text = data.decode("latin-1", "replace")
    text = text.replace("\n", "\\n")
    return text[:limit] + ("…" if len(text) > limit else "")


def route(data: str | bytes, *, max_depth: int | None = None,
          top_k: int = 3) -> RouteResult:
    """Best-effort decode chain. Returns the most promising result found."""
    max_depth = max_depth or CONFIG.max_recursion
    raw = data.encode() if isinstance(data, str) else data

    best = RouteResult(final=raw, score=scoring.result_score(raw))

    def recurse(current: bytes, chain: list[DecodeStep], depth: int) -> None:
        nonlocal best
        flags = find_flags(current, include_generic=True)
        if flags:
            best = RouteResult(chain=list(chain), final=current,
                               flag=flags[0], score=scoring.result_score(current))
            return
        if depth >= max_depth:
            return
        try:
            text = current.decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return
        feats = extract(text)
        for cand in detectors.candidates_for(feats)[:top_k]:
            try:
                decoded = cand.decode()
            except Exception:  # noqa: BLE001
                decoded = None
            if not decoded or decoded == current:
                continue
            # Optionally unwrap a layer of compression we recognize.
            for unwrap in (encdec.try_gzip, encdec.try_zlib):
                inner = unwrap(decoded)
                if inner:
                    decoded = inner
                    break
            step = DecodeStep(decoder=cand.name, output_preview=_preview(decoded))
            sc = scoring.result_score(decoded)
            if sc > best.score:
                best = RouteResult(chain=[*chain, step], final=decoded, score=sc)
            recurse(decoded, [*chain, step], depth + 1)
            if best.solved:
                return

    recurse(raw, [], 0)
    return best


def rank_guesses(data: str | bytes) -> list[detectors.Candidate]:
    """Just the ranked detector guesses for ``ctf heuristic`` (no decode chain)."""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    return detectors.candidates_for(extract(text))
