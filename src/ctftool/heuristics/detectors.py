"""Candidate decoders.

Each detector inspects ``Features`` and, if plausible, returns a
``Candidate`` carrying a confidence score and a callable that performs the
decode (returning ``bytes`` or ``None``). The router runs the highest-scoring
candidates and chains them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from ctftool.common import encdec
from ctftool.crypto import classical
from ctftool.heuristics.features import Features

# Morse code table.
_MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9",
}


@dataclass
class Candidate:
    name: str
    confidence: float  # 0..100
    decode: Callable[[], bytes | None]
    note: str = ""


def _decode_morse(text: str) -> bytes | None:
    words = text.strip().split("/")
    out = []
    for word in words:
        letters = [_MORSE.get(tok) for tok in word.split()]
        if any(letter is None for letter in letters):
            return None
        out.append("".join(letters))
    return " ".join(out).encode() if out else None


def candidates_for(features: Features) -> list[Candidate]:
    """Return all plausible decode candidates for the given features."""
    f = features
    out: list[Candidate] = []

    if f.looks_like_jwt:
        out.append(Candidate("jwt", 95, lambda: _jwt_payload(f.text),
                             "JWT — base64url header.payload.signature"))
    if f.is_hex:
        out.append(Candidate("hex", 80 + (10 if f.length % 2 == 0 else 0),
                             lambda: encdec.try_hex(f.text), "even-length hex string"))
    if f.is_base32:
        out.append(Candidate("base32", 70, lambda: encdec.try_base32(f.text),
                             "A-Z2-7 alphabet"))
    if f.is_base64:
        conf = 65 + (15 if f.has_equals_padding else 0) + (10 if f.len_mod4 == 0 else 0)
        out.append(Candidate("base64", conf, lambda: encdec.try_base64(f.text),
                             "base64 alphabet"))
    if f.is_base64url and not f.is_base64:
        out.append(Candidate("base64url", 60, lambda: encdec.try_base64url(f.text),
                             "URL-safe base64 (-_)"))
    if f.is_binary:
        out.append(Candidate("binary", 75, lambda: encdec.try_binary(f.text),
                             "0/1 bitstring, multiple of 8"))
    if f.is_decimal_csv:
        out.append(Candidate("decimal", 70, lambda: encdec.try_decimal_csv(f.text),
                             "decimal ASCII codes"))
    if f.morse_only:
        out.append(Candidate("morse", 85, lambda: _decode_morse(f.text),
                             "dots/dashes only"))
    if "%" in f.text:
        out.append(Candidate("url", 55, lambda: encdec.try_url(f.text),
                             "percent-encoded"))
    # base85 is permissive; only suggest if it isn't clearly something else.
    if f.is_printable and not (f.is_hex or f.is_base64 or f.is_base32) and f.length >= 8:
        out.append(Candidate("base85", 30, lambda: encdec.try_base85(f.text),
                             "ascii85/base85 guess"))

    # Classical-cipher signals: alpha-heavy, low entropy.
    if f.alpha_ratio > 0.6 and f.entropy < 5.0:
        if abs(f.ioc - 0.066) < 0.012:
            out.append(Candidate("caesar", 50, lambda: _caesar_best(f.text),
                                 f"monoalphabetic (IoC≈{f.ioc:.3f})"))
        else:
            out.append(Candidate("vigenere", 40, lambda: _vigenere_best(f.text),
                                 f"polyalphabetic (IoC≈{f.ioc:.3f})"))
        out.append(Candidate("rot13", 25, lambda: classical.rot13(f.text).encode(),
                             "ROT13 guess"))

    out.sort(key=lambda c: c.confidence, reverse=True)
    return out


def _jwt_payload(text: str) -> bytes | None:
    parts = text.strip().split(".")
    if len(parts) < 2:
        return None
    return encdec.try_base64url(parts[1])


def _caesar_best(text: str) -> bytes | None:
    guesses = classical.caesar_solve(text, top=1)
    return guesses[0].plaintext.encode() if guesses else None


def _vigenere_best(text: str) -> bytes | None:
    try:
        _key, pt = classical.vigenere_solve(text)
        return pt.encode()
    except Exception:  # noqa: BLE001
        return None
