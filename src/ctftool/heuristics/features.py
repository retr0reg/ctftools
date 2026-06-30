"""Feature extraction from a text/blob.

This is the "analyze frequency, spaces, case…" step the user asked for: it
turns raw input into a structured ``Features`` record the scorer can reason
over. Pure functions, no side effects.
"""

from __future__ import annotations

import re
import string
from dataclasses import dataclass

from ctftool.common.entropy import index_of_coincidence, shannon_entropy

_B64_ALPHABET = set(string.ascii_letters + string.digits + "+/=")
_B64URL_ALPHABET = set(string.ascii_letters + string.digits + "-_=")
_B32_ALPHABET = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=")
_HEX_ALPHABET = set("0123456789abcdefABCDEF")


@dataclass
class Features:
    text: str
    length: int
    entropy: float
    ioc: float
    alpha_ratio: float
    digit_ratio: float
    upper_ratio: float
    lower_ratio: float
    space_count: int
    space_ratio: float
    punct_ratio: float
    distinct_chars: int
    is_hex: bool
    is_base64: bool
    is_base64url: bool
    is_base32: bool
    is_binary: bool
    is_decimal_csv: bool
    is_printable: bool
    is_digits_only: bool
    looks_like_pem: bool
    looks_like_jwt: bool
    has_equals_padding: bool
    len_mod4: int
    morse_only: bool


def extract(data: str | bytes) -> Features:
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    n = len(text)
    if n == 0:
        return Features(text="", length=0, entropy=0, ioc=0, alpha_ratio=0,
                        digit_ratio=0, upper_ratio=0, lower_ratio=0, space_count=0,
                        space_ratio=0, punct_ratio=0, distinct_chars=0, is_hex=False,
                        is_base64=False, is_base64url=False, is_base32=False,
                        is_binary=False, is_decimal_csv=False, is_printable=True,
                        is_digits_only=False, looks_like_pem=False, looks_like_jwt=False,
                        has_equals_padding=False, len_mod4=0, morse_only=False)

    stripped = text.strip()
    chars = list(text)
    alpha = sum(c.isalpha() for c in chars)
    digit = sum(c.isdigit() for c in chars)
    upper = sum(c.isupper() for c in chars)
    lower = sum(c.islower() for c in chars)
    space = text.count(" ")
    punct = sum(c in string.punctuation for c in chars)
    compact = re.sub(r"\s", "", stripped)
    compact_set = set(compact)

    return Features(
        text=text,
        length=n,
        entropy=shannon_entropy(text),
        ioc=index_of_coincidence(text),
        alpha_ratio=alpha / n,
        digit_ratio=digit / n,
        upper_ratio=upper / max(1, alpha),
        lower_ratio=lower / max(1, alpha),
        space_count=space,
        space_ratio=space / n,
        punct_ratio=punct / n,
        distinct_chars=len(set(chars)),
        is_hex=bool(compact) and compact_set <= _HEX_ALPHABET and len(compact) % 2 == 0,
        is_base64=bool(compact) and compact_set <= _B64_ALPHABET and len(compact) >= 8,
        is_base64url=bool(compact) and compact_set <= _B64URL_ALPHABET
        and not compact_set <= _B64_ALPHABET,
        is_base32=bool(compact) and compact_set <= _B32_ALPHABET and len(compact) >= 8,
        is_binary=bool(compact) and compact_set <= {"0", "1"} and len(compact) >= 8,
        is_decimal_csv=bool(re.fullmatch(r"(\d{1,3})([,\s]+\d{1,3})+", stripped)),
        is_printable=all(c in string.printable for c in text),
        is_digits_only=stripped.isdigit(),
        looks_like_pem=stripped.startswith("-----BEGIN"),
        looks_like_jwt=bool(re.fullmatch(r"eyJ[\w-]+\.[\w-]+\.[\w-]*", stripped)),
        has_equals_padding=stripped.endswith("="),
        len_mod4=len(compact) % 4,
        morse_only=bool(stripped) and set(stripped) <= set(".-/ \n\t"),
    )
