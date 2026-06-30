"""Hashing helpers: identify by shape, dictionary-crack, and HMAC.

A small, dependency-light complement to the cipher tools for the common
"here is a hash, recover the input" and "compute an HMAC" CTF tasks.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import re
from dataclasses import dataclass
from pathlib import Path

# Length (hex chars) -> candidate algorithms, most likely first.
_BY_LEN: dict[int, list[str]] = {
    32: ["md5", "ntlm", "md4"],
    40: ["sha1", "ripemd160"],
    56: ["sha224", "sha3_224"],
    64: ["sha256", "sha3_256", "blake2s"],
    96: ["sha384", "sha3_384"],
    128: ["sha512", "sha3_512", "blake2b"],
}

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
# Algorithms we can compute with stdlib hashlib for cracking.
_CRACKABLE = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512",
              "sha3_256", "sha3_512", "blake2b", "blake2s"]


@dataclass
class HashID:
    value: str
    length: int
    candidates: list[str]


def identify(h: str) -> HashID:
    """Guess the algorithm(s) for a hex digest by length/shape."""
    s = h.strip()
    candidates: list[str] = []
    if _HEX_RE.match(s):
        candidates = _BY_LEN.get(len(s), [])
    elif s.startswith("$2") and len(s) == 60:
        candidates = ["bcrypt"]
    elif s.startswith("$1$"):
        candidates = ["md5crypt"]
    elif s.startswith(("$5$", "$6$")):
        candidates = ["sha256crypt" if s.startswith("$5$") else "sha512crypt"]
    return HashID(value=s, length=len(s), candidates=candidates or ["unknown"])


@dataclass
class CrackResult:
    found: bool
    plaintext: str | None = None
    algo: str | None = None
    tried: int = 0


def crack(h: str, wordlist: str | Path, algos: list[str] | None = None) -> CrackResult:
    """Dictionary-crack a plain hex digest against a wordlist.

    If ``algos`` is omitted, tries the algorithms suggested by length.
    """
    target = h.strip().lower()
    algos = algos or [a for a in identify(h).candidates if a in _CRACKABLE] or _CRACKABLE
    algos = [a for a in algos if a in _CRACKABLE]
    if not algos:
        return CrackResult(found=False)

    path = Path(wordlist)
    if not path.exists():
        return CrackResult(found=False)

    tried = 0
    with path.open("rb") as fh:
        for raw in fh:
            word = raw.rstrip(b"\r\n")
            tried += 1
            for algo in algos:
                if hashlib.new(algo, word).hexdigest() == target:
                    return CrackResult(found=True, plaintext=word.decode("latin-1"),
                                       algo=algo, tried=tried)
    return CrackResult(found=False, tried=tried)


def digest(data: bytes, algo: str = "sha256") -> str:
    return hashlib.new(algo, data).hexdigest()


def hmac_digest(message: bytes, key: bytes, algo: str = "sha256") -> str:
    return _hmac.new(key, message, getattr(hashlib, algo)).hexdigest()
