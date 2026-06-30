"""RSA parameters, parsing, and primitive encrypt/decrypt.

Accepts parameters as decimal/hex ints, a PEM/DER key file, or a JSON blob
(which may carry multiple keys/ciphertexts plus a ``hint`` for partial-leak
attacks). Ciphertext may be an int, hex, or base64 bytes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from math import gcd
from pathlib import Path

from Crypto.Util.number import inverse, long_to_bytes


def parse_int(value: int | str | None) -> int | None:
    """Parse an int from decimal or ``0x``/hex string. ``None`` passes through."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    s = str(value).strip().replace("_", "").replace(" ", "")
    if not s:
        return None
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s)
    except ValueError:
        # Fall back to interpreting as hex without prefix.
        try:
            return int(s, 16)
        except ValueError as exc:
            raise ValueError(f"could not parse integer from {value!r}") from exc


def parse_ciphertext(value: int | str | bytes | None) -> int | None:
    """Coerce a ciphertext into an integer (int / hex / base64 / raw bytes)."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, bytes):
        return int.from_bytes(value, "big")
    s = str(value).strip()
    # Try integer/hex first.
    try:
        return parse_int(s)
    except ValueError:
        pass
    import base64

    try:
        raw = base64.b64decode(s, validate=True)
        return int.from_bytes(raw, "big")
    except Exception as exc:  # noqa: BLE001 - last resort
        raise ValueError(f"could not parse ciphertext from {value!r}") from exc


@dataclass
class RSAParams:
    n: int | None = None
    e: int | None = 65537
    c: int | None = None
    d: int | None = None
    p: int | None = None
    q: int | None = None
    # Multi-key attack material.
    ns: list[int] = field(default_factory=list)
    es: list[int] = field(default_factory=list)
    cs: list[int] = field(default_factory=list)
    # Partial-leak hints, e.g. {"p_plus_q": 123, "phi": 456}.
    hint: dict = field(default_factory=dict)

    def derive(self) -> None:
        """Fill in n/d from p,q (and vice versa) where possible."""
        if self.p and self.q and not self.n:
            self.n = self.p * self.q
        if self.p and self.q and self.e and not self.d:
            phi = (self.p - 1) * (self.q - 1)
            if gcd(self.e, phi) == 1:
                self.d = inverse(self.e, phi)


def params_from_pem(path: str | Path) -> RSAParams:
    from Crypto.PublicKey import RSA

    key = RSA.import_key(Path(path).read_bytes())
    p = RSAParams(n=key.n, e=key.e)
    if key.has_private():
        p.d = key.d
        p.p = getattr(key, "p", None)
        p.q = getattr(key, "q", None)
    return p


def params_from_json(path: str | Path) -> RSAParams:
    data = json.loads(Path(path).read_text())
    p = RSAParams(
        n=_opt_int(data.get("n")),
        e=_opt_int(data.get("e")) or 65537,
        c=parse_ciphertext(data.get("c")) if data.get("c") is not None else None,
        d=_opt_int(data.get("d")),
        p=_opt_int(data.get("p")),
        q=_opt_int(data.get("q")),
        ns=[parse_int(x) for x in data.get("ns", [])],
        es=[parse_int(x) for x in data.get("es", [])],
        cs=[parse_ciphertext(x) for x in data.get("cs", [])],
        hint={k: parse_int(v) for k, v in data.get("hint", {}).items()},
    )
    p.derive()
    return p


def _opt_int(v) -> int | None:
    return parse_int(v) if v is not None else None


def decrypt(params: RSAParams) -> bytes:
    """Decrypt ``c`` given a recovered private key. Requires n, c, and d."""
    if params.d is None:
        params.derive()
    if params.n is None or params.c is None or params.d is None:
        raise ValueError("decrypt needs n, c and d (or p,q,e)")
    m = pow(params.c, params.d, params.n)
    return long_to_bytes(m)


def encrypt_int(m: int, e: int, n: int) -> int:
    return pow(m, e, n)


def decode_plaintext(raw: bytes) -> str:
    """Best-effort render of a recovered plaintext (utf-8 else hex)."""
    try:
        text = raw.decode("utf-8")
        if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in text):
            return text
    except UnicodeDecodeError:
        pass
    return raw.hex()
