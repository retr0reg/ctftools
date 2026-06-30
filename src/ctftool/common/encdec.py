"""Shared, forgiving codec helpers (base64/32/85, hex, url, gzip/zlib).

Each ``try_*`` returns the decoded ``bytes`` on success or ``None`` on failure,
never raising. They are used both by the heuristic detectors and directly by
CLI commands.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import re
import urllib.parse
import zlib

_B64_RE = re.compile(rb"^[A-Za-z0-9+/=\s]+$")
_B64URL_RE = re.compile(rb"^[A-Za-z0-9\-_=\s]+$")
_B32_RE = re.compile(rb"^[A-Z2-7=\s]+$")
_HEX_RE = re.compile(rb"^[0-9a-fA-F\s]+$")


def _as_bytes(data: str | bytes) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else data


def try_base64(data: str | bytes) -> bytes | None:
    raw = _as_bytes(data).strip()
    if len(raw) < 4 or not _B64_RE.match(raw):
        return None
    compact = re.sub(rb"\s", b"", raw)
    # Fix missing padding rather than rejecting.
    pad = (-len(compact)) % 4
    try:
        out = base64.b64decode(compact + b"=" * pad, validate=False)
    except (binascii.Error, ValueError):
        return None
    # Reject trivially-degenerate decodes.
    return out if out else None


def try_base64url(data: str | bytes) -> bytes | None:
    raw = re.sub(rb"\s", b"", _as_bytes(data).strip())
    if len(raw) < 4 or not _B64URL_RE.match(raw):
        return None
    pad = (-len(raw)) % 4
    try:
        return base64.urlsafe_b64decode(raw + b"=" * pad) or None
    except (binascii.Error, ValueError):
        return None


def try_base32(data: str | bytes) -> bytes | None:
    raw = re.sub(rb"\s", b"", _as_bytes(data).strip().upper())
    if len(raw) < 8 or not _B32_RE.match(raw):
        return None
    pad = (-len(raw)) % 8
    try:
        return base64.b32decode(raw + b"=" * pad) or None
    except (binascii.Error, ValueError):
        return None


def try_base85(data: str | bytes) -> bytes | None:
    raw = _as_bytes(data).strip()
    if len(raw) < 4:
        return None
    try:
        return base64.b85decode(raw) or None
    except (ValueError, binascii.Error):
        return None


def try_hex(data: str | bytes) -> bytes | None:
    raw = re.sub(rb"\s", b"", _as_bytes(data).strip())
    if len(raw) < 2 or len(raw) % 2 or not _HEX_RE.match(raw):
        return None
    try:
        return binascii.unhexlify(raw) or None
    except (binascii.Error, ValueError):
        return None


def try_url(data: str | bytes) -> bytes | None:
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    if "%" not in text:
        return None
    decoded = urllib.parse.unquote_to_bytes(text)
    return decoded if decoded.decode("latin-1") != text else None


def try_gzip(data: str | bytes) -> bytes | None:
    raw = _as_bytes(data)
    if raw[:2] != b"\x1f\x8b":
        return None
    try:
        return gzip.decompress(raw) or None
    except (OSError, EOFError, zlib.error):
        return None


def try_zlib(data: str | bytes) -> bytes | None:
    raw = _as_bytes(data)
    if not raw or raw[0] != 0x78:  # common zlib headers: 78 01/9c/da
        return None
    try:
        return zlib.decompress(raw) or None
    except zlib.error:
        return None


def try_decimal_csv(data: str | bytes) -> bytes | None:
    """Decode space/comma-separated decimal ASCII codes (e.g. '72 105')."""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    parts = re.split(r"[,\s]+", text.strip())
    if len(parts) < 2 or not all(p.isdigit() for p in parts):
        return None
    try:
        vals = [int(p) for p in parts]
    except ValueError:
        return None
    if any(v > 255 for v in vals):
        return None
    return bytes(vals)


def try_binary(data: str | bytes) -> bytes | None:
    """Decode a string of 0/1 (optionally space-separated) into bytes."""
    text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
    bits = re.sub(r"\s", "", text.strip())
    if len(bits) < 8 or set(bits) - {"0", "1"} or len(bits) % 8:
        return None
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))


def coerce_bytes(value: str | bytes, fmt: str = "auto") -> bytes:
    """Interpret a CLI string as bytes. ``fmt`` is hex | b64 | utf8 | auto.

    ``auto`` tries hex (even-length, hex alphabet), then base64, then utf-8.
    """
    if isinstance(value, bytes):
        return value
    s = value.strip()
    if fmt == "hex":
        return bytes.fromhex(s.replace(" ", ""))
    if fmt == "b64":
        return base64.b64decode(s)
    if fmt == "utf8":
        return s.encode()
    # auto
    compact = re.sub(r"\s", "", s)
    if len(compact) >= 2 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
        return bytes.fromhex(compact)
    b64 = try_base64(s)
    if b64 is not None and is_mostly_printable(b64):
        return b64
    return s.encode()


def is_mostly_printable(data: bytes, threshold: float = 0.85) -> bool:
    """True if most bytes are printable ASCII or common whitespace."""
    if not data:
        return False
    printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(data) >= threshold
