"""In-process LSB / bit-plane extractor — always available, no external tool.

Reads pixels with Pillow and pulls the low-order bit(s) of each channel in a
configurable order, then scans the recovered bitstream for flags and printable
runs. This is the dependable fallback when zsteg/steghide aren't installed.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ctftool.common.flags import find_flags


@dataclass
class LSBResult:
    ok: bool
    order: str
    bits: int
    text_preview: str
    flags: list[str]
    raw: bytes = b""
    note: str = ""


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for b in bits[i : i + 8]:
            byte = (byte << 1) | b
        out.append(byte)
    return bytes(out)


def extract_lsb(path: str | Path, *, bits: int = 1, channels: str = "rgb",
                msb_first: bool = True, max_bytes: int = 200_000) -> LSBResult:
    """Extract LSB data from an image across the requested channels."""
    try:
        from PIL import Image
    except ImportError:
        return LSBResult(False, channels, bits, "", [], note="Pillow not installed")

    try:
        img = Image.open(path)
        img = img.convert("RGBA" if "a" in channels.lower() else "RGB")
    except Exception as exc:  # noqa: BLE001
        return LSBResult(False, channels, bits, "", [], note=f"cannot open image: {exc}")

    chan_index = {"r": 0, "g": 1, "b": 2, "a": 3}
    order = [chan_index[c] for c in channels.lower() if c in chan_index]
    pixels = img.getdata()

    collected: list[int] = []
    limit = max_bytes * 8
    for px in pixels:
        for ci in order:
            val = px[ci]
            for bit_pos in range(bits):
                collected.append((val >> bit_pos) & 1)
        if len(collected) >= limit:
            break

    if not msb_first:
        # already LSB-of-channel order; bit grouping handled in _bits_to_bytes
        pass
    data = _bits_to_bytes(collected)
    flags = find_flags(data, include_generic=True)
    printable = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:120])
    return LSBResult(ok=bool(flags), order=channels, bits=bits,
                     text_preview=printable, flags=flags, raw=data)


def scan_common(path: str | Path) -> list[LSBResult]:
    """Try the handful of LSB configurations that catch most CTF images."""
    results = []
    for channels in ("rgb", "r", "g", "b", "bgr"):
        res = extract_lsb(path, bits=1, channels=channels)
        if res.flags or res.ok:
            results.append(res)
    return results
