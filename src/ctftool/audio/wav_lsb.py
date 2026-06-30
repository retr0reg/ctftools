"""In-process WAV LSB extractor — stdlib only, always available.

Reads PCM samples with the ``wave`` module and pulls the low bit(s) of each
sample, per channel, then scans the recovered bytes for flags. This is the
dependable fallback when no external audio-stego tool is installed.
"""

from __future__ import annotations

import wave
from dataclasses import dataclass
from pathlib import Path

from ctftool.common.flags import find_flags


@dataclass
class WavLSBResult:
    ok: bool
    channel: int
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


def extract(path: str | Path, *, bits: int = 1, channel: int = 0,
            max_bytes: int = 200_000) -> WavLSBResult:
    """Extract LSB data from one channel of a PCM WAV file."""
    try:
        wf = wave.open(str(path), "rb")
    except (wave.Error, EOFError, OSError) as exc:
        return WavLSBResult(False, channel, bits, "", [], note=f"not a PCM wav: {exc}")

    with wf:
        nchan = wf.getnchannels()
        sampwidth = wf.getsampwidth()  # bytes per sample
        frames = wf.readframes(wf.getnframes())

    if sampwidth == 0 or channel >= nchan:
        return WavLSBResult(False, channel, bits, "", [], note="bad channel/sample width")

    # Take the least-significant byte of the requested channel's sample.
    stride = sampwidth * nchan
    start = sampwidth * channel  # LSB is the first byte (little-endian PCM)
    collected: list[int] = []
    limit = max_bytes * 8
    for off in range(start, len(frames) - sampwidth + 1, stride):
        val = frames[off]  # low byte of the sample
        for bit_pos in range(bits):
            collected.append((val >> bit_pos) & 1)
        if len(collected) >= limit:
            break

    data = _bits_to_bytes(collected)
    flags = find_flags(data, include_generic=True)
    preview = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:120])
    return WavLSBResult(ok=bool(flags), channel=channel, bits=bits,
                        text_preview=preview, flags=flags, raw=data)


def scan_common(path: str | Path) -> list[WavLSBResult]:
    """Try the LSB configs that catch most audio-stego challenges."""
    results = []
    for ch in (0, 1):
        for nbits in (1, 2):
            res = extract(path, bits=nbits, channel=ch)
            if res.flags:
                results.append(res)
    return results
