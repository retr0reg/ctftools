"""Best-effort Morse and DTMF detection from a PCM WAV — pure Python.

Uses an amplitude envelope for Morse (tone on/off timing) and the Goertzel
algorithm for DTMF (per-frequency energy). These are heuristic helpers; noisy
or non-standard captures may need manual analysis in Audacity. No numpy needed.
"""

from __future__ import annotations

import math
import wave
from pathlib import Path

_MORSE_INV = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9",
}

_DTMF_ROW = [697, 770, 852, 941]
_DTMF_COL = [1209, 1336, 1477, 1633]
_DTMF_KEYS = [
    ["1", "2", "3", "A"],
    ["4", "5", "6", "B"],
    ["7", "8", "9", "C"],
    ["*", "0", "#", "D"],
]


def _read_mono(path) -> tuple[list[int], int]:
    with wave.open(str(path), "rb") as wf:
        nchan = wf.getnchannels()
        sw = wf.getsampwidth()
        rate = wf.getframerate()
        raw = wf.readframes(wf.getnframes())
    if sw != 2:  # only handle 16-bit PCM for simplicity
        return [], rate
    samples = []
    step = sw * nchan
    for i in range(0, len(raw) - 1, step):
        samples.append(int.from_bytes(raw[i : i + 2], "little", signed=True))
    return samples, rate


def _goertzel(samples: list[int], rate: int, freq: float) -> float:
    n = len(samples)
    if n == 0:
        return 0.0
    k = int(0.5 + (n * freq) / rate)
    w = (2 * math.pi / n) * k
    coeff = 2 * math.cos(w)
    s0 = s1 = s2 = 0.0
    for x in samples:
        s0 = x + coeff * s1 - s2
        s2, s1 = s1, s0
    power = s1 * s1 + s2 * s2 - coeff * s1 * s2
    return power / n


def detect_dtmf(path: str | Path, window_ms: int = 40) -> str:
    samples, rate = _read_mono(path)
    if not samples:
        return ""
    win = max(1, int(rate * window_ms / 1000))
    out: list[str] = []
    last = None
    for start in range(0, len(samples) - win, win):
        seg = samples[start : start + win]
        energy = sum(s * s for s in seg) / win
        if energy < 1e6:  # silence gap -> separator
            last = None
            continue
        row = max(range(4), key=lambda r: _goertzel(seg, rate, _DTMF_ROW[r]))
        col = max(range(4), key=lambda c: _goertzel(seg, rate, _DTMF_COL[c]))
        key = _DTMF_KEYS[row][col]
        if key != last:
            out.append(key)
            last = key
    return "".join(out)


def detect_morse(path: str | Path) -> str:
    samples, rate = _read_mono(path)
    if not samples:
        return ""
    win = max(1, int(rate * 0.01))  # 10ms envelope resolution
    env = []
    for start in range(0, len(samples) - win, win):
        seg = samples[start : start + win]
        env.append((sum(abs(s) for s in seg) / win))
    if not env:
        return ""
    thr = max(env) * 0.25
    # Run-length encode on/off, then classify by relative duration.
    runs: list[tuple[bool, int]] = []
    cur = env[0] > thr
    length = 0
    for v in env:
        on = v > thr
        if on == cur:
            length += 1
        else:
            runs.append((cur, length))
            cur, length = on, 1
    runs.append((cur, length))

    on_durs = [length for on, length in runs if on]
    if not on_durs:
        return ""
    unit = sorted(on_durs)[len(on_durs) // 2]  # median on-run ~ one dot
    symbols = []
    for on, length in runs:
        if on:
            symbols.append("." if length <= unit * 2 else "-")
        else:
            if length >= unit * 5:
                symbols.append(" / ")
            elif length >= unit * 2:
                symbols.append(" ")
    morse = "".join(symbols)
    return _morse_to_text(morse)


def _morse_to_text(morse: str) -> str:
    words = morse.strip().split(" / ")
    decoded = []
    for word in words:
        chars = [_MORSE_INV.get(tok, "") for tok in word.split()]
        decoded.append("".join(chars))
    return " ".join(w for w in decoded if w)
