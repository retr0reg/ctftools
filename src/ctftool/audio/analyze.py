"""Audio triage orchestrator.

Combines the always-available in-process WAV LSB extractor with external-tool
helpers (sox/ffmpeg spectrogram, steghide) and best-effort Morse/DTMF
detection. A spectrogram is the single highest-value artifact for audio CTFs
(flags are often "drawn" into the frequency domain), so we always try to
render one and point the user at it.
"""

from __future__ import annotations

from pathlib import Path

from ctftool.audio import dtmf, wav_lsb
from ctftool.common.flags import find_flags
from ctftool.common.magic import sniff_file
from ctftool.orchestration.findings import Finding, Severity, triage
from ctftool.orchestration.runner import have_tool, run


def render_spectrogram(path: str | Path, out: str | Path | None = None) -> tuple[str | None, str]:
    """Render a spectrogram PNG with sox (preferred) or ffmpeg. Returns
    (output_path_or_None, note)."""
    p = Path(path)
    out_path = Path(out) if out else p.with_suffix(".spectrogram.png")
    if have_tool("sox"):
        proc = run(["sox", str(p), "-n", "spectrogram", "-o", str(out_path)], tool="sox")
        if proc.ok and out_path.exists():
            return str(out_path), "rendered with sox"
    if have_tool("ffmpeg"):
        proc = run(["ffmpeg", "-y", "-i", str(p), "-lavfi", "showspectrumpic=s=1024x512",
                    str(out_path)], tool="ffmpeg")
        if proc.ok and out_path.exists():
            return str(out_path), "rendered with ffmpeg"
    return None, "install sox or ffmpeg to render spectrograms"


def _steghide_wav(path: Path) -> list[Finding]:
    out_file = path.parent / f"{path.stem}_steghide.out"
    proc = run(["steghide", "extract", "-sf", str(path), "-p", "", "-xf", str(out_file), "-f"],
               tool="steghide")
    if proc.skipped or not proc.ok or not out_file.exists():
        return []
    data = out_file.read_bytes()
    flags = find_flags(data, include_generic=True)
    return [Finding(source="steghide", kind="flag" if flags else "stego_payload",
                    summary=flags[0] if flags else f"steghide extracted {len(data)} bytes",
                    severity=Severity.FLAG if flags else Severity.STEGO_PAYLOAD,
                    detail=data[:200].decode("latin-1", "replace"))]


def scan(path: str | Path, *, deep: bool = False, spectrogram: bool = True) -> list[Finding]:
    """Triage an audio file; returns ranked findings."""
    p = Path(path)
    kind = sniff_file(p)
    findings: list[Finding] = []

    # 1) In-process WAV LSB (no dependency).
    if kind == "wav":
        for res in wav_lsb.scan_common(p):
            if res.flags:
                findings.append(Finding(source="wav-lsb", kind="flag", summary=res.flags[0],
                                        severity=Severity.FLAG,
                                        detail=f"channel={res.channel} bits={res.bits}"))

    # 2) Spectrogram artifact (the high-value visual).
    if spectrogram:
        spec, note = render_spectrogram(p)
        if spec:
            findings.append(Finding(source="spectrogram", kind="metadata",
                                    summary=f"spectrogram -> {spec} (open it / use audacity)",
                                    severity=Severity.METADATA, detail=note))

    # 3) steghide (WAV carrier).
    if kind == "wav" and (deep or have_tool("steghide")):
        findings += _steghide_wav(p)

    # 4) Best-effort Morse / DTMF (16-bit PCM WAV).
    if kind == "wav":
        morse = dtmf.detect_morse(p)
        if morse:
            findings.append(Finding(source="morse", kind="metadata",
                                    summary=f"possible Morse -> {morse[:60]!r}",
                                    severity=Severity.METADATA, detail=morse))
            for flag in find_flags(morse, include_generic=True):
                findings.append(Finding(source="morse", kind="flag", summary=flag,
                                        severity=Severity.FLAG))
        tones = dtmf.detect_dtmf(p)
        if tones:
            findings.append(Finding(source="dtmf", kind="metadata",
                                    summary=f"possible DTMF tones -> {tones[:40]!r}",
                                    severity=Severity.METADATA, detail=tones))

    return triage(findings)
