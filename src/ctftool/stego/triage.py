"""Stego/forensics triage orchestrator.

Runs a fixed, high-signal sequence of external tools (each gated on presence)
plus the in-process LSB fallback, parses each tool's output into ``Finding``s,
then aggregates+ranks so only the important results surface.
"""

from __future__ import annotations

import re
from pathlib import Path

from ctftool.common.flags import find_flags
from ctftool.common.magic import sniff_file
from ctftool.orchestration.findings import Finding, Severity, triage
from ctftool.orchestration.runner import have_tool, run
from ctftool.stego import decoders


def _flag_findings(source: str, text: str) -> list[Finding]:
    return [
        Finding(source=source, kind="flag", summary=flag, severity=Severity.FLAG, detail=text[:500])
        for flag in find_flags(text, include_generic=True)
    ]


def _run_exiftool(path: Path) -> list[Finding]:
    proc = run(["exiftool", str(path)], tool="exiftool")
    if proc.skipped or not proc.ok:
        return []
    text = proc.stdout_text()
    findings = _flag_findings("exiftool", text)
    interesting = re.findall(r"^(Comment|User Comment|Artist|Copyright|GPS\w+|Software)\s*:\s*(.+)$",
                             text, re.MULTILINE)
    for field, value in interesting:
        findings.append(Finding(source="exiftool", kind="metadata",
                                summary=f"{field}: {value.strip()[:80]}",
                                severity=Severity.METADATA, detail=value.strip()))
    return findings


def _run_binwalk(path: Path) -> list[Finding]:
    proc = run(["binwalk", str(path)], tool="binwalk")
    if proc.skipped or not proc.ok:
        return []
    text = proc.stdout_text()
    findings = _flag_findings("binwalk", text)
    for m in re.finditer(r"^(\d+)\s+0x[0-9A-Fa-f]+\s+(.+)$", text, re.MULTILINE):
        desc = m.group(2).strip()
        if "Zip archive" in desc or "gzip" in desc or "PNG" in desc or "compressed" in desc \
                or "executable" in desc or "filesystem" in desc:
            findings.append(Finding(source="binwalk", kind="embedded_file",
                                    summary=desc[:90], severity=Severity.EMBEDDED_FILE,
                                    offset=int(m.group(1)), detail=desc))
    return findings


def _run_pngcheck(path: Path) -> list[Finding]:
    proc = run(["pngcheck", "-v", str(path)], tool="pngcheck")
    if proc.skipped:
        return []
    text = proc.stdout_text()
    out = _flag_findings("pngcheck", text)
    if "additional data after IEND" in text or "data follows IEND" in text.lower():
        out.append(Finding(source="pngcheck", kind="embedded_file",
                           summary="data appended after PNG IEND chunk",
                           severity=Severity.EMBEDDED_FILE, detail=text[:300]))
    return out


def _run_zsteg(path: Path) -> list[Finding]:
    proc = run(["zsteg", "-a", str(path)], tool="zsteg")
    if proc.skipped or not proc.ok:
        return []
    text = proc.stdout_text()
    findings = _flag_findings("zsteg", text)
    for line in text.splitlines():
        if "text:" in line or "file:" in line:
            findings.append(Finding(source="zsteg", kind="stego_payload",
                                    summary=line.strip()[:90],
                                    severity=Severity.STEGO_PAYLOAD, detail=line.strip()))
    return findings


def _run_strings(path: Path) -> list[Finding]:
    proc = run(["strings", "-n", "8", str(path)], tool="strings")
    if proc.skipped or not proc.ok:
        return []
    text = proc.stdout_text()
    # Only promote flags and URL/keyword-ish strings — bury the rest.
    findings = _flag_findings("strings", text)
    return findings


def _run_steghide(path: Path, password: str = "") -> list[Finding]:
    out_file = path.parent / f"{path.stem}_steghide.out"
    proc = run(["steghide", "extract", "-sf", str(path), "-p", password, "-xf", str(out_file), "-f"],
               tool="steghide")
    if proc.skipped or not proc.ok:
        return []
    if out_file.exists():
        data = out_file.read_bytes()
        flags = find_flags(data, include_generic=True)
        sev = Severity.FLAG if flags else Severity.STEGO_PAYLOAD
        summary = flags[0] if flags else f"steghide extracted {len(data)} bytes -> {out_file.name}"
        return [Finding(source="steghide", kind="flag" if flags else "stego_payload",
                        summary=summary, severity=sev, detail=data[:300].decode("latin-1", "replace"))]
    return []


def _run_stegseek(path: Path, wordlist: str) -> list[Finding]:
    proc = run(["stegseek", str(path), wordlist], tool="stegseek", timeout=120)
    if proc.skipped:
        return []
    # stegseek prints its result to stderr, not stdout.
    text = proc.stdout_text() + "\n" + proc.stderr.decode("utf-8", "replace")
    findings: list[Finding] = []

    # The recovered payload is written to "<stegofile>.out" — read it for flags.
    out_file = Path(str(path) + ".out")
    if out_file.exists():
        data = out_file.read_bytes()
        flags = find_flags(data, include_generic=True)
        if flags:
            for flag in flags:
                findings.append(Finding(source="stegseek", kind="flag", summary=flag,
                                        severity=Severity.FLAG, detail="from stegseek payload"))
        else:
            findings.append(Finding(source="stegseek", kind="stego_payload",
                                    summary=f"stegseek extracted {len(data)} bytes -> {out_file.name}",
                                    severity=Severity.STEGO_PAYLOAD,
                                    detail=data[:200].decode("latin-1", "replace")))

    m = re.search(r'Found passphrase: "([^"]*)"', text)
    if m:
        findings.append(Finding(source="stegseek", kind="password",
                                summary=f"steghide passphrase: {m.group(1)!r}",
                                severity=Severity.PASSWORD, detail=text.strip()[:300]))
    return findings or _flag_findings("stegseek", text)


def scan(path: str | Path, *, deep: bool = False, only: list[str] | None = None,
         password_list: str | None = None) -> list[Finding]:
    """Triage an image/file and return ranked findings."""
    p = Path(path)
    kind = sniff_file(p)
    findings: list[Finding] = []

    def want(tool: str) -> bool:
        return only is None or tool in only

    if want("exiftool"):
        findings += _run_exiftool(p)
    if want("binwalk"):
        findings += _run_binwalk(p)
    if kind == "png" and want("pngcheck"):
        findings += _run_pngcheck(p)
    if kind in ("png", "bmp") and want("zsteg"):
        findings += _run_zsteg(p)

    # In-process LSB fallback — always runs for images, no external dependency.
    if kind in ("png", "bmp") and want("lsb"):
        for res in decoders.scan_common(p):
            if res.flags:
                findings.append(Finding(source="lsb", kind="flag", summary=res.flags[0],
                                        severity=Severity.FLAG,
                                        detail=f"channels={res.order} preview={res.text_preview}"))

    if want("strings"):
        findings += _run_strings(p)

    if (deep or password_list) and kind in ("jpeg", "bmp", "wav") and want("steghide"):
        findings += _run_steghide(p, "")
        if password_list and have_tool("stegseek"):
            findings += _run_stegseek(p, password_list)

    return triage(findings)
