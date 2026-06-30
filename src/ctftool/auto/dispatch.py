"""`ctf auto <target>` — throw anything at it.

Decides whether the target is a file or inline text, sniffs file type, and
routes: archives -> inspect/extract (recurse), images -> stego triage, text/
blobs -> heuristic decode chain. Aggregates findings across the recursion.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ctftool.archive import detect as adetect
from ctftool.archive import extract as aextract
from ctftool.common.flags import find_flags
from ctftool.common.magic import (
    ARCHIVE_TYPES,
    AUDIO_TYPES,
    IMAGE_TYPES,
    PCAP_TYPES,
    sniff_file,
)
from ctftool.config import CONFIG
from ctftool.heuristics import router
from ctftool.orchestration.findings import Finding, Severity, triage
from ctftool.stego import triage as stego_triage


@dataclass
class AutoReport:
    target: str
    route: str
    findings: list[Finding] = field(default_factory=list)
    decode_chain: list[str] = field(default_factory=list)
    flag: str | None = None
    notes: list[str] = field(default_factory=list)


def dispatch(target: str, *, force_text: bool = False, force_file: bool = False,
             deep: bool = False, _depth: int = 0) -> AutoReport:
    is_path = (not force_text) and (force_file or Path(target).exists())
    if is_path:
        return _dispatch_file(Path(target), deep=deep, _depth=_depth)
    return _dispatch_text(target)


def _dispatch_text(text: str) -> AutoReport:
    report = AutoReport(target=text[:60], route="text")
    direct = find_flags(text, include_generic=True)
    if direct:
        report.flag = direct[0]
        report.findings.append(Finding(source="auto", kind="flag", summary=direct[0],
                                        severity=Severity.FLAG))
        return report
    result = router.route(text)
    report.decode_chain = [s.decoder for s in result.chain]
    if result.solved:
        report.flag = result.flag
        report.findings.append(Finding(source="heuristic", kind="flag",
                                        summary=result.flag,
                                        severity=Severity.FLAG,
                                        detail=" -> ".join(report.decode_chain)))
    else:
        preview = result.final[:120].decode("latin-1", "replace")
        report.notes.append(f"best decode ({' -> '.join(report.decode_chain) or 'none'}): {preview}")
    return report


def _dispatch_file(path: Path, *, deep: bool, _depth: int) -> AutoReport:
    kind = sniff_file(path)
    report = AutoReport(target=str(path), route=kind)

    if kind in ARCHIVE_TYPES:
        report.route = "archive"
        info = adetect.inspect(path)
        if info.encrypted:
            report.notes.append("archive is encrypted — run `ctf archive crack`")
            return report
        result = aextract.extract(path)
        if not result.ok:
            report.notes.append(f"extract failed: {result.note}")
            return report
        report.notes.append(f"extracted {len(result.files)} file(s) -> {result.out_dir}")
        if _depth < CONFIG.max_recursion:
            for f in result.files:
                sub = _dispatch_file(Path(f), deep=deep, _depth=_depth + 1)
                report.findings += sub.findings
                if sub.flag and not report.flag:
                    report.flag = sub.flag
        return report

    if kind in IMAGE_TYPES:
        report.route = "stego"
        report.findings = stego_triage.scan(path, deep=deep)
        flags = [f for f in report.findings if f.kind == "flag"]
        if flags:
            report.flag = flags[0].summary
        return report

    if kind in PCAP_TYPES:
        report.route = "network"
        from ctftool.network import pcap, usb

        report.findings = pcap.scan(path)
        _usb_text, usb_findings = usb.decode(path)
        report.findings += [f for f in usb_findings if f.kind == "flag"]
        report.findings = triage(report.findings)
        flags = [f for f in report.findings if f.kind == "flag"]
        if flags:
            report.flag = flags[0].summary
        return report

    if kind in AUDIO_TYPES:
        report.route = "audio"
        from ctftool.audio import analyze

        report.findings = analyze.scan(path, deep=deep)
        flags = [f for f in report.findings if f.kind == "flag"]
        if flags:
            report.flag = flags[0].summary
        return report

    # Fallback: read bytes and run the heuristic engine + flag scan.
    report.route = "blob"
    try:
        data = path.read_bytes()
    except OSError as exc:
        report.notes.append(f"cannot read: {exc}")
        return report
    flags = find_flags(data, include_generic=True)
    if flags:
        report.flag = flags[0]
        report.findings.append(Finding(source="auto", kind="flag", summary=flags[0],
                                        severity=Severity.FLAG))
    else:
        result = router.route(data)
        report.decode_chain = [s.decoder for s in result.chain]
        if result.solved:
            report.flag = result.flag
            report.findings.append(Finding(source="heuristic", kind="flag",
                                            summary=result.flag, severity=Severity.FLAG))
    report.findings = triage(report.findings)
    return report
