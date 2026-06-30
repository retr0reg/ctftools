"""QR/barcode and PDF helpers.

QR/barcode via zbarimg; PDF text + metadata via poppler (pdftotext/pdfinfo).
Both surface flags found in the decoded content and degrade gracefully when
the external tool is missing.
"""

from __future__ import annotations

from pathlib import Path

from ctftool.common.flags import find_flags
from ctftool.orchestration.findings import Finding, Severity
from ctftool.orchestration.runner import have_tool, run


def decode_qr(path: str | Path) -> list[Finding]:
    """Decode QR codes / barcodes in an image with zbarimg."""
    if not have_tool("zbarimg"):
        return [Finding(source="ctftool", kind="info",
                        summary="zbarimg not installed — sudo apt-get install -y zbar-tools",
                        severity=Severity.INFO)]
    proc = run(["zbarimg", "-q", "--raw", str(path)], tool="zbarimg")
    if proc.skipped or not proc.stdout:
        return []
    text = proc.stdout_text().strip()
    findings = [Finding(source="zbarimg", kind="metadata",
                        summary=f"barcode/QR -> {text[:80]!r}",
                        severity=Severity.METADATA, detail=text)]
    for flag in find_flags(text, include_generic=True):
        findings.append(Finding(source="zbarimg", kind="flag", summary=flag,
                                severity=Severity.FLAG))
    return findings


def inspect_pdf(path: str | Path) -> list[Finding]:
    """Pull text + metadata from a PDF and scan for flags."""
    findings: list[Finding] = []
    p = Path(path)

    if have_tool("pdftotext"):
        proc = run(["pdftotext", str(p), "-"], tool="pdftotext")
        if proc.ok:
            for flag in find_flags(proc.stdout_text(), include_generic=True):
                findings.append(Finding(source="pdftotext", kind="flag", summary=flag,
                                        severity=Severity.FLAG, detail="in PDF text layer"))

    if have_tool("pdfinfo"):
        proc = run(["pdfinfo", str(p)], tool="pdfinfo")
        if proc.ok:
            text = proc.stdout_text()
            for flag in find_flags(text, include_generic=True):
                findings.append(Finding(source="pdfinfo", kind="flag", summary=flag,
                                        severity=Severity.FLAG, detail="in PDF metadata"))
            findings.append(Finding(source="pdfinfo", kind="metadata",
                                    summary="PDF metadata extracted",
                                    severity=Severity.INFO, detail=text[:400]))

    if not findings:
        findings.append(Finding(source="ctftool", kind="info",
                                summary="install poppler-utils for PDF text/metadata extraction",
                                severity=Severity.INFO))
    return findings
