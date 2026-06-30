"""Pcap triage via tshark.

Runs a fixed, high-signal sequence of tshark queries (protocol hierarchy,
flag-regex over reassembled payloads, HTTP requests, DNS queries, credentials,
follow-stream dumps) and turns the output into ranked ``Finding``s. Every step
is gated on tshark being present and degrades gracefully.
"""

from __future__ import annotations

import re
from pathlib import Path

from ctftool.common.flags import find_flags
from ctftool.config import CONFIG
from ctftool.orchestration.findings import Finding, Severity, triage
from ctftool.orchestration.runner import have_tool, run


def _tshark(args: list[str], timeout: int | None = None):
    return run(["tshark", *args], tool="tshark", timeout=timeout or CONFIG.default_timeout)


def _proto_hierarchy(path: Path) -> list[Finding]:
    proc = _tshark(["-r", str(path), "-q", "-z", "io,phs"])
    if proc.skipped or not proc.ok:
        return []
    protos = []
    for line in proc.stdout_text().splitlines():
        m = re.match(r"\s+([a-z0-9._-]+)\s+frames:(\d+)", line)
        if m and int(m.group(2)) > 0:
            protos.append(m.group(1))
    if not protos:
        return []
    return [Finding(source="tshark", kind="metadata",
                    summary="protocols: " + ", ".join(dict.fromkeys(protos))[:120],
                    severity=Severity.INFO, detail=proc.stdout_text())]


def _flags_in_payloads(path: Path) -> list[Finding]:
    # Reassemble TCP/UDP data and scan the raw bytes for flags.
    findings: list[Finding] = []
    for field in ("data.data", "tcp.payload", "udp.payload"):
        proc = _tshark(["-r", str(path), "-T", "fields", "-e", field])
        if proc.skipped or not proc.ok:
            continue
        blob = bytearray()
        for tok in proc.stdout_text().split():
            try:
                blob.extend(bytes.fromhex(tok.replace(":", "")))
            except ValueError:
                continue
        for flag in find_flags(bytes(blob), include_generic=True):
            findings.append(Finding(source="tshark", kind="flag", summary=flag,
                                    severity=Severity.FLAG, detail=f"in {field}"))
    return findings


def _http_requests(path: Path) -> list[Finding]:
    proc = _tshark(["-r", str(path), "-Y", "http.request", "-T", "fields",
                    "-e", "http.host", "-e", "http.request.full_uri"])
    if proc.skipped or not proc.ok:
        return []
    out = []
    for line in proc.stdout_text().splitlines()[:40]:
        line = line.strip()
        if line:
            out.append(Finding(source="tshark", kind="metadata",
                               summary=f"HTTP {line[:90]}", severity=Severity.METADATA))
    return out


def _dns_queries(path: Path) -> list[Finding]:
    proc = _tshark(["-r", str(path), "-Y", "dns.flags.response==0", "-T", "fields",
                    "-e", "dns.qry.name"])
    if proc.skipped or not proc.ok:
        return []
    names = [n.strip() for n in proc.stdout_text().splitlines() if n.strip()]
    out: list[Finding] = []
    # Long/odd subdomains often carry exfil; surface them and scan for flags.
    for name in dict.fromkeys(names):
        for flag in find_flags(name, include_generic=True):
            out.append(Finding(source="tshark", kind="flag", summary=flag,
                               severity=Severity.FLAG, detail=f"DNS query {name}"))
        labels = name.split(".")
        if any(len(lbl) > 25 for lbl in labels):
            out.append(Finding(source="tshark", kind="metadata",
                               summary=f"long DNS label (possible exfil): {name[:80]}",
                               severity=Severity.HIGH_ENTROPY, detail=name))
    return out


def _credentials(path: Path) -> list[Finding]:
    proc = _tshark(["-r", str(path), "-z", "credentials", "-q"])
    if proc.skipped or not proc.ok:
        return []
    text = proc.stdout_text().strip()
    if not text or "No" in text[:30]:
        return []
    return [Finding(source="tshark", kind="password", summary="credentials found in capture",
                    severity=Severity.PASSWORD, detail=text[:500])]


def scan(path: str | Path) -> list[Finding]:
    """Triage a pcap/pcapng and return ranked findings."""
    p = Path(path)
    if not have_tool("tshark"):
        return [Finding(source="ctftool", kind="info",
                        summary="tshark not installed — sudo apt-get install -y tshark",
                        severity=Severity.INFO)]
    findings: list[Finding] = []
    findings += _proto_hierarchy(p)
    findings += _flags_in_payloads(p)
    findings += _http_requests(p)
    findings += _dns_queries(p)
    findings += _credentials(p)
    return triage(findings)


def follow_stream(path: str | Path, proto: str, index: int) -> str:
    """Dump a single reassembled stream (e.g. tcp/0) as text."""
    proc = _tshark(["-r", str(path), "-q", "-z", f"follow,{proto},ascii,{index}"])
    return proc.stdout_text() if proc.ok else (proc.stderr.decode("utf-8", "replace"))
