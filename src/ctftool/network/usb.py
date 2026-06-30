"""USB HID keystroke decoding from a pcap.

CTF "USB forensics" tasks capture a keyboard's HID reports. Each report is
8 bytes: byte 0 = modifiers (shift etc.), byte 2 = the active key's HID usage
ID. We pull ``usb.capdata``/``usbhid.data`` via tshark and translate the usage
IDs into the typed text.
"""

from __future__ import annotations

from pathlib import Path

from ctftool.common.flags import find_flags
from ctftool.config import CONFIG
from ctftool.orchestration.findings import Finding, Severity
from ctftool.orchestration.runner import have_tool, run

# HID usage ID -> (unshifted, shifted) for a US keyboard.
_HID = {
    0x04: ("a", "A"), 0x05: ("b", "B"), 0x06: ("c", "C"), 0x07: ("d", "D"),
    0x08: ("e", "E"), 0x09: ("f", "F"), 0x0A: ("g", "G"), 0x0B: ("h", "H"),
    0x0C: ("i", "I"), 0x0D: ("j", "J"), 0x0E: ("k", "K"), 0x0F: ("l", "L"),
    0x10: ("m", "M"), 0x11: ("n", "N"), 0x12: ("o", "O"), 0x13: ("p", "P"),
    0x14: ("q", "Q"), 0x15: ("r", "R"), 0x16: ("s", "S"), 0x17: ("t", "T"),
    0x18: ("u", "U"), 0x19: ("v", "V"), 0x1A: ("w", "W"), 0x1B: ("x", "X"),
    0x1C: ("y", "Y"), 0x1D: ("z", "Z"),
    0x1E: ("1", "!"), 0x1F: ("2", "@"), 0x20: ("3", "#"), 0x21: ("4", "$"),
    0x22: ("5", "%"), 0x23: ("6", "^"), 0x24: ("7", "&"), 0x25: ("8", "*"),
    0x26: ("9", "("), 0x27: ("0", ")"),
    0x28: ("\n", "\n"), 0x2A: ("[BKSP]", "[BKSP]"), 0x2B: ("\t", "\t"),
    0x2C: (" ", " "), 0x2D: ("-", "_"), 0x2E: ("=", "+"), 0x2F: ("[", "{"),
    0x30: ("]", "}"), 0x31: ("\\", "|"), 0x33: (";", ":"), 0x34: ("'", '"'),
    0x35: ("`", "~"), 0x36: (",", "<"), 0x37: (".", ">"), 0x38: ("/", "?"),
}


def _decode_reports(reports: list[bytes]) -> str:
    out: list[str] = []
    for r in reports:
        if len(r) < 3:
            continue
        modifier = r[0]
        keycode = r[2]
        if keycode == 0:
            continue
        shifted = bool(modifier & 0x22)  # left or right shift
        mapping = _HID.get(keycode)
        if not mapping:
            continue
        ch = mapping[1] if shifted else mapping[0]
        if ch == "[BKSP]":
            if out:
                out.pop()
        else:
            out.append(ch)
    return "".join(out)


def decode(path: str | Path) -> tuple[str, list[Finding]]:
    """Return (typed_text, findings) decoded from keyboard HID reports."""
    p = Path(path)
    if not have_tool("tshark"):
        return "", [Finding(source="ctftool", kind="info",
                            summary="tshark needed for USB decode", severity=Severity.INFO)]

    reports: list[bytes] = []
    for field in ("usb.capdata", "usbhid.data"):
        proc = run(["tshark", "-r", str(p), "-T", "fields", "-e", field],
                   tool="tshark", timeout=CONFIG.default_timeout)
        if proc.skipped or not proc.ok:
            continue
        for tok in proc.stdout_text().split():
            try:
                reports.append(bytes.fromhex(tok.replace(":", "")))
            except ValueError:
                continue
        if reports:
            break

    if not reports:
        return "", [Finding(source="usb", kind="info",
                            summary="no USB HID data found (usb.capdata/usbhid.data empty)",
                            severity=Severity.INFO)]

    text = _decode_reports(reports)
    findings = [Finding(source="usb", kind="metadata",
                        summary=f"decoded {len(reports)} HID reports -> {text[:80]!r}",
                        severity=Severity.METADATA, detail=text)]
    for flag in find_flags(text, include_generic=True):
        findings.append(Finding(source="usb", kind="flag", summary=flag,
                                severity=Severity.FLAG, detail="from USB keystrokes"))
    return text, findings
