"""Password cracking for encrypted archives.

Prefers john (via the matching ``*2john`` helper) and falls back to fcrackzip
for zips. Returns the recovered password if found. All routes degrade
gracefully when the tool is missing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ctftool.config import CONFIG
from ctftool.orchestration.runner import have_tool, run

_2JOHN = {"zip": "zip2john", "rar": "rar2john", "7z": "7z2john"}


@dataclass
class CrackResult:
    found: bool
    password: str | None = None
    method: str = ""
    note: str = ""


def crack(path: str | Path, kind: str, wordlist: str | None = None) -> CrackResult:
    wordlist = wordlist or CONFIG.wordlist
    if not Path(wordlist).exists():
        return CrackResult(found=False, note=f"wordlist not found: {wordlist}")

    if have_tool("john") and kind in _2JOHN and have_tool(_2JOHN[kind]):
        res = _crack_with_john(path, kind, wordlist)
        if res.found or res.note:
            return res

    if kind == "zip" and have_tool("fcrackzip"):
        return _crack_with_fcrackzip(path, wordlist)

    return CrackResult(found=False,
                       note="need john (+*2john) or fcrackzip — see `ctf doctor`")


def _crack_with_john(path: str | Path, kind: str, wordlist: str) -> CrackResult:
    helper = _2JOHN[kind]
    hashgen = run([helper, str(path)], tool=helper)
    if hashgen.skipped or not hashgen.stdout:
        return CrackResult(found=False, note=f"{helper} produced no hash")
    hash_file = CONFIG.cache_dir / f"{Path(path).name}.hash"
    hash_file.write_bytes(hashgen.stdout)

    run(["john", f"--wordlist={wordlist}", str(hash_file)], tool="john",
        timeout=CONFIG.default_timeout * 5)
    shown = run(["john", "--show", str(hash_file)], tool="john")
    text = shown.stdout_text()
    # john --show format: "path:password:...".
    for line in text.splitlines():
        if ":" in line and not line.startswith(("0 password", "No password")):
            parts = line.split(":")
            if len(parts) >= 2 and parts[1]:
                return CrackResult(found=True, password=parts[1], method="john")
    return CrackResult(found=False, method="john", note="john did not crack it")


def _crack_with_fcrackzip(path: str | Path, wordlist: str) -> CrackResult:
    proc = run(["fcrackzip", "-u", "-D", "-p", wordlist, str(path)], tool="fcrackzip",
               timeout=CONFIG.default_timeout * 5)
    if proc.skipped:
        return CrackResult(found=False, note="fcrackzip not installed")
    m = re.search(r"PASSWORD FOUND!+.*pw == (.+)", proc.stdout_text())
    if m:
        return CrackResult(found=True, password=m.group(1).strip(), method="fcrackzip")
    return CrackResult(found=False, method="fcrackzip", note="fcrackzip did not crack it")
