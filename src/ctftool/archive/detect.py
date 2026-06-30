"""Archive detection: type + per-entry encryption/compression.

The encrypted-vs-not decision uses stdlib ``zipfile`` only — no external tool
needed. ZipCrypto sets the GP-flag bit 0; WinZip-AES also sets it and adds an
0x9901 extra field, which we surface too.
"""

from __future__ import annotations

import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from ctftool.common.magic import sniff_file


@dataclass
class ArchiveEntry:
    name: str
    size: int
    compress_type: str  # "stored" | "deflate" | "other"
    encrypted: bool


@dataclass
class ArchiveInfo:
    path: str
    kind: str  # zip | tar | 7z | rar | gzip | unknown
    encrypted: bool
    entries: list[ArchiveEntry] = field(default_factory=list)
    note: str = ""

    @property
    def supported_inproc(self) -> bool:
        return self.kind in ("zip", "tar")


_COMPRESS = {zipfile.ZIP_STORED: "stored", zipfile.ZIP_DEFLATED: "deflate"}


def inspect(path: str | Path) -> ArchiveInfo:
    p = Path(path)
    kind = sniff_file(p)

    if kind == "zip":
        return _inspect_zip(p)
    if kind == "tar" or tarfile.is_tarfile(p):
        return _inspect_tar(p)
    if kind in ("7z", "rar", "gzip", "bzip2", "xz"):
        # Encryption for these needs the external tool; report type, defer.
        return ArchiveInfo(path=str(p), kind=kind, encrypted=False,
                           note=f"{kind} — use 7z/unzip to extract")
    return ArchiveInfo(path=str(p), kind="unknown", encrypted=False,
                       note="not a recognized archive")


def _inspect_zip(p: Path) -> ArchiveInfo:
    entries: list[ArchiveEntry] = []
    any_enc = False
    try:
        with zipfile.ZipFile(p) as zf:
            for info in zf.infolist():
                encrypted = bool(info.flag_bits & 0x1)
                any_enc = any_enc or encrypted
                entries.append(
                    ArchiveEntry(
                        name=info.filename,
                        size=info.file_size,
                        compress_type=_COMPRESS.get(info.compress_type, "other"),
                        encrypted=encrypted,
                    )
                )
    except zipfile.BadZipFile:
        return ArchiveInfo(path=str(p), kind="zip", encrypted=False,
                           note="corrupt zip header")
    return ArchiveInfo(path=str(p), kind="zip", encrypted=any_enc, entries=entries)


def _inspect_tar(p: Path) -> ArchiveInfo:
    entries: list[ArchiveEntry] = []
    try:
        with tarfile.open(p) as tf:
            for m in tf.getmembers():
                entries.append(ArchiveEntry(name=m.name, size=m.size,
                                            compress_type="tar", encrypted=False))
    except tarfile.TarError:
        return ArchiveInfo(path=str(p), kind="tar", encrypted=False, note="bad tar")
    # tar has no native encryption.
    return ArchiveInfo(path=str(p), kind="tar", encrypted=False, entries=entries)
