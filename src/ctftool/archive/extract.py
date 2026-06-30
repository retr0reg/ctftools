"""Safe archive extraction with a zip-slip guard.

Unencrypted zip/tar extract in-process; 7z/rar shell out to ``7z``/``unzip``.
A path-traversal guard rejects members that escape the destination dir.
"""

from __future__ import annotations

import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from ctftool.archive.detect import inspect
from ctftool.orchestration.runner import run


@dataclass
class ExtractResult:
    ok: bool
    out_dir: str
    files: list[str]
    note: str = ""


def _safe_join(base: Path, member: str) -> Path | None:
    target = (base / member).resolve()
    if base.resolve() == target or base.resolve() in target.parents:
        return target
    return None  # zip-slip attempt


def extract(path: str | Path, out_dir: str | Path | None = None,
            password: str | None = None) -> ExtractResult:
    p = Path(path)
    out = Path(out_dir) if out_dir else p.parent / f"{p.stem}_extracted"
    out.mkdir(parents=True, exist_ok=True)
    info = inspect(p)

    if info.kind == "zip":
        return _extract_zip(p, out, password)
    if info.kind == "tar":
        return _extract_tar(p, out)
    if info.kind in ("7z", "rar", "gzip", "bzip2", "xz"):
        return _extract_external(p, out, password)
    return ExtractResult(ok=False, out_dir=str(out), files=[],
                         note=f"unsupported archive kind: {info.kind}")


def _extract_zip(p: Path, out: Path, password: str | None) -> ExtractResult:
    files: list[str] = []
    pwd = password.encode() if password else None
    try:
        with zipfile.ZipFile(p) as zf:
            for info in zf.infolist():
                dest = _safe_join(out, info.filename)
                if dest is None:
                    return ExtractResult(ok=False, out_dir=str(out), files=files,
                                         note=f"zip-slip blocked: {info.filename}")
                if info.is_dir():
                    dest.mkdir(parents=True, exist_ok=True)
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, pwd=pwd) as src, open(dest, "wb") as fh:
                    fh.write(src.read())
                files.append(str(dest))
    except RuntimeError as exc:  # wrong/missing password
        return ExtractResult(ok=False, out_dir=str(out), files=files,
                             note=f"password required/incorrect ({exc})")
    except zipfile.BadZipFile as exc:
        return ExtractResult(ok=False, out_dir=str(out), files=files, note=str(exc))
    return ExtractResult(ok=True, out_dir=str(out), files=files)


def _extract_tar(p: Path, out: Path) -> ExtractResult:
    files: list[str] = []
    try:
        with tarfile.open(p) as tf:
            for m in tf.getmembers():
                if _safe_join(out, m.name) is None:
                    return ExtractResult(ok=False, out_dir=str(out), files=files,
                                         note=f"path traversal blocked: {m.name}")
            # Python 3.12+ supports filter=; guard members manually above for 3.11.
            tf.extractall(out)
            files = [str(out / m.name) for m in tf.getmembers() if m.isfile()]
    except tarfile.TarError as exc:
        return ExtractResult(ok=False, out_dir=str(out), files=files, note=str(exc))
    return ExtractResult(ok=True, out_dir=str(out), files=files)


def _extract_external(p: Path, out: Path, password: str | None) -> ExtractResult:
    cmd = ["7z", "x", f"-o{out}", "-y", str(p)]
    if password:
        cmd.insert(2, f"-p{password}")
    proc = run(cmd, tool="7z")
    if proc.skipped:
        return ExtractResult(ok=False, out_dir=str(out), files=[],
                             note="7z not installed (sudo apt-get install p7zip-full)")
    if not proc.ok:
        return ExtractResult(ok=False, out_dir=str(out), files=[],
                             note=proc.stderr.decode("utf-8", "replace")[:200] or "7z failed")
    files = [str(f) for f in out.rglob("*") if f.is_file()]
    return ExtractResult(ok=True, out_dir=str(out), files=files)
