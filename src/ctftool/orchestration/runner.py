"""Safe subprocess wrapper.

Central reliability principle for a competition tool: never assume a tool
exists, never hang, never crash. Missing binaries return a ``Skipped`` sentinel
instead of raising; runs are time-bounded and output is capped.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass

from ctftool.config import CONFIG


@dataclass
class CompletedRun:
    tool: str
    cmd: list[str]
    returncode: int
    stdout: bytes
    stderr: bytes
    duration: float
    timed_out: bool = False
    skipped: bool = False
    skip_reason: str = ""

    @property
    def ok(self) -> bool:
        return not self.skipped and not self.timed_out and self.returncode == 0

    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", errors="replace")


def have_tool(binary: str) -> bool:
    """True if ``binary`` is on PATH."""
    return shutil.which(binary) is not None


def run(
    cmd: list[str],
    *,
    tool: str | None = None,
    timeout: int | None = None,
    cwd: str | None = None,
    input_bytes: bytes | None = None,
) -> CompletedRun:
    """Run ``cmd`` (list args only — never ``shell=True``) and capture output.

    Returns a ``CompletedRun`` in all cases, including when the binary is
    missing (``skipped=True``) or the process times out (``timed_out=True``).
    """
    binary = cmd[0]
    name = tool or binary
    timeout = timeout or CONFIG.default_timeout

    if not have_tool(binary):
        return CompletedRun(
            tool=name, cmd=cmd, returncode=127, stdout=b"", stderr=b"",
            duration=0.0, skipped=True, skip_reason=f"{binary} not found on PATH",
        )

    import time

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            cwd=cwd,
            input=input_bytes,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        return CompletedRun(
            tool=name, cmd=cmd, returncode=-1,
            stdout=(exc.stdout or b"")[: CONFIG.max_output_bytes],
            stderr=(exc.stderr or b""),
            duration=time.monotonic() - start, timed_out=True,
        )
    except OSError as exc:  # e.g. permission denied, exec format error
        return CompletedRun(
            tool=name, cmd=cmd, returncode=126, stdout=b"",
            stderr=str(exc).encode(), duration=time.monotonic() - start,
            skipped=True, skip_reason=str(exc),
        )

    return CompletedRun(
        tool=name,
        cmd=cmd,
        returncode=proc.returncode,
        stdout=proc.stdout[: CONFIG.max_output_bytes],
        stderr=proc.stderr[: CONFIG.max_output_bytes],
        duration=time.monotonic() - start,
    )
