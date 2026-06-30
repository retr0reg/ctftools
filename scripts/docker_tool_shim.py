#!/usr/bin/env python3
"""Run a Linux-only stego tool inside the ``ctftool-stego`` Docker image,
staging files over the Docker API with ``docker cp`` (tar streams) so it works
even when the Docker VM shares no host directory (e.g. a mountless Colima).

Installed as same-named shims (``steghide``/``stegseek``/``outguess``) on PATH,
so ``ctf`` finds and calls them transparently via ``shutil.which``.

Strategy (arguments are passed through VERBATIM — never rewritten, so a
passphrase that happens to look like a path is never corrupted):
  1. workdir in the container = the host CWD.
  2. Stage every argument that is an existing host file at the matching
     container path (relative args under CWD, absolute args at their abs path).
  3. Ensure the parent directory of every path-ish argument exists in the
     container, so outputs can be written.
  4. Run the tool, streaming stdout/stderr and preserving the exit code.
  5. Copy those directories back to the host to retrieve any outputs.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tarfile

IMAGE = os.environ.get("CTFTOOL_STEGO_IMAGE", "ctftool-stego")


def _docker(*args: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], **kw)


def _container_path(arg: str, workdir: str) -> str:
    return arg if os.path.isabs(arg) else os.path.normpath(os.path.join(workdir, arg))


def main() -> int:
    tool = os.path.basename(sys.argv[0])
    args = sys.argv[1:]
    workdir = os.getcwd()

    if _docker("info", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
        sys.stderr.write(
            f"ctftool: docker daemon is down, so {tool} is offline.\n"
            f"  bring it back with:  colima start pwn   (or start Docker Desktop)\n"
            f"  if the image is gone: bash scripts/mac-stego-tools.sh\n"
        )
        return 127

    # Decide what to stage. Skip option flags and empty strings.
    dirs: set[str] = {workdir}
    files: list[tuple[str, str]] = []  # (host_abs, container_abs)
    for a in args:
        if not a or a.startswith("-"):
            continue
        cpath = _container_path(a, workdir)
        dirs.add(os.path.dirname(cpath) or "/")
        if os.path.isfile(a):
            files.append((os.path.abspath(a), cpath))
        elif os.path.isdir(a):
            for root, _d, fns in os.walk(a):
                for fn in fns:
                    hp = os.path.join(root, fn)
                    rel = os.path.relpath(hp, a)
                    files.append((hp, os.path.join(cpath, rel)))

    create = _docker("create", "-w", workdir, IMAGE, tool, *args,
                     capture_output=True, text=True)
    if create.returncode != 0:
        sys.stderr.write(f"ctftool: docker create failed: {create.stderr}\n")
        return 1
    cid = create.stdout.strip()

    try:
        # Build a single tar (rooted at /) with the needed dir entries + files.
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for d in sorted(dirs):
                ti = tarfile.TarInfo(d.lstrip("/").rstrip("/") + "/")
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o777
                tar.addfile(ti)
            for host_abs, cont_abs in files:
                tar.add(host_abs, arcname=cont_abs.lstrip("/"))
        buf.seek(0)
        cp_in = _docker("cp", "-", f"{cid}:/", input=buf.read())
        if cp_in.returncode != 0:
            sys.stderr.write("ctftool: staging files into container failed\n")
            return 1

        rc = _docker("start", "-a", cid).returncode

        # Retrieve outputs: pull each staged directory back to the host.
        for d in sorted(dirs):
            os.makedirs(d, exist_ok=True)
            _docker("cp", f"{cid}:{d}/.", d,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return rc
    finally:
        _docker("rm", "-f", cid, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    raise SystemExit(main())
