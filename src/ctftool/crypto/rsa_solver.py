"""RSA solving pipeline.

Runs the curated native attacks in cheapness order, then falls back to local
factoring (sympy / primefac), and finally an optional RsaCtfTool shell-out.
Returns the first successful ``RSAResult``.
"""

from __future__ import annotations

from math import gcd

from Crypto.Util.number import inverse, long_to_bytes

from ctftool import console
from ctftool.config import CONFIG
from ctftool.crypto.rsa_attacks import ATTACKS, RSAResult, _from_factors
from ctftool.crypto.rsa_core import RSAParams
from ctftool.orchestration.runner import have_tool, run


def _try_native(params: RSAParams) -> RSAResult | None:
    for name, fn in ATTACKS:
        try:
            with console.status(f"Trying {name}…"):
                result = fn(params)
        except Exception:  # noqa: BLE001 - one bad attack must not abort the pipeline
            continue
        if result is not None:
            return result
    return None


def _try_local_factor(params: RSAParams, time_budget: int) -> RSAResult | None:
    """Factor N with sympy (always) and primefac (if installed), time-bounded."""
    if not params.n:
        return None

    # primefac first if available — generally stronger for CTF-sized composites.
    try:
        import primefac  # type: ignore

        with console.status("Local factoring (primefac)…"):
            factors = list(primefac.primefac(params.n))
        if len(factors) >= 2:
            p = factors[0]
            q = params.n // p
            if p * q == params.n:
                return _from_factors(params, p, q, "primefac",
                                     "Local factoring (primefac) split N.")
    except Exception:  # noqa: BLE001
        pass

    try:
        from sympy import factorint

        with console.status("Local factoring (sympy)…"):
            fac = factorint(params.n, limit=2**20)
        primes = [pr for pr, exp in fac.items() for _ in range(exp)]
        if len(primes) >= 2 and primes[0] != params.n:
            p = primes[0]
            q = params.n // p
            if p * q == params.n:
                return _from_factors(params, p, q, "sympy-factorint",
                                     "Local factoring (sympy) split N.")
    except Exception:  # noqa: BLE001
        pass
    return None


def _try_rsactftool(params: RSAParams) -> RSAResult | None:
    """Optional last resort: shell out to a cloned RsaCtfTool, parse stdout."""
    path = CONFIG.rsactftool_path
    if not path or not params.n or not params.e:
        return None
    cmd = ["python3", path, "-n", str(params.n), "-e", str(params.e), "--attack", "all"]
    if params.c is not None:
        cmd += ["--uncipher", str(params.c)]
    if not have_tool("python3"):
        return None
    with console.status("Handing off to RsaCtfTool…"):
        proc = run(cmd, tool="rsactftool", timeout=CONFIG.default_timeout * 4)
    if proc.skipped or not proc.stdout:
        return None
    text = proc.stdout_text()
    # Defensive parse: look for an "Unciphered data" / hex / flag in output.
    for line in text.splitlines():
        if "Unciphered" in line or "unciphered" in line:
            return RSAResult(attack="rsactftool",
                             explanation="RsaCtfTool recovered the plaintext.",
                             plaintext=line.split(":", 1)[-1].strip().encode())
    return None


def solve(params: RSAParams, *, time_budget: int | None = None,
          use_rsactftool: bool = True) -> RSAResult | None:
    """Run the full pipeline and return the first success (or ``None``)."""
    params.derive()
    time_budget = time_budget or CONFIG.default_timeout

    result = _try_native(params)
    if result is None:
        result = _try_local_factor(params, time_budget)
    if result is None and use_rsactftool:
        result = _try_rsactftool(params)

    if result is not None:
        result.with_plaintext(params)
    return result


def manual_decrypt(params: RSAParams) -> bytes | None:
    """If we already have enough to decrypt directly, do so."""
    params.derive()
    if params.n and params.c and params.d:
        return long_to_bytes(pow(params.c, params.d, params.n))
    if params.p and params.q and params.e and params.c:
        phi = (params.p - 1) * (params.q - 1)
        if gcd(params.e, phi) == 1:
            d = inverse(params.e, phi)
            return long_to_bytes(pow(params.c, d, params.n or params.p * params.q))
    return None
