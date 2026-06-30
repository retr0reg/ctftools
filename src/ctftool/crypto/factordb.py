"""FactorDB client — no API key required.

Queries ``http://factordb.com/api?query=N`` and returns factors when the
number is fully factored. Results are cached on disk. Every failure path
(network down, rate-limited, unknown status) returns ``None`` so the RSA
pipeline can fall through to local factoring instead of hanging.
"""

from __future__ import annotations

import json

import requests

from ctftool.config import CONFIG

# In-memory + on-disk cache keyed by the integer.
_MEM_CACHE: dict[int, list[int] | None] = {}


def _cache_path(n: int):
    return CONFIG.cache_dir / f"factordb_{n % (10**12)}_{len(str(n))}.json"


def factor(n: int) -> list[int] | None:
    """Return the prime factors of ``n`` if FactorDB has them fully factored.

    Returns ``None`` if not fully factored, on any network error, or if the
    response can't be parsed. Never raises.
    """
    if n in _MEM_CACHE:
        return _MEM_CACHE[n]

    cache_file = _cache_path(n)
    if cache_file.exists():
        try:
            cached = json.loads(cache_file.read_text())
            if cached.get("n") == str(n):
                result = [int(x) for x in cached["factors"]] if cached["factors"] else None
                _MEM_CACHE[n] = result
                return result
        except (OSError, ValueError, KeyError):
            pass

    try:
        resp = requests.get(
            CONFIG.factordb_url,
            params={"query": str(n)},
            timeout=CONFIG.factordb_timeout,
        )
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError):
        return None  # leave uncached so a later retry can succeed

    status = data.get("status")
    # Statuses: FF=fully factored, P=prime, Prp=probable prime, C=composite (unknown).
    factors: list[int] = []
    if status in ("FF", "P", "Prp"):
        for base, exp in data.get("factors", []):
            factors.extend([int(base)] * int(exp))

    # A usable factorization for RSA needs >= 2 prime factors (or splits n).
    result = factors if (status == "FF" and len(factors) >= 2) else None

    _MEM_CACHE[n] = result
    try:
        cache_file.write_text(json.dumps({"n": str(n), "status": status,
                                          "factors": [str(f) for f in (result or [])]}))
    except OSError:
        pass
    return result
