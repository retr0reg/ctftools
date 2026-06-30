"""Runtime configuration: timeouts, cache location, tool-path overrides.

Values are read from the environment so they can be tuned per-competition
without code changes. Nothing here requires the config to exist on disk.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ[name])
    except (KeyError, ValueError):
        return default


@dataclass
class Config:
    # Per-tool / per-attack subprocess timeout (seconds).
    default_timeout: int = field(default_factory=lambda: _env_int("CTF_TIMEOUT", 60))
    # Cap captured subprocess stdout to avoid memory blowups (bytes).
    max_output_bytes: int = field(default_factory=lambda: _env_int("CTF_MAX_OUTPUT", 2_000_000))
    # Recursion depth for nested archives / chained decoders.
    max_recursion: int = field(default_factory=lambda: _env_int("CTF_MAX_RECURSION", 4))
    # FactorDB endpoint + network timeout.
    factordb_url: str = os.environ.get("CTF_FACTORDB_URL", "http://factordb.com/api")
    factordb_timeout: int = field(default_factory=lambda: _env_int("CTF_FACTORDB_TIMEOUT", 8))
    # The known flag prefix — used as a crib and as a tiebreaker across every
    # solver. For ICO it's "ICO{". Override per-competition with CTF_FLAG_PREFIX.
    flag_prefix: str = os.environ.get("CTF_FLAG_PREFIX", "ICO{")
    # Optional path to a cloned RsaCtfTool (RsaCtfTool.py).
    rsactftool_path: str = os.environ.get("CTF_RSACTFTOOL", "")
    # Default wordlist for archive cracking.
    wordlist: str = os.environ.get("CTF_WORDLIST", "/usr/share/wordlists/rockyou.txt")

    @property
    def cache_dir(self) -> Path:
        d = Path(os.environ.get("CTF_CACHE", Path.cwd() / ".ctftool_cache"))
        d.mkdir(parents=True, exist_ok=True)
        return d


CONFIG = Config()
