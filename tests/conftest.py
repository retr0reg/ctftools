"""Shared test config.

Point FactorDB at an unreachable URL with a tiny timeout so unit tests never
touch the network or block; attacks fall through to the native/offline path.
"""

import os

os.environ.setdefault("CTF_FACTORDB_URL", "http://127.0.0.1:9/none")
os.environ.setdefault("CTF_FACTORDB_TIMEOUT", "1")
os.environ.setdefault("CTF_CACHE", os.path.join(os.path.dirname(__file__), ".cache"))
