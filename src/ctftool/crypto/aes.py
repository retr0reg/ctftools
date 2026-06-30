"""Symmetric crypto: AES (all common modes), ChaCha20, and the CTF staples.

Covers what ICO-style symmetric challenges need:
- encrypt/decrypt in ECB/CBC/CFB/OFB/CTR/GCM and ChaCha20,
- ECB detection (repeated blocks),
- CBC bit-flipping (tamper plaintext via ciphertext),
- keystream / nonce-reuse recovery (the AES-GCM "nonce reuse" class from
  ICO 2025: same key+nonce => same keystream => P1 ^ P2 = C1 ^ C2).
"""

from __future__ import annotations

from dataclasses import dataclass

from Crypto.Cipher import AES, ChaCha20
from Crypto.Util.Padding import pad, unpad

BLOCK = 16
AES_MODES = ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm")

_MODE_CONST = {
    "ecb": AES.MODE_ECB,
    "cbc": AES.MODE_CBC,
    "cfb": AES.MODE_CFB,
    "ofb": AES.MODE_OFB,
    "ctr": AES.MODE_CTR,
    "gcm": AES.MODE_GCM,
}


def _new_cipher(key: bytes, mode: str, iv: bytes | None, nonce: bytes | None):
    m = mode.lower()
    if m not in _MODE_CONST:
        raise ValueError(f"unknown AES mode {mode!r}; choose from {', '.join(AES_MODES)}")
    const = _MODE_CONST[m]
    if m == "ecb":
        return AES.new(key, const)
    if m in ("cbc", "cfb", "ofb"):
        if iv is None:
            raise ValueError(f"{m} requires --iv")
        return AES.new(key, const, iv=iv)
    if m == "ctr":
        # 8-byte nonce + 64-bit counter is the common CTF convention.
        return AES.new(key, const, nonce=nonce or b"")
    # gcm
    return AES.new(key, const, nonce=nonce) if nonce else AES.new(key, const)


def aes_encrypt(data: bytes, key: bytes, mode: str = "cbc", iv: bytes | None = None,
                nonce: bytes | None = None) -> bytes:
    m = mode.lower()
    cipher = _new_cipher(key, m, iv, nonce)
    if m in ("ecb", "cbc"):
        data = pad(data, BLOCK)
    if m == "gcm":
        ct, tag = cipher.encrypt_and_digest(data)
        return ct + tag  # append 16-byte tag
    return cipher.encrypt(data)


def aes_decrypt(data: bytes, key: bytes, mode: str = "cbc", iv: bytes | None = None,
                nonce: bytes | None = None) -> bytes:
    m = mode.lower()
    if m == "gcm":
        ct, tag = data[:-16], data[-16:]
        cipher = _new_cipher(key, m, iv, nonce)
        return cipher.decrypt_and_verify(ct, tag)
    cipher = _new_cipher(key, m, iv, nonce)
    out = cipher.decrypt(data)
    if m in ("ecb", "cbc"):
        try:
            out = unpad(out, BLOCK)
        except ValueError:
            pass  # leave padded if it doesn't validate (still useful to see)
    return out


# --------------------------------------------------------------------------- #
# ChaCha20
# --------------------------------------------------------------------------- #
def chacha20(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """Encrypt or decrypt with ChaCha20 (symmetric, so one function)."""
    return ChaCha20.new(key=key, nonce=nonce).encrypt(data)


# --------------------------------------------------------------------------- #
# ECB detection
# --------------------------------------------------------------------------- #
@dataclass
class ECBReport:
    is_ecb: bool
    total_blocks: int
    repeated_blocks: int


def detect_ecb(ciphertext: bytes, block: int = BLOCK) -> ECBReport:
    """Heuristic ECB detection: identical plaintext blocks -> identical
    ciphertext blocks, so duplicates leak the mode."""
    blocks = [ciphertext[i : i + block] for i in range(0, len(ciphertext), block)]
    total = len(blocks)
    unique = len(set(blocks))
    repeated = total - unique
    return ECBReport(is_ecb=repeated > 0, total_blocks=total, repeated_blocks=repeated)


# --------------------------------------------------------------------------- #
# CBC bit-flipping
# --------------------------------------------------------------------------- #
def cbc_bitflip(ciphertext: bytes, block_index: int, offset: int,
                original: bytes, desired: bytes) -> bytes:
    """Flip bytes in ciphertext block ``block_index`` so that the *following*
    plaintext block changes from ``original`` to ``desired`` at ``offset``.

    In CBC, P[i] = D(C[i]) ^ C[i-1]; XORing C[i-1] flips P[i] predictably.
    Returns a modified copy of the ciphertext.
    """
    if len(original) != len(desired):
        raise ValueError("original and desired must be the same length")
    out = bytearray(ciphertext)
    base = block_index * BLOCK + offset
    for i in range(len(original)):
        out[base + i] ^= original[i] ^ desired[i]
    return bytes(out)


# --------------------------------------------------------------------------- #
# Keystream / nonce-reuse recovery (CTR, GCM, any stream cipher)
# --------------------------------------------------------------------------- #
def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def keystream_from_known(ciphertext: bytes, known_plaintext: bytes) -> bytes:
    """Recover the keystream from a ciphertext and its known plaintext."""
    return xor(ciphertext, known_plaintext)


def nonce_reuse_recover(c1: bytes, p1_known: bytes, c2: bytes) -> bytes:
    """Two messages under the SAME key+nonce (CTR/GCM/stream): given C1, the
    known P1, and C2, recover P2 over the overlapping length.

    P2 = C2 ^ (C1 ^ P1) = C2 ^ keystream.
    """
    n = min(len(c1), len(p1_known), len(c2))
    keystream = xor(c1[:n], p1_known[:n])
    return xor(c2[:n], keystream)


def strip_gcm_tag(ct_with_tag: bytes) -> bytes:
    """Drop the trailing 16-byte GCM tag to get the raw CTR ciphertext."""
    return ct_with_tag[:-16] if len(ct_with_tag) > 16 else ct_with_tag
