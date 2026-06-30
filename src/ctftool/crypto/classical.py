"""Classical ciphers: Caesar/ROT, Vigenere, Atbash, single-byte XOR.

Includes solvers that don't need a key:
- Caesar brute force ranked by English-likeness (chi-squared).
- Vigenere key-length recovery via index of coincidence, then per-column
  frequency analysis.
- Single-byte XOR brute force ranked by English-likeness.
"""

from __future__ import annotations

from dataclasses import dataclass

from ctftool.common.entropy import ENGLISH_IOC, index_of_coincidence

# Relative English letter frequencies (a-z), percent.
_ENGLISH_FREQ = [
    8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15, 0.77, 4.03,
    2.41, 6.75, 7.51, 1.93, 0.10, 5.99, 6.33, 9.06, 2.76, 0.98, 2.36, 0.15,
    1.97, 0.07,
]


# --------------------------------------------------------------------------- #
# Caesar / ROT
# --------------------------------------------------------------------------- #
def caesar(text: str, shift: int) -> str:
    """Shift letters by ``shift`` (encrypt). Non-letters pass through."""
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def caesar_decrypt(text: str, shift: int) -> str:
    return caesar(text, -shift)


def rot13(text: str) -> str:
    return caesar(text, 13)


def rot47(text: str) -> str:
    out = []
    for ch in text:
        o = ord(ch)
        if 33 <= o <= 126:
            out.append(chr((o - 33 + 47) % 94 + 33))
        else:
            out.append(ch)
    return "".join(out)


def atbash(text: str) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr(219 - ord(ch)))  # 97+122 - ord
        elif "A" <= ch <= "Z":
            out.append(chr(155 - ord(ch)))  # 65+90 - ord
        else:
            out.append(ch)
    return "".join(out)


# --------------------------------------------------------------------------- #
# English scoring
# --------------------------------------------------------------------------- #
def english_score(text: str) -> float:
    """Lower is more English-like (chi-squared distance to English freqs)."""
    letters = [c.lower() for c in text if c.isalpha() and c.isascii()]
    n = len(letters)
    if n == 0:
        return float("inf")
    counts = [0] * 26
    for c in letters:
        counts[ord(c) - 97] += 1
    chi = 0.0
    for i in range(26):
        expected = _ENGLISH_FREQ[i] / 100.0 * n
        if expected > 0:
            chi += (counts[i] - expected) ** 2 / expected
    return chi


# Frequent English words — whole-token matches are a strong, overfit-resistant
# fitness signal for cribless cipher solving (unlike per-column chi-squared,
# adding key length can't manufacture real words).
_COMMON_WORDS = frozenset(
    "the be to of and a in that have it for not on with he as you do at this but "
    "his by from they we say her she or an will my one all would there their what "
    "so up out if about who get which go me when make can like time no just was is "
    "are were been has had then them into over of".split()
)


def word_score(text: str) -> int:
    """Count whole-word matches against common English words."""
    import re as _re

    tokens = _re.findall(r"[a-z]+", text.lower())
    return sum(1 for t in tokens if t in _COMMON_WORDS)


def text_quality(data: bytes) -> float:
    """Higher = more like readable English. Rewards printable bytes, spaces in
    a natural band, and English letter distribution; penalizes control bytes.

    Better than raw chi-squared for byte-oriented brute force (XOR) because it
    accounts for spacing and non-printable noise, not just letter frequencies.
    """
    if not data:
        return -1e9
    n = len(data)
    printable = sum(1 for b in data if 32 <= b < 127)
    control = sum(1 for b in data if b < 9 or (13 < b < 32))
    spaces = data.count(0x20)
    score = 0.0
    score += 60.0 * (printable / n)  # printable dominates
    score -= 40.0 * (control / n)  # control bytes are a strong negative
    space_ratio = spaces / n
    if 0.08 <= space_ratio <= 0.25:  # natural English word spacing
        score += 15.0
    text = data.decode("latin-1")
    chi = english_score(text)
    score -= min(chi / 50.0, 20.0)  # closer to English letters -> higher
    return score


@dataclass
class CaesarGuess:
    shift: int
    plaintext: str
    score: float


def caesar_solve(text: str, top: int = 3) -> list[CaesarGuess]:
    """Return the most English-like Caesar decryptions, best first.

    A decryption that reveals the known flag prefix is promoted to the top —
    the prefix is a far stronger signal than letter frequencies.
    """
    from ctftool.common.flags import contains_prefix

    guesses = [
        CaesarGuess(shift=s, plaintext=caesar_decrypt(text, s),
                    score=english_score(caesar_decrypt(text, s)))
        for s in range(26)
    ]
    guesses.sort(key=lambda g: (not contains_prefix(g.plaintext), g.score))
    return guesses[:top]


# --------------------------------------------------------------------------- #
# Vigenere
# --------------------------------------------------------------------------- #
def vigenere(text: str, key: str, *, decrypt: bool = False) -> str:
    key_shifts = [ord(k.lower()) - 97 for k in key if k.isalpha()]
    if not key_shifts:
        raise ValueError("Vigenere key must contain at least one letter")
    out = []
    ki = 0
    for ch in text:
        if ch.isalpha() and ch.isascii():
            shift = key_shifts[ki % len(key_shifts)]
            if decrypt:
                shift = -shift
            out.append(caesar(ch, shift))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_keylength(text: str, max_len: int = 16) -> list[tuple[int, float]]:
    """Rank candidate key lengths by average per-column IoC.

    Splits the alphabetic stream into ``L`` columns; a correct key length
    makes each column a Caesar shift of English, so its IoC nears ~0.066.
    """
    letters = [c for c in text if c.isalpha() and c.isascii()]
    results: list[tuple[int, float]] = []
    for length in range(1, min(max_len, max(1, len(letters) // 2)) + 1):
        cols = ["".join(letters[i::length]) for i in range(length)]
        avg_ioc = sum(index_of_coincidence(c) for c in cols) / length
        results.append((length, avg_ioc))
    # Closeness to English IoC, best first.
    results.sort(key=lambda r: abs(r[1] - ENGLISH_IOC))
    return results


def _solve_for_keylength(text: str, length: int) -> tuple[str, str]:
    letters = [c for c in text if c.isalpha() and c.isascii()]
    key_chars = []
    for i in range(length):
        col = "".join(letters[i::length])
        best_shift = min(range(26), key=lambda s: english_score(caesar_decrypt(col, s)))
        key_chars.append(chr(best_shift + 97))
    key = "".join(key_chars)
    return key, vigenere(text, key, decrypt=True)


def vigenere_solve(text: str, max_len: int = 16) -> tuple[str, str]:
    """Recover (key, plaintext) without a key via IoC + column frequency.

    Tries the few most-likely key lengths (by IoC) and keeps the candidate
    whose full decryption reads most like English — more robust than trusting
    a single IoC pick, which can land on a divisor/multiple of the true length.
    """
    from ctftool.common.flags import contains_prefix

    candidates = [length for length, _ in vigenere_keylength(text, max_len)[:6]]
    best: tuple[tuple, str, str] | None = None
    for length in candidates:
        key, pt = _solve_for_keylength(text, length)
        # Flag prefix first, then real-word count (overfit-resistant), then
        # readability; prefer the shorter key on ties.
        score = (contains_prefix(pt), word_score(pt),
                 text_quality(pt.encode("latin-1", "replace")), -length)
        if best is None or score > best[0]:
            best = (score, key, pt)
    assert best is not None
    return best[1], best[2]


# --------------------------------------------------------------------------- #
# Single-byte XOR
# --------------------------------------------------------------------------- #
def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not key:
        raise ValueError("XOR key must be non-empty")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


@dataclass
class XorGuess:
    key: int
    plaintext: bytes
    score: float


# Character frequencies (incl. space) for single-byte/column XOR scoring — more
# discriminating than chi-squared on short/sparse columns.
_CHAR_FREQ = {
    " ": 18.0, "e": 12.7, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7,
    "s": 6.3, "h": 6.1, "r": 6.0, "d": 4.3, "l": 4.0, "u": 2.8, "c": 2.8,
    "m": 2.4, "w": 2.4, "f": 2.2, "g": 2.0, "y": 2.0, "p": 1.9, "b": 1.5,
    "v": 0.98, "k": 0.77, "j": 0.15, "x": 0.15, "q": 0.095, "z": 0.074,
}


def english_char_score(data: bytes) -> float:
    """Sum of English character frequencies; non-printable bytes are penalized.
    Higher = more English-like."""
    score = 0.0
    for b in data:
        if 32 <= b < 127:
            score += _CHAR_FREQ.get(chr(b).lower(), 0.05)
        elif b in (9, 10, 13):
            score += 0.1
        else:
            score -= 30.0
    return score


def xor_single_solve(data: bytes, top: int = 3) -> list[XorGuess]:
    """Brute-force single-byte XOR, ranked by English-char frequency.

    Any key that reveals the flag prefix is promoted to the top.
    """
    from ctftool.common.flags import contains_prefix

    guesses = []
    for k in range(256):
        pt = bytes(b ^ k for b in data)
        guesses.append(XorGuess(key=k, plaintext=pt, score=english_char_score(pt)))
    guesses.sort(key=lambda g: (contains_prefix(g.plaintext), g.score), reverse=True)
    return guesses[:top]


# --------------------------------------------------------------------------- #
# Repeating-key XOR (a la cryptopals): recover the key without knowing it.
# --------------------------------------------------------------------------- #
def _hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def xor_keysize_guess(data: bytes, max_size: int = 40, top: int = 6) -> list[int]:
    """Rank candidate repeating-XOR key sizes by normalized Hamming distance,
    averaged over as many block pairs as the data allows (more reliable)."""
    results: list[tuple[float, int]] = []
    for size in range(2, min(max_size, len(data) // 2) + 1):
        nblocks = min(len(data) // size, 8)
        if nblocks < 2:
            continue
        blocks = [data[i * size : (i + 1) * size] for i in range(nblocks)]
        dist = 0.0
        pairs = 0
        for i in range(nblocks):
            for j in range(i + 1, nblocks):
                dist += _hamming(blocks[i], blocks[j]) / size
                pairs += 1
        results.append((dist / pairs, size))
    results.sort()
    return [size for _d, size in results[:top]]


def xor_crib_drag(data: bytes, crib: bytes | None = None) -> list[tuple[int, bytes]]:
    """Slide the known crib (default = flag prefix) across the ciphertext and
    XOR it in at each offset. Where the ciphertext plaintext aligns with the
    crib, the result is the key bytes at that position — for repeating-key XOR
    that directly reveals (a rotation of) the key.

    Returns [(offset, xor_result)] for offsets whose result is all-printable.
    """
    if crib is None:
        from ctftool.common.flags import crib as _flag_crib

        crib = _flag_crib()
    hits: list[tuple[int, bytes]] = []
    for off in range(0, len(data) - len(crib) + 1):
        chunk = data[off : off + len(crib)]
        res = bytes(a ^ b for a, b in zip(chunk, crib))
        if all(32 <= c < 127 for c in res):
            hits.append((off, res))
    return hits


def xor_repeating_solve(data: bytes) -> tuple[bytes, bytes]:
    """Recover (key, plaintext) for repeating-key XOR via keysize + per-column
    single-byte solve, keeping the most English-like full decryption."""
    import string as _string

    from ctftool.common.flags import crib as flag_crib

    crib = flag_crib()
    _flag_body = set(_string.ascii_letters + _string.digits + "_!?-")

    def _looks_like_flag(pt: bytes) -> bool:
        # Genuine flag: starts with the prefix and the body up to '}' is clean
        # (no spaces/garbage). Validates the crib assumption non-circularly.
        if not pt.startswith(crib):
            return False
        rest = pt[len(crib):]
        end = rest.find(b"}")
        body = rest[:end] if end != -1 else rest
        return len(body) >= 1 and all(chr(b) in _flag_body for b in body)

    # Multiples of the true key size also score well on Hamming distance, so
    # expand the candidate set with the divisors of each top guess.
    candidates: set[int] = set()
    for size in xor_keysize_guess(data):
        candidates.add(size)
        for d in range(2, size):
            if size % d == 0:
                candidates.add(d)

    def _freq_key(size: int) -> bytes:
        return bytes(xor_single_solve(data[col::size], top=1)[0].key for col in range(size))

    def _crib_hybrid_key(size: int) -> bytes:
        # Assume the plaintext starts with the known flag prefix: that pins the
        # first columns of the key directly. Remaining columns: frequency solve.
        key = bytearray()
        for col in range(size):
            if col < len(crib) and col < len(data):
                key.append(data[col] ^ crib[col])
            else:
                key.append(xor_single_solve(data[col::size], top=1)[0].key)
        return bytes(key)

    def _score(pt: bytes, size: int, is_crib: bool) -> tuple:
        # A clean flag body after the prefix is the strongest, non-forgeable
        # signal; otherwise fall back to English readability.
        return (_looks_like_flag(pt), word_score(pt.decode("latin-1")),
                round(text_quality(pt), 1), -size)

    best: tuple[tuple, bytes, bytes] | None = None
    for size in sorted(candidates):
        for key, is_crib in ((_freq_key(size), False), (_crib_hybrid_key(size), True)):
            pt = bytes(b ^ key[i % size] for i, b in enumerate(data))
            score = _score(pt, size, is_crib)
            if best is None or score > best[0]:
                best = (score, bytes(key), pt)
    assert best is not None
    return best[1], best[2]
