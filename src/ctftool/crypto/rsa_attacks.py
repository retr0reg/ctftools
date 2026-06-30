"""RSA attack registry.

Each attack takes ``RSAParams`` and returns an ``RSAResult`` (recovered key
material and/or plaintext) or ``None`` if it doesn't apply. The solver orders
them by cheapness/applicability. These cover the ICO crypto classes: near-prime
Fermat, small-e/Hastad, common-modulus, common-factor, Wiener, and the
partial-key-leak family (e.g. the 2025 ``s ≡ p+q mod n`` task).
"""

from __future__ import annotations

from dataclasses import dataclass
from math import gcd, isqrt

from Crypto.Util.number import inverse, long_to_bytes

from ctftool.crypto import factordb
from ctftool.crypto.rsa_core import RSAParams


@dataclass
class RSAResult:
    attack: str
    explanation: str
    p: int | None = None
    q: int | None = None
    d: int | None = None
    plaintext: bytes | None = None

    def with_plaintext(self, params: RSAParams) -> "RSAResult":
        """Fill in plaintext from recovered d (or p,q) if c is known."""
        if self.plaintext is not None or params.c is None or params.n is None:
            return self
        d = self.d
        if d is None and self.p and self.q and params.e:
            phi = (self.p - 1) * (self.q - 1)
            if gcd(params.e, phi) == 1:
                d = inverse(params.e, phi)
                self.d = d
        if d is not None:
            self.plaintext = long_to_bytes(pow(params.c, d, params.n))
        return self


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if b == 0:
        return (a, 1, 0)
    g, x, y = _egcd(b, a % b)
    return (g, y, x - (a // b) * y)


def _iroot(x: int, n: int) -> tuple[int, bool]:
    """Integer n-th root; returns (root, is_exact)."""
    if x < 0:
        raise ValueError("negative radicand")
    if x == 0:
        return 0, True
    lo, hi = 0, 1 << ((x.bit_length() + n - 1) // n + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid**n <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo, lo**n == x


def _from_factors(params: RSAParams, p: int, q: int, attack: str, why: str) -> RSAResult:
    return RSAResult(attack=attack, explanation=why, p=p, q=q).with_plaintext(params)


# --------------------------------------------------------------------------- #
# attacks
# --------------------------------------------------------------------------- #
def attack_trivial(params: RSAParams) -> RSAResult | None:
    """Already have d, or p and q."""
    if params.d and params.n:
        return RSAResult(attack="given-d", explanation="Private exponent was provided.",
                         d=params.d).with_plaintext(params)
    if params.p and params.q:
        return _from_factors(params, params.p, params.q, "given-pq",
                             "Both primes were provided.")
    return None


def attack_factordb(params: RSAParams) -> RSAResult | None:
    """Look N up in FactorDB (no API key)."""
    if not params.n:
        return None
    factors = factordb.factor(params.n)
    if not factors or len(factors) < 2:
        return None
    p = factors[0]
    q = params.n // p
    if p * q != params.n:
        return None
    return _from_factors(params, p, q, "factordb",
                         "FactorDB already had N fully factored.")


def attack_fermat(params: RSAParams, max_iter: int = 1_000_000) -> RSAResult | None:
    """Fermat factorization — works when p and q are close together."""
    n = params.n
    if not n or n % 2 == 0:
        return None
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            p, q = a + b, a - b
            if p * q == n and p != 1 and q != 1:
                return _from_factors(params, p, q, "fermat",
                                     "Primes were close — Fermat split N quickly.")
        a += 1
    return None


def attack_small_e_root(params: RSAParams) -> RSAResult | None:
    """Small e with un-padded m: if c = m^e < n, take the integer e-th root."""
    if not (params.n and params.c and params.e) or params.e > 11:
        return None
    root, exact = _iroot(params.c, params.e)
    if exact:
        return RSAResult(attack="small-e-root",
                         explanation=f"c was a perfect {params.e}-th power (m^e < n).",
                         plaintext=long_to_bytes(root))
    return None


def attack_hastad_broadcast(params: RSAParams) -> RSAResult | None:
    """Hastad: same small e, e ciphertexts of the same m under coprime moduli."""
    e = params.e or 65537
    if e > 11 or len(params.ns) < e or len(params.cs) < e:
        return None
    ns = params.ns[:e]
    cs = params.cs[:e]
    # CRT combine to get m^e mod prod(ns).
    total = 0
    prod = 1
    for ni in ns:
        prod *= ni
    for ni, ci in zip(ns, cs):
        mi = prod // ni
        total += ci * mi * inverse(mi, ni)
    me = total % prod
    root, exact = _iroot(me, e)
    if exact:
        return RSAResult(attack="hastad-broadcast",
                         explanation=f"CRT over {e} ciphertexts gave m^{e}; took the root.",
                         plaintext=long_to_bytes(root))
    return None


def attack_common_modulus(params: RSAParams) -> RSAResult | None:
    """Common modulus: one n, two coprime e, two c of the same m."""
    if not params.n or len(params.es) < 2 or len(params.cs) < 2:
        return None
    n, (e1, e2), (c1, c2) = params.n, params.es[:2], params.cs[:2]
    g, a, b = _egcd(e1, e2)
    if g != 1:
        return None
    m1 = pow(c1, a, n) if a >= 0 else pow(inverse(c1, n), -a, n)
    m2 = pow(c2, b, n) if b >= 0 else pow(inverse(c2, n), -b, n)
    m = (m1 * m2) % n
    return RSAResult(attack="common-modulus",
                     explanation="Same N, two coprime exponents — combined via Bezout.",
                     plaintext=long_to_bytes(m))


def attack_common_factor(params: RSAParams) -> RSAResult | None:
    """Batch-GCD: N shares a prime with another provided modulus."""
    moduli = list(params.ns)
    if params.n and params.n not in moduli:
        moduli = [params.n, *moduli]
    target = params.n or (moduli[0] if moduli else None)
    if not target or len(moduli) < 2:
        return None
    for other in moduli:
        if other == target:
            continue
        g = gcd(target, other)
        if 1 < g < target:
            p = g
            q = target // g
            return _from_factors(params, p, q, "common-factor",
                                 "N shared a prime factor with another key (GCD).")
    return None


def attack_wiener(params: RSAParams) -> RSAResult | None:
    """Wiener: small private exponent d via continued-fraction convergents."""
    n, e = params.n, params.e
    if not n or not e:
        return None

    def cont_frac(num, den):
        while den:
            a = num // den
            yield a
            num, den = den, num - a * den

    def convergents(cf):
        n0, n1 = 0, 1
        d0, d1 = 1, 0
        for a in cf:
            n0, n1 = n1, a * n1 + n0
            d0, d1 = d1, a * d1 + d0
            yield n0, d0

    for k, d in convergents(cont_frac(e, n)):
        if k == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        # Solve x^2 - (n - phi + 1)x + n = 0 for integer roots p, q.
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc < 0:
            continue
        t = isqrt(disc)
        if t * t != disc:
            continue
        p = (s + t) // 2
        q = (s - t) // 2
        if p * q == n:
            return RSAResult(attack="wiener",
                             explanation="Private exponent d was small (Wiener).",
                             p=p, q=q, d=d).with_plaintext(params)
    return None


def attack_partial_leak(params: RSAParams) -> RSAResult | None:
    """Recover the key from a leaked value: p+q, phi, or p-q.

    Covers the ICO 2025 'funny-little-trial' shape where a side value reveals
    ``p+q`` (so ``phi = n - (p+q) + 1`` and ``d = e^-1 mod phi``).
    """
    n, e = params.n, params.e
    hint = params.hint
    if not n or not e or not hint:
        return None

    phi = None
    p_plus_q = hint.get("p_plus_q") or hint.get("s")
    if hint.get("phi"):
        phi = hint["phi"]
    elif p_plus_q:
        phi = n - p_plus_q + 1

    if phi and gcd(e, phi) == 1:
        d = inverse(e, phi)
        # Try to also recover p, q for completeness.
        s = n - phi + 1  # p + q
        disc = s * s - 4 * n
        p = q = None
        if disc >= 0:
            t = isqrt(disc)
            if t * t == disc:
                p, q = (s + t) // 2, (s - t) // 2
        why = "Leaked p+q gave phi" if p_plus_q else "phi was leaked directly"
        return RSAResult(attack="partial-leak", explanation=f"{why}; derived d.",
                         p=p, q=q, d=d).with_plaintext(params)

    # p - q leaked: combine with n to solve for p, q.
    p_minus_q = hint.get("p_minus_q")
    if p_minus_q:
        disc = p_minus_q * p_minus_q + 4 * n
        t = isqrt(disc)
        if t * t == disc and (t + p_minus_q) % 2 == 0:
            p = (t + p_minus_q) // 2
            q = p - p_minus_q
            if p * q == n:
                return _from_factors(params, p, q, "partial-leak",
                                     "Leaked p-q solved the quadratic for p, q.")
    return None


# Ordered cheap/likely first. The solver iterates this list.
ATTACKS = [
    ("trivial", attack_trivial),
    ("partial-leak", attack_partial_leak),
    ("small-e-root", attack_small_e_root),
    ("common-modulus", attack_common_modulus),
    ("common-factor", attack_common_factor),
    ("hastad-broadcast", attack_hastad_broadcast),
    ("factordb", attack_factordb),
    ("fermat", attack_fermat),
    ("wiener", attack_wiener),
]
