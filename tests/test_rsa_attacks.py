"""RSA attack tests — deterministic, offline (FactorDB disabled in conftest)."""

import sympy
from Crypto.Util.number import bytes_to_long, getPrime, inverse, long_to_bytes

from ctftool.crypto import rsa_attacks as ra
from ctftool.crypto.rsa_core import RSAParams

MSG = b"ICO{test_flag}"
M = bytes_to_long(MSG)


def _pt(result, params):
    result.with_plaintext(params)
    return result.plaintext


def test_fermat_close_primes():
    p = sympy.nextprime(getPrime(256))
    q = sympy.nextprime(p)
    n = p * q
    params = RSAParams(n=n, e=65537, c=pow(M, 65537, n))
    res = ra.attack_fermat(params)
    assert res is not None
    assert _pt(res, params) == MSG


def test_partial_leak_p_plus_q():
    p, q = getPrime(256), getPrime(256)
    n = p * q
    params = RSAParams(n=n, e=65537, c=pow(M, 65537, n), hint={"p_plus_q": p + q})
    res = ra.attack_partial_leak(params)
    assert res is not None and res.d is not None
    assert _pt(res, params) == MSG


def test_partial_leak_phi():
    p, q = getPrime(256), getPrime(256)
    n = p * q
    phi = (p - 1) * (q - 1)
    params = RSAParams(n=n, e=65537, c=pow(M, 65537, n), hint={"phi": phi})
    res = ra.attack_partial_leak(params)
    assert res is not None
    assert _pt(res, params) == MSG


def test_wiener_small_d():
    while True:
        p, q = getPrime(512), getPrime(512)
        if p > q:
            p, q = q, p
        n = p * q
        phi = (p - 1) * (q - 1)
        d = getPrime(80)
        if sympy.gcd(d, phi) == 1:
            e = inverse(d, phi)
            if e < n:
                break
    params = RSAParams(n=n, e=e, c=pow(M, e, n))
    res = ra.attack_wiener(params)
    assert res is not None
    assert _pt(res, params) == MSG


def test_common_modulus():
    p, q = getPrime(512), getPrime(512)
    n = p * q
    params = RSAParams(n=n, e=3)
    params.es = [3, 5]
    params.cs = [pow(M, 3, n), pow(M, 5, n)]
    res = ra.attack_common_modulus(params)
    assert res is not None
    assert long_to_bytes(bytes_to_long(res.plaintext)) == MSG


def test_common_factor():
    p = getPrime(256)
    q1, q2 = getPrime(256), getPrime(256)
    n1, n2 = p * q1, p * q2
    params = RSAParams(n=n1, e=65537, c=pow(M, 65537, n1))
    params.ns = [n2]
    res = ra.attack_common_factor(params)
    assert res is not None
    assert _pt(res, params) == MSG


def test_small_e_root():
    p, q = getPrime(1024), getPrime(1024)
    n = p * q
    params = RSAParams(n=n, e=3, c=pow(M, 3, n))  # M^3 < n
    res = ra.attack_small_e_root(params)
    assert res is not None
    assert res.plaintext == MSG


def test_hastad_broadcast():
    e = 3
    ns, cs = [], []
    for _ in range(3):
        p, q = getPrime(512), getPrime(512)
        n = p * q
        ns.append(n)
        cs.append(pow(M, e, n))
    params = RSAParams(e=e)
    params.ns = ns
    params.cs = cs
    res = ra.attack_hastad_broadcast(params)
    assert res is not None
    assert res.plaintext == MSG


def test_trivial_given_pq():
    p, q = getPrime(256), getPrime(256)
    n = p * q
    params = RSAParams(n=n, e=65537, c=pow(M, 65537, n), p=p, q=q)
    res = ra.attack_trivial(params)
    assert res is not None
    assert _pt(res, params) == MSG
