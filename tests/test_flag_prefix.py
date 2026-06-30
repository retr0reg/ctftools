"""The known flag prefix (ICO{) should win over pure frequency scoring."""

from ctftool.crypto import classical as cc


def test_caesar_prefix_beats_frequency():
    # Short text where frequency alone is ambiguous, but ICO{ pins the shift.
    pt = "ICO{caesar_prefix}"
    ct = cc.caesar(pt, 5)
    best = cc.caesar_solve(ct, top=1)[0]
    assert best.plaintext == pt


def test_single_byte_xor_prefix():
    pt = b"ICO{xor_prefix_wins}"
    ct = bytes(b ^ 0x5A for b in pt)
    best = cc.xor_single_solve(ct, top=1)[0]
    assert best.key == 0x5A
    assert best.plaintext == pt


def test_repeating_xor_prefix_short():
    # Short flag-only ciphertext: prefix is what makes it solvable.
    pt = b"ICO{repeating_key_xor_with_prefix_heuristic_aaa}"
    key = b"LMNO"
    ct = bytes(b ^ key[i % 4] for i, b in enumerate(pt))
    rkey, recovered = cc.xor_repeating_solve(ct)
    assert b"ICO{" in recovered


def test_crib_drag_reveals_key():
    pt = b"ICO{crib_drag_demo_padding_padding_padding}"
    key = b"WXYZ"
    ct = bytes(b ^ key[i % 4] for i, b in enumerate(pt))
    hits = cc.xor_crib_drag(ct)  # default crib = flag prefix ICO{
    # At offset 0 the crib aligns and reveals the key (one rotation of WXYZ).
    assert any(off == 0 for off, _ in hits)
    off0 = dict(hits)[0]
    assert off0 == b"WXYZ"[: len(off0)]
