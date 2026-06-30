import hashlib

import pytest

from ctftool.crypto import aes, classical, hashing

KEY16 = b"YELLOW SUBMARINE"


@pytest.mark.parametrize("mode,kw", [
    ("ecb", {}),
    ("cbc", {"iv": b"\x00" * 16}),
    ("cfb", {"iv": b"\x01" * 16}),
    ("ofb", {"iv": b"\x02" * 16}),
    ("ctr", {"nonce": b"\xaa" * 8}),
    ("gcm", {"nonce": b"\x09" * 12}),
])
def test_aes_roundtrip(mode, kw):
    msg = b"ICO{aes_roundtrip_works}"
    ct = aes.aes_encrypt(msg, KEY16, mode, **kw)
    pt = aes.aes_decrypt(ct, KEY16, mode, **kw)
    assert pt == msg


def test_detect_ecb_positive():
    # Two identical 16-byte plaintext blocks -> identical ciphertext blocks.
    msg = b"A" * 32
    ct = aes.aes_encrypt(msg, KEY16, "ecb")
    rep = aes.detect_ecb(ct)
    assert rep.is_ecb and rep.repeated_blocks >= 1


def test_detect_ecb_negative():
    ct = aes.aes_encrypt(b"A" * 32, KEY16, "cbc", iv=b"\x00" * 16)
    assert not aes.detect_ecb(ct).is_ecb


def test_nonce_reuse_recovery():
    nonce = b"\x07" * 8
    # Known plaintext must be at least as long as the target to recover it all.
    p1 = b"the first message here, nice and long enough"
    p2 = b"SECOND secret is the flag ICO{nonce_reuse}!!"
    c1 = aes.aes_encrypt(p1, KEY16, "ctr", nonce=nonce)
    c2 = aes.aes_encrypt(p2, KEY16, "ctr", nonce=nonce)
    recovered = aes.nonce_reuse_recover(c1, p1, c2)
    assert recovered == p2[: len(recovered)]
    assert b"ICO{nonce_reuse}" in recovered


def test_gcm_nonce_reuse_with_tag_strip():
    nonce = b"\x05" * 12
    p1 = b"known plaintext that is long enough!!"
    p2 = b"hidden flag here ICO{gcm_nonce_reuse}"
    c1 = aes.aes_encrypt(p1, KEY16, "gcm", nonce=nonce)  # ct||tag
    c2 = aes.aes_encrypt(p2, KEY16, "gcm", nonce=nonce)
    recovered = aes.nonce_reuse_recover(aes.strip_gcm_tag(c1), p1, aes.strip_gcm_tag(c2))
    assert b"ICO{gcm_nonce_reuse}" in recovered


def test_cbc_bitflip():
    iv = b"\x00" * 16
    # Two blocks; flip the 2nd plaintext block via the 1st ciphertext block.
    p = b"block-one-16byte" + b"userdata--------"
    ct = aes.aes_encrypt(p, KEY16, "cbc", iv=iv)
    tampered = aes.cbc_bitflip(ct, 0, 0, b"userdata--------", b"adminROLE=true!!")
    out = aes.aes_decrypt(tampered, KEY16, "cbc", iv=iv)
    # The first block becomes garbled, but the 2nd is now our desired bytes.
    assert out[16:32] == b"adminROLE=true!!"


def test_chacha20_roundtrip():
    key = bytes(range(32))
    nonce = bytes(range(8))
    msg = b"ICO{chacha20}"
    assert aes.chacha20(aes.chacha20(msg, key, nonce), key, nonce) == msg


def test_xor_repeating_solve():
    pt = (b"the quick brown fox jumps over the lazy dog while the moon rises over "
          b"the quiet hills and the river flows gently to the distant sea at dawn")
    key = b"K3Y!"
    ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(pt))
    rkey, recovered = classical.xor_repeating_solve(ct)
    assert rkey == key
    assert recovered == pt


def test_hash_identify():
    assert "md5" in hashing.identify("d41d8cd98f00b204e9800998ecf8427e").candidates
    assert "sha256" in hashing.identify("e3b0c44298fc1c149afbf4c8996fb924"
                                        "27ae41e4649b934ca495991b7852b855").candidates


def test_hash_crack(tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("foo\nbar\nhunter2\nbaz\n")
    h = hashlib.md5(b"hunter2").hexdigest()
    res = hashing.crack(h, wl)
    assert res.found and res.plaintext == "hunter2" and res.algo == "md5"


def test_hmac():
    import hmac as _h

    expect = _h.new(b"key", b"msg", hashlib.sha256).hexdigest()
    assert hashing.hmac_digest(b"msg", b"key", "sha256") == expect
