from ctftool.crypto import classical as cc


def test_caesar_roundtrip():
    for shift in range(26):
        assert cc.caesar_decrypt(cc.caesar("Hello, World!", shift), shift) == "Hello, World!"


def test_caesar_solve_picks_correct_shift():
    ct = cc.caesar("the quick brown fox jumps over the lazy dog", 7)
    best = cc.caesar_solve(ct, top=1)[0]
    assert best.shift == 7
    assert "quick brown fox" in best.plaintext


def test_rot13_involution():
    assert cc.rot13(cc.rot13("Secret message 123")) == "Secret message 123"


def test_atbash_involution():
    assert cc.atbash(cc.atbash("AbcXyz")) == "AbcXyz"


def test_vigenere_roundtrip():
    ct = cc.vigenere("ATTACKATDAWN", "LEMON")
    assert ct == "LXFOPVEFRNHR"
    assert cc.vigenere(ct, "LEMON", decrypt=True) == "ATTACKATDAWN"


def test_vigenere_solve_recovers_plaintext():
    # Vigenere cryptanalysis needs enough ciphertext for per-column frequency
    # analysis to be reliable; a couple of sentences is realistic.
    pt = ("it was the best of times it was the worst of times it was the age of "
          "wisdom it was the age of foolishness it was the epoch of belief it was "
          "the epoch of incredulity it was the season of light it was the season "
          "of darkness it was the spring of hope it was the winter of despair")
    ct = cc.vigenere(pt, "SECRET")
    key, recovered = cc.vigenere_solve(ct)
    assert key == "secret"
    assert recovered.lower().startswith("it was the best of times")


def test_xor_single_solve():
    pt = b"the secret password is hunter2 and nothing else matters here"
    ct = bytes(b ^ 0x42 for b in pt)
    best = cc.xor_single_solve(ct, top=1)[0]
    assert best.key == 0x42
    assert best.plaintext == pt
