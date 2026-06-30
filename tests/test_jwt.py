from ctftool.crypto import jwt_tools


def _token(secret="s3cr3t", payload=None, algo="HS256"):
    return jwt_tools.sign({"typ": "JWT"}, payload or {"user": "guest", "admin": False},
                          secret, algo)


def test_sign_verify_roundtrip():
    tok = _token()
    assert jwt_tools.verify(tok, "s3cr3t")
    assert not jwt_tools.verify(tok, "wrong")


def test_decode_payload():
    tok = _token(payload={"user": "alice", "role": "admin"})
    jwt = jwt_tools.decode(tok)
    assert jwt.payload["user"] == "alice"
    assert jwt.alg == "HS256"


def test_crack_secret(tmp_path):
    tok = _token(secret="hunter2")
    wl = tmp_path / "wl.txt"
    wl.write_text("foo\nbar\nhunter2\nbaz\n")
    res = jwt_tools.crack_secret(tok, wl)
    assert res.found and res.secret == "hunter2"


def test_crack_secret_not_found(tmp_path):
    tok = _token(secret="uncrackable_xyz")
    wl = tmp_path / "wl.txt"
    wl.write_text("a\nb\nc\n")
    assert not jwt_tools.crack_secret(tok, wl).found


def test_modify_resigns_with_known_secret():
    tok = _token(secret="key", payload={"user": "guest", "admin": False})
    forged = jwt_tools.modify(tok, "key", {"admin": True})
    assert jwt_tools.verify(forged, "key")
    assert jwt_tools.decode(forged).payload["admin"] is True


def test_forge_none():
    tok = _token(payload={"admin": False})
    forged = jwt_tools.forge_none(tok, {"admin": True})
    jwt = jwt_tools.decode(forged)
    assert jwt.header["alg"] == "none"
    assert jwt.payload["admin"] is True
    assert forged.endswith(".")  # empty signature
