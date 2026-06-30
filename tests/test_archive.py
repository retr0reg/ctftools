import zipfile

import pytest

from ctftool.archive import detect, extract


@pytest.fixture
def stored_zip(tmp_path):
    z = tmp_path / "stored.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("flag.txt", "ICO{stored_zip}")
    return z


@pytest.fixture
def deflate_zip(tmp_path):
    z = tmp_path / "deflate.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("readme.txt", "hello " * 100)
    return z


@pytest.fixture
def encrypted_zip(tmp_path):
    z = tmp_path / "enc.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("secret.txt", "top secret")
    # stdlib can't write encrypted entries; emulate by flipping the encryption
    # flag bit. infolist() reads the CENTRAL directory record (PK\x01\x02),
    # where the general-purpose flag is at offset 8.
    patched = bytearray(z.read_bytes())
    cd = patched.find(b"PK\x01\x02")
    patched[cd + 8] |= 0x01
    # Also patch the local header (offset 6) for good measure.
    lh = patched.find(b"PK\x03\x04")
    patched[lh + 6] |= 0x01
    z.write_bytes(bytes(patched))
    return z


def test_detect_stored(stored_zip):
    info = detect.inspect(stored_zip)
    assert info.kind == "zip"
    assert not info.encrypted
    assert info.entries[0].compress_type == "stored"


def test_detect_deflate(deflate_zip):
    info = detect.inspect(deflate_zip)
    assert info.entries[0].compress_type == "deflate"
    assert not info.encrypted


def test_detect_encrypted(encrypted_zip):
    info = detect.inspect(encrypted_zip)
    assert info.encrypted is True


def test_extract_unencrypted(stored_zip, tmp_path):
    res = extract.extract(stored_zip, out_dir=tmp_path / "out")
    assert res.ok
    assert any("flag.txt" in f for f in res.files)
    flag_file = next(f for f in res.files if "flag.txt" in f)
    assert "ICO{stored_zip}" in open(flag_file).read()


def test_zip_slip_blocked(tmp_path):
    z = tmp_path / "evil.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("../escape.txt", "pwned")
    res = extract.extract(z, out_dir=tmp_path / "out")
    assert not res.ok
    assert "slip" in res.note.lower() or "traversal" in res.note.lower()
