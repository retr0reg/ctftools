import wave

import pytest

from ctftool.audio import wav_lsb


def _write_wav_with_lsb(path, payload: bytes, nchan=1):
    """Build a 16-bit PCM WAV whose channel-0 sample LSBs encode payload."""
    bits = [(byte >> i) & 1 for byte in payload for i in range(7, -1, -1)]
    # Need at least len(bits) samples; pad with extra silence.
    nsamples = len(bits) + 50
    frames = bytearray()
    for s in range(nsamples):
        # base sample value; set low bit of the low byte to the payload bit.
        low = 0x40
        if s < len(bits):
            low = (low & ~1) | bits[s]
        sample = bytes([low, 0x00])  # little-endian 16-bit, value ~0x0040
        for _ in range(nchan):
            frames += sample
    with wave.open(str(path), "wb") as wf:
        wf.setnchannels(nchan)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(bytes(frames))


@pytest.fixture
def lsb_wav(tmp_path):
    p = tmp_path / "stego.wav"
    _write_wav_with_lsb(p, b"ICO{wav_lsb_works}")
    return p


def test_wav_lsb_extract(lsb_wav):
    res = wav_lsb.extract(lsb_wav, bits=1, channel=0)
    assert res.flags == ["ICO{wav_lsb_works}"]


def test_wav_lsb_scan_common(lsb_wav):
    results = wav_lsb.scan_common(lsb_wav)
    assert any("ICO{wav_lsb_works}" in r.flags for r in results)


def test_wav_lsb_non_wav_graceful(tmp_path):
    bad = tmp_path / "x.wav"
    bad.write_bytes(b"not a wav")
    res = wav_lsb.extract(bad)
    assert not res.ok and res.note


def test_audio_scan_finds_flag(lsb_wav):
    from ctftool.audio import analyze

    findings = analyze.scan(lsb_wav, spectrogram=False)
    assert any(f.kind == "flag" and f.summary == "ICO{wav_lsb_works}" for f in findings)
