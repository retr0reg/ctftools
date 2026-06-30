"""Magic-byte file-type sniffing — no external ``file`` binary required.

A compact signature table covering the formats CTF challenges throw at you
most: images, archives, audio, PDFs, executables. Returns a short type tag
used by the auto-dispatcher to pick a route.
"""

from __future__ import annotations

from pathlib import Path

# (offset, signature, type-tag). First match wins; longer/earlier sigs first.
_SIGNATURES: list[tuple[int, bytes, str]] = [
    (0, b"\x89PNG\r\n\x1a\n", "png"),
    (0, b"\xff\xd8\xff", "jpeg"),
    (0, b"GIF87a", "gif"),
    (0, b"GIF89a", "gif"),
    (0, b"BM", "bmp"),
    (0, b"RIFF", "riff"),  # wav/webp/avi — disambiguated below
    (0, b"PK\x03\x04", "zip"),
    (0, b"PK\x05\x06", "zip"),  # empty archive
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"Rar!\x1a\x07", "rar"),
    (0, b"\x1f\x8b", "gzip"),
    (0, b"BZh", "bzip2"),
    (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"%PDF", "pdf"),
    (0, b"\x7fELF", "elf"),
    (0, b"MZ", "pe"),
    (0, b"ID3", "mp3"),
    (0, b"\xff\xfb", "mp3"),
    (0, b"\xff\xf3", "mp3"),
    (0, b"fLaC", "flac"),
    (0, b"OggS", "ogg"),
    # Packet captures.
    (0, b"\xd4\xc3\xb2\xa1", "pcap"),  # classic pcap, little-endian
    (0, b"\xa1\xb2\xc3\xd4", "pcap"),  # classic pcap, big-endian
    (0, b"\x0a\x0d\x0d\x0a", "pcapng"),  # pcapng section header block
    (0, b"\xca\xfe\xba\xbe", "java-class"),
    (257, b"ustar", "tar"),
]


def sniff_bytes(data: bytes) -> str:
    """Return a short type tag for a byte buffer, or ``'unknown'``."""
    for offset, sig, tag in _SIGNATURES:
        if data[offset : offset + len(sig)] == sig:
            if tag == "riff":
                fmt = data[8:12]
                if fmt == b"WAVE":
                    return "wav"
                if fmt == b"WEBP":
                    return "webp"
                if fmt == b"AVI ":
                    return "avi"
                return "riff"
            return tag
    return "unknown"


def sniff_file(path: str | Path) -> str:
    """Sniff a file on disk (reads only the first 512 bytes)."""
    p = Path(path)
    try:
        with p.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return "unknown"
    tag = sniff_bytes(head)
    if tag == "unknown" and head[:4].isascii():
        return "text" if all(32 <= b < 127 or b in (9, 10, 13) for b in head) else "unknown"
    return tag


ARCHIVE_TYPES = {"zip", "7z", "rar", "gzip", "bzip2", "xz", "tar"}
IMAGE_TYPES = {"png", "jpeg", "gif", "bmp", "webp"}
AUDIO_TYPES = {"wav", "mp3", "flac", "ogg"}
PCAP_TYPES = {"pcap", "pcapng"}
