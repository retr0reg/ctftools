"""Registry of external tools — the single source of truth for what ctftool
can call, how to install it, and whether it is present.

``ctf doctor`` iterates this; the stego/archive modules look tools up here so
install hints stay in one place.
"""

from __future__ import annotations

from dataclasses import dataclass

from ctftool.orchestration.runner import have_tool


@dataclass(frozen=True)
class ToolSpec:
    name: str  # display + lookup name
    binary: str  # executable probed with shutil.which
    category: str  # stego | archive | rsa | forensics
    install_hint: str  # exact command to install on Ubuntu
    purpose: str  # one-liner

    @property
    def present(self) -> bool:
        return have_tool(self.binary)


TOOLS: list[ToolSpec] = [
    # --- stego / forensics ---
    ToolSpec("exiftool", "exiftool", "forensics", "sudo apt-get install -y libimage-exiftool-perl",
             "Read image/file metadata (comments, GPS, authors)"),
    ToolSpec("binwalk", "binwalk", "forensics", "sudo apt-get install -y binwalk",
             "Detect & extract embedded files/firmware"),
    ToolSpec("pngcheck", "pngcheck", "forensics", "sudo apt-get install -y pngcheck",
             "Validate PNG structure, spot appended/odd chunks"),
    ToolSpec("zsteg", "zsteg", "stego", "sudo gem install zsteg",
             "Detect LSB/stego payloads in PNG/BMP"),
    ToolSpec("steghide", "steghide", "stego", "sudo apt-get install -y steghide",
             "Extract steghide-hidden data (JPEG/BMP/WAV/AU)"),
    ToolSpec("stegseek", "stegseek", "stego", "sudo apt-get install -y stegseek",
             "Fast steghide passphrase cracker"),
    ToolSpec("outguess", "outguess", "stego", "sudo apt-get install -y outguess",
             "Extract outguess-hidden data"),
    ToolSpec("foremost", "foremost", "forensics", "sudo apt-get install -y foremost",
             "Carve files from a blob by header/footer"),
    ToolSpec("strings", "strings", "forensics", "sudo apt-get install -y binutils",
             "Extract printable strings"),
    # --- archive ---
    ToolSpec("7z", "7z", "archive", "sudo apt-get install -y p7zip-full",
             "Extract/list 7z, zip, rar and more"),
    ToolSpec("unzip", "unzip", "archive", "sudo apt-get install -y unzip",
             "Extract zip archives"),
    ToolSpec("fcrackzip", "fcrackzip", "archive", "sudo apt-get install -y fcrackzip",
             "Brute-force / dictionary zip passwords"),
    ToolSpec("john", "john", "archive", "sudo apt-get install -y john",
             "Crack hashes incl. zip/rar/7z (with *2john helpers)"),
    ToolSpec("zip2john", "zip2john", "archive", "sudo apt-get install -y john",
             "Extract a crackable hash from an encrypted zip"),
    # --- network ---
    ToolSpec("tshark", "tshark", "network", "sudo apt-get install -y tshark",
             "Dissect pcap/pcapng: protocols, streams, fields"),
    ToolSpec("tcpdump", "tcpdump", "network", "sudo apt-get install -y tcpdump",
             "Read/filter packet captures"),
    ToolSpec("capinfos", "capinfos", "network", "sudo apt-get install -y wireshark-common",
             "Summarize a capture file (counts, duration)"),
    # --- audio ---
    ToolSpec("sox", "sox", "audio", "sudo apt-get install -y sox",
             "Audio Swiss-army knife; render spectrograms"),
    ToolSpec("ffmpeg", "ffmpeg", "audio", "sudo apt-get install -y ffmpeg",
             "Convert/inspect audio & video, extract streams"),
    ToolSpec("audacity", "audacity", "audio", "sudo apt-get install -y audacity",
             "GUI audio editor for manual spectrogram inspection"),
    # --- misc forensics ---
    ToolSpec("zbarimg", "zbarimg", "forensics", "sudo apt-get install -y zbar-tools",
             "Decode QR codes / barcodes from images"),
    ToolSpec("pdfinfo", "pdfinfo", "forensics", "sudo apt-get install -y poppler-utils",
             "PDF metadata; poppler bundles pdftotext/pdfimages"),
    ToolSpec("pdftotext", "pdftotext", "forensics", "sudo apt-get install -y poppler-utils",
             "Extract text (and hidden layers) from PDFs"),
]

TOOLS_BY_NAME = {t.name: t for t in TOOLS}


def get(name: str) -> ToolSpec | None:
    return TOOLS_BY_NAME.get(name)


# Optional Python extras probed by ``ctf doctor`` (import-name -> install hint).
PYTHON_EXTRAS: dict[str, str] = {
    "gmpy2": "pip install gmpy2  (needs libgmp-dev)",
    "primefac": "pip install primefac",
    "factordb": "pip install factordb-python",
}


def extra_present(import_name: str) -> bool:
    import importlib.util

    return importlib.util.find_spec(import_name) is not None
