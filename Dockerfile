# Reproducible, fully-provisioned ctftool environment.
# Build:  docker build -t ctftool .
# Run:    docker run --rm -it ctftool ctf doctor
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /opt/ctftool

# System CLI tools + Python.
RUN apt-get update && apt-get install -y --no-install-recommends \
        binwalk libimage-exiftool-perl pngcheck steghide outguess foremost \
        binutils p7zip-full unzip fcrackzip john ruby ruby-dev libgmp-dev \
        tshark tcpdump wireshark-common sox ffmpeg zbar-tools poppler-utils \
        python3 python3-pip python3-venv git ca-certificates \
    && gem install zsteg \
    && rm -rf /var/lib/apt/lists/*
# Note: audacity (GUI) is intentionally omitted from the container image.

# Install the package (copy metadata first for layer caching).
COPY pyproject.toml README.md ./
COPY src ./src
RUN python3 -m pip install --break-system-packages -e ".[factor,dev]"

COPY scripts ./scripts
COPY tests ./tests

CMD ["ctf", "doctor"]
