# Linux image bundling the stego tools that have no Homebrew formula on
# Apple Silicon (steghide, outguess, stegseek). Used via shim scripts so
# `ctf` can call them transparently on macOS through Docker.
#
# Build:  docker build -f docker/stego-tools.Dockerfile -t ctftool-stego .
#
# 22.04 base: matches the prebuilt stegseek .deb's library expectations.
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ARG STEGSEEK_VER=0.6

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        steghide outguess ca-certificates wget \
    && wget -q "https://github.com/RickdeJager/stegseek/releases/download/v${STEGSEEK_VER}/stegseek_${STEGSEEK_VER}-1.deb" \
        -O /tmp/stegseek.deb \
    && (dpkg -i /tmp/stegseek.deb || apt-get install -y -f --no-install-recommends) \
    && rm -rf /var/lib/apt/lists/* /tmp/stegseek.deb

# A wordlist for stegseek's default usage (rockyou often expected by CTFs).
# Kept tiny here; mount your own with the shim if needed.
WORKDIR /work
