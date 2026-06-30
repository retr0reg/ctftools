#!/usr/bin/env bash
# ctftool dependency installer (Ubuntu 22.04 / 24.04).
# Idempotent-ish: tolerates already-installed / unavailable packages and
# continues. Installs external CLI tools (apt + gem), then the Python package.
set -uo pipefail

GREEN='\033[1;32m'; YELLOW='\033[1;33m'; RED='\033[1;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}==>${NC} $*"; }
warn()  { echo -e "${YELLOW}!  ${NC} $*"; }
err()   { echo -e "${RED}✗  ${NC} $*"; }

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

# Non-interactive so tshark's "allow non-root capture?" prompt doesn't block.
export DEBIAN_FRONTEND=noninteractive

if ! command -v apt-get >/dev/null 2>&1; then
  err "apt-get not found — this installer targets Ubuntu/Debian."
  err "On macOS use Homebrew for the CLI tools; the Python package still installs with pip."
fi

# --- external CLI tools (apt) ---------------------------------------------- #
APT_PKGS=(
  binwalk
  libimage-exiftool-perl   # exiftool
  pngcheck
  steghide
  outguess
  foremost
  binutils                 # strings
  p7zip-full               # 7z
  unzip
  fcrackzip
  john                     # bundles zip2john/rar2john/7z2john
  ruby ruby-dev            # for the zsteg gem
  libgmp-dev               # for gmpy2
  python3 python3-pip python3-venv
  # network forensics
  tshark tcpdump wireshark-common
  # audio + visualization
  sox ffmpeg audacity
  # misc forensics
  zbar-tools poppler-utils
)

if command -v apt-get >/dev/null 2>&1; then
  info "Updating apt and installing CLI tools…"
  $SUDO apt-get update -y || warn "apt-get update failed; continuing"
  for pkg in "${APT_PKGS[@]}"; do
    if $SUDO apt-get install -y "$pkg" >/dev/null 2>&1; then
      info "installed $pkg"
    else
      warn "could not install $pkg (skipping)"
    fi
  done
fi

# stegseek is not in default repos; grab the .deb release if missing.
if ! command -v stegseek >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
  warn "stegseek not installed via apt; install manually from rc-d/stegseek releases if needed."
fi

# --- zsteg (ruby gem) ------------------------------------------------------ #
if command -v gem >/dev/null 2>&1; then
  info "Installing zsteg gem…"
  $SUDO gem install zsteg >/dev/null 2>&1 && info "installed zsteg" || warn "zsteg gem failed"
else
  warn "ruby/gem missing; skipping zsteg"
fi

# --- Python package + extras ----------------------------------------------- #
info "Installing the ctftool Python package (with extras)…"
PROJ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 -m pip install --upgrade pip >/dev/null 2>&1 || warn "pip upgrade failed"
if python3 -m pip install -e "${PROJ_DIR}[factor,dev]"; then
  info "ctftool installed (core + factor + dev)"
else
  warn "extras failed; installing core only"
  python3 -m pip install -e "${PROJ_DIR}" || err "core install failed"
fi

# --- optional: RsaCtfTool (last-resort RSA shell-out) ---------------------- #
if [ "${CTF_INSTALL_RSACTFTOOL:-0}" = "1" ]; then
  info "Cloning RsaCtfTool…"
  if command -v git >/dev/null 2>&1; then
    git clone --depth 1 https://github.com/RsaCtfTool/RsaCtfTool.git "${PROJ_DIR}/RsaCtfTool" \
      && python3 -m pip install -r "${PROJ_DIR}/RsaCtfTool/requirements.txt" \
      && info "Set CTF_RSACTFTOOL=${PROJ_DIR}/RsaCtfTool/RsaCtfTool.py to enable it" \
      || warn "RsaCtfTool setup failed"
  fi
fi

echo
info "Done. Verifying with 'ctf doctor':"
echo
ctf doctor || python3 -m ctftool doctor || warn "could not run ctf doctor"
