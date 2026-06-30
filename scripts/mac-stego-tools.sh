#!/usr/bin/env bash
# macOS helper: provide steghide / stegseek / outguess (which have no Homebrew
# formula on Apple Silicon) via a Docker image + same-named shim scripts.
#
# Idempotent. Re-run to rebuild the image or re-install the shims.
#
#   bash scripts/mac-stego-tools.sh            # build image + install shims
#   CTFTOOL_BIN=~/.local/bin bash scripts/...  # choose where shims go
set -euo pipefail

PROJ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${CTFTOOL_STEGO_IMAGE:-ctftool-stego}"
SHIM="${PROJ_DIR}/scripts/docker_tool_shim.py"
TOOLS=(steghide stegseek outguess)

# Pick a writable bin dir on PATH.
BIN="${CTFTOOL_BIN:-}"
if [ -z "$BIN" ]; then
  for cand in /opt/homebrew/bin /usr/local/bin "$HOME/.local/bin"; do
    if [ -d "$cand" ] && [ -w "$cand" ]; then BIN="$cand"; break; fi
  done
fi
[ -n "$BIN" ] || { echo "No writable bin dir on PATH; set CTFTOOL_BIN"; exit 1; }

command -v docker >/dev/null || { echo "docker not installed"; exit 1; }

# Bring the Docker daemon back if it's down (the usual post-reboot state, since
# Colima doesn't auto-start). Prefer the existing 'pwn' profile.
if ! docker info >/dev/null 2>&1; then
  if command -v colima >/dev/null; then
    profile="$(colima list 2>/dev/null | awk 'NR>1 && $2=="Stopped"{print $1; exit}')"
    profile="${profile:-pwn}"
    echo "==> Docker daemon down — starting Colima profile '$profile'…"
    colima start "$profile" || colima start || true
  fi
fi
docker info >/dev/null 2>&1 || {
  echo "docker daemon still not running — start Docker Desktop or 'colima start' and retry"; exit 1; }

echo "==> Building $IMAGE (linux/amd64)…"
docker build --platform linux/amd64 -f "${PROJ_DIR}/docker/stego-tools.Dockerfile" \
  -t "$IMAGE" "$PROJ_DIR"

chmod +x "$SHIM"
echo "==> Installing shims into $BIN"
for t in "${TOOLS[@]}"; do
  ln -sf "$SHIM" "$BIN/$t"
  echo "   $BIN/$t -> $SHIM"
done

echo "==> Verifying"
for t in "${TOOLS[@]}"; do
  printf "   %-9s " "$t"
  "$t" --version 2>&1 | head -1 || echo "(version check returned non-zero; tool may still work)"
done
echo "Done. 'ctf doctor' should now show steghide/stegseek/outguess as present."
