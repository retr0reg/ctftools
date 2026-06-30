#!/usr/bin/env bash
# End-to-end smoke test. Exercises each pillar through the real `ctf` CLI.
# Pure-Python paths work anywhere; tool-dependent steps degrade gracefully.
set -uo pipefail

CTF="${CTF:-ctf}"
# Use the interpreter the package is installed into. Defaults to python3; when
# testing from a venv, set PYTHON=/path/to/.venv/bin/python.
PYTHON="${PYTHON:-python3}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
pass=0; fail=0
check() { if echo "$2" | grep -q "$3"; then echo "  ✓ $1"; pass=$((pass+1)); else echo "  ✗ $1"; fail=$((fail+1)); fi; }

echo "[1] classical: caesar brute"
out="$($CTF --quiet crypto caesar 'Khoor Zruog' --brute)"
check "caesar finds 'Hello World'" "$out" "Hello World"

echo "[2] heuristic auto: base64 flag"
out="$($CTF auto "$(printf 'ICO{e2e_auto}' | base64)")"
check "auto decodes base64 flag" "$out" "ICO{e2e_auto}"

echo "[3] archive: unencrypted zip auto-extract"
printf 'ICO{e2e_zip}' > "$TMP/flag.txt"
"$PYTHON" -c "import zipfile;z=zipfile.ZipFile('$TMP/a.zip','w');z.write('$TMP/flag.txt','flag.txt');z.close()"
out="$($CTF auto "$TMP/a.zip")"
check "zip extract finds flag" "$out" "ICO{e2e_zip}"

echo "[4] rsa: fermat (close primes) via JSON"
"$PYTHON" - <<PY
import json,sympy
from Crypto.Util.number import bytes_to_long
p=sympy.nextprime(2**255); q=sympy.nextprime(p); n=p*q; e=65537
json.dump({"n":str(n),"e":e,"c":str(pow(bytes_to_long(b"ICO{e2e_rsa}"),e,n))}, open("$TMP/r.json","w"))
PY
out="$($CTF crypto rsa solve --json-file "$TMP/r.json" --no-rsactftool)"
check "rsa recovers plaintext" "$out" "ICO{e2e_rsa}"

echo "[5] lsb stego: embed + extract"
"$PYTHON" - <<PY
from PIL import Image
flag=b"ICO{e2e_lsb}"
bits=[(byte>>i)&1 for byte in flag for i in range(7,-1,-1)]
img=Image.new("RGB",(64,64),(100,100,100))
flat=[c for px in img.getdata() for c in px]
for i,b in enumerate(bits): flat[i]=(flat[i]&~1)|b
it=iter(flat); img.putdata([(next(it),next(it),next(it)) for _ in range(64*64)])
img.save("$TMP/s.png")
PY
out="$($CTF stego lsb "$TMP/s.png")"
check "lsb extracts flag" "$out" "ICO{e2e_lsb}"

echo "[6] audio: WAV-LSB embed + extract"
"$PYTHON" - <<PY
import wave
payload=b"ICO{e2e_audio}"
bits=[(b>>i)&1 for b in payload for i in range(7,-1,-1)]
fr=bytearray()
for s in range(len(bits)+50):
    low=0x40
    if s<len(bits): low=(low&~1)|bits[s]
    fr+=bytes([low,0x00])
w=wave.open("$TMP/a.wav","wb");w.setnchannels(1);w.setsampwidth(2);w.setframerate(8000);w.writeframes(bytes(fr));w.close()
PY
out="$($CTF audio lsb "$TMP/a.wav")"
check "wav-lsb extracts flag" "$out" "ICO{e2e_audio}"

echo "[7] network: USB/HID keystroke decode (unit-level via python)"
out="$("$PYTHON" -c "from ctftool.network import usb; print(usb._decode_reports([bytes([2,0,0x0c,0,0,0,0,0]),bytes([2,0,0x06,0,0,0,0,0]),bytes([2,0,0x12,0,0,0,0,0])]))")"
check "usb hid decodes 'ICO'" "$out" "ICO"

echo "[8] doctor runs"
out="$($CTF --quiet doctor)"
check "doctor prints matrix" "$out" "doctor"

echo
echo "e2e: $pass passed, $fail failed"
exit $((fail > 0 ? 1 : 0))
