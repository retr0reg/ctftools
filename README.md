# ctftool — Cipher, your animated CTF copilot

An animated, interactive command-line assistant for CTF / olympiad-style
challenges, built for the **ICO (International Cybersecurity Olympiad) 2026**.
Ubuntu-first.

It covers the common CTF categories and tries to generalize beyond them:

1. **Text & symmetric crypto** — Caesar, Vigenère, ROT, single-byte and
   **repeating-key XOR** (crib-driven by the known flag prefix); **AES** in all
   common modes with **ECB detection**, **CBC bit-flipping**, and **nonce-reuse
   recovery** (the AES-GCM "nonce reuse" class); ChaCha20; **hashing**
   (identify/crack/HMAC); **JWT** (decode/crack/modify/`alg:none`); and a full
   **RSA** attack pipeline (Fermat, Wiener, Håstad broadcast, common-modulus,
   common-factor, partial-key-leak, FactorDB lookup, local factoring, optional
   RsaCtfTool).
   The known flag prefix (`ICO{`, configurable) is used as a crib and a
   tiebreaker across every solver.
2. **Image steganography auto-triage** — orchestrates many tools
   (exiftool, binwalk, pngcheck, zsteg, steghide, stegseek) plus an in-process
   LSB extractor, and **surfaces only the high-signal findings** (flags,
   embedded files, anomalous metadata).
3. **Archive / misc automation** — detect zip/7z/tar/rar, decide
   encrypted-vs-not with no external tool, auto-extract the unencrypted ones
   (recursively), and route encrypted ones to john / fcrackzip.
4. **Network forensics** — `ctf network` triages pcap/pcapng with tshark
   (protocol hierarchy, reassembled streams, HTTP objects, DNS exfil,
   credentials, flag-regex over payloads) and decodes **USB/HID keystrokes**.
5. **Audio forensics** — `ctf audio` runs an in-process **WAV-LSB** extractor,
   renders **spectrograms** (sox/ffmpeg; inspect in Audacity), runs steghide,
   and has best-effort **Morse/DTMF** detection.
6. **Misc forensics** — `ctf forensics` decodes **QR/barcodes** (zbarimg) and
   extracts **PDF** text/metadata.
7. **Heuristic auto-router** — `ctf auto <file-or-text>` sniffs the input
   (entropy, spaces, case, base64/hex, magic bytes…) and routes it to the right
   solver, chaining decoders (e.g. base64 → gunzip → `ICO{…}`).

## Install (Ubuntu)

```bash
git clone <this repo> && cd crypto
bash scripts/install.sh      # apt + gem + pip, then runs `ctf doctor`
```

Or step by step:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[factor,dev]"          # Python package + heavy factoring extras
sudo apt-get install -y binwalk libimage-exiftool-perl pngcheck steghide \
    outguess foremost p7zip-full unzip fcrackzip john ruby ruby-dev libgmp-dev
sudo gem install zsteg
ctf doctor                               # check what's present / missing
```

External CLI tools are **runtime-probed**, never hard dependencies — the tool
runs (and is fully unit-testable) with only the Python core installed, and
degrades gracefully, telling you exactly what to `apt-get install`.

### Docker

```bash
docker build -t ctftool . && docker run --rm -it ctftool ctf doctor
```

### macOS: steghide / stegseek / outguess

These three have **no Homebrew formula on Apple Silicon**. Instead of fragile
source builds, ctftool runs them from a small Linux image behind same-named
shim scripts, so `ctf` calls them transparently. Files are staged over the
Docker API (`docker cp`), so this works even on a **mountless Colima/Docker VM**
— no bind mount and no changes to your existing VM required.

```bash
bash scripts/mac-stego-tools.sh     # builds ctftool-stego image + installs shims on PATH
ctf doctor                          # steghide/stegseek/outguess now show present
```

Requires a running Docker daemon (Docker Desktop or `colima start`). The shims
live at `scripts/docker_tool_shim.py`; override the image name with
`CTFTOOL_STEGO_IMAGE` or the install dir with `CTFTOOL_BIN`.

**If they go "offline":** the brew/gem tools survive reboots, but these three
depend on the Docker daemon — and **Colima doesn't auto-start after a reboot**,
so they'll appear gone. `ctf doctor` detects this and tells you. To bring them
back:

```bash
colima start pwn                 # start the daemon (the usual fix)
# image was pruned, or shims removed? rebuild + reinstall everything:
bash scripts/mac-stego-tools.sh  # also auto-starts Colima if it's down
```

| Symptom | Cause | Fix |
|---|---|---|
| `steghide/stegseek/outguess` fail with "daemon is down" | Colima not running (e.g. after reboot) | `colima start pwn` |
| `ctf doctor` warns they're offline | same | `colima start pwn` |
| `docker create` / "no such image" errors | image pruned | `bash scripts/mac-stego-tools.sh` |
| command not found | shim symlinks removed | `bash scripts/mac-stego-tools.sh` |

To avoid the post-reboot gap entirely, start Colima at login (e.g. a LaunchAgent
running `colima start pwn`).

## Usage

```bash
ctf doctor                                   # tool/extras matrix + install hints
ctf auto suspicious.png                       # throw anything at it
ctf auto 'aGVsbG8gSUNPe...'                    # inline text/blob
ctf heuristic 'eyJhbGciOi...'                  # ranked detector guesses

ctf crypto caesar 'Khoor' --brute
ctf crypto vigenere 'LXFOPVEFRNHR' --solve
ctf crypto xor <hex> --solve                   # repeating-key XOR (uses the flag prefix as a crib)
ctf crypto xor <hex> --crib 'ICO{'             # crib-drag to reveal key bytes
ctf crypto rsa solve --n 0x... --e 65537 --c 0x...
ctf crypto rsa solve --json-file params.json   # multi-key / partial-leak hints
ctf crypto rsa attack --name fermat --n ... --c ...

# AES / ChaCha20
ctf crypto aes encrypt 'ICO{x}' --key <hex|text> --mode cbc --iv <hex>   # ecb|cbc|cfb|ofb|ctr|gcm
ctf crypto aes decrypt <hex> --key <k> --mode gcm --nonce <hex>          # gcm expects ct||tag
ctf crypto aes detect-ecb <hex>                 # spot repeated blocks
ctf crypto aes nonce-reuse --c1 <hex> --p1 'known P1' --c2 <hex> [--gcm]  # recover P2
ctf crypto chacha <data> --key <k> --nonce <hex>

# Hashing & JWT
ctf crypto hash identify <digest>
ctf crypto hash crack <digest> --wordlist rockyou.txt
ctf crypto hash hmac 'msg' --key k --algo sha256
ctf crypto jwt decode <token>
ctf crypto jwt crack <token> --wordlist rockyou.txt     # brute HS256/384/512 secret
ctf crypto jwt modify <token> --secret <s> --set admin=true   # re-sign a tampered payload
ctf crypto jwt forge-none <token> --set admin=true            # alg:none attack

ctf stego scan photo.png --deep
ctf stego lsb photo.png --channels rgb

ctf archive inspect secret.zip
ctf archive extract secret.zip --recursive
ctf archive crack secret.zip --wordlist rockyou.txt

ctf network scan capture.pcap                  # tshark triage: protocols, streams, flags
ctf network usb capture.pcap                   # decode USB/HID keystrokes
ctf network follow capture.pcap tcp/0          # dump a reassembled stream

ctf audio scan recording.wav --deep            # WAV-LSB + spectrogram + steghide + Morse/DTMF
ctf audio lsb recording.wav --channel 0        # in-process WAV LSB (no tool needed)
ctf audio spectrogram recording.wav            # render PNG (sox/ffmpeg), inspect in Audacity
ctf audio morse beeps.wav                       # best-effort Morse / DTMF from audio
ctf audio dtmf phone.wav

ctf forensics qr photo.png                     # decode QR/barcode (zbarimg)
ctf forensics pdf document.pdf                 # PDF text + metadata, scan for flags

ctf wizard rsa                                 # guided parameter collection
```

`ctf auto` routes by magic bytes: archives → extract, images → stego,
**pcap/pcapng → network (+ USB/HID)**, **wav/mp3/flac → audio**, else heuristic
decode. So `ctf auto anything` covers the common cases hands-free.

Global flags: `--quiet` (no animation), `--json` (machine output), `--verbose`
(full evidence). Output auto-plains when not a TTY.

### RSA JSON params

```json
{
  "n": "0x...", "e": 65537, "c": "0x...",
  "hint": { "p_plus_q": "12345..." },
  "ns": ["...", "..."], "es": [3, 3], "cs": ["...", "..."]
}
```

`hint` drives the partial-key-leak attacks (`p_plus_q`/`s`, `phi`, `p_minus_q`);
`ns`/`es`/`cs` drive broadcast, common-modulus, and common-factor attacks.

## Configuration (env vars)

| Var | Default | Meaning |
|-----|---------|---------|
| `CTF_TIMEOUT` | 60 | per-tool / per-attack timeout (s) |
| `CTF_WORDLIST` | `/usr/share/wordlists/rockyou.txt` | default crack wordlist |
| `CTF_FLAG_PREFIX` | `ICO{` | known flag prefix — used as a crib and a tiebreaker across every solver |
| `CTF_RSACTFTOOL` | _(unset)_ | path to `RsaCtfTool.py` to enable shell-out |
| `CTF_FACTORDB_URL` | `http://factordb.com/api` | FactorDB endpoint (no key needed) |
| `CTF_CACHE` | `./.ctftool_cache` | FactorDB / hash cache dir |

## Development

```bash
pip install -e ".[dev]"
pytest                  # unit tests run without any external tools
pytest -m network       # opt-in: hits live FactorDB
```

## Safety

No `shell=True`; archive extraction has a zip-slip guard; subprocess runs are
time-bounded with capped output; archive/decoder recursion is depth-limited.
Designed to be pointed at untrusted challenge files.
