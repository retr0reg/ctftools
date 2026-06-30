"""ctftool CLI — Typer command tree.

Root app mounts crypto/stego/archive sub-apps and the top-level auto/heuristic/
wizard/doctor commands. Global flags toggle JSON/quiet/verbose output.
"""

from __future__ import annotations

import json as _json
from typing import Optional

import typer
from rich.table import Table

from ctftool import __version__, console
from ctftool.console import console as rich_console

app = typer.Typer(
    name="ctf",
    help="Cipher — your animated CTF copilot (crypto, stego, archives, auto-triage).",
    no_args_is_help=True,
    add_completion=False,
)
crypto_app = typer.Typer(help="Text crypto: Caesar, Vigenere, ROT, XOR, RSA.", no_args_is_help=True)
rsa_app = typer.Typer(help="RSA encrypt / decrypt / solve / attack.", no_args_is_help=True)
aes_app = typer.Typer(help="AES/ChaCha: modes, ECB-detect, bitflip, nonce-reuse.",
                      no_args_is_help=True)
hash_app = typer.Typer(help="Hashing: identify, crack, hmac.", no_args_is_help=True)
jwt_app = typer.Typer(help="JWT: decode, crack, modify, forge (alg:none).", no_args_is_help=True)
stego_app = typer.Typer(help="Image steganography triage + LSB.", no_args_is_help=True)
archive_app = typer.Typer(help="Archive inspect / extract / crack.", no_args_is_help=True)
network_app = typer.Typer(help="Pcap triage + USB/HID keystroke decode.", no_args_is_help=True)
audio_app = typer.Typer(help="Audio: WAV-LSB, spectrogram, Morse/DTMF.", no_args_is_help=True)
forensics_app = typer.Typer(help="Misc forensics: QR/barcode, PDF.", no_args_is_help=True)
crypto_app.add_typer(rsa_app, name="rsa")
crypto_app.add_typer(aes_app, name="aes")
crypto_app.add_typer(hash_app, name="hash")
crypto_app.add_typer(jwt_app, name="jwt")
app.add_typer(crypto_app, name="crypto")
app.add_typer(stego_app, name="stego")
app.add_typer(archive_app, name="archive")
app.add_typer(network_app, name="network")
app.add_typer(audio_app, name="audio")
app.add_typer(forensics_app, name="forensics")


@app.callback()
def main(
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress animation/persona output."),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON output."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show full evidence/detail."),
) -> None:
    console.configure(quiet=quiet, json=json_out, verbose=verbose)


# --------------------------------------------------------------------------- #
# top-level commands
# --------------------------------------------------------------------------- #
@app.command()
def version() -> None:
    """Print the ctftool version."""
    rich_console.print(f"ctftool {__version__}")


@app.command()
def doctor() -> None:
    """Probe external tools + Python extras; print an install matrix."""
    from ctftool.orchestration.registry import PYTHON_EXTRAS, TOOLS, extra_present

    table = Table(title="ctftool doctor", show_header=True, header_style="accent")
    table.add_column("tool")
    table.add_column("status")
    table.add_column("category")
    table.add_column("install / purpose")
    missing = 0
    for spec in TOOLS:
        present = spec.present
        missing += 0 if present else 1
        status = "[success]✓[/success]" if present else "[danger]✗[/danger]"
        hint = spec.purpose if present else spec.install_hint
        table.add_row(spec.name, status, spec.category, hint)
    for name, hint in PYTHON_EXTRAS.items():
        present = extra_present(name)
        missing += 0 if present else 1
        status = "[success]✓[/success]" if present else "[warn]○[/warn]"
        table.add_row(f"py:{name}", status, "python", "" if present else hint)
    rich_console.print(table)

    # Detect docker-shimmed tools (macOS steghide/stegseek/outguess) whose shim
    # is installed but whose Docker daemon is down — i.e. "present but offline".
    import os
    import shutil
    import subprocess

    shimmed = [spec.name for spec in TOOLS
               if (p := shutil.which(spec.binary)) and "docker_tool_shim" in os.path.realpath(p)]
    if shimmed:
        daemon_up = (shutil.which("docker") is not None
                     and subprocess.run(["docker", "info"], capture_output=True).returncode == 0)
        if not daemon_up:
            rich_console.print(
                f"[warn]! {', '.join(shimmed)} run via Docker, but the daemon is DOWN — "
                "they're offline.[/warn]\n"
                "  bring them back: [accent]colima start pwn[/accent]  (or start Docker Desktop)")

    if missing:
        console.hint(f"{missing} component(s) missing — run scripts/install.sh "
                     "(or scripts/mac-stego-tools.sh on macOS).")
    else:
        console.say("Fully provisioned. Good hunting.")


@app.command()
def auto(
    target: str = typer.Argument(..., help="A file path OR inline text/blob."),
    text: bool = typer.Option(False, "--text", help="Force treat target as text."),
    file: bool = typer.Option(False, "--file", help="Force treat target as a file path."),
    deep: bool = typer.Option(False, "--deep", help="Deep stego scan (slower)."),
) -> None:
    """Throw anything at it: auto-detect and route to the right solver."""
    from ctftool.auto.dispatch import dispatch

    report = dispatch(target, force_text=text, force_file=file, deep=deep)
    if console.is_json():
        rich_console.print_json(_json.dumps({
            "target": report.target, "route": report.route, "flag": report.flag,
            "decode_chain": report.decode_chain,
            "findings": [{"source": f.source, "kind": f.kind, "summary": f.summary,
                          "severity": int(f.severity)} for f in report.findings],
            "notes": report.notes,
        }))
        return
    console.say(f"route: {report.route}")
    for note in report.notes:
        console.hint(note)
    if report.decode_chain:
        console.hint("decode chain: " + " -> ".join(report.decode_chain))
    if report.flag:
        console.solved(report.flag)
    else:
        _render_findings(report.findings)
        if not report.findings:
            console.say("No flag yet. Try --deep, or a specific sub-command.")


@app.command()
def heuristic(text: str = typer.Argument(..., help="Text/blob to analyze.")) -> None:
    """Show ranked detector guesses for an input (no decoding)."""
    from ctftool.heuristics import router
    from ctftool.heuristics.features import extract

    feats = extract(text)
    guesses = router.rank_guesses(text)
    if console.is_json():
        rich_console.print_json(_json.dumps({
            "entropy": round(feats.entropy, 3), "ioc": round(feats.ioc, 4),
            "length": feats.length, "space_count": feats.space_count,
            "guesses": [{"name": g.name, "confidence": g.confidence, "note": g.note}
                        for g in guesses],
        }))
        return
    console.say(f"length={feats.length} entropy={feats.entropy:.2f} "
                f"IoC={feats.ioc:.3f} spaces={feats.space_count} "
                f"upper%={feats.upper_ratio:.2f}")
    table = Table(show_header=True, header_style="accent")
    table.add_column("decoder")
    table.add_column("confidence")
    table.add_column("why")
    for g in guesses:
        table.add_row(g.name, f"{g.confidence:.0f}", g.note)
    rich_console.print(table)


@app.command()
def wizard(domain: Optional[str] = typer.Argument(None,
           help="rsa | classical | stego | archive | detect")) -> None:
    """Interactive guided assistant (collects parameters, then solves)."""
    from ctftool.wizard import flow

    flow.run(domain)


# --------------------------------------------------------------------------- #
# crypto: classical
# --------------------------------------------------------------------------- #
@crypto_app.command()
def caesar(text: str, shift: int = typer.Option(0, "--shift", "-s"),
           brute: bool = typer.Option(False, "--brute"),
           decrypt: bool = typer.Option(False, "--decrypt", "-d")) -> None:
    """Caesar shift cipher (use --brute to auto-solve)."""
    from ctftool.crypto import classical as cc

    if brute:
        for g in cc.caesar_solve(text):
            rich_console.print(f"  [accent]shift {g.shift:2d}[/accent]: {g.plaintext}")
        return
    out = cc.caesar_decrypt(text, shift) if decrypt else cc.caesar(text, shift)
    _emit(out)


@crypto_app.command()
def vigenere(text: str, key: str = typer.Option("", "--key", "-k"),
             solve: bool = typer.Option(False, "--solve"),
             decrypt: bool = typer.Option(False, "--decrypt", "-d")) -> None:
    """Vigenere cipher (use --solve to recover the key)."""
    from ctftool.crypto import classical as cc

    if solve:
        rkey, pt = cc.vigenere_solve(text)
        console.say(f"recovered key: {rkey}")
        _emit(pt)
        return
    if not key:
        console.oops("provide --key or use --solve")
        raise typer.Exit(1)
    _emit(cc.vigenere(text, key, decrypt=decrypt))


@crypto_app.command()
def rot(text: str, n: int = typer.Option(13, "--n")) -> None:
    """ROT13 / ROT47."""
    from ctftool.crypto import classical as cc

    _emit(cc.rot47(text) if n == 47 else cc.caesar(text, n))


@crypto_app.command()
def xor(text: str, key: str = typer.Option("", "--key", help="hex key"),
        brute_single: bool = typer.Option(False, "--brute-single"),
        solve: bool = typer.Option(False, "--solve", help="recover a repeating-key XOR"),
        crib: str = typer.Option("", "--crib", help="crib-drag (default: the flag prefix)"),
        in_fmt: str = typer.Option("auto", "--in", help="input format: auto|hex|b64|utf8")) -> None:
    """XOR with a hex key, brute single-byte, --solve a repeating key, or --crib drag."""
    from ctftool.common.encdec import coerce_bytes
    from ctftool.crypto import classical as cc

    data = coerce_bytes(text, in_fmt)
    if crib:
        hits = cc.xor_crib_drag(data, coerce_bytes(crib, "auto"))
        if not hits:
            console.say("no printable crib alignments found")
        for off, res in hits[:20]:
            rich_console.print(f"  [accent]offset {off:4d}[/accent]: {res.decode('latin-1')}")
        return
    if solve:
        rkey, pt = cc.xor_repeating_solve(data)
        console.say(f"recovered key: {rkey!r} ({rkey.hex()})")
        _emit(pt.decode("latin-1"))
        return
    if brute_single:
        for g in cc.xor_single_solve(data):
            rich_console.print(f"  [accent]key 0x{g.key:02x}[/accent]: "
                               f"{g.plaintext.decode('latin-1')}")
        return
    if not key:
        console.oops("provide --key (hex), --brute-single, or --solve")
        raise typer.Exit(1)
    _emit(cc.xor_bytes(data, bytes.fromhex(key)).decode("latin-1"))


# --------------------------------------------------------------------------- #
# crypto: aes / chacha
# --------------------------------------------------------------------------- #
def _fmt_out(data: bytes, out: str) -> str:
    import base64 as _b64

    if out == "hex":
        return data.hex()
    if out == "b64":
        return _b64.b64encode(data).decode()
    from ctftool.crypto.rsa_core import decode_plaintext

    return decode_plaintext(data)


@aes_app.command("encrypt")
def aes_encrypt_cmd(data: str, key: str = typer.Option(...), mode: str = typer.Option("cbc"),
                    iv: str = typer.Option("", "--iv"), nonce: str = typer.Option("", "--nonce"),
                    in_fmt: str = typer.Option("auto", "--in"),
                    out: str = typer.Option("hex", "--out", help="hex|b64|text")) -> None:
    """AES encrypt (mode = ecb|cbc|cfb|ofb|ctr|gcm)."""
    from ctftool.common.encdec import coerce_bytes
    from ctftool.crypto import aes

    ct = aes.aes_encrypt(coerce_bytes(data, in_fmt), coerce_bytes(key, "auto"), mode,
                         coerce_bytes(iv, "hex") if iv else None,
                         coerce_bytes(nonce, "hex") if nonce else None)
    _emit(_fmt_out(ct, out))


@aes_app.command("decrypt")
def aes_decrypt_cmd(data: str, key: str = typer.Option(...), mode: str = typer.Option("cbc"),
                    iv: str = typer.Option("", "--iv"), nonce: str = typer.Option("", "--nonce"),
                    in_fmt: str = typer.Option("auto", "--in"),
                    out: str = typer.Option("text", "--out", help="text|hex|b64")) -> None:
    """AES decrypt (mode = ecb|cbc|cfb|ofb|ctr|gcm; gcm expects ct||tag)."""
    from ctftool.common.encdec import coerce_bytes
    from ctftool.crypto import aes

    try:
        pt = aes.aes_decrypt(coerce_bytes(data, in_fmt), coerce_bytes(key, "auto"), mode,
                             coerce_bytes(iv, "hex") if iv else None,
                             coerce_bytes(nonce, "hex") if nonce else None)
    except ValueError as exc:
        console.oops(f"decrypt failed: {exc}")
        raise typer.Exit(1) from exc
    _emit(_fmt_out(pt, out))


@aes_app.command("detect-ecb")
def aes_detect_ecb(data: str, in_fmt: str = typer.Option("auto", "--in")) -> None:
    """Detect ECB mode by spotting repeated ciphertext blocks."""
    from ctftool.common.encdec import coerce_bytes
    from ctftool.crypto import aes

    rep = aes.detect_ecb(coerce_bytes(data, in_fmt))
    if rep.is_ecb:
        console.report(f"Likely ECB: {rep.repeated_blocks} repeated of {rep.total_blocks} blocks.",
                       style="warn")
    else:
        console.report(f"No repeated blocks in {rep.total_blocks} — not ECB (or unique plaintext).")


@aes_app.command("nonce-reuse")
def aes_nonce_reuse(c1: str = typer.Option(...), p1: str = typer.Option(..., help="known P1"),
                    c2: str = typer.Option(...), in_fmt: str = typer.Option("hex", "--in"),
                    p1_fmt: str = typer.Option("auto", "--p1-fmt"),
                    gcm: bool = typer.Option(False, "--gcm", help="strip 16-byte tags first")) -> None:
    """Recover P2 from two messages under the same key+nonce (CTR/GCM/stream)."""
    from ctftool.common.encdec import coerce_bytes
    from ctftool.crypto import aes

    cc1, cc2 = coerce_bytes(c1, in_fmt), coerce_bytes(c2, in_fmt)
    if gcm:
        cc1, cc2 = aes.strip_gcm_tag(cc1), aes.strip_gcm_tag(cc2)
    p2 = aes.nonce_reuse_recover(cc1, coerce_bytes(p1, p1_fmt), cc2)
    console.say("recovered P2:")
    _emit(p2.decode("latin-1"))


@crypto_app.command()
def chacha(data: str, key: str = typer.Option(...), nonce: str = typer.Option(...),
           in_fmt: str = typer.Option("auto", "--in"),
           out: str = typer.Option("text", "--out")) -> None:
    """ChaCha20 encrypt/decrypt (symmetric)."""
    from ctftool.common.encdec import coerce_bytes
    from ctftool.crypto import aes

    res = aes.chacha20(coerce_bytes(data, in_fmt), coerce_bytes(key, "auto"),
                       coerce_bytes(nonce, "hex"))
    _emit(_fmt_out(res, out))


# --------------------------------------------------------------------------- #
# crypto: hash
# --------------------------------------------------------------------------- #
@hash_app.command("identify")
def hash_identify(value: str) -> None:
    """Guess a hash algorithm from its length/shape."""
    from ctftool.crypto import hashing

    hid = hashing.identify(value)
    console.say(f"length {hid.length} -> candidates: {', '.join(hid.candidates)}")


@hash_app.command("crack")
def hash_crack(value: str, wordlist: str = typer.Option(...),
               algo: str = typer.Option("", "--algo", help="force an algorithm")) -> None:
    """Dictionary-crack a hex digest against a wordlist."""
    from ctftool.crypto import hashing

    with console.status("Cracking hash…"):
        res = hashing.crack(value, wordlist, [algo] if algo else None)
    if res.found:
        console.report(f"cracked ({res.algo}, {res.tried} tried): {res.plaintext}", style="success")
    else:
        console.oops(f"not found after {res.tried} candidates")
        raise typer.Exit(1)


@hash_app.command("hmac")
def hash_hmac(message: str, key: str = typer.Option(...), algo: str = typer.Option("sha256"),
              in_fmt: str = typer.Option("auto", "--in")) -> None:
    """Compute an HMAC."""
    from ctftool.common.encdec import coerce_bytes
    from ctftool.crypto import hashing

    _emit(hashing.hmac_digest(coerce_bytes(message, in_fmt), coerce_bytes(key, "auto"), algo))


# --------------------------------------------------------------------------- #
# crypto: jwt
# --------------------------------------------------------------------------- #
def _parse_changes(pairs: list[str]) -> dict:
    """Parse key=value pairs into a dict, JSON-coercing values where possible."""
    out: dict = {}
    for item in pairs:
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        try:
            out[k] = _json.loads(v)
        except ValueError:
            out[k] = v
    return out


@jwt_app.command("decode")
def jwt_decode(token: str) -> None:
    """Decode a JWT's header and payload (no verification)."""
    from ctftool.crypto import jwt_tools

    jwt = jwt_tools.decode(token)
    if console.is_json():
        rich_console.print_json(_json.dumps({"header": jwt.header, "payload": jwt.payload,
                                             "alg": jwt.alg}))
        return
    console.say(f"alg = {jwt.alg}")
    rich_console.print("[accent]header[/accent]:", jwt.header)
    rich_console.print("[accent]payload[/accent]:", jwt.payload)


@jwt_app.command("crack")
def jwt_crack(token: str, wordlist: str = typer.Option(...)) -> None:
    """Brute the HS* signing secret against a wordlist."""
    from ctftool.crypto import jwt_tools

    with console.status("Cracking JWT secret…"):
        res = jwt_tools.crack_secret(token, wordlist)
    if res.found:
        console.report(f"secret found ({res.tried} tried): {res.secret}", style="success")
    else:
        console.oops(f"secret not found after {res.tried} candidates")
        raise typer.Exit(1)


@jwt_app.command("verify")
def jwt_verify(token: str, secret: str = typer.Option(...)) -> None:
    """Check whether a token verifies under a given secret."""
    from ctftool.crypto import jwt_tools

    ok = jwt_tools.verify(token, secret)
    console.report("valid signature" if ok else "INVALID signature",
                   style="success" if ok else "danger")
    if not ok:
        raise typer.Exit(1)


@jwt_app.command("modify")
def jwt_modify(token: str, secret: str = typer.Option(..., help="known/cracked HMAC secret"),
               set_: list[str] = typer.Option([], "--set", help="claim=value (repeatable)"),
               algo: str = typer.Option("", "--algo")) -> None:
    """Change payload claims and re-sign with a known secret."""
    from ctftool.crypto import jwt_tools

    token2 = jwt_tools.modify(token, secret, _parse_changes(set_), algo or None)
    _emit(token2)


@jwt_app.command("forge-none")
def jwt_forge_none(token: str,
                   set_: list[str] = typer.Option([], "--set", help="claim=value (repeatable)")) -> None:
    """alg:none forgery — rebuild with alg=none and an empty signature."""
    from ctftool.crypto import jwt_tools

    _emit(jwt_tools.forge_none(token, _parse_changes(set_)))


@jwt_app.command("sign")
def jwt_sign(secret: str = typer.Option(...), payload: str = typer.Option(..., help="JSON payload"),
             algo: str = typer.Option("HS256")) -> None:
    """Sign a fresh JWT from a JSON payload with a secret."""
    from ctftool.crypto import jwt_tools

    _emit(jwt_tools.sign({"typ": "JWT"}, _json.loads(payload), secret, algo))


# --------------------------------------------------------------------------- #
# crypto: rsa
# --------------------------------------------------------------------------- #
def _build_params(n, e, c, d, p, q, pem, js):
    from ctftool.crypto import rsa_core

    if js:
        return rsa_core.params_from_json(js)
    if pem:
        params = rsa_core.params_from_pem(pem)
        if c is not None:
            params.c = rsa_core.parse_ciphertext(c)
        return params
    params = rsa_core.RSAParams(
        n=rsa_core.parse_int(n), e=rsa_core.parse_int(e) or 65537,
        c=rsa_core.parse_ciphertext(c) if c is not None else None,
        d=rsa_core.parse_int(d), p=rsa_core.parse_int(p), q=rsa_core.parse_int(q),
    )
    params.derive()
    return params


@rsa_app.command("encrypt")
def rsa_encrypt(plaintext: str, n: str = typer.Option(...), e: str = typer.Option("65537")) -> None:
    """Encrypt a message (int or text) with a public key."""
    from ctftool.crypto import rsa_core

    nn, ee = rsa_core.parse_int(n), rsa_core.parse_int(e)
    try:
        m = int(plaintext)
    except ValueError:
        m = int.from_bytes(plaintext.encode(), "big")
    _emit(str(rsa_core.encrypt_int(m, ee, nn)))


@rsa_app.command("decrypt")
def rsa_decrypt(n: str = typer.Option(None), e: str = typer.Option("65537"),
                c: str = typer.Option(...), d: str = typer.Option(None),
                p: str = typer.Option(None), q: str = typer.Option(None)) -> None:
    """Decrypt with a known private key (d, or p and q)."""
    from ctftool.crypto import rsa_core
    from ctftool.crypto.rsa_solver import manual_decrypt

    params = _build_params(n, e, c, d, p, q, None, None)
    raw = manual_decrypt(params)
    if raw is None:
        console.oops("need n+c+d, or p+q+e+c")
        raise typer.Exit(1)
    _emit(rsa_core.decode_plaintext(raw))


@rsa_app.command("solve")
def rsa_solve(n: str = typer.Option(None), e: str = typer.Option("65537"),
              c: str = typer.Option(None), d: str = typer.Option(None),
              p: str = typer.Option(None), q: str = typer.Option(None),
              pem: str = typer.Option(None, help="public/private key file"),
              js: str = typer.Option(None, "--json-file", help="JSON params file"),
              no_rsactftool: bool = typer.Option(False, "--no-rsactftool")) -> None:
    """Run the full attack pipeline and recover the plaintext."""
    from ctftool.crypto import rsa_core
    from ctftool.crypto.rsa_solver import solve as solve_rsa

    params = _build_params(n, e, c, d, p, q, pem, js)
    result = solve_rsa(params, use_rsactftool=not no_rsactftool)
    if console.is_json():
        rich_console.print_json(_json.dumps({
            "attack": result.attack if result else None,
            "plaintext": rsa_core.decode_plaintext(result.plaintext)
            if result and result.plaintext else None,
            "d": str(result.d) if result and result.d else None,
        }))
        return
    if result is None:
        console.oops("No attack succeeded. Provide more data, or set CTF_RSACTFTOOL.")
        raise typer.Exit(1)
    if result.plaintext is not None:
        console.solved(rsa_core.decode_plaintext(result.plaintext),
                       detail=f"attack: {result.attack} — {result.explanation}")
    else:
        console.say(f"Recovered key via {result.attack} (no ciphertext given to decrypt).")
        if result.d:
            rich_console.print(f"  d = {result.d}")


@rsa_app.command("attack")
def rsa_attack(name: str = typer.Option(..., help="fermat|wiener|partial-leak|..."),
               n: str = typer.Option(None), e: str = typer.Option("65537"),
               c: str = typer.Option(None), js: str = typer.Option(None, "--json-file")) -> None:
    """Force a single named attack."""
    from ctftool.crypto import rsa_attacks, rsa_core

    params = _build_params(n, e, c, None, None, None, None, js)
    fn = dict(rsa_attacks.ATTACKS).get(name)
    if fn is None:
        console.oops(f"unknown attack {name!r}; choices: {', '.join(dict(rsa_attacks.ATTACKS))}")
        raise typer.Exit(1)
    result = fn(params)
    if result is None:
        console.oops(f"{name} did not apply / did not succeed")
        raise typer.Exit(1)
    if result.plaintext is not None:
        console.solved(rsa_core.decode_plaintext(result.plaintext),
                       detail=f"attack: {result.attack}")
    else:
        console.say(f"{result.attack}: recovered key material")


# --------------------------------------------------------------------------- #
# stego
# --------------------------------------------------------------------------- #
@stego_app.command("scan")
def stego_scan(file: str, deep: bool = typer.Option(False, "--deep"),
               only: str = typer.Option("", "--only", help="comma-separated tool names"),
               password_list: str = typer.Option("", "--password-list")) -> None:
    """Auto-triage an image/file across many tools; surface top findings."""
    from ctftool.stego import triage as st

    only_list = [t.strip() for t in only.split(",") if t.strip()] or None
    with console.status("Running stego triage…"):
        findings = st.scan(file, deep=deep, only=only_list,
                           password_list=password_list or None)
    if console.is_json():
        rich_console.print_json(_json.dumps(
            [{"source": f.source, "kind": f.kind, "summary": f.summary,
              "severity": int(f.severity)} for f in findings]))
        return
    _render_findings(findings)


@stego_app.command("lsb")
def stego_lsb(file: str, bits: int = typer.Option(1, "--bits"),
              channels: str = typer.Option("rgb", "--channels")) -> None:
    """In-process LSB extractor (no external tool needed)."""
    from ctftool.stego import decoders

    res = decoders.extract_lsb(file, bits=bits, channels=channels)
    if res.flags:
        console.solved(res.flags[0], detail=f"channels={res.order} bits={res.bits}")
    elif res.note:
        console.oops(res.note)
    else:
        console.say(f"preview ({res.order}): {res.text_preview}")


# --------------------------------------------------------------------------- #
# archive
# --------------------------------------------------------------------------- #
@archive_app.command("inspect")
def archive_inspect(file: str) -> None:
    """Show archive type, encryption status, and entries."""
    from ctftool.archive import detect as ad

    info = ad.inspect(file)
    console.say(f"{info.kind} — encrypted={info.encrypted} — {len(info.entries)} entries"
                + (f" ({info.note})" if info.note else ""))
    table = Table(show_header=True, header_style="accent")
    table.add_column("name")
    table.add_column("size")
    table.add_column("compress")
    table.add_column("enc")
    for entry in info.entries[:50]:
        table.add_row(entry.name, str(entry.size), entry.compress_type,
                      "🔒" if entry.encrypted else "")
    rich_console.print(table)


@archive_app.command("extract")
def archive_extract(file: str, out: str = typer.Option("", "--out"),
                    recursive: bool = typer.Option(False, "--recursive"),
                    password: str = typer.Option("", "--password")) -> None:
    """Extract an archive (unencrypted auto; recurse with --recursive)."""
    from ctftool.archive import extract as ae

    res = ae.extract(file, out_dir=out or None, password=password or None)
    if not res.ok:
        console.oops(res.note)
        raise typer.Exit(1)
    console.report(f"extracted {len(res.files)} file(s) -> {res.out_dir}", style="success")
    if recursive:
        from ctftool.auto.dispatch import dispatch

        for f in res.files:
            rep = dispatch(f, force_file=True)
            if rep.flag:
                console.solved(rep.flag)


@archive_app.command("crack")
def archive_crack(file: str, wordlist: str = typer.Option("", "--wordlist"),
                  mode: str = typer.Option("auto", "--mode")) -> None:
    """Crack an encrypted archive password (john / fcrackzip)."""
    from ctftool.archive import crack as ac
    from ctftool.archive import detect as ad
    from ctftool.archive import extract as ae

    info = ad.inspect(file)
    if not info.encrypted and info.kind == "zip":
        console.say("archive isn't encrypted — extracting directly")
        out = ae.extract(file)
        console.report(f"extracted {len(out.files)} file(s) -> {out.out_dir}", style="success")
        return
    with console.status("Cracking password…"):
        res = ac.crack(file, info.kind, wordlist or None)
    if console.is_json():
        out = ae.extract(file, password=res.password) if res.found else None
        rich_console.print_json(_json.dumps({
            "found": res.found, "password": res.password, "method": res.method,
            "extracted": out.files if out else [], "note": res.note}))
        return
    if res.found:
        console.report(f"password found via {res.method}: {res.password}", style="success")
        out = ae.extract(file, password=res.password)
        console.report(f"extracted {len(out.files)} file(s) -> {out.out_dir}", style="success")
    else:
        console.oops(res.note or "no password found")
        raise typer.Exit(1)


# --------------------------------------------------------------------------- #
# network
# --------------------------------------------------------------------------- #
@network_app.command("scan")
def network_scan(file: str) -> None:
    """Triage a pcap/pcapng with tshark; surface top findings."""
    from ctftool.network import pcap

    with console.status("Running pcap triage…"):
        findings = pcap.scan(file)
    if console.is_json():
        rich_console.print_json(_json.dumps(
            [{"source": f.source, "kind": f.kind, "summary": f.summary,
              "severity": int(f.severity)} for f in findings]))
        return
    _render_findings(findings)


@network_app.command("usb")
def network_usb(file: str) -> None:
    """Decode USB HID keyboard keystrokes from a pcap."""
    from ctftool.network import usb

    text, findings = usb.decode(file)
    if text:
        console.report(f"typed: {text!r}", style="accent")
    _render_findings(findings)


@network_app.command("follow")
def network_follow(file: str, stream: str = typer.Argument(..., help="e.g. tcp/0"),
                   ) -> None:
    """Dump a reassembled stream (proto/index, e.g. tcp/0)."""
    from ctftool.network import pcap

    proto, _, idx = stream.partition("/")
    out = pcap.follow_stream(file, proto or "tcp", int(idx or 0))
    _emit(out)


# --------------------------------------------------------------------------- #
# audio
# --------------------------------------------------------------------------- #
@audio_app.command("scan")
def audio_scan(file: str, deep: bool = typer.Option(False, "--deep"),
               no_spectrogram: bool = typer.Option(False, "--no-spectrogram")) -> None:
    """Triage an audio file: WAV-LSB, spectrogram, steghide, Morse/DTMF."""
    from ctftool.audio import analyze

    with console.status("Analyzing audio…"):
        findings = analyze.scan(file, deep=deep, spectrogram=not no_spectrogram)
    if console.is_json():
        rich_console.print_json(_json.dumps(
            [{"source": f.source, "kind": f.kind, "summary": f.summary,
              "severity": int(f.severity)} for f in findings]))
        return
    _render_findings(findings)


@audio_app.command("lsb")
def audio_lsb(file: str, bits: int = typer.Option(1, "--bits"),
              channel: int = typer.Option(0, "--channel")) -> None:
    """In-process WAV LSB extractor (no external tool needed)."""
    from ctftool.audio import wav_lsb

    res = wav_lsb.extract(file, bits=bits, channel=channel)
    if res.flags:
        console.solved(res.flags[0], detail=f"channel={res.channel} bits={res.bits}")
    elif res.note:
        console.oops(res.note)
    else:
        console.say(f"preview (ch{res.channel}): {res.text_preview}")


@audio_app.command("spectrogram")
def audio_spectrogram(file: str, out: str = typer.Option("", "--out")) -> None:
    """Render a spectrogram PNG (sox/ffmpeg)."""
    from ctftool.audio import analyze

    path, note = analyze.render_spectrogram(file, out or None)
    if path:
        console.report(f"spectrogram -> {path} ({note}). Open it or load in Audacity.",
                       style="success")
    else:
        console.oops(note)


@audio_app.command("morse")
def audio_morse(file: str) -> None:
    """Best-effort Morse decode from a PCM WAV."""
    from ctftool.audio import dtmf

    out = dtmf.detect_morse(file)
    _emit(out or "(no Morse detected)")


@audio_app.command("dtmf")
def audio_dtmf(file: str) -> None:
    """Best-effort DTMF tone decode from a PCM WAV."""
    from ctftool.audio import dtmf

    out = dtmf.detect_dtmf(file)
    _emit(out or "(no DTMF detected)")


# --------------------------------------------------------------------------- #
# forensics (misc)
# --------------------------------------------------------------------------- #
@forensics_app.command("qr")
def forensics_qr(file: str) -> None:
    """Decode QR codes / barcodes from an image (zbarimg)."""
    from ctftool.forensics import misc

    _render_findings(misc.decode_qr(file))


@forensics_app.command("pdf")
def forensics_pdf(file: str) -> None:
    """Extract text + metadata from a PDF and scan for flags (poppler)."""
    from ctftool.forensics import misc

    _render_findings(misc.inspect_pdf(file))


# --------------------------------------------------------------------------- #
# render helpers
# --------------------------------------------------------------------------- #
def _emit(text: str) -> None:
    """Print a primary result (plain in quiet/json, styled otherwise).

    Markup is disabled so decoded output containing ``[...]`` isn't misparsed
    as Rich tags.
    """
    if console.is_quiet() or console.is_json():
        print(text)
    else:
        rich_console.print(text, markup=False, highlight=False)


def _render_findings(findings: list) -> None:
    from ctftool.orchestration.findings import Severity

    if not findings:
        return
    for f in findings:
        if f.kind == "flag":
            console.solved(f.summary, detail=f.detail if console.is_verbose() else "")
            continue
        sev_style = "warn" if f.severity >= Severity.METADATA else "dim"
        rich_console.print(f"  [{sev_style}]{f.summary}[/{sev_style}]  "
                           f"([dim]{f.source}[/dim])")
        if console.is_verbose() and f.detail:
            rich_console.print(f"    {f.detail[:200]}")


if __name__ == "__main__":
    app()
