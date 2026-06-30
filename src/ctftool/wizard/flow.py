"""Interactive wizard driver.

A clean, functional parameter-collection front-end over the same solver
functions used by the non-interactive commands. No teaching prose — each
prompt has a one-line description of the parameter it gathers, nothing more.
"""

from __future__ import annotations

from rich.prompt import Confirm, Prompt
from rich.table import Table

from ctftool import console
from ctftool.console import console as rich_console
from ctftool.crypto import classical
from ctftool.crypto.rsa_core import RSAParams, decode_plaintext, parse_ciphertext, parse_int
from ctftool.crypto.rsa_solver import solve
from ctftool.heuristics import router


def _ask_optional_int(label: str) -> int | None:
    raw = Prompt.ask(f"  {label}", default="", show_default=False)
    raw = raw.strip()
    if not raw:
        return None
    try:
        return parse_int(raw)
    except ValueError:
        console.warn(f"could not parse {label!r} as an integer; skipping")
        return None


def run(start: str | None = None) -> None:
    console.banner()
    domain = start or _menu()
    if domain == "rsa":
        _rsa_flow()
    elif domain == "classical":
        _classical_flow()
    elif domain == "stego":
        _stego_flow()
    elif domain == "archive":
        _archive_flow()
    elif domain == "detect":
        _detect_flow()
    else:
        console.warn("nothing selected")


def _menu() -> str:
    rich_console.print("\nWhat are you working on?")
    rich_console.print("  [accent]1[/accent] RSA      "
                       "[accent]2[/accent] Classical cipher   "
                       "[accent]3[/accent] Stego/forensics file")
    rich_console.print("  [accent]4[/accent] Archive  "
                       "[accent]5[/accent] Detect a blob for me")
    choice = Prompt.ask("Choose", choices=["1", "2", "3", "4", "5"], default="1")
    return {"1": "rsa", "2": "classical", "3": "stego", "4": "archive", "5": "detect"}[choice]


def _rsa_flow() -> None:
    console.say("RSA. I'll collect what you have; leave anything blank if unknown.")
    params = RSAParams()
    params.n = _ask_optional_int("N (public modulus)")
    e = _ask_optional_int("e (public exponent, default 65537)")
    params.e = e or 65537

    c_raw = Prompt.ask("  c (ciphertext: int/hex/base64)", default="", show_default=False).strip()
    params.c = parse_ciphertext(c_raw) if c_raw else None

    if Confirm.ask("  Any leaked value (d / p / q / phi / p+q / p-q)?", default=False):
        params.d = _ask_optional_int("d (private exponent)")
        params.p = _ask_optional_int("p")
        params.q = _ask_optional_int("q")
        phi = _ask_optional_int("phi = (p-1)(q-1)")
        p_plus_q = _ask_optional_int("p + q")
        p_minus_q = _ask_optional_int("p - q")
        for key, val in (("phi", phi), ("p_plus_q", p_plus_q), ("p_minus_q", p_minus_q)):
            if val is not None:
                params.hint[key] = val

    if Confirm.ask("  Multiple keys/ciphertexts (broadcast / common-modulus / common-factor)?",
                   default=False):
        params.ns = _ask_int_list("extra moduli N (comma-separated)")
        params.es = _ask_int_list("exponents e (comma-separated)")
        params.cs = [parse_ciphertext(x) for x in _ask_str_list("ciphertexts c (comma-separated)")]

    _confirm_params(params)
    console.say("Trying everything I've got…")
    result = solve(params)
    if result and result.plaintext is not None:
        console.solved(decode_plaintext(result.plaintext),
                       detail=f"attack: {result.attack} — {result.explanation}")
    elif result:
        console.say(f"Recovered key via {result.attack} but no ciphertext to decrypt.")
    else:
        console.oops("No attack succeeded. Try providing more data or `ctf doctor` for RsaCtfTool.")


def _classical_flow() -> None:
    text = Prompt.ask("  Ciphertext")
    known = Prompt.ask("  Cipher?", choices=["caesar", "vigenere", "unknown"], default="unknown")
    if known == "caesar":
        for g in classical.caesar_solve(text):
            rich_console.print(f"  shift {g.shift:2d}: {g.plaintext}")
    elif known == "vigenere":
        key, pt = classical.vigenere_solve(text)
        console.solved(pt, detail=f"recovered key: {key}")
    else:
        result = router.route(text)
        if result.solved:
            console.solved(result.flag, detail=" -> ".join(s.decoder for s in result.chain))
        else:
            console.say("No clean decode; here are ranked guesses:")
            for cand in router.rank_guesses(text)[:5]:
                rich_console.print(f"  [accent]{cand.name}[/accent] ({cand.confidence:.0f}) {cand.note}")


def _stego_flow() -> None:
    from ctftool.stego import triage as st

    path = Prompt.ask("  Path to image/file")
    deep = Confirm.ask("  Deep scan (steghide/stegseek)?", default=False)
    findings = st.scan(path, deep=deep)
    _print_findings(findings)


def _archive_flow() -> None:
    from ctftool.archive import crack as acrack
    from ctftool.archive import detect as ad
    from ctftool.archive import extract as ae

    path = Prompt.ask("  Path to archive")
    info = ad.inspect(path)
    console.say(f"{info.kind}, encrypted={info.encrypted}, {len(info.entries)} entries")
    if info.encrypted:
        if Confirm.ask("  Try to crack it?", default=True):
            wl = Prompt.ask("  Wordlist", default="")
            res = acrack.crack(path, info.kind, wl or None)
            if res.found:
                console.say(f"password: {res.password}")
                ae.extract(path, password=res.password)
            else:
                console.oops(res.note)
    else:
        res = ae.extract(path)
        console.say(f"extracted {len(res.files)} file(s) -> {res.out_dir}" if res.ok else res.note)


def _detect_flow() -> None:
    blob = Prompt.ask("  Paste the blob")
    result = router.route(blob)
    if result.solved:
        console.solved(result.flag, detail=" -> ".join(s.decoder for s in result.chain))
    else:
        console.say("Ranked guesses:")
        for cand in router.rank_guesses(blob)[:5]:
            rich_console.print(f"  [accent]{cand.name}[/accent] ({cand.confidence:.0f}) {cand.note}")


# --- small helpers --- #
def _ask_int_list(label: str) -> list[int]:
    return [parse_int(x) for x in _ask_str_list(label)]


def _ask_str_list(label: str) -> list[str]:
    raw = Prompt.ask(f"  {label}", default="", show_default=False).strip()
    return [x.strip() for x in raw.split(",") if x.strip()] if raw else []


def _confirm_params(params: RSAParams) -> None:
    table = Table(title="Collected parameters", show_header=True)
    table.add_column("field", style="accent")
    table.add_column("value")
    for name in ("n", "e", "c", "d", "p", "q"):
        val = getattr(params, name)
        if val is not None:
            sval = str(val)
            table.add_row(name, sval if len(sval) < 60 else f"{sval[:57]}…")
    for k, v in params.hint.items():
        table.add_row(f"hint.{k}", str(v)[:57])
    if params.ns:
        table.add_row("ns", f"{len(params.ns)} moduli")
    rich_console.print(table)


def _print_findings(findings: list) -> None:
    if not findings:
        console.say("No notable findings.")
        return
    for f in findings:
        style = "flag" if f.kind == "flag" else "accent"
        rich_console.print(f"  [{style}]{f.summary}[/{style}]  ([dim]{f.source}[/dim])")
