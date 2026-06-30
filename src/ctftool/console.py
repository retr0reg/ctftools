"""Shared Rich console, theme, and the assistant persona ("Cipher").

All user-facing output funnels through these helpers so the voice stays
consistent and animation can be globally toggled (``--quiet`` / non-TTY).
"""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager

from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.theme import Theme

_THEME = Theme(
    {
        "accent": "bold cyan",
        "success": "bold green",
        "warn": "yellow",
        "danger": "bold red",
        "hint": "dim italic",
        "persona": "bold magenta",
        "flag": "bold black on green",
    }
)

# A single module-level console; quiet mode is mutated in place by the CLI.
console = Console(theme=_THEME, highlight=False)

PERSONA = "Cipher"

# Global flags toggled by cli.py callback.
_state = {"quiet": False, "json": False, "verbose": False}


def configure(*, quiet: bool = False, json: bool = False, verbose: bool = False) -> None:
    _state["quiet"] = quiet or not sys.stdout.isatty()
    _state["json"] = json
    _state["verbose"] = verbose
    if _state["json"]:
        # JSON mode: suppress decorative output entirely.
        _state["quiet"] = True


def is_quiet() -> bool:
    return _state["quiet"]


def is_json() -> bool:
    return _state["json"]


def is_verbose() -> bool:
    return _state["verbose"]


def say(message: str, *, icon: str = "•") -> None:
    """Persona narration line. Suppressed in quiet/json mode."""
    if _state["quiet"]:
        return
    console.print(Text.assemble((f"{icon} {PERSONA}: ", "persona"), (message, "")))


def report(message: str, *, style: str = "") -> None:
    """An actual result (password, output path, decoded text).

    Unlike ``say`` (persona narration), this prints even in quiet/piped mode so
    results survive ``| grep`` and scripting. Silent only in JSON mode, where
    the command emits structured output instead.
    """
    if _state["json"]:
        return
    text = Text(message, style=style or "")
    console.print(text)


def hint(message: str) -> None:
    if _state["quiet"]:
        return
    console.print(f"  [hint]{message}[/hint]")


def warn(message: str) -> None:
    if _state["quiet"]:
        return
    console.print(f"[warn]! {message}[/warn]")


def oops(message: str) -> None:
    # Errors print even in quiet mode (to stderr) but not in json mode.
    if _state["json"]:
        return
    console.print(f"[danger]✗ {message}[/danger]")


def solved(flag: str, *, detail: str = "") -> None:
    """The big green moment — a recovered flag."""
    if _state["json"]:
        return
    body = Text()
    body.append(flag, style="flag")
    if detail:
        body.append("\n\n")
        body.append(detail, style="hint")
    console.print(Panel(body, title="[success]✓ SOLVED[/success]", border_style="success"))


def banner() -> None:
    if _state["quiet"]:
        return
    title = Text()
    title.append("ctftool ", style="accent")
    title.append("— ", style="dim")
    title.append(f"{PERSONA}, your CTF copilot", style="persona")
    console.print(Panel(title, border_style="accent", subtitle="[hint]ICO 2026[/hint]"))


@contextmanager
def status(message: str):
    """Spinner context; degrades to a plain print in quiet mode."""
    if _state["quiet"]:
        yield None
        return
    with console.status(f"[accent]{message}[/accent]", spinner="dots") as st:
        yield st


def env_no_color() -> bool:
    return bool(os.environ.get("NO_COLOR"))
