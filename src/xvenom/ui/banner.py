"""The xvenom banner: dripping letters, lime at the top fading to deep green, like venom running down.

Lettering: the FIGlet font "bloody", stored as plain strings (no runtime dependency). 56 columns
wide, so it fits an 80-column terminal. Plain-ASCII fallback for terminals that cannot show it."""

from __future__ import annotations

from rich.text import Text

from xvenom import AUTHOR, AUTHOR_GITHUB, AUTHOR_LINKEDIN, __version__
from xvenom.ui.theme import console

LOGO = [
    "▒██   ██▒ ██▒   █▓▓█████  ███▄    █  ▒█████   ███▄ ▄███▓",
    "▒▒ █ █ ▒░▓██░   █▒▓█   ▀  ██ ▀█   █ ▒██▒  ██▒▓██▒▀█▀ ██▒",
    "░░  █   ░ ▓██  █▒░▒███   ▓██  ▀█ ██▒▒██░  ██▒▓██    ▓██░",
    " ░ █ █ ▒   ▒██ █░░▒▓█  ▄ ▓██▒  ▐▌██▒▒██   ██░▒██    ▒██",
    "▒██▒ ▒██▒   ▒▀█░  ░▒████▒▒██░   ▓██░░ ████▓▒░▒██▒   ░██▒",
    "▒▒ ░ ░▓ ░   ░ ▐░  ░░ ▒░ ░░ ▒░   ▒ ▒ ░ ▒░▒░▒░ ░ ▒░   ░  ░",
    "░░   ░▒ ░   ░ ░░   ░ ░  ░░ ░░   ░ ▒░  ░ ▒ ▒░ ░  ░      ░",
    " ░    ░       ░░     ░      ░   ░ ░ ░ ░ ░ ▒  ░      ░",
    " ░    ░        ░     ░  ░         ░     ░ ░         ░",
    "              ░",
]

LOGO_ASCII = [
    "__  ____   _______ _   _  ___  __  __ ",
    "\\ \\/ /\\ \\ / / ____| \\ | |/ _ \\|  \\/  |",
    " \\  /  \\ V /|  _| |  \\| | | | | |\\/| |",
    " /  \\   | | | |___| |\\  | |_| | |  | |",
    "/_/\\_\\  |_| |_____|_| \\_|\\___/|_|  |_|",
    "   :  :    :   :     :   :   :  :   : ",
]

# top to bottom: fresh lime, green, and the drips fading out in deep green
DRIP = ["#d9f99d", "#84cc16", "#16a34a", "#14532d"]
LIME, GREEN_LIGHT = "#bef264", "#86efac"
DIM_CHARS = "░▒:"  # the thin drip texture stays regular weight


def _hex(c: str) -> tuple[int, int, int]:
    return int(c[1:3], 16), int(c[3:5], 16), int(c[5:7], 16)


def _gradient(stops: list[str], t: float) -> str:
    t = min(max(t, 0.0), 1.0)
    pos = t * (len(stops) - 1)
    i = min(int(pos), len(stops) - 2)
    a, b = _hex(stops[i]), _hex(stops[i + 1])
    f = pos - i
    return "#{:02x}{:02x}{:02x}".format(*(round(x + (y - x) * f) for x, y in zip(a, b, strict=True)))


def _supports_unicode() -> bool:
    enc = (console().encoding or "").lower()
    try:
        "".join(sorted(set("".join(LOGO)))).encode(enc or "ascii")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def banner_text(indent: int = 2) -> Text:
    lines = LOGO if _supports_unicode() else LOGO_ASCII
    out = Text()
    for row, ln in enumerate(lines):
        color = _gradient(DRIP, row / max(1, len(lines) - 1))
        out.append(" " * indent)
        for ch in ln:
            if ch == " ":
                out.append(ch)
            else:
                out.append(ch, style=color if ch in DIM_CHARS else f"bold {color}")
        out.append("\n")
    return out


def credit_text(unicode: bool = True, width: int = 200) -> Text:
    """One line when it fits, otherwise LinkedIn goes under the GitHub link."""
    t = Text()
    t.append("  ▼ " if unicode else "  * ", style=DRIP[1])
    t.append("by ", style="dim")
    t.append(AUTHOR, style=f"bold {LIME}")
    t.append("  ·  ", style="dim")
    col = t.cell_len
    t.append(AUTHOR_GITHUB, style=GREEN_LIGHT)
    if t.cell_len + 5 + len(AUTHOR_LINKEDIN) < width:
        t.append("  ·  ", style="dim")
    else:
        t.append("\n" + " " * col)
    t.append(AUTHOR_LINKEDIN, style=GREEN_LIGHT)
    return t


def tagline_text() -> Text:
    t = Text()
    t.append("  reflected XSS", style="muted")
    t.append(" · ", style="dim")
    t.append("browser-confirmed", style="muted")
    t.append(" · ", style="dim")
    t.append(f"v{__version__}", style="muted")
    t.append(" · ", style="dim")
    t.append("authorized testing only", style="warn")
    return t


def print_banner(compact: bool = False) -> None:
    c = console()
    if compact or c.width < 60:
        c.print(f"[bold {LIME}]xvenom[/] [dim]{__version__} · by[/] [{LIME}]{AUTHOR}[/]")
        return
    c.print()
    c.print(banner_text(), end="")
    c.print()
    c.print(credit_text(_supports_unicode(), c.width))
    c.print(tagline_text())
    c.print()
