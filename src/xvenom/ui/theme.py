"""Colours and verdict styles. One palette for every screen."""

from __future__ import annotations

from rich.console import Console
from rich.theme import Theme

CYAN = "#22D3EE"
VIOLET = "#A855F7"
GREEN = "#22C55E"
RED = "#EF4444"
AMBER = "#F59E0B"
GRAY = "#9CA3AF"
DIM = "#6B7280"
FG = "#E5E7EB"

THEME = Theme({
    "accent": CYAN,
    "accent2": VIOLET,
    "ok": GREEN,
    "bad": RED,
    "warn": AMBER,
    "muted": GRAY,
    "dim": DIM,
    "key": f"bold {CYAN}",
    "label": GRAY,
    "value": FG,
    "verdict.vulnerable": f"bold {GREEN}",
    "verdict.not": f"bold {RED}",
    "verdict.lead": f"bold {AMBER}",
    "verdict.blocked": f"bold {GRAY}",
    "verdict.error": f"bold {GRAY}",
    "url": FG,
    "host": f"bold {CYAN}",
    "time": DIM,
})

VERDICT_STYLE = {
    "VULNERABLE": "verdict.vulnerable",
    "NOT VULNERABLE": "verdict.not",
    "LEAD": "verdict.lead",
    "BLOCKED": "verdict.blocked",
    "ERROR": "verdict.error",
}
VERDICT_MARK = {"VULNERABLE": "+", "NOT VULNERABLE": "-", "LEAD": "~", "BLOCKED": "!", "ERROR": "x"}

STATUS_STYLE = {"running": "accent", "queued": "accent", "done": "ok", "cancelled": "muted",
                "failed": "bad", "interrupted": "warn"}

_console: Console | None = None


def console() -> Console:
    global _console
    if _console is None:
        _console = Console(theme=THEME, highlight=False, soft_wrap=False)
    return _console


def verdict_text(v: str, width: int = 0) -> str:
    style = VERDICT_STYLE.get(v, "value")
    label = v.ljust(width) if width else v
    return f"[{style}]{label}[/]"
