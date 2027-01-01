"""Commands typed in the menu run through typer, and must work where click is not installed."""

import importlib.util
import sys

import pytest

from xvenom.ui import menu


@pytest.fixture
def no_click(monkeypatch):
    """Like a clean pipx venv: recent typer bundles its own click (typer._click) and does not install click."""
    if importlib.util.find_spec("typer._click") is None:
        pytest.skip("this typer uses click itself")
    monkeypatch.setitem(sys.modules, "click", None)  # `import click` now raises ImportError


def test_command_runs_without_click(no_click):
    menu.run_command("payloads list --contexts")


@pytest.mark.parametrize("cmd, message", [
    ("payloads list --nope", "No such option"),
    ("show", "Missing"),
])
def test_usage_error_is_shown_not_a_crash(no_click, capsys, cmd, message):
    menu.run_command(cmd)
    assert message in capsys.readouterr().err


def test_help_returns_to_the_menu(no_click, capsys):
    menu.run_command("scan --help")
    assert "--output" in capsys.readouterr().out
