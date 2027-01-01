"""Commands typed in the menu run through typer, and must work where click is not installed."""

import importlib.util
import os
import stat
import sys
from pathlib import Path

import pytest

from xvenom import config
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


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_history_and_state_root_are_owner_only(xvenom_home):
    history = Path(xvenom_home) / "history"
    history.write_text("existing history", encoding="utf-8")
    os.chmod(history, 0o644)
    os.chmod(xvenom_home, 0o755)
    history = config.history_path()
    assert stat.S_IMODE(history.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(history.stat().st_mode) == 0o600
    assert history.read_text(encoding="utf-8") == "existing history"


@pytest.mark.parametrize("command", [
    "scan 'https://hunter:secret@example.test/?X-Amz-Signature=secret'",
    "xvenom scan https://example.test -H 'Authorization: Bearer secret'",
    "program create demo --cookie=session=secret",
    "scan https://example.test --proxy=http://user:secret@proxy.test",
    "scna https://example.test/?token=secret",
    "scan 'https://example.test/?token=secret",
])
def test_secret_bearing_commands_are_not_persisted(command):
    path = config.history_path()
    history = menu._CommandHistory(str(path))
    history.store_string(command)
    history.store_string("jobs")
    saved = path.read_text(encoding="utf-8")
    assert "secret" not in saved
    assert "jobs" in saved
