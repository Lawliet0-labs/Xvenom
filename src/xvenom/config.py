"""Local state: ~/.xvenom (override with XVENOM_HOME). Programs, settings, saved payload files."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


def _private_dir(p: Path) -> Path:
    """Create or repair an application directory, rejecting unsafe POSIX ownership."""
    p.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "nt":
        return p  # Windows directories inherit the user's ACL; chmod cannot tighten it.
    entry = os.lstat(p)
    if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != os.geteuid():
        raise PermissionError(f"xvenom state directory is not owned by the current user: {p}")
    os.chmod(p, 0o700)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(p, flags)
    except OSError as e:
        raise PermissionError(f"cannot safely open xvenom state directory {p}: {e}") from e
    try:
        current = os.fstat(fd)
        if not stat.S_ISDIR(current.st_mode) or current.st_uid != os.geteuid():
            raise PermissionError(f"xvenom state directory is not owned by the current user: {p}")
        os.fchmod(fd, 0o700)
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            raise PermissionError(f"could not make xvenom state directory owner-only: {p}")
    finally:
        os.close(fd)
    return p


def home() -> Path:
    p = Path(os.environ.get("XVENOM_HOME") or (Path.home() / ".xvenom"))
    return _private_dir(p)


def jobs_dir() -> Path:
    return _private_dir(home() / "jobs")


def programs_dir() -> Path:
    return _private_dir(home() / "programs")


def payloads_dir() -> Path:
    return _private_dir(home() / "payloads")


def history_path() -> Path:
    """Create or repair the command-history file before prompt_toolkit can open it."""
    p = home() / "history"
    if os.name == "nt":
        p.touch(mode=0o600, exist_ok=True)
        _restrict(p)
        return p
    try:
        entry = os.lstat(p)
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISREG(entry.st_mode) or entry.st_uid != os.geteuid():
            raise PermissionError(f"xvenom history is not a regular file owned by the current user: {p}")
        os.chmod(p, 0o600)
    flags = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(p, flags, 0o600)
    try:
        current = os.fstat(fd)
        if not stat.S_ISREG(current.st_mode) or current.st_uid != os.geteuid():
            raise PermissionError(f"xvenom history is not a regular file owned by the current user: {p}")
        os.fchmod(fd, 0o600)
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
            raise PermissionError(f"could not make xvenom history owner-only: {p}")
    finally:
        os.close(fd)
    return p


class Program(BaseModel):
    """Per-program settings so the hunter sets scope, headers and rate once."""

    name: str
    scope_file: str | None = None
    include: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: str | None = None
    rate: float = 10.0
    proxy: str | None = None
    user_agent: str | None = None
    payload_files: list[str] = Field(default_factory=list)
    builtin_payloads: bool = True


class Settings(BaseModel):
    active_program: str | None = None
    accepted_notice: bool = False


def _settings_path() -> Path:
    return home() / "config.yml"


def load_settings() -> Settings:
    p = _settings_path()
    if p.is_file():
        return Settings(**(yaml.safe_load(p.read_text(encoding="utf-8")) or {}))
    return Settings()


def save_settings(s: Settings) -> None:
    _settings_path().write_text(yaml.safe_dump(s.model_dump(), sort_keys=False), encoding="utf-8")


def program_path(name: str) -> Path:
    safe = "".join(c for c in name if c.isalnum() or c in "-_.") or "default"
    return programs_dir() / f"{safe}.yml"


def list_programs() -> list[str]:
    return sorted(p.stem for p in programs_dir().glob("*.yml"))


def load_program(name: str) -> Program:
    p = program_path(name)
    if not p.is_file():
        raise FileNotFoundError(f"program '{name}' not found ({p})")
    data: dict[str, Any] = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    data.setdefault("name", name)
    return Program(**data)


def save_program(prog: Program) -> Path:
    p = program_path(prog.name)
    p.write_text(yaml.safe_dump(prog.model_dump(exclude_none=True), sort_keys=False), encoding="utf-8")
    _restrict(p)
    return p


def saved_payload_files() -> list[str]:
    d = payloads_dir()
    return sorted(str(p) for p in d.iterdir() if p.is_file() and not p.name.startswith("."))


def _restrict(p: Path) -> None:
    """Programs and jobs can hold session cookies: keep them owner-only where the OS allows.

    Directories get 0o700: without the execute bit nothing inside them can be created or opened."""
    try:
        os.chmod(p, 0o700 if p.is_dir() else 0o600)
    except OSError:
        pass


def repair_dir(p: Path) -> None:
    """Undo the 0o600-on-a-directory bug of early v0.1 builds (unusable job folders on Linux/macOS)."""
    if os.name != "nt" and p.is_dir() and not os.access(p, os.X_OK):
        try:
            os.chmod(p, 0o700)
        except OSError:
            pass


restrict = _restrict
