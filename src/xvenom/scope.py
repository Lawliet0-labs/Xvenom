"""Scope rules: checked before every request, every redirect hop and every browser request."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml


@dataclass
class Scope:
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    label: str = ""
    implicit: bool = False  # built from the target hosts because no scope file was given

    @staticmethod
    def _host_port(url: str) -> tuple[str, str, str]:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = str(parts.port) if parts.port else ""
        return parts.scheme.lower(), host, port

    def _match(self, pattern: str, url: str) -> bool:
        pat = pattern.strip()
        if not pat:
            return False
        scheme, host, port = self._host_port(url)
        if "://" in pat:
            p_scheme, _, rest = pat.partition("://")
            if not fnmatch.fnmatchcase(scheme, p_scheme.lower()):
                return False
            p_hostport, slash, p_path = rest.partition("/")
            if not self._host_match(p_hostport.lower(), host, port):
                return False
            if not slash or p_path in ("", "*"):
                return True
            parts = urlsplit(url)
            target = parts.path.lstrip("/") + (("?" + parts.query) if parts.query else "")
            return fnmatch.fnmatchcase(target, p_path) or fnmatch.fnmatchcase(parts.path.lstrip("/"), p_path)
        return self._host_match(pat.lower(), host, port)

    @staticmethod
    def _host_match(pat: str, host: str, port: str) -> bool:
        if ":" in pat and not pat.startswith("["):
            p_host, _, p_port = pat.rpartition(":")
            if p_port != "*" and p_port != port:
                return False
            pat = p_host
        if pat.startswith("*."):
            base = pat[2:]
            return host.endswith("." + base) and fnmatch.fnmatchcase(host, pat)
        return fnmatch.fnmatchcase(host, pat)

    def check(self, url: str) -> tuple[bool, str]:
        """Return (allowed, reason)."""
        for pat in self.exclude:
            if self._match(pat, url):
                return False, f"excluded by '{pat}'"
        for pat in self.include:
            if self._match(pat, url):
                return True, f"included by '{pat}'"
        return False, "not matched by any include rule"

    def allows(self, url: str) -> bool:
        return self.check(url)[0]

    def describe(self) -> str:
        if self.implicit:
            return f"implicit: target hosts only ({', '.join(self.include)})"
        return f"{self.label or 'rules'} · include {len(self.include)} · exclude {len(self.exclude)}"


def load_scope_file(path: str | Path) -> Scope:
    """YAML ({include: [...], exclude: [...]}) or plain text (one rule per line, '!rule' excludes)."""
    p = Path(path).expanduser()
    text = p.read_text(encoding="utf-8")
    include: list[str] = []
    exclude: list[str] = []
    data = None
    if p.suffix.lower() in (".yml", ".yaml"):
        data = yaml.safe_load(text) or {}
    if isinstance(data, dict):
        include = [str(x) for x in data.get("include", []) or []]
        exclude = [str(x) for x in data.get("exclude", []) or []]
    else:
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("!"):
                exclude.append(s[1:].strip())
            else:
                include.append(s)
    if not include:
        raise ValueError(f"scope file {p} has no include rules")
    return Scope(include=include, exclude=exclude, label=p.name)


def implicit_scope(urls: list[str]) -> Scope:
    hosts: list[str] = []
    for u in urls:
        parts = urlsplit(u)
        h = (parts.hostname or "").lower()
        if parts.port:
            h = f"{h}:{parts.port}"
        if h and h not in hosts:
            hosts.append(h)
    return Scope(include=hosts, exclude=[], label="implicit", implicit=True)
