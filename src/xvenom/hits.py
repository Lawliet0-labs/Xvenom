"""vulnerable.txt: every VULNERABLE finding is appended the moment it is confirmed.

The file lives in the job folder and is written by the worker, so it fills in while the scan runs,
also when the scan was sent to the background or the terminal was closed. `scan -o FILE` appends
the same entries to a second file of the user's choice. No cookies or auth headers are written:
the entry holds the link, the payload and where to find the full evidence."""

from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path
from typing import TextIO

from xvenom import __version__
from xvenom.models import Finding, Verdict

FILE_NAME = "vulnerable.txt"

_ESC = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def oneline(s: str) -> str:
    """Keep a payload on one line and never pass raw control characters (e.g. ESC) to a terminal."""
    return "".join(_ESC.get(c) or (c if c.isprintable() else f"\\u{ord(c):04x}") for c in s)


def hit_event(f: Finding) -> dict[str, object]:
    """What the live view needs to print a confirmed finding under its result line."""
    return {"id": f.id, "verdict": f.verdict.value, "method": f.method, "endpoint": f.endpoint,
            "link": f.poc_url, "poc_html": f.poc_html, "payload": f.payload, "test_case": f.test_case,
            "delivery": f.delivery.kind}


def job_file(job_id: str) -> Path:
    from xvenom.jobs import job_dir

    return job_dir(job_id) / FILE_NAME


def header(job_id: str, label: str) -> str:
    when = datetime.now().strftime("%Y-%m-%d %H:%M")
    return (f"# xvenom {__version__} · job {job_id} · {when}\n"
            f"# target: {label}\n"
            "# VULNERABLE only: headless Chromium ran the payload and a victim can be sent to it.\n"
            f"# Leads and every other result: xvenom results {job_id}\n\n")


def entry(f: Finding) -> str:
    when = datetime.fromtimestamp(time.time()).strftime("%Y-%m-%d %H:%M:%S")
    lines = [f"[{f.id}] {f.verdict.value} · {when}"]
    if f.poc_url:
        lines.append(f"link     {f.poc_url}")
    else:
        lines.append(f"request  {f.endpoint}")
        if f.poc_html:
            lines.append(f"PoC page {f.poc_html}  (open it in a browser: it submits the form)")
    lines.append(f"payload  {oneline(f.payload)}")
    lines.append(f"param    {f.parameter} ({f.location}) · test case {f.test_case} · delivery: {f.delivery.kind}")
    lines.append(f"details  xvenom show {f.id}")
    return "\n".join(lines) + "\n\n"


def check_output(path: str) -> str:
    """Resolve and test a -o path before the scan starts. Returns the absolute path."""
    p = Path(path).expanduser().resolve()
    if p.is_dir():
        raise ValueError(f"{path} is a folder: give a file name")
    if not p.parent.is_dir():
        raise ValueError(f"folder {p.parent} does not exist")
    try:
        with p.open("a", encoding="utf-8"):
            pass
    except OSError as e:
        raise ValueError(f"cannot write {p} ({e.strerror or e})") from e
    return str(p)


class HitWriter:
    """Appends VULNERABLE findings to the job's vulnerable.txt and to the optional -o file."""

    def __init__(self, job_id: str, label: str, output: str | None = None, resume: bool = False) -> None:
        from xvenom.config import restrict

        self.path = job_file(job_id)
        fresh = not resume or not self.path.is_file()
        self.files: list[TextIO] = [self.path.open("a", encoding="utf-8")]
        restrict(self.path)
        if fresh:
            self.files[0].write(header(job_id, label))
        if output:
            try:
                fh = Path(output).open("a", encoding="utf-8")
            except OSError:
                fh = None  # checked at launch; if it vanished since, the job file still has everything
            if fh is not None:
                if fresh:
                    fh.write(header(job_id, label))
                self.files.append(fh)
        self.flush()
        self.count = 0

    def add(self, f: Finding) -> None:
        if f.verdict != Verdict.VULNERABLE:
            return
        text = entry(f)
        for fh in self.files:
            fh.write(text)
        self.flush()
        self.count += 1

    def flush(self) -> None:
        for fh in self.files:
            try:
                fh.flush()
            except OSError:
                pass

    def close(self) -> None:
        for fh in self.files:
            try:
                fh.close()
            except OSError:
                pass
        self.files = []
