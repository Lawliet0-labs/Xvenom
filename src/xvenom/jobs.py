"""Job store (~/.xvenom/jobs/<id>/) and the detached worker that survives terminal close.

    job.json       metadata, options, counters, status
    targets.json   the request templates to test
    events.jsonl   live event stream (the live view tails it)
    results.jsonl  one PointResult per tested parameter (resume skips these)
    evidence/      request.http, response.html, screenshot.png, poc.html, curl.txt per finding
    cancel         flag file: present = stop
    worker.log     worker stderr"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from xvenom import COVERAGE, RELEASE, __version__
from xvenom.config import jobs_dir, repair_dir, restrict
from xvenom.models import Finding, JobOptions, PointResult, RequestTemplate

Status = Literal["queued", "running", "done", "cancelled", "failed", "interrupted"]


class JobMeta(BaseModel):
    id: str
    created: float
    started: float | None = None
    finished: float | None = None
    status: Status = "queued"
    label: str = ""
    source: str = "url"  # url | request | list | retest
    retest_of: str | None = None
    options: JobOptions
    scope_include: list[str] = Field(default_factory=list)
    scope_exclude: list[str] = Field(default_factory=list)
    scope_label: str = ""
    scope_implicit: bool = False
    coverage: str = COVERAGE["reflected"] or ""
    release: str = RELEASE
    version: str = __version__
    total_targets: int = 0
    unique_targets: int = 0
    skipped_duplicates: int = 0
    skipped_no_params: int = 0
    skipped_out_of_scope: int = 0
    total_points: int = 0
    done_points: int = 0
    counts: dict[str, int] = Field(default_factory=dict)
    requests: int = 0
    findings: int = 0
    test_cases: int = 0
    payload_sources: list[str] = Field(default_factory=list)
    pid: int | None = None
    error: str | None = None


def job_dir(job_id: str) -> Path:
    return jobs_dir() / job_id


def new_job_id() -> str:
    while True:
        jid = secrets.token_hex(2)
        if not job_dir(jid).exists():
            return jid


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    for attempt in range(20):
        try:
            os.replace(tmp, path)
            break
        except PermissionError:  # a reader has it open (Windows)
            time.sleep(0.05 * (attempt + 1))
    else:
        tmp.unlink(missing_ok=True)
        raise PermissionError(f"could not write {path}")
    restrict(path)


def save_meta(meta: JobMeta) -> None:
    _atomic_write(job_dir(meta.id) / "job.json", meta.model_dump_json(indent=2))


def load_meta(job_id: str) -> JobMeta:
    p = job_dir(job_id) / "job.json"
    if not p.is_file():
        raise FileNotFoundError(f"no job '{job_id}'")
    for attempt in range(10):
        try:
            return JobMeta.model_validate_json(p.read_text(encoding="utf-8"))
        except (PermissionError, ValueError):
            time.sleep(0.05 * (attempt + 1))
    return JobMeta.model_validate_json(p.read_text(encoding="utf-8"))


def create_job(templates: list[RequestTemplate], opts: JobOptions, *, label: str, source: str,
               meta_extra: dict | None = None) -> JobMeta:
    jid = new_job_id()
    d = job_dir(jid)
    (d / "evidence").mkdir(parents=True)
    restrict(d)
    meta = JobMeta(id=jid, created=time.time(), label=label, source=source, options=opts,
                   scope_include=opts.scope_include, scope_exclude=opts.scope_exclude,
                   scope_label=opts.scope_label, **(meta_extra or {}))
    _atomic_write(d / "targets.json", json.dumps([t.model_dump() for t in templates], indent=1))
    save_meta(meta)
    return meta


def load_targets(job_id: str) -> list[RequestTemplate]:
    data = json.loads((job_dir(job_id) / "targets.json").read_text(encoding="utf-8"))
    return [RequestTemplate(**t) for t in data]


def list_jobs() -> list[JobMeta]:
    out = []
    for d in jobs_dir().iterdir():
        repair_dir(d)
        if (d / "job.json").is_file():
            try:
                out.append(refresh_status(load_meta(d.name)))
            except (ValueError, OSError):
                continue
    return sorted(out, key=lambda m: m.created, reverse=True)


def resolve_job(prefix: str | None) -> JobMeta:
    """Job by id, by finding id (a91c-2), or the latest job when prefix is None/'last'."""
    if not prefix or prefix == "last":
        jobs = list_jobs()
        if not jobs:
            raise FileNotFoundError("no jobs yet")
        return jobs[0]
    jid = prefix.split("-")[0]
    return refresh_status(load_meta(jid))


# ---------------------------------------------------------------- results
def iter_results(job_id: str) -> Iterator[PointResult]:
    p = job_dir(job_id) / "results.jsonl"
    if not p.is_file():
        return
    with p.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    yield PointResult.model_validate_json(line)
                except ValueError:
                    continue


def all_findings(job_id: str) -> list[Finding]:
    return [f for r in iter_results(job_id) for f in r.findings]


def find_finding(finding_id: str) -> Finding:
    jid = finding_id.split("-")[0]
    for f in all_findings(jid):
        if f.id == finding_id:
            return f
    raise FileNotFoundError(f"no finding '{finding_id}'")


# ---------------------------------------------------------------- process control
def pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = wintypes.DWORD()
        ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        kernel32.CloseHandle(handle)
        return bool(ok) and code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def refresh_status(meta: JobMeta) -> JobMeta:
    """A 'running' job whose worker died is 'interrupted' (resumable)."""
    if meta.status in ("running", "queued") and meta.pid and not pid_alive(meta.pid):
        meta.status = "interrupted"
    return meta


def spawn_worker(job_id: str, resume: bool = False) -> int:
    d = job_dir(job_id)
    log = (d / "worker.log").open("ab")
    args = [sys.executable, "-m", "xvenom", "_worker", job_id] + (["--resume"] if resume else [])
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    kwargs: dict = {"stdin": subprocess.DEVNULL, "stdout": log, "stderr": log, "cwd": str(d), "env": env}
    if sys.platform == "win32":
        kwargs["creationflags"] = (subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
                                   | subprocess.CREATE_NO_WINDOW)
        kwargs["close_fds"] = True
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(args, **kwargs)
    log.close()
    meta = load_meta(job_id)
    meta.pid = proc.pid
    if meta.status in ("queued", "interrupted", "cancelled", "failed"):
        meta.status = "queued"
    save_meta(meta)
    return proc.pid


def request_cancel(job_id: str) -> None:
    (job_dir(job_id) / "cancel").write_text("cancel\n", encoding="utf-8")


def cancel_requested(job_id: str) -> bool:
    return (job_dir(job_id) / "cancel").exists()


def clear_cancel(job_id: str) -> None:
    (job_dir(job_id) / "cancel").unlink(missing_ok=True)


# ---------------------------------------------------------------- events
class EventWriter:
    def __init__(self, job_id: str) -> None:
        self.path = job_dir(job_id) / "events.jsonl"
        self.fh = self.path.open("a", encoding="utf-8")
        restrict(self.path)

    def emit(self, type_: str, **data: object) -> None:
        rec = {"t": time.time(), "type": type_, **data}
        self.fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        self.fh.flush()

    def close(self) -> None:
        self.fh.close()


class EventTail:
    """Read new events as they are appended. Partial last lines wait for the next read."""

    def __init__(self, job_id: str, from_start: bool = True) -> None:
        self.path = job_dir(job_id) / "events.jsonl"
        self.pos = 0
        self._buf = ""
        if not from_start and self.path.is_file():
            self.pos = self.path.stat().st_size

    def read(self) -> list[dict]:
        if not self.path.is_file():
            return []
        try:
            with self.path.open("r", encoding="utf-8", newline="") as fh:
                fh.seek(self.pos)
                chunk = fh.read()
                self.pos = fh.tell()
        except OSError:
            return []
        self._buf += chunk
        out = []
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
        return out


def results_writer(job_id: str):
    p = job_dir(job_id) / "results.jsonl"
    fh = p.open("a", encoding="utf-8")
    restrict(p)
    return fh
