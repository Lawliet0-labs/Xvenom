"""Live view: results stream into the terminal while the job runs, with a status bar at the bottom.

The scan itself runs in the detached worker; this view only tails events.jsonl, so pressing
b (background) or closing the terminal never stops the scan. c cancels it."""

from __future__ import annotations

import time
from collections import OrderedDict

from rich.live import Live
from rich.markup import escape
from rich.text import Text

from xvenom import hits, jobs
from xvenom.keys import raw_keys, read_key
from xvenom.notify import bell
from xvenom.ui.render import fmt_duration, hit_lines, log_line, point_line, print_report
from xvenom.ui.theme import CYAN, VIOLET, console

SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


class _State:
    def __init__(self) -> None:
        self.total = 0
        self.done = 0
        self.requests = 0
        self.findings = 0
        self.vuln = 0
        self.lead = 0
        self.started = time.time()
        self.current: OrderedDict[str, dict] = OrderedDict()
        self.ended: dict | None = None
        self.cancelling = False
        self.rate_samples: list[tuple[float, int]] = []

    def req_rate(self) -> float:
        now = time.time()
        self.rate_samples = [(t, n) for t, n in self.rate_samples if now - t < 10]
        if len(self.rate_samples) < 2:
            return 0.0
        (t0, n0), (t1, n1) = self.rate_samples[0], self.rate_samples[-1]
        return (n1 - n0) / (t1 - t0) if t1 > t0 else 0.0


def _bar(frac: float, width: int = 22) -> Text:
    filled = int(frac * width)
    t = Text()
    for i in range(width):
        if i < filled:
            t.append("━", style=CYAN if i < width / 2 else VIOLET)
        else:
            t.append("━", style="#374151")
    return t


def _status(st: _State, tick: int, allow_bg: bool) -> Text:
    frac = (st.done / st.total) if st.total else 0.0
    elapsed = time.time() - st.started
    t = Text()
    t.append(SPIN[tick % len(SPIN)] + " ", style="accent")
    t.append(f"{st.done}/{st.total}", style="value")
    t.append(" params ", style="label")
    t.append_text(_bar(frac))
    t.append(f" {frac * 100:3.0f}%", style="value")
    t.append("  ·  ", style="dim")
    t.append(f"{st.requests} req", style="value")
    rate = st.req_rate()
    if rate:
        t.append(f" {rate:.1f}/s", style="muted")
    t.append("  ·  ", style="dim")
    t.append(fmt_duration(elapsed), style="muted")
    if st.done and st.total and st.done < st.total:
        eta = elapsed / st.done * (st.total - st.done)
        t.append(f" (eta {fmt_duration(eta)})", style="dim")
    if st.vuln or st.lead:
        t.append("  ·  ", style="dim")
        if st.vuln:
            t.append(f"{st.vuln} vulnerable ", style="verdict.vulnerable")
        if st.lead:
            t.append(f"{st.lead} lead", style="verdict.lead")
    if st.current:
        ev = next(reversed(st.current.values()))
        t.append("\n  testing ", style="dim")
        t.append(f"{ev.get('url', '')}", style="muted")
        t.append(f" ‹{ev.get('parameter', '')}›", style="accent")
        if len(st.current) > 1:
            t.append(f"  +{len(st.current) - 1} more", style="dim")
    t.append("\n  ")
    if st.cancelling:
        t.append("cancelling… finishing in-flight requests", style="warn")
    else:
        if allow_bg:
            t.append("[b]", style="key")
            t.append(" run in background   ", style="dim")
        t.append("[c]", style="key")
        t.append(" cancel scan", style="dim")
    return t


def follow(job_id: str, from_start: bool = True, allow_background: bool = True) -> str:
    """Show live results until the job ends. Returns 'done', 'background' or 'interrupted'."""
    c = console()
    tail = jobs.EventTail(job_id, from_start=from_start)
    st = _State()
    meta = jobs.load_meta(job_id)
    st.total = meta.total_points
    st.started = meta.started or meta.created
    tick = 0
    outcome = "done"
    last_alive_check = 0.0
    try:
        with raw_keys(), Live(_status(st, 0, allow_background), console=c, refresh_per_second=10,
                              transient=True, redirect_stdout=False) as live:
            while True:
                for ev in tail.read():
                    typ = ev.get("type")
                    if typ == "start":
                        st.total = ev.get("points", st.total)
                        st.done = ev.get("done", st.done)
                    elif typ == "point_start":
                        st.current[ev["key"]] = ev
                    elif typ == "point":
                        st.current.pop(ev.get("key", ""), None)
                        st.done = ev.get("done", st.done + 1)
                        st.total = ev.get("total", st.total)
                        st.requests = ev.get("total_requests", st.requests)
                        st.rate_samples.append((time.time(), st.requests))
                        if ev.get("verdict") == "VULNERABLE":
                            st.vuln += 1
                        elif ev.get("verdict") == "LEAD":
                            st.lead += 1
                        live.console.print(point_line(ev))
                        for h in ev.get("hits") or []:
                            for line in hit_lines(h):
                                live.console.print(line, soft_wrap=True)
                    elif typ == "log":
                        live.console.print(log_line(ev))
                    elif typ == "end":
                        st.ended = ev
                if st.ended:
                    break
                key = read_key()
                if key == "b" and allow_background:
                    outcome = "background"
                    break
                if key == "c" and not st.cancelling:
                    jobs.request_cancel(job_id)
                    st.cancelling = True
                now = time.time()
                if now - last_alive_check > 2.0:
                    last_alive_check = now
                    m = jobs.refresh_status(jobs.load_meta(job_id))
                    if m.status == "interrupted":
                        outcome = "interrupted"
                        break
                    if m.status in ("done", "cancelled", "failed") and not tail.read():
                        if st.ended is None and now - (m.finished or now) > 3:
                            break
                tick += 1
                live.update(_status(st, tick, allow_background))
                time.sleep(0.08)
    except KeyboardInterrupt:
        outcome = "background"
    meta = jobs.refresh_status(jobs.load_meta(job_id))
    if outcome == "background":
        c.print(f"[accent]↳[/] Scan continues in the background as job [key]{job_id}[/]. "
                f"[dim]Live view:[/] xvenom status {job_id} --live  [dim]Cancel:[/] xvenom cancel {job_id}")
        c.print(f"  [dim]Vulnerable links keep being saved to[/] {escape(str(hits.job_file(job_id)))}")
        return outcome
    if outcome == "interrupted":
        c.print(f"[warn]![/] The worker for job [key]{job_id}[/] stopped unexpectedly. "
                f"[dim]Resume:[/] xvenom resume {job_id}  [dim]Log:[/] xvenom logs {job_id}")
        return outcome
    c.print()
    print_report(meta, list(jobs.iter_results(job_id)))
    bell()
    return "done"
