"""Renderers: config block, live result lines, report, results by domain, finding detail, job tables."""

from __future__ import annotations

import time
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

from rich import box
from rich.console import Console, Group
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from xvenom import COVERAGE, RELEASE
from xvenom.hits import FILE_NAME as HITS_FILE
from xvenom.hits import hit_event, job_file, oneline
from xvenom.jobs import JobMeta
from xvenom.models import VERDICT_ORDER, Finding, PointResult, Verdict
from xvenom.ui.theme import STATUS_STYLE, VERDICT_MARK, VERDICT_STYLE, console

VW = 14  # verdict column width


def coverage_line() -> str:
    missing = [k for k, v in COVERAGE.items() if not v]
    return (f"[label]Coverage {RELEASE}:[/] [value]reflected XSS[/] [dim]·[/] [muted]{COVERAGE['reflected']}[/]"
            + (f"  [dim]·[/] [label]not covered:[/] [muted]{', '.join(m + ' XSS' for m in missing)}[/]"
               if missing else ""))


def not_vulnerable_note() -> str:
    return (f"[dim]NOT VULNERABLE = no test case fired within {RELEASE} coverage (reflected XSS only). "
            "It is not proof that the parameter is safe.[/]")


def _kv_grid() -> Table:
    g = Table.grid(padding=(0, 1))
    g.add_column(style="accent2", no_wrap=True)
    g.add_column(style="label", no_wrap=True, min_width=13)
    g.add_column(style="value", overflow="fold")
    return g


def fmt_duration(sec: float) -> str:
    sec = max(0, int(sec))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60:02d}s"
    return f"{sec // 3600}h {(sec % 3600) // 60:02d}m"


def config_block(meta: JobMeta, est: dict | None = None) -> Table:
    o = meta.options
    g = _kv_grid()
    g.add_row("::", "Job", f"[key]{meta.id}[/]  [dim]{meta.source}[/]")
    g.add_row("::", "Target", escape(meta.label))
    if meta.total_targets > 1 or meta.skipped_duplicates or meta.skipped_no_params or meta.skipped_out_of_scope:
        g.add_row("::", "Targets", f"{meta.unique_targets} to test [dim]· {meta.total_targets} read · "
                                    f"{meta.skipped_duplicates} duplicate · {meta.skipped_no_params} without parameters · "
                                    f"{meta.skipped_out_of_scope} out of scope[/]")
    if meta.scope_implicit or not meta.scope_include:
        scope = f"implicit [dim]· target hosts only:[/] {escape(', '.join(meta.scope_include) or '-')}"
    else:
        scope = (f"{escape(meta.scope_label or 'rules')} [dim]· include[/] {escape(', '.join(meta.scope_include[:4]))}"
                 + (" …" if len(meta.scope_include) > 4 else "")
                 + (f" [dim]· exclude[/] {escape(', '.join(meta.scope_exclude[:3]))}" if meta.scope_exclude else ""))
    g.add_row("::", "Scope", scope)
    sel = "every case (--all)" if o.all_cases else "matched to context and surviving characters"
    if o.only_cases:
        sel = "retest: " + ", ".join(o.only_cases)
    files = f" + {len(o.payload_files)} custom file(s)" if o.payload_files else ""
    tc = f"{meta.test_cases} " if meta.test_cases else ""
    g.add_row("::", "Test cases", f"{tc}{'built-in' if o.builtin_payloads else 'custom only'}{files} [dim]· {sel}[/]")
    g.add_row("::", "Rate", f"{o.rate:g} req/s per host [dim]· {o.global_rate:g} total · {o.concurrency} parallel · "
                            f"{o.browser_pages} browser pages · timeout {o.timeout:g}s[/]")
    extras = []
    if o.proxy:
        extras.append(f"proxy {o.proxy}")
    if o.cookies or any(h.name.lower() == "cookie" for h in o.headers):
        extras.append("session cookies set")
    if o.headers:
        extras.append(f"{len(o.headers)} custom header(s)")
    if not o.browser:
        extras.append("[warn]browser confirmation OFF: PAYLOAD INTACT at most[/]")
    if o.exhaustive:
        extras.append("exhaustive")
    if extras:
        g.add_row("::", "Options", " [dim]·[/] ".join(extras))
    if est:
        g.add_row("::", "Plan", f"{int(est['points'])} parameter(s) on {int(est['hosts'])} host(s) [dim]·[/] "
                                f"{int(est['requests_min'])}–{int(est['requests_max'])} requests [dim]·[/] "
                                f"about {fmt_duration(est['seconds_min'])}–{fmt_duration(est['seconds_max'])}")
    g.add_row("::", "Coverage", "reflected XSS [dim]· query, form and JSON parameters · server-rendered HTML · "
                                "not covered: stored, DOM[/]")
    return g


def ts(t: float | None = None) -> str:
    return datetime.fromtimestamp(t or time.time()).strftime("%H:%M:%S")


def point_line(ev: dict) -> Text:
    v = ev.get("verdict", "ERROR")
    style = VERDICT_STYLE.get(v, "value")
    mark = VERDICT_MARK.get(v, "?")
    t = Text()
    t.append("[", style="dim")
    t.append(mark, style=style)
    t.append("] ", style="dim")
    t.append(ts(ev.get("t")), style="time")
    t.append("  ")
    t.append(v.ljust(VW + 1), style=style)
    url = ev.get("url", "")
    method = ev.get("method", "GET")
    if method != "GET":
        t.append(f"{method} ", style="muted")
    t.append(url, style="url")
    t.append("  ")
    t.append(f"‹{ev.get('parameter', '')}›", style="accent")
    summary = ev.get("summary", "")
    if summary:
        t.append("  ")
        t.append(summary, style="muted" if v != "VULNERABLE" else "ok")
    for fid in ev.get("findings", []) or []:
        t.append("  ")
        t.append(f"[{fid}]", style="key")
    return t


class Unwrapped(Text):
    """A line printed with soft_wrap=True: rich does not break it, the terminal wraps it, so a long
    link stays one line that terminals keep clickable and copyable. (rich 15 ignores Text.no_wrap.)"""


def _line(indent: int) -> Unwrapped:
    return Unwrapped(" " * indent)


def print_parts(c: Console, parts: list) -> None:
    for p in parts:
        c.print(p, soft_wrap=isinstance(p, Unwrapped))


def hit_lines(h: dict, indent: int = 6) -> list[Unwrapped]:
    """Printed under a result line for each confirmed finding: the link to open and the payload."""
    vuln = h.get("verdict") == "VULNERABLE"
    strong = "verdict.vulnerable" if vuln else "verdict.lead"
    soft = "ok" if vuln else "warn"
    out: list[Unwrapped] = []
    t = _line(indent)
    t.append("↳ ", style=soft)
    if h.get("link"):
        t.append("link     ", style="label")
        t.append(str(h["link"]), style=strong)
    else:
        t.append("request  ", style="label")
        t.append(str(h.get("endpoint", "")), style=strong)
    out.append(t)
    t = _line(indent + 2)
    t.append("payload  ", style="label")
    t.append(oneline(str(h.get("payload", ""))), style=soft)
    out.append(t)
    if not h.get("link") and h.get("poc_html"):
        t = _line(indent + 2)
        t.append("PoC page ", style="label")
        t.append(str(h["poc_html"]), style=soft)
        t.append("  (open it in a browser: it submits the form)", style="dim")
        out.append(t)
    if not vuln:
        t = _line(indent + 2)
        t.append(f"runs in Chromium, but {h.get('delivery', 'not deliverable')}: lead only, not in {HITS_FILE}",
                 style="dim")
        out.append(t)
    return out


def log_line(ev: dict) -> Text:
    level = ev.get("level", "info")
    style = {"warn": "warn", "error": "bad", "info": "muted"}.get(level, "muted")
    t = Text()
    t.append("[", style="dim")
    t.append({"warn": "!", "error": "x", "info": "i"}.get(level, "i"), style=style)
    t.append("] ", style="dim")
    t.append(ts(ev.get("t")), style="time")
    t.append("  ")
    t.append(str(ev.get("msg", "")), style=style)
    return t


def counts_text(counts: dict[str, int]) -> Text:
    t = Text()
    order = ["VULNERABLE", "LEAD", "NOT VULNERABLE", "BLOCKED", "ERROR"]
    first = True
    for v in order:
        n = counts.get(v, 0)
        if not n and v in ("BLOCKED", "ERROR"):
            continue
        if not first:
            t.append("   ")
        first = False
        t.append(str(n), style=VERDICT_STYLE[v] if n else "dim")
        t.append(f" {v.lower()}", style=VERDICT_STYLE[v] if n else "dim")
    return t


def saved_files(meta: JobMeta) -> list[str]:
    """vulnerable.txt in the job folder, plus the -o copy, when they exist."""
    out = [str(p) for p in [job_file(meta.id)] if p.is_file()]
    if meta.options.output and Path(meta.options.output).is_file():
        out.append(meta.options.output)
    return out


def report_parts(meta: JobMeta, results: list[PointResult] | None = None) -> list:
    """The end-of-scan report, as parts for print_parts (the link lines must not be wrapped)."""
    dur = (meta.finished or time.time()) - (meta.started or meta.created)
    status_style = STATUS_STYLE.get(meta.status, "value")
    g = _kv_grid()
    g.add_row("::", "Status", f"[{status_style}]{meta.status}[/]" + (f"  [bad]{escape(meta.error)}[/]" if meta.error else ""))
    g.add_row("::", "Parameters", f"{meta.done_points}/{meta.total_points} tested")
    g.add_row("::", "Results", counts_text(meta.counts))
    g.add_row("::", "Requests", f"{meta.requests} [dim]in {fmt_duration(dur)}[/]")
    for i, path in enumerate(saved_files(meta)):
        g.add_row("::" if i == 0 else "", "Saved" if i == 0 else "", escape(path))
    parts: list = [Rule(f"[accent2]Report[/] [dim]· job {meta.id}[/]", style="dim", align="left"), g]
    findings = [f for r in (results or []) for f in r.findings]
    if findings:
        parts.append(Text(""))
        for f in sorted(findings, key=lambda f: VERDICT_ORDER[f.verdict]):
            head = Text("  ")
            head.append(f.id, style="key")
            head.append("  ")
            head.append(f.verdict.value, style=VERDICT_STYLE[f.verdict.value])
            head.append("  ")
            head.append(f.endpoint, style="url")
            head.append(f" ‹{f.parameter}›", style="accent")
            head.append(f" · {f.test_case} · delivery: {f.delivery.kind}", style="muted")
            parts.append(head)
            parts += hit_lines(hit_event(f), indent=4)
        parts.append(Text.from_markup(f"  [dim]details:[/] xvenom show {findings[0].id}   "
                                      f"[dim]report:[/] xvenom export {meta.id} --md"))
    parts += [Text(""), Text.from_markup(coverage_line()), Text.from_markup(not_vulnerable_note())]
    return parts


def print_report(meta: JobMeta, results: list[PointResult] | None = None) -> None:
    print_parts(console(), report_parts(meta, results))


def results_by_domain(meta: JobMeta, results: list[PointResult], show_all: bool = False) -> Group:
    hosts: OrderedDict[str, list[PointResult]] = OrderedDict()
    for r in sorted(results, key=lambda r: (r.host, VERDICT_ORDER[r.verdict], r.endpoint)):
        hosts.setdefault(r.host, []).append(r)
    parts: list = [Text.from_markup(f"[accent2]Results[/] [dim]·[/] job [key]{meta.id}[/] [dim]·[/] "
                                    f"{escape(meta.label)}  "), Text.from_markup(coverage_line()), Text("")]
    hidden = 0
    for host, rs in hosts.items():
        c: dict[str, int] = {}
        for r in rs:
            c[r.verdict.value] = c.get(r.verdict.value, 0) + 1
        head = Text()
        head.append("◆ ", style="accent2")
        head.append(host, style="host")
        head.append("   ")
        head.append_text(counts_text(c))
        parts.append(head)
        t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, padding=(0, 1), header_style="label")
        t.add_column("verdict", no_wrap=True, min_width=VW)
        t.add_column("endpoint", overflow="fold", ratio=3)
        t.add_column("param", no_wrap=True, style="accent")
        t.add_column("evidence", overflow="fold", ratio=4, style="muted")
        t.add_column("id", no_wrap=True, style="key")
        rows = 0
        for r in rs:
            if not show_all and r.verdict == Verdict.NOT_VULNERABLE and len(rs) > 12:
                hidden += 1
                continue
            path = r.endpoint.split(" ", 1)[1] if " " in r.endpoint else r.endpoint
            path = path.split("://", 1)[-1]
            path = path[path.find("/"):] if "/" in path else "/"
            ep = (f"{r.method} " if r.method != "GET" else "") + path
            t.add_row(f"[{VERDICT_STYLE[r.verdict.value]}]{r.verdict.value}[/]", escape(ep), escape(r.parameter),
                      escape(r.summary), " ".join(f.id for f in r.findings))
            rows += 1
        if rows:
            parts.append(t)
        else:
            parts.append(Text(""))
    if hidden:
        parts.append(Text.from_markup(f"[dim]{hidden} NOT VULNERABLE row(s) hidden · --all to list them[/]"))
    if not results:
        parts.append(Text.from_markup("[muted]No parameters tested yet.[/]"))
    parts.append(Text.from_markup(not_vulnerable_note()))
    return Group(*parts)


def _section(title: str, body: str | Text) -> list:
    return [Text.from_markup(f"[accent2]{title}[/]"),
            body if isinstance(body, Text) else Text.from_markup(body), Text("")]


def finding_detail(f: Finding) -> Group:
    vstyle = VERDICT_STYLE[f.verdict.value]
    head = Table.grid(padding=(0, 2))
    head.add_column(style="label", no_wrap=True)
    head.add_column(overflow="fold")
    head.add_row("Verdict", f"[{vstyle}]{f.verdict.value}[/]  [dim]· conclusion CONFIRMED (token fired in Chromium)[/]")
    head.add_row("Type", f"{f.xss_type} [dim]·[/] {f.cwe.split(':')[0]}")
    head.add_row("Endpoint", escape(f.endpoint))
    head.add_row("Parameter", f"[accent]{escape(f.parameter)}[/] [dim]({f.location})[/]")
    head.add_row("Test case", f"{f.test_case} [dim]· {escape(f.purpose)}[/]")
    head.add_row("Token", str(f.token))
    head.add_row("Context", escape(f.context))
    head.add_row("Origin", f.origin)
    head.add_row("Interaction", f.interaction)
    head.add_row("CSP", escape(f.csp) if f.csp else "none")
    body: list = []
    d = f.delivery
    dstyle = "ok" if d.kind in ("link", "cross-site form") else "warn"
    body += _section("Delivery", f"[{dstyle}]{d.kind}[/] [dim]·[/] {escape(d.text)}"
                     + (f"\n[label]Victim session:[/] {escape(d.victim_session)}" if d.victim_session else ""))
    body += _section("Observation", escape(f.observation))
    body += _section("How the application handled the data", escape(f.handling))
    body += _section("Demonstrated impact", escape(f.impact))
    body += _section("Not tested", "\n".join(f"• {escape(x)}" for x in f.not_tested))
    body += _section("Remediation", escape(f.remediation))
    repro = []
    if f.poc_url:
        repro.append(f"[label]PoC URL[/]\n{escape(f.poc_url)}")
    if f.poc_html:
        repro.append(f"[label]Auto-submit page[/]  {escape(f.poc_html)}")
    repro.append(f"[label]curl[/]\n{escape(f.curl)}")
    body += _section("Reproduction", "\n".join(repro))
    ev = Path(f.evidence_dir)
    files = [p.name for p in sorted(ev.iterdir())] if ev.is_dir() else []
    line = f" (payload at line {f.response_line})" if f.response_line else ""
    body += _section("Evidence", f"{escape(str(ev))}\n[muted]{' · '.join(files)}{line}[/]")
    return Group(Panel(head, title=f"[key]{f.id}[/]", title_align="left", border_style=vstyle.split()[-1],
                       box=box.ROUNDED, padding=(0, 1)), Text(""), *body)


def point_detail(r: PointResult) -> Group:
    t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="label")
    t.add_column("test case", no_wrap=True, style="accent")
    t.add_column("conclusion", no_wrap=True)
    t.add_column("observation", overflow="fold", ratio=3)
    t.add_column("conclusion statement", overflow="fold", ratio=2, style="muted")
    styles = {"CONFIRMED": "ok", "PAYLOAD INTACT": "warn", "BLOCKED": "muted", "ERROR": "bad", "SKIPPED": "dim"}
    for o in r.observations:
        st = styles.get(o.conclusion.value, "value")
        t.add_row(o.test_case, f"[{st}]{o.conclusion.value}[/]", escape(o.observation), escape(o.statement))
    return Group(Text.from_markup(f"[{VERDICT_STYLE[r.verdict.value]}]{r.verdict.value}[/]  {escape(r.endpoint)} "
                                  f"[accent]‹{escape(r.parameter)}›[/]  [dim]{r.test_cases_run} run · "
                                  f"{r.test_cases_skipped} skipped · {r.requests} requests[/]"), t)


def jobs_table(metas: list[JobMeta]) -> Table:
    t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="label")
    t.add_column("job", style="key", no_wrap=True)
    t.add_column("status", no_wrap=True)
    t.add_column("started", style="time", no_wrap=True)
    t.add_column("progress", no_wrap=True, justify="right")
    t.add_column("results", no_wrap=True)
    t.add_column("target", overflow="ellipsis", ratio=1)
    for m in metas:
        st = STATUS_STYLE.get(m.status, "value")
        started = datetime.fromtimestamp(m.created).strftime("%b %d %H:%M")
        prog = f"{m.done_points}/{m.total_points}" if m.total_points else "-"
        t.add_row(m.id, f"[{st}]{m.status}[/]", started, prog, counts_text(m.counts), escape(m.label))
    return t


def status_panel(m: JobMeta) -> Group:
    g = _kv_grid()
    st = STATUS_STYLE.get(m.status, "value")
    g.add_row("::", "Job", f"[key]{m.id}[/]  [{st}]{m.status}[/]" + (f"  [bad]{escape(m.error)}[/]" if m.error else ""))
    g.add_row("::", "Target", escape(m.label))
    pct = (100 * m.done_points / m.total_points) if m.total_points else 0
    g.add_row("::", "Progress", f"{m.done_points}/{m.total_points} parameters [dim]({pct:.0f}%)[/]")
    g.add_row("::", "Results", counts_text(m.counts))
    dur = (m.finished or time.time()) - (m.started or m.created)
    g.add_row("::", "Requests", f"{m.requests} [dim]in {fmt_duration(dur)}[/]")
    hint = {"running": f"live view: xvenom status {m.id} --live · cancel: xvenom cancel {m.id}",
            "interrupted": f"resume: xvenom resume {m.id}",
            "done": f"results: xvenom results {m.id}"}.get(m.status, f"results: xvenom results {m.id}")
    return Group(g, Text.from_markup(f"[dim]{hint}[/]"))


def print_group(*items: object) -> None:
    c = console()
    for it in items:
        c.print(it)
