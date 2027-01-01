"""Shared by the CLI and the interactive menu: build options, plan, confirm, start, retest, self-test."""

from __future__ import annotations

import asyncio
import shutil
import sys
import threading
from pathlib import Path
from urllib.parse import urlsplit

from rich import box
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from xvenom import config, jobs
from xvenom.engine import build_scope, estimate, prepare_targets, run_job
from xvenom.models import Header, JobOptions, RequestTemplate
from xvenom.payloads import load_payload_set
from xvenom.request import parse_raw_request, parse_url, parse_url_list
from xvenom.scope import load_scope_file
from xvenom.ui.theme import console

NOTICE = (
    "[bold]Authorized use only.[/] xvenom sends attack payloads to the targets you give it and loads the "
    "responses in a browser. Scan only assets you own or that a bug bounty program or written agreement puts "
    "in scope for you. Respect the program's rules (rate limits, excluded classes). You are responsible for "
    "how you use it."
)


class UserError(Exception):
    pass


def ensure_notice(yes: bool = False) -> None:
    s = config.load_settings()
    if s.accepted_notice:
        return
    c = console()
    c.print(Panel(NOTICE, title="[warn]first run[/]", title_align="left", border_style="warn", box=box.ROUNDED))
    if yes or not sys.stdin.isatty():
        if not yes:
            raise UserError("Accept the notice first: run xvenom once in a terminal, or pass --yes.")
        c.print("[dim]Accepted with --yes.[/]")
    else:
        ans = Prompt.ask("[key]Type 'y' to accept[/]", default="n", console=c)
        if ans.strip().lower() not in ("y", "yes"):
            raise UserError("Notice not accepted.")
    s.accepted_notice = True
    config.save_settings(s)


def parse_headers(items: list[str]) -> list[Header]:
    out = []
    for h in items:
        if ":" not in h:
            raise UserError(f"bad header (expected 'Name: value'): {h}")
        n, _, v = h.partition(":")
        out.append(Header(name=n.strip(), value=v.strip()))
    return out


def build_options(*, headers: list[str] | None = None, cookie: str | None = None, proxy: str | None = None,
                  rate: float | None = None, scope_file: str | None = None, include: list[str] | None = None,
                  exclude: list[str] | None = None, program: str | None = None, payload_files: list[str] | None = None,
                  payloads_only: bool = False, all_cases: bool = False, exhaustive: bool = False,
                  browser: bool = True, delivery: bool = True, insecure: bool = False, timeout: float = 15.0,
                  concurrency: int = 6, dedupe: bool = True, notify: bool = True, user_agent: str | None = None,
                  saved_payloads: bool = True, fast: bool = False, output: str | None = None) -> JobOptions:
    """CLI flags override the program profile, which overrides defaults."""
    prog_name = program or config.load_settings().active_program
    prog = None
    if prog_name:
        try:
            prog = config.load_program(prog_name)
        except FileNotFoundError as e:
            if program:
                raise UserError(str(e)) from e
    opts = JobOptions(program=prog.name if prog else None)
    hdrs: list[Header] = []
    if prog:
        hdrs = [Header(name=k, value=v) for k, v in prog.headers.items()]
        opts.cookies = prog.cookies
        opts.rate = prog.rate
        opts.proxy = prog.proxy
        opts.user_agent = prog.user_agent
        opts.builtin_payloads = prog.builtin_payloads
        opts.payload_files = list(prog.payload_files)
        if prog.scope_file:
            sc = load_scope_file(prog.scope_file)
            opts.scope_include, opts.scope_exclude, opts.scope_label = sc.include, sc.exclude, sc.label
        if prog.include:
            opts.scope_include = list(prog.include) + opts.scope_include
            opts.scope_label = opts.scope_label or f"program {prog.name}"
        opts.scope_exclude = list(prog.exclude) + opts.scope_exclude
    for h in parse_headers(headers or []):
        hdrs = [x for x in hdrs if x.name.lower() != h.name.lower()] + [h]
    opts.headers = hdrs
    if cookie is not None:
        opts.cookies = cookie
    if proxy is not None:
        opts.proxy = proxy
    if rate is not None:
        if rate <= 0:
            raise UserError("--rate must be positive")
        opts.rate = rate
    if user_agent:
        opts.user_agent = user_agent
    if scope_file:
        try:
            sc = load_scope_file(scope_file)
        except (OSError, ValueError) as e:
            raise UserError(f"scope file: {e}") from e
        opts.scope_include, opts.scope_exclude, opts.scope_label = sc.include, sc.exclude, sc.label
    if include:
        opts.scope_include = opts.scope_include + list(include)
        opts.scope_label = opts.scope_label or "--include"
    if exclude:
        opts.scope_exclude = opts.scope_exclude + list(exclude)
    files = list(opts.payload_files)
    if saved_payloads:
        files += [f for f in config.saved_payload_files() if f not in files]
    files += [str(Path(f).expanduser()) for f in (payload_files or []) if f not in files]
    opts.payload_files = files
    if payloads_only:
        if not payload_files:
            raise UserError("--payloads-only needs at least one --payloads file")
        opts.builtin_payloads = False
        opts.default_list = False
        opts.payload_files = [str(Path(f).expanduser()) for f in payload_files]
    if fast:
        opts.default_list = False
    opts.all_cases = all_cases
    opts.exhaustive = exhaustive
    opts.browser = browser
    opts.delivery = delivery and browser
    opts.insecure = insecure
    opts.timeout = timeout
    opts.concurrency = max(1, concurrency)
    opts.dedupe = dedupe
    opts.notify = notify
    if output:
        from xvenom.hits import check_output
        try:
            opts.output = check_output(output)
        except ValueError as e:
            raise UserError(f"-o {output}: {e}") from e
    return opts


def read_targets(url: str | None = None, list_file: str | None = None, request_file: str | None = None,
                 scheme: str = "https") -> tuple[list[RequestTemplate], str, str]:
    """Return (templates, label, source)."""
    given = [x for x in (url, list_file, request_file) if x]
    if len(given) != 1:
        raise UserError("give exactly one target: a URL, -l <file of URLs> or -r <raw request file>")
    if url:
        try:
            t = parse_url(url)
        except ValueError as e:
            raise UserError(str(e)) from e
        return [t], t.url, "url"
    if request_file:
        try:
            text = Path(request_file).expanduser().read_text(encoding="utf-8", errors="replace")
            t = parse_raw_request(text, scheme=scheme)
        except (OSError, ValueError) as e:
            raise UserError(f"raw request: {e}") from e
        return [t], f"{t.method} {t.url}  (from {Path(request_file).name})", "request"
    assert list_file
    if list_file == "-":
        text = sys.stdin.read()
        name = "stdin"
    else:
        try:
            text = Path(list_file).expanduser().read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            raise UserError(f"URL list: {e}") from e
        name = Path(list_file).name
    ts, bad = parse_url_list(text)
    if bad:
        console().print(f"[warn]![/] {len(bad)} line(s) in {escape(name)} are not URLs and were skipped")
    if not ts:
        raise UserError(f"no URLs in {name}")
    return ts, f"{len(ts)} URLs from {name}", "list"


def plan_job(templates: list[RequestTemplate], opts: JobOptions, label: str, source: str,
             meta_extra: dict | None = None) -> tuple[jobs.JobMeta, dict] | None:
    c = console()
    scope = build_scope(opts, templates)
    implicit = not opts.scope_include
    if implicit:
        opts.scope_include = list(scope.include)
        opts.scope_label = "implicit"
    prepared, stats, dropped = prepare_targets(templates, scope, opts.dedupe)
    for d in dropped[:5]:
        c.print(f"[warn]![/] out of scope, skipped: {escape(d)}")
    if len(dropped) > 5:
        c.print(f"[warn]![/] … and {len(dropped) - 5} more out-of-scope target(s)")
    if not prepared:
        why = []
        in_fragment = [t.url for t in templates if "=" in urlsplit(t.url).fragment]
        if in_fragment:
            why.append(f"{len(in_fragment)} with parameters only after '#' ({in_fragment[0][:80]}): the browser "
                       "never sends that part to the server, it is read by the page's own JavaScript (client-side "
                       "routing, e.g. Angular/React apps). That is DOM XSS territory, which v0.1 does not test. Use "
                       "a URL whose ?parameters reach the server, or the app's API request (-r)")
        elif stats["no_params"]:
            why.append(f"{stats['no_params']} without parameters (add ?name=value, a form body or a JSON body)")
        if stats["out_of_scope"]:
            why.append(f"{stats['out_of_scope']} out of scope")
        raise UserError("nothing to test: " + ("; ".join(why) or "no targets"))
    try:
        ps = load_payload_set(opts.builtin_payloads, opts.payload_files, opts.default_list)
    except (OSError, ValueError) as e:
        raise UserError(f"payloads: {e}") from e
    for w in ps.warnings[:4]:
        c.print(f"[dim]i {escape(w)}[/]")
    if len(ps.warnings) > 4:
        c.print(f"[dim]i … {len(ps.warnings) - 4} more payload note(s): xvenom payloads validate <file>[/]")
    extra = {"total_targets": stats["total"], "unique_targets": len(prepared),
             "skipped_duplicates": stats["duplicates"], "skipped_no_params": stats["no_params"],
             "skipped_out_of_scope": stats["out_of_scope"], "scope_implicit": implicit,
             "test_cases": len(ps.cases), "payload_sources": ps.sources, **(meta_extra or {})}
    meta = jobs.create_job(prepared, opts, label=label, source=source, meta_extra=extra)
    est = estimate(prepared, len(ps.cases), opts.rate)
    meta.total_points = int(est["points"])
    jobs.save_meta(meta)
    return meta, est


def saved_note(meta: jobs.JobMeta) -> str:
    from xvenom.hits import job_file

    paths = [str(job_file(meta.id))] + ([meta.options.output] if meta.options.output else [])
    return ("[dim]Each VULNERABLE link + payload is shown below in[/] [ok]green[/] [dim]and saved the moment "
            "it is found to:[/]\n" + "\n".join(f"  [ok]→[/] {escape(x)}" for x in paths))


def start(meta: jobs.JobMeta, est: dict, *, yes: bool = False, background: bool = False,
          foreground: bool = False, show_plan: bool = True) -> str:
    """Confirm and run. Returns 'done', 'background', 'interrupted' or 'aborted'."""
    from xvenom.ui.live import follow
    from xvenom.ui.render import config_block

    c = console()
    if show_plan:
        c.print(config_block(meta, est))
        c.print()
    if not yes:
        if not sys.stdin.isatty():
            raise UserError("not a terminal: pass --yes to start without the prompt")
        ans = Prompt.ask("[key]Start the scan?[/] [dim]\\[y]es · \\[b]ackground · \\[n]o[/]", default="y",
                         console=c, show_default=False).strip().lower()
        if ans.startswith("n"):
            shutil.rmtree(jobs.job_dir(meta.id), ignore_errors=True)
            c.print("[muted]Not started.[/]")
            return "aborted"
        if ans.startswith("b"):
            background = True
    if foreground:
        c.print(saved_note(meta))
        c.print()
        return run_foreground(meta.id)
    jobs.spawn_worker(meta.id)
    if background:
        c.print(f"[accent]↳[/] Started job [key]{meta.id}[/] in the background. "
                f"[dim]Progress:[/] xvenom status {meta.id} [dim]· live:[/] xvenom status {meta.id} --live "
                f"[dim]· results:[/] xvenom results {meta.id}")
        c.print(saved_note(meta))
        return "background"
    c.print("[dim]Testing… results appear below as each parameter finishes. "
            "Press[/] [key]b[/] [dim]to keep it running in the background,[/] [key]c[/] [dim]to cancel.[/]")
    c.print(saved_note(meta))
    c.print()
    return follow(meta.id, from_start=True)


def run_foreground(job_id: str, resume: bool = False, live: bool = True) -> str:
    """Run the engine in this process (Docker, CI, self-test). The live view tails it from the main thread."""
    from xvenom.ui.live import follow

    err: list[BaseException] = []

    def target() -> None:
        try:
            asyncio.run(run_job(job_id, resume=resume))
        except BaseException as e:  # noqa: BLE001
            err.append(e)

    th = threading.Thread(target=target, name=f"xvenom-{job_id}", daemon=True)
    th.start()
    if live:
        outcome = follow(job_id, from_start=not resume, allow_background=False)
        if outcome == "background":  # Ctrl+C in the foreground means stop
            jobs.request_cancel(job_id)
            console().print("[warn]Cancelling…[/]")
        if th.is_alive():
            with console().status("[dim]closing Chromium…[/]"):
                th.join()
    th.join()
    if err:
        raise err[0]
    return "done"


def retest(finding_id: str) -> tuple[bool, str]:
    """Re-run the exact test case against the same parameter. Returns (still reproduces, explanation)."""
    f = jobs.find_finding(finding_id)
    if f.template is None or f.point is None:
        raise UserError(f"{finding_id} has no stored request; scan the endpoint again")
    orig = jobs.load_meta(f.job_id or finding_id.split("-")[0])
    opts = orig.options.model_copy(deep=True)
    opts.only_cases = [f.test_case]
    opts.exhaustive = False
    opts.notify = False
    opts.concurrency = 1
    tpl = f.template.model_copy(deep=True)
    meta = jobs.create_job([tpl], opts, label=f"retest {finding_id}: {f.endpoint} ‹{f.parameter}›", source="retest",
                           meta_extra={"retest_of": finding_id, "scope_implicit": orig.scope_implicit,
                                       "total_targets": 1, "unique_targets": 1})
    with console().status(f"[accent]Retesting {finding_id}[/] [dim]({f.test_case} on ‹{f.parameter}›)[/]"):
        asyncio.run(run_job(meta.id))
    results = [r for r in jobs.iter_results(meta.id) if r.parameter == f.parameter]
    if not results:
        return False, "the parameter could not be tested (see xvenom logs " + meta.id + ")"
    r = results[0]
    if r.findings:
        nf = r.findings[0]
        return True, (f"Still reproduces: token {nf.token} fired in {nf.origin} · verdict {nf.verdict.value} · "
                      f"delivery {nf.delivery.kind}. New evidence: {nf.id}")
    last = next((o for o in reversed(r.observations) if o.test_case == f.test_case), None)
    detail = f"{last.conclusion.value}: {last.observation}" if last else r.summary
    return False, f"Did not reproduce ({r.verdict.value}). {detail}"


def selftest(live: bool = True) -> tuple[bool, list, str]:
    """Scan the local lab and apply the release gate."""
    from xvenom.lab.gate import evaluate
    from xvenom.lab.server import LabServer, templates

    lab = LabServer().start()
    try:
        tpls = templates(lab.base)
        opts = JobOptions(rate=50, global_rate=100, concurrency=6, browser_pages=4, timeout=10, notify=False,
                          scope_include=[f"127.0.0.1:{lab.port}"], scope_label="lab")
        meta = jobs.create_job(tpls, opts, label=f"self-test · xvenom lab {lab.base}", source="list",
                               meta_extra={"total_targets": len(tpls), "unique_targets": len(tpls)})
        ps = load_payload_set()
        est = estimate(tpls, len(ps.cases), opts.rate)
        meta.total_points = int(est["points"])
        meta.test_cases = len(ps.cases)
        jobs.save_meta(meta)
        if live:
            from xvenom.ui.render import config_block
            console().print(config_block(meta, est))
            console().print()
        run_foreground(meta.id, live=live)
        results = list(jobs.iter_results(meta.id))
        rows, ok = evaluate(results)
        return ok, rows, meta.id
    finally:
        lab.stop()


def gate_table(rows: list) -> Table:
    t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="label")
    t.add_column("", no_wrap=True)
    t.add_column("endpoint", no_wrap=True)
    t.add_column("param", style="accent", no_wrap=True)
    t.add_column("expected", no_wrap=True)
    t.add_column("got", no_wrap=True)
    t.add_column("note", style="muted", overflow="fold")
    from xvenom.ui.theme import VERDICT_STYLE
    for g in rows:
        mark = "[ok]PASS[/]" if g.passed else "[bad]FAIL[/]"
        got_style = VERDICT_STYLE.get(g.got, "bad")
        t.add_row(mark, g.path, g.param, g.expect, f"[{got_style}]{g.got}[/]", escape(g.note))
    return t
