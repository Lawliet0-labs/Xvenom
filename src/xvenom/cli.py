"""xvenom command line. No arguments opens the interactive menu; subcommands are for scripts."""

from __future__ import annotations

import asyncio
import shutil
import sys
from pathlib import Path

import typer
from rich import box
from rich.markup import escape
from rich.table import Table

from xvenom import __version__, config, jobs
from xvenom.launch import UserError
from xvenom.ui.theme import console

app = typer.Typer(add_completion=False, rich_markup_mode=None, pretty_exceptions_enable=False,
                  context_settings={"help_option_names": ["-h", "--help"]},
                  help="xvenom: browser-confirmed reflected XSS assessment for bug bounty hunters.")
payloads_app = typer.Typer(help="List and validate payload files.", no_args_is_help=True)
program_app = typer.Typer(help="Program profiles: scope, headers, cookies, rate.", no_args_is_help=True)
app.add_typer(payloads_app, name="payloads")
app.add_typer(program_app, name="program")


def _fail(msg: str, code: int = 2) -> None:
    console().print(f"[bad]✗[/] {escape(msg)}")
    raise typer.Exit(code)


def _job(job: str | None) -> jobs.JobMeta:
    try:
        return jobs.resolve_job(job)
    except FileNotFoundError as e:
        _fail(str(e))
        raise


@app.callback(invoke_without_command=True)
def root(ctx: typer.Context,
         version: bool = typer.Option(False, "--version", "-V", help="Show the version and exit.")) -> None:
    if version:
        console().print(f"xvenom {__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        from xvenom.ui.menu import run_menu
        run_menu()


# ------------------------------------------------------------------------------------------- scan
@app.command(help="Scan a URL, a list of URLs (-l) or a raw request (-r).")
def scan(
    url: str | None = typer.Argument(None, help="Target URL with parameters, e.g. https://shop.example.com/search?q=1"),
    list_file: str | None = typer.Option(None, "-l", "--list", help="File with one URL per line ('-' = stdin)."),
    request_file: str | None = typer.Option(None, "-r", "--request", help="Raw HTTP request saved from Burp/Caido."),
    header: list[str] = typer.Option([], "-H", "--header", help="Extra header 'Name: value' (repeatable)."),
    cookie: str | None = typer.Option(None, "-c", "--cookie", help="Cookie header value."),
    proxy: str | None = typer.Option(None, "--proxy", help="Proxy URL, e.g. http://127.0.0.1:8080"),
    rate: float | None = typer.Option(None, "--rate", help="Requests per second per host (default 10)."),
    scope_file: str | None = typer.Option(None, "-s", "--scope", help="Scope file (include/exclude, wildcards)."),
    include: list[str] = typer.Option([], "--include", help="Scope include rule (repeatable)."),
    exclude: list[str] = typer.Option([], "--exclude", help="Scope exclude rule (repeatable)."),
    program: str | None = typer.Option(None, "-p", "--program", help="Use a saved program profile."),
    payloads: list[str] = typer.Option([], "--payloads", help="Custom payload file or bundled list name, e.g. xsspollygots (repeatable)."),
    payloads_only: bool = typer.Option(False, "--payloads-only", help="Use only the --payloads files."),
    fast: bool = typer.Option(False, "--fast", help="Built-in test cases only; skip the bundled xss.txt list."),
    all_cases: bool = typer.Option(False, "--all", help="Run every test case, not only those matching the context."),
    exhaustive: bool = typer.Option(False, "--exhaustive", help="Keep testing a parameter after it is confirmed."),
    no_browser: bool = typer.Option(False, "--no-browser", help="No Chromium: results stop at PAYLOAD INTACT."),
    no_delivery: bool = typer.Option(False, "--no-delivery", help="Skip the cross-site delivery check."),
    background: bool = typer.Option(False, "-b", "--bg", help="Start in the background and print the job id."),
    foreground: bool = typer.Option(False, "--fg", help="Run inside this process (Docker/CI)."),
    yes: bool = typer.Option(False, "-y", "--yes", help="Start without the confirmation prompt."),
    insecure: bool = typer.Option(False, "-k", "--insecure", help="Do not verify TLS certificates."),
    timeout: float = typer.Option(15.0, "--timeout", help="Request timeout in seconds."),
    concurrency: int = typer.Option(6, "--concurrency", help="Parameters tested in parallel."),
    http: bool = typer.Option(False, "--http", help="Use http:// for a raw request without a full URL."),
    no_dedupe: bool = typer.Option(False, "--no-dedupe", help="Test duplicate host+path+parameter sets."),
    no_notify: bool = typer.Option(False, "--no-notify", help="No desktop notification when done."),
    user_agent: str | None = typer.Option(None, "-A", "--user-agent", help="User-Agent header."),
    json_out: bool = typer.Option(False, "--json", help="Run in this process and print JSON results to stdout."),
    output: str | None = typer.Option(None, "-o", "--output", help="Also append each VULNERABLE link + payload to "
                                      "this file as it is found (it is always saved in the job folder too)."),
) -> None:
    from xvenom import launch

    try:
        launch.ensure_notice(yes or json_out)
        templates, label, source = launch.read_targets(url, list_file, request_file, "http" if http else "https")
        opts = launch.build_options(headers=header, cookie=cookie, proxy=proxy, rate=rate, scope_file=scope_file,
                                    include=include, exclude=exclude, program=program, payload_files=payloads,
                                    payloads_only=payloads_only, all_cases=all_cases, exhaustive=exhaustive,
                                    browser=not no_browser, delivery=not no_delivery, insecure=insecure,
                                    timeout=timeout, concurrency=concurrency, dedupe=not no_dedupe,
                                    notify=not no_notify and not json_out, user_agent=user_agent, fast=fast,
                                    output=output)
        if json_out:
            planned = launch.plan_job(templates, opts, label, source)
            assert planned
            meta, _ = planned
            from xvenom.engine import run_job
            from xvenom.export import to_json
            asyncio.run(run_job(meta.id))
            sys.stdout.write(to_json(jobs.load_meta(meta.id), list(jobs.iter_results(meta.id))) + "\n")
            return
        from xvenom.ui.banner import print_banner
        print_banner()
        planned = launch.plan_job(templates, opts, label, source)
        assert planned
        meta, est = planned
        launch.start(meta, est, yes=yes, background=background, foreground=foreground)
    except UserError as e:
        _fail(str(e))


# ------------------------------------------------------------------------------------------- jobs
@app.command(help="Progress of a job (latest if omitted). --live re-opens the live view.")
def status(job: str | None = typer.Argument(None), live: bool = typer.Option(False, "--live")) -> None:
    from xvenom.ui.render import status_panel

    m = _job(job)
    if live and m.status in ("running", "queued"):
        from xvenom.ui.live import follow
        follow(m.id, from_start=True)
        return
    console().print(status_panel(m))


@app.command(name="jobs", help="List jobs.")
def jobs_cmd(limit: int = typer.Option(20, "-n", help="How many to show.")) -> None:
    from xvenom.ui.render import jobs_table

    ms = [m for m in jobs.list_jobs() if m.source != "retest"][:limit]
    if not ms:
        console().print("[muted]No jobs yet. Start one with: xvenom scan <url>[/]")
        return
    console().print(jobs_table(ms))


@app.command(help="Results of a job, grouped by domain.")
def results(job: str | None = typer.Argument(None), all_rows: bool = typer.Option(False, "--all"),
            json_out: bool = typer.Option(False, "--json")) -> None:
    m = _job(job)
    rs = list(jobs.iter_results(m.id))
    if json_out:
        from xvenom.export import to_json
        sys.stdout.write(to_json(m, rs) + "\n")
        return
    from xvenom.ui.render import print_report, results_by_domain
    console().print(results_by_domain(m, rs, show_all=all_rows))
    console().print()
    print_report(m, rs)


@app.command(help="Details of a finding (e.g. a91c-1), or every test case run on a parameter: show <job> <param>.")
def show(target: str = typer.Argument(...), param: str | None = typer.Argument(None)) -> None:
    from xvenom.ui.render import finding_detail, point_detail

    if param is None and "-" in target:
        try:
            f = jobs.find_finding(target)
        except FileNotFoundError as e:
            _fail(str(e))
            return
        console().print(finding_detail(f))
        return
    m = _job(target)
    rs = [r for r in jobs.iter_results(m.id) if param is None or r.parameter == param]
    if not rs:
        _fail(f"no tested parameter '{param}' in job {m.id}")
    for r in rs:
        console().print(point_detail(r))
        console().print()


@app.command(help="Re-run a finding's test case to check a fix.")
def retest(finding: str = typer.Argument(..., help="Finding id, e.g. a91c-1")) -> None:
    from xvenom import launch

    try:
        ok, msg = launch.retest(finding)
    except (UserError, FileNotFoundError) as e:
        _fail(str(e))
        return
    style = "verdict.vulnerable" if ok else "verdict.not"
    console().print(f"[{style}]{'STILL VULNERABLE' if ok else 'NOT REPRODUCED'}[/]  {escape(msg)}")


@app.command(help="Export a report: --md (default), --json or --jsonl.")
def export(job: str | None = typer.Argument(None), md: bool = typer.Option(False, "--md"),
           json_fmt: bool = typer.Option(False, "--json"), jsonl: bool = typer.Option(False, "--jsonl"),
           output: str | None = typer.Option(None, "-o", "--output", help="File to write ('-' = stdout)."),
           no_redact: bool = typer.Option(False, "--no-redact", help="Keep cookies and auth headers.")) -> None:
    from xvenom.export import to_json, to_jsonl, to_markdown

    m = _job(job)
    rs = list(jobs.iter_results(m.id))
    if json_fmt:
        text, ext = to_json(m, rs, not no_redact), "json"
    elif jsonl:
        text, ext = to_jsonl(m, rs, not no_redact), "jsonl"
    else:
        text, ext = to_markdown(m, rs, not no_redact), "md"
    if output == "-":
        sys.stdout.write(text)
        return
    out = Path(output or f"xvenom-{m.id}.{ext}")
    out.write_text(text, encoding="utf-8")
    console().print(f"[ok]✓[/] wrote {escape(str(out.resolve()))}" + ("" if not no_redact else
                                                                     "  [warn](not redacted)[/]"))


@app.command(help="Cancel a running job.")
def cancel(job: str = typer.Argument(...)) -> None:
    m = _job(job)
    if m.status not in ("running", "queued"):
        console().print(f"[muted]Job {m.id} is {m.status}; nothing to cancel.[/]")
        return
    jobs.request_cancel(m.id)
    console().print(f"[warn]Cancelling job {m.id}[/] [dim]· in-flight requests finish first[/]")


@app.command(help="Resume an interrupted or cancelled job; already tested parameters are skipped.")
def resume(job: str = typer.Argument(...), background: bool = typer.Option(False, "-b", "--bg"),
           foreground: bool = typer.Option(False, "--fg")) -> None:
    from xvenom import launch
    from xvenom.ui.live import follow

    m = _job(job)
    if m.status in ("running", "queued"):
        _fail(f"job {m.id} is still {m.status}")
    jobs.clear_cancel(m.id)
    if foreground:
        launch.run_foreground(m.id, resume=True)
        return
    jobs.spawn_worker(m.id, resume=True)
    if background:
        console().print(f"[accent]↳[/] Resumed job [key]{m.id}[/] in the background.")
        return
    follow(m.id, from_start=False)


@app.command(help="Worker log and engine messages of a job.")
def logs(job: str | None = typer.Argument(None), tail: int = typer.Option(60, "-n")) -> None:
    from xvenom.ui.render import log_line

    m = _job(job)
    evs = [e for e in jobs.EventTail(m.id).read() if e.get("type") == "log"]
    for e in evs[-tail:]:
        console().print(log_line(e))
    wl = jobs.job_dir(m.id) / "worker.log"
    if wl.is_file() and wl.stat().st_size:
        console().print(f"[dim]── worker.log ({wl})[/]")
        lines = wl.read_text(encoding="utf-8", errors="replace").splitlines()[-tail:]
        console().print(escape("\n".join(lines)))
    if not evs and not (wl.is_file() and wl.stat().st_size):
        console().print("[muted]No log messages.[/]")


# ------------------------------------------------------------------------------------------- payloads
@payloads_app.command("list", help="Payload sources a scan would use; --full lists every test case.")
def payloads_list(files: list[str] = typer.Argument(None), builtin: bool = typer.Option(True, "--builtin/--no-builtin"),
                  default_list: bool = typer.Option(True, "--default-list/--fast", help="Include bundled xss.txt."),
                  full: bool = typer.Option(False, "--full", help="List every test case."),
                  contexts: bool = typer.Option(False, "--contexts", help="Show target contexts.")) -> None:
    from xvenom.payloads import bundled_lists, load_payload_set

    paths = list(files or []) + [f for f in config.saved_payload_files() if f not in (files or [])]
    try:
        ps = load_payload_set(builtin, paths, default_list)
    except (OSError, ValueError) as e:
        _fail(str(e))
        return
    shown = ps.cases if full else [c for c in ps.cases if c.source == "built-in"]
    t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="label")
    t.add_column("id", style="accent", no_wrap=True)
    if contexts:
        t.add_column("contexts", style="muted", overflow="fold")
    t.add_column("payload", overflow="fold")
    t.add_column("source", style="dim", no_wrap=True)
    for c in shown:
        row = [c.id] + ([", ".join(c.contexts)] if contexts else []) + [
            escape(c.payload) + ("" if c.instrumented else "  [warn](no token)[/]"), c.source]
        t.add_row(*row)
    if shown:
        console().print(t)
    by_src: dict[str, list[int]] = {}
    for c in ps.cases:
        key = "built-in" if c.source == "built-in" else c.source.split(":")[0].split("#")[0]
        v = by_src.setdefault(key, [0, 0])
        v[0] += 1
        v[1] += 0 if c.instrumented else 1
    for src, (n, un) in by_src.items():
        console().print(f"  [key]{n:>5}[/] {escape(src)}" + (f" [dim]({un} without a token: PAYLOAD INTACT at most)[/]"
                                                            if un else ""))
    console().print(f"  [dim]{len(ps.cases)} test cases in run order · {ps.duplicates} duplicate(s) dropped · "
                    f"bundled lists: {', '.join(p.name for p in bundled_lists())}"
                    + ("" if full else " · --full to list all") + "[/]")


@payloads_app.command("validate", help="Check a custom payload file before using it.")
def payloads_validate(file: str = typer.Argument(...)) -> None:
    from xvenom.payloads import load_custom

    try:
        cases, warnings = load_custom(file)
    except (OSError, ValueError, KeyError, TypeError) as e:
        _fail(f"{file}: {e}")
        return
    ok = sum(1 for c in cases if c.instrumented)
    console().print(f"[ok]✓[/] {len(cases)} test case(s) · {ok} can be CONFIRMED · "
                    f"{len(cases) - ok} can reach PAYLOAD INTACT at most")
    for w in warnings:
        console().print(f"  [warn]![/] {escape(w)}")
    for c in cases[:12]:
        console().print(f"  [accent]{c.id}[/]  {escape(c.payload)}")
    if len(cases) > 12:
        console().print(f"  [dim]… {len(cases) - 12} more[/]")


@payloads_app.command("add", help="Copy a payload file into ~/.xvenom/payloads/ so every scan loads it.")
def payloads_add(file: str = typer.Argument(...)) -> None:
    from xvenom.payloads import load_custom

    src = Path(file).expanduser()
    try:
        cases, _ = load_custom(src)
    except (OSError, ValueError, KeyError, TypeError) as e:
        _fail(f"{file}: {e}")
        return
    dst = config.payloads_dir() / src.name
    shutil.copyfile(src, dst)
    console().print(f"[ok]✓[/] added {len(cases)} test case(s): {escape(str(dst))}")


# ------------------------------------------------------------------------------------------- programs
@program_app.command("list", help="Saved program profiles.")
def program_list() -> None:
    active = config.load_settings().active_program
    names = config.list_programs()
    if not names:
        console().print("[muted]No programs. Create one: xvenom program create <name> --scope scope.txt[/]")
        return
    for n in names:
        mark = "[ok]●[/]" if n == active else "[dim]○[/]"
        console().print(f"{mark} {escape(n)}")


@program_app.command("create", help="Create or update a program profile.")
def program_create(
    name: str = typer.Argument(...),
    scope_file: str | None = typer.Option(None, "-s", "--scope"),
    include: list[str] = typer.Option([], "--include"),
    exclude: list[str] = typer.Option([], "--exclude"),
    header: list[str] = typer.Option([], "-H", "--header"),
    cookie: str | None = typer.Option(None, "-c", "--cookie"),
    rate: float = typer.Option(10.0, "--rate"),
    proxy: str | None = typer.Option(None, "--proxy"),
    payloads: list[str] = typer.Option([], "--payloads"),
    use: bool = typer.Option(True, "--use/--no-use", help="Make it the active program."),
) -> None:
    from xvenom.launch import parse_headers
    from xvenom.scope import load_scope_file

    if scope_file:
        try:
            load_scope_file(scope_file)
        except (OSError, ValueError) as e:
            _fail(f"scope file: {e}")
    try:
        hdrs = {h.name: h.value for h in parse_headers(header)}
    except UserError as e:
        _fail(str(e))
        return
    prog = config.Program(name=name, scope_file=str(Path(scope_file).resolve()) if scope_file else None,
                          include=include, exclude=exclude, headers=hdrs, cookies=cookie, rate=rate, proxy=proxy,
                          payload_files=[str(Path(p).resolve()) for p in payloads])
    p = config.save_program(prog)
    if use:
        s = config.load_settings()
        s.active_program = name
        config.save_settings(s)
    console().print(f"[ok]✓[/] saved {escape(str(p))}" + ("  [dim](active)[/]" if use else ""))


@program_app.command("use", help="Set the active program ('none' to clear).")
def program_use(name: str = typer.Argument(...)) -> None:
    s = config.load_settings()
    if name.lower() == "none":
        s.active_program = None
    else:
        try:
            config.load_program(name)
        except FileNotFoundError as e:
            _fail(str(e))
        s.active_program = name
    config.save_settings(s)
    console().print(f"[ok]✓[/] active program: {escape(s.active_program or 'none')}")


@program_app.command("show", help="Show a program profile (cookies masked).")
def program_show(name: str | None = typer.Argument(None)) -> None:
    n = name or config.load_settings().active_program
    if not n:
        _fail("no active program")
        return
    try:
        p = config.load_program(n)
    except FileNotFoundError as e:
        _fail(str(e))
        return
    g = Table.grid(padding=(0, 2))
    g.add_column(style="label")
    g.add_column()
    g.add_row("name", escape(p.name))
    g.add_row("scope file", escape(p.scope_file or "-"))
    g.add_row("include", escape(", ".join(p.include) or "-"))
    g.add_row("exclude", escape(", ".join(p.exclude) or "-"))
    g.add_row("headers", escape(", ".join(f"{k}: {'***' if k.lower() == 'authorization' else v}"
                                         for k, v in p.headers.items()) or "-"))
    g.add_row("cookies", "set (hidden)" if p.cookies else "-")
    g.add_row("rate", f"{p.rate:g} req/s per host")
    g.add_row("proxy", escape(p.proxy or "-"))
    g.add_row("payload files", escape(", ".join(p.payload_files) or "-"))
    console().print(g)


# ------------------------------------------------------------------------------------------- setup
async def _browser_check() -> str | None:
    """Launch headless Chromium once and run a script in it. Returns an error message, or None."""
    from playwright.async_api import async_playwright

    try:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page()
            await page.set_content("<p id=t></p><script>document.getElementById('t').textContent = 6 * 7</script>")
            got = await page.text_content("#t")
            console().print("[dim]closing Chromium…[/]")
            await browser.close()
        return None if got == "42" else f"Chromium started but did not run JavaScript (got {got!r})"
    except Exception as e:  # noqa: BLE001 - shown to the user as is
        return str(e).strip() or repr(e)


@app.command(help="Download the Chromium build xvenom uses and check that it starts. Run once after installing.")
def setup(
    with_deps: bool = typer.Option(False, "--with-deps",
                                   help="Linux: also install Chromium's system libraries (uses sudo)."),
    check: bool = typer.Option(True, "--check/--no-check", help="Launch Chromium once to confirm it works."),
) -> None:
    import subprocess

    # The same interpreter xvenom runs in, so a pipx install gets a browser matching its own Playwright.
    # --only-shell: xvenom only runs headless, so the full desktop Chromium (~700 MB on disk) is not needed.
    cmd = [sys.executable, "-m", "playwright", "install", "--only-shell"] + (["--with-deps"] if with_deps else []) \
        + ["chromium"]
    console().print("[key]1/2[/] downloading headless Chromium for Playwright (once)…")
    rc = subprocess.call(cmd)
    if rc != 0:
        _fail("Chromium download failed (output above). Check your connection or proxy, then run "
              "xvenom setup again.", rc)
    if not check:
        console().print("[ok]✓[/] Chromium installed.")
        return
    console().print("[key]2/2[/] starting headless Chromium once…")
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    err = asyncio.run(_browser_check())
    if err:
        first = err.splitlines()[0]
        hint = (" On Linux, install its system libraries with: xvenom setup --with-deps"
                if sys.platform.startswith("linux") else "")
        _fail(f"Chromium is installed but did not start: {first}.{hint}", 1)
    console().print("[ok]✓[/] Chromium works. Next: [key]xvenom selftest[/] scans the local lab "
                    "(a couple of minutes) to check the whole tool.")


# ------------------------------------------------------------------------------------------- lab
@app.command(help="Run the local lab (127.0.0.1 only) to try xvenom safely.")
def lab(port: int = typer.Option(8765, "--port")) -> None:
    from xvenom.lab.server import ENDPOINTS, LabServer
    from xvenom.ui.banner import print_banner

    print_banner(compact=True)
    try:
        srv = LabServer(port)
    except OSError as e:
        _fail(f"cannot bind 127.0.0.1:{port}: {e}")
        return
    console().print(f"[ok]●[/] lab listening on [key]{srv.base}[/]  [dim]({len(ENDPOINTS)} endpoints · Ctrl+C to stop)[/]")
    console().print(f"[dim]try:[/] xvenom scan \"{srv.base}/v/attr-dq?q=test\"")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.httpd.server_close()


@app.command(help="Scan the built-in lab and check the release gate.")
def selftest(quiet: bool = typer.Option(False, "-q", "--quiet")) -> None:
    from xvenom import launch
    from xvenom.ui.banner import print_banner

    if not quiet:
        print_banner()
    ok, rows, jid = launch.selftest(live=not quiet)
    console().print()
    console().print(launch.gate_table(rows))
    passed = sum(1 for r in rows if r.passed)
    style = "verdict.vulnerable" if ok else "verdict.not"
    console().print(f"[{style}]{'GATE PASSED' if ok else 'GATE FAILED'}[/]  {passed}/{len(rows)} checks · job {jid}")
    raise typer.Exit(0 if ok else 1)


@app.command(name="_worker", hidden=True)
def worker(job: str = typer.Argument(...), resume_: bool = typer.Option(False, "--resume")) -> None:
    from xvenom.engine import run_job

    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    asyncio.run(run_job(job, resume=resume_))


def main() -> None:
    try:
        app(prog_name="xvenom")
    except KeyboardInterrupt:
        console().print("\n[muted]Interrupted.[/]")
        raise SystemExit(130) from None


if __name__ == "__main__":
    main()
