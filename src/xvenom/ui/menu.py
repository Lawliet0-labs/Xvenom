"""Interactive mode: type `xvenom` once, then pick a numbered option or type any command."""

from __future__ import annotations

import os
import shlex
import time
from pathlib import Path

from prompt_toolkit import PromptSession
from prompt_toolkit.completion import Completer, Completion, PathCompleter, WordCompleter
from prompt_toolkit.formatted_text import FormattedText
from prompt_toolkit.history import FileHistory
from prompt_toolkit.styles import Style
from rich import box
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from xvenom import config, jobs
from xvenom.launch import UserError
from xvenom.ui.banner import print_banner
from xvenom.ui.theme import CYAN, DIM, GRAY, VIOLET, console

COMMANDS = ["scan", "status", "jobs", "results", "show", "retest", "export", "cancel", "resume", "logs",
            "payloads", "program", "lab", "selftest", "help", "menu", "clear", "exit"]
SUB = {"payloads": ["list", "validate", "add"], "program": ["list", "create", "use", "show"],
       "scan": ["-l", "-r", "-H", "-c", "--cookie", "--scope", "--program", "--payloads", "--payloads-only",
                "--rate", "--proxy", "--all", "--exhaustive", "--bg", "--yes", "--include", "--exclude", "--http"],
       "export": ["--md", "--json", "--jsonl", "-o", "--no-redact"], "status": ["--live"], "results": ["--all"]}

MENU = [
    ("1", "New scan", "single URL · URL list file · raw request"),
    ("2", "Jobs & progress", "running and finished scans; re-open a live view"),
    ("3", "Results", "results by domain · finding details"),
    ("4", "Retest a finding", "check whether a fix holds"),
    ("5", "Export a report", "Markdown · JSON · JSONL"),
    ("6", "Payload files", "list · validate · add custom payloads"),
    ("7", "Programs & settings", "scope · headers · cookies · rate"),
    ("8", "Self-test", "scan the local lab and check the release gate"),
]

STYLE = Style.from_dict({
    "brand": f"{CYAN} bold",
    "arrow": VIOLET,
    "sub": GRAY,
    "bottom-toolbar": f"bg:#0f172a {GRAY} noreverse",
    "tb.key": f"bg:#0f172a {CYAN}",
    "tb.dim": f"bg:#0f172a {DIM}",
    "completion-menu.completion": "bg:#1f2937 #e5e7eb",
    "completion-menu.completion.current": f"bg:{VIOLET} #ffffff",
})


class _CmdCompleter(Completer):
    def __init__(self) -> None:
        self.words = WordCompleter(COMMANDS + [m[0] for m in MENU], ignore_case=True)
        self.paths = PathCompleter(expanduser=True)

    def get_completions(self, document, complete_event):
        text = document.text_before_cursor
        parts = text.split()
        if len(parts) <= 1 and not text.endswith(" "):
            yield from self.words.get_completions(document, complete_event)
            return
        cmd = parts[0].lower()
        word = document.get_word_before_cursor(WORD=True)
        if word.startswith("-") or (cmd in SUB and len(parts) <= 2 and cmd in ("payloads", "program")):
            for opt in SUB.get(cmd, []):
                if opt.startswith(word):
                    yield Completion(opt, start_position=-len(word))
            return
        from prompt_toolkit.document import Document
        sub = Document(word, len(word))
        yield from self.paths.get_completions(sub, complete_event)


class _Toolbar:
    def __init__(self) -> None:
        self._cache = ("", 0.0)

    def __call__(self) -> FormattedText:
        text, t = self._cache
        if time.time() - t > 2.0:
            s = config.load_settings()
            try:
                n_running = sum(1 for m in jobs.list_jobs() if m.status in ("running", "queued"))
            except OSError:
                n_running = 0
            text = f"{s.active_program or 'none'}|{n_running}"
            self._cache = (text, time.time())
        prog, running = text.split("|")
        return FormattedText([
            ("class:tb.dim", " program "), ("class:tb.key", prog),
            ("class:tb.dim", "  │  running jobs "), ("class:tb.key", running),
            ("class:tb.dim", "  │  "), ("class:tb.key", "1-8"), ("class:tb.dim", " menu  "),
            ("class:tb.key", "m"), ("class:tb.dim", " show menu  "), ("class:tb.key", "h"),
            ("class:tb.dim", " help  "), ("class:tb.key", "0"), ("class:tb.dim", " exit "),
        ])


def show_menu() -> None:
    t = Table.grid(padding=(0, 2))
    t.add_column(style="key", no_wrap=True, justify="right")
    t.add_column(style="value", no_wrap=True, min_width=20)
    t.add_column(style="muted")
    for k, name, desc in MENU:
        t.add_row(k, name, desc)
    t.add_row("", "", "")
    t.add_row("h", "Help", "commands you can type here")
    t.add_row("0", "Exit", "")
    console().print(Panel(t, box=box.ROUNDED, border_style=DIM, padding=(0, 1), expand=False,
                          title="[accent2]menu[/]", title_align="left",
                          subtitle="[dim]or type a command, e.g. scan https://target/search?q=1[/]",
                          subtitle_align="left"))


def show_help() -> None:
    rows = [
        ("scan <url>", "scan one URL  ·  scan -l urls.txt  ·  scan -r request.txt"),
        ("status [job] [--live]", "progress of a job; --live re-opens the live view"),
        ("jobs", "list jobs"),
        ("results [job] [--all]", "results grouped by domain"),
        ("show <finding-id>", "full finding: delivery, evidence, remediation, reproduction"),
        ("show <job> <param>", "every test case run on a parameter"),
        ("retest <finding-id>", "re-run a finding's test case"),
        ("export [job] --md|--json|--jsonl", "write a report (cookies and auth redacted)"),
        ("cancel <job> · resume <job> · logs <job>", "job control"),
        ("payloads list|validate|add", "test cases and custom payload files"),
        ("program list|create|use|show", "program profiles"),
        ("lab · selftest", "local lab · release gate"),
    ]
    t = Table.grid(padding=(0, 3))
    t.add_column(style="key", no_wrap=True)
    t.add_column(style="muted")
    for a, b in rows:
        t.add_row(a, b)
    console().print(t)
    console().print("[dim]Every command also works outside this menu: xvenom <command> --help[/]")


def _save_crash() -> Path:
    """Write the current traceback to ~/.xvenom/crash.log so it can be sent with a bug report."""
    import platform
    import traceback

    from xvenom import __version__

    p = config.home() / "crash.log"
    with p.open("a", encoding="utf-8") as fh:
        fh.write(f"--- {time.strftime('%Y-%m-%d %H:%M:%S')} · xvenom {__version__} · Python "
                 f"{platform.python_version()} · {platform.platform()}\n")
        fh.write(traceback.format_exc() + "\n")
    return p


def _typer_errors() -> tuple[type[Exception], tuple[type[BaseException], ...]]:
    """(usage-error base, quiet exits) as raised by the installed typer.

    Recent typer bundles its own copy of click (typer._click) and no longer installs click, so
    `import click` fails in a clean pipx venv, and click's classes would not match typer's anyway.
    Taking them from typer works with old and new typer alike."""
    import typer

    base = next(c for c in typer.BadParameter.__mro__ if c.__name__ == "ClickException")
    return base, (typer.Abort, typer.Exit, SystemExit)


def _command_tokens(text: str) -> list[str]:
    """Parse exactly as run_command does so history filtering cannot disagree with execution."""
    posix = os.name != "nt"
    tokens = shlex.split(text, posix=posix)
    if not posix:
        tokens = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'" else t for t in tokens]
    if tokens and tokens[0].lower() == "xvenom":
        tokens = tokens[1:]
    return tokens


def _safe_for_history(text: str) -> bool:
    """Keep useful command history without persisting inputs that can contain credentials."""
    try:
        tokens = _command_tokens(text)
    except ValueError:
        return False
    if not tokens:
        return False
    command = tokens[0].lower()
    if command == "scan" or (command == "program" and len(tokens) > 1 and tokens[1].lower() == "create"):
        return False
    secret_options = {"-H", "--header", "-c", "--cookie", "--proxy"}
    for token in tokens:
        option = token.split("=", 1)[0]
        low = token.lower()
        if option in secret_options or (token.startswith("-H") and token != "-H"):
            return False
        if low.startswith(("authorization:", "proxy-authorization:", "cookie:")) or "://" in token:
            return False
    return True


class _CommandHistory(FileHistory):
    """File history that deliberately omits secret-bearing commands."""

    def store_string(self, string: str) -> None:
        if _safe_for_history(string):
            super().store_string(string)


def run_command(text: str) -> None:
    from xvenom.cli import app

    try:
        tokens = _command_tokens(text)
    except ValueError as e:
        raise UserError(f"could not parse the command: {e}") from e
    if not tokens:
        show_menu()
        return
    if tokens[0].lower() not in COMMANDS:
        raise UserError(f"unknown command '{tokens[0]}' · type h for help or a number from the menu")
    usage_error, quiet = _typer_errors()
    try:
        app(args=tokens, prog_name="xvenom", standalone_mode=False)
    except usage_error as e:
        e.show()  # type: ignore[attr-defined]
    except quiet:
        pass


class Menu:
    def __init__(self) -> None:
        hist = config.history_path()
        self.session: PromptSession = PromptSession(history=_CommandHistory(str(hist)), completer=_CmdCompleter(),
                                                    bottom_toolbar=_Toolbar(), style=STYLE,
                                                    complete_while_typing=False, reserve_space_for_menu=4)
        self.plain: PromptSession = PromptSession(style=STYLE)
        self.c = console()

    # -------------------------------------------------------------------- prompts
    def ask(self, label: str, default: str = "", path: bool = False) -> str:
        msg = FormattedText([("class:arrow", "  › "), ("class:sub", label + (f" [{default}]" if default else "")
                                                         + ": ")])
        try:
            ans = self.plain.prompt(msg, completer=PathCompleter(expanduser=True) if path else None,
                                    complete_while_typing=path)
        except EOFError:
            return ""
        return ans.strip() or default

    def choose(self, label: str, options: list[tuple[str, str]], default: str = "1") -> str:
        line = "   ".join(f"[key]{k}[/] {escape(v)}" for k, v in options)
        self.c.print(f"  [muted]{escape(label)}[/]  {line}")
        ans = self.ask("choice", default)
        if ans not in {k for k, _ in options}:
            raise UserError(f"'{ans}' is not one of {', '.join(k for k, _ in options)}")
        return ans

    def ask_payload_file(self) -> str | None:
        """Ask until the file reads as payloads, or Enter for the default payloads."""
        from xvenom.payloads import load_custom, resolve_payload_path

        while True:
            ans = self.ask("custom payload file, e.g. /tmp/xss.txt (Enter = default payloads)", path=True)
            if not ans:
                return None
            try:
                p = resolve_payload_path(ans)
                cases, _ = load_custom(p, summarize=True)
            except FileNotFoundError:
                self.c.print(f"    [bad]✗[/] not found: {escape(str(Path(ans).expanduser()))} "
                             "[dim]· type the path again, or Enter for the default payloads[/]")
                continue
            except (OSError, ValueError) as e:
                self.c.print(f"    [bad]✗[/] {escape(str(e))} [dim]· try another file, or Enter[/]")
                continue
            if not cases:
                self.c.print(f"    [bad]✗[/] no payloads in {escape(str(p))} "
                             "[dim]· one payload per line · try another file, or Enter[/]")
                continue
            self.c.print(f"    [ok]✓[/] {len(cases)} payloads from {escape(str(p))} [dim]· tried first on "
                         "every parameter, then the default payloads[/]")
            return str(p)

    def ask_output_file(self) -> str | None:
        from xvenom.hits import check_output

        while True:
            ans = self.ask("save VULNERABLE links to file, e.g. vulns.txt (Enter = job folder only)", path=True)
            if not ans:
                return None
            try:
                return check_output(ans)
            except ValueError as e:
                self.c.print(f"    [bad]✗[/] {escape(str(e))} [dim]· try again, or Enter[/]")

    # -------------------------------------------------------------------- actions
    def new_scan(self) -> None:
        from xvenom import launch

        kind = self.choose("Target", [("1", "single URL"), ("2", "file of URLs"), ("3", "raw request file")])
        url = lst = req = None
        if kind == "1":
            url = self.ask("URL with parameters (https://target/path?q=1)")
            if not url:
                raise UserError("no URL given")
        elif kind == "2":
            lst = self.ask("path to the URL list (one URL per line)", path=True)
            if not lst:
                raise UserError("no file given")
        else:
            req = self.ask("path to the raw request (saved from Burp/Caido)", path=True)
            if not req:
                raise UserError("no file given")
        s = config.load_settings()
        if s.active_program:
            self.c.print(f"  [muted]Using program[/] [key]{escape(s.active_program)}[/] [dim](scope, headers, rate)[/]")
        scheme = "https"
        if req:
            ans = self.ask("scheme if the request line has no full URL (https/http)", "https").lower()
            scheme = "http" if ans.startswith("http") and not ans.startswith("https") else "https"
        payload_file = self.ask_payload_file()
        output = self.ask_output_file()
        templates, label, source = launch.read_targets(url, lst, req, scheme)
        opts = launch.build_options(payload_files=[payload_file] if payload_file else None, output=output)
        self.c.print()
        planned = launch.plan_job(templates, opts, label, source)
        assert planned
        meta, est = planned
        launch.start(meta, est)

    def jobs_view(self) -> None:
        from xvenom.ui.live import follow
        from xvenom.ui.render import jobs_table, results_by_domain, status_panel

        ms = [m for m in jobs.list_jobs() if m.source != "retest"][:15]
        if not ms:
            self.c.print("  [muted]No jobs yet. Choose 1 to start a scan.[/]")
            return
        self.c.print(jobs_table(ms))
        jid = self.ask("job id to open (Enter = back)")
        if not jid:
            return
        m = jobs.resolve_job(jid)
        if m.status in ("running", "queued"):
            follow(m.id, from_start=True)
            return
        self.c.print(status_panel(m))
        self.c.print()
        self.c.print(results_by_domain(m, list(jobs.iter_results(m.id))))
        if m.status == "interrupted" and self.ask("resume it? (y/N)", "n").lower().startswith("y"):
            jobs.clear_cancel(m.id)
            jobs.spawn_worker(m.id, resume=True)
            follow(m.id, from_start=False)

    def results_view(self) -> None:
        from xvenom.ui.render import finding_detail, point_detail, print_report, results_by_domain

        jid = self.ask("job id (Enter = latest)")
        m = jobs.resolve_job(jid or None)
        rs = list(jobs.iter_results(m.id))
        self.c.print(results_by_domain(m, rs))
        self.c.print()
        print_report(m, rs)
        while True:
            sel = self.ask("finding id or parameter name for details (Enter = back)")
            if not sel:
                return
            if "-" in sel and sel.split("-")[0] == m.id:
                try:
                    self.c.print(finding_detail(jobs.find_finding(sel)))
                except FileNotFoundError as e:
                    self.c.print(f"  [bad]✗[/] {escape(str(e))}")
                continue
            matches = [r for r in rs if r.parameter == sel]
            if not matches:
                self.c.print(f"  [bad]✗[/] no finding or parameter '{escape(sel)}' in job {m.id}")
            for r in matches:
                self.c.print(point_detail(r))

    def retest_view(self) -> None:
        from xvenom import launch

        fid = self.ask("finding id (e.g. a91c-1)")
        if not fid:
            return
        ok, msg = launch.retest(fid)
        style = "verdict.vulnerable" if ok else "verdict.not"
        self.c.print(f"  [{style}]{'STILL VULNERABLE' if ok else 'NOT REPRODUCED'}[/]  {escape(msg)}")

    def export_view(self) -> None:
        jid = self.ask("job id (Enter = latest)")
        m = jobs.resolve_job(jid or None)
        fmt = self.choose("Format", [("1", "Markdown"), ("2", "JSON"), ("3", "JSONL")])
        flag = {"1": "--md", "2": "--json", "3": "--jsonl"}[fmt]
        ext = {"1": "md", "2": "json", "3": "jsonl"}[fmt]
        out = self.ask("output file", f"xvenom-{m.id}.{ext}", path=True)
        run_command(f'export {m.id} {flag} -o "{out}"' if os.name == "nt" else
                    f"export {m.id} {flag} -o {shlex.quote(out)}")

    def payloads_view(self) -> None:
        saved = config.saved_payload_files()
        self.c.print(f"  [muted]Built-in test cases plus {len(saved)} saved file(s) in[/] "
                     f"{escape(str(config.payloads_dir()))}")
        for f in saved:
            self.c.print(f"    [dim]•[/] {escape(f)}")
        ch = self.choose("Action", [("1", "list test cases"), ("2", "validate a file"), ("3", "add a file"),
                                    ("0", "back")], default="0")
        if ch == "1":
            run_command("payloads list --contexts")
        elif ch in ("2", "3"):
            p = self.ask("payload file (.txt one per line, or .yml)", path=True)
            if p:
                cmd = "validate" if ch == "2" else "add"
                run_command(f'payloads {cmd} "{p}"' if os.name == "nt" else f"payloads {cmd} {shlex.quote(p)}")

    def programs_view(self) -> None:
        run_command("program list")
        ch = self.choose("Action", [("1", "create / update"), ("2", "set active"), ("3", "show active"),
                                    ("4", "clear active"), ("0", "back")], default="0")
        if ch == "1":
            name = self.ask("program name")
            if not name:
                return
            scope = self.ask("scope file (include/exclude rules)", path=True)
            cookie = self.ask("Cookie header (Enter = none)")
            headers = []
            while True:
                h = self.ask("extra header 'Name: value' (Enter = done)")
                if not h:
                    break
                headers.append(h)
            rate = self.ask("requests per second per host", "10")
            from xvenom.launch import parse_headers
            from xvenom.scope import load_scope_file
            if scope:
                load_scope_file(scope)
            prog = config.Program(name=name, scope_file=os.path.abspath(os.path.expanduser(scope)) if scope else None,
                                  cookies=cookie or None,
                                  headers={h.name: h.value for h in parse_headers(headers)}, rate=float(rate))
            p = config.save_program(prog)
            s = config.load_settings()
            s.active_program = name
            config.save_settings(s)
            self.c.print(f"  [ok]✓[/] saved {escape(str(p))} [dim](active)[/]")
        elif ch == "2":
            run_command(f"program use {self.ask('program name')}")
        elif ch == "3":
            run_command("program show")
        elif ch == "4":
            run_command("program use none")

    def selftest_view(self) -> None:
        from xvenom import launch

        ok, rows, jid = launch.selftest(live=True)
        self.c.print()
        self.c.print(launch.gate_table(rows))
        passed = sum(1 for r in rows if r.passed)
        style = "verdict.vulnerable" if ok else "verdict.not"
        self.c.print(f"[{style}]{'GATE PASSED' if ok else 'GATE FAILED'}[/]  {passed}/{len(rows)} checks · job {jid}")

    # -------------------------------------------------------------------- loop
    def loop(self) -> None:
        actions = {"1": self.new_scan, "2": self.jobs_view, "3": self.results_view, "4": self.retest_view,
                   "5": self.export_view, "6": self.payloads_view, "7": self.programs_view, "8": self.selftest_view}
        show_menu()
        while True:
            try:
                text = self.session.prompt(FormattedText([("class:brand", "xvenom"), ("class:arrow", " › ")])).strip()
            except EOFError:
                break
            except KeyboardInterrupt:
                continue
            if not text:
                continue
            low = text.lower()
            if low in ("0", "exit", "quit", "q"):
                break
            try:
                if low in ("m", "menu"):
                    show_menu()
                elif low in ("h", "help", "?"):
                    show_help()
                elif low in ("clear", "cls"):
                    self.c.clear()
                    print_banner()
                    show_menu()
                elif low in actions:
                    actions[low]()
                else:
                    run_command(text)
            except UserError as e:
                self.c.print(f"  [bad]✗[/] {escape(str(e))}")
            except FileNotFoundError as e:
                self.c.print(f"  [bad]✗[/] {escape(str(e))}")
            except KeyboardInterrupt:
                self.c.print("  [muted]cancelled[/]")
            except Exception as e:  # noqa: BLE001 - a bug must not throw the hunter out of the menu
                self.c.print(f"  [bad]✗ unexpected error:[/] {escape(type(e).__name__)}: {escape(str(e))}")
                self.c.print(f"  [dim]details saved to {escape(str(_save_crash()))} · please report it[/]")
            self.c.print()
        self.c.print("[dim]bye.[/]")


def run_menu() -> None:
    from xvenom.launch import ensure_notice

    print_banner()
    try:
        ensure_notice()
    except UserError as e:
        console().print(f"[bad]✗[/] {escape(str(e))}")
        return
    Menu().loop()
