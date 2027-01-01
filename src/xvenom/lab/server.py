"""xvenom lab: one vulnerable endpoint per claimed context, and safe endpoints that must stay clean.

Binds to 127.0.0.1 only. Every endpoint is listed in ENDPOINTS with the verdict the release gate
expects, so `xvenom selftest` and the integration test can check the scanner against it."""

from __future__ import annotations

import html
import json
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

CSRF_TOKEN = "lab-csrf-7f3a91"
SESSION = "lab-session-1"


@dataclass
class Endpoint:
    path: str
    param: str
    expect: str  # VULNERABLE | LEAD | NOT VULNERABLE | BLOCKED | ERROR
    context: str
    method: str = "GET"
    body: str | None = None  # template body with {v} for the parameter value
    content_type: str | None = None
    cookie: str | None = None
    note: str = ""
    extra_params: dict[str, str] = field(default_factory=dict)


ENDPOINTS: list[Endpoint] = [
    # ---------------------------------------------------------------- vulnerable (one per context)
    Endpoint("/v/html", "q", "VULNERABLE", "html", note="raw in HTML text"),
    Endpoint("/v/attr-dq", "q", "VULNERABLE", "attr-dq", note='only < and > encoded, " raw'),
    Endpoint("/v/attr-sq", "q", "VULNERABLE", "attr-sq", note="only < and > encoded, ' raw"),
    Endpoint("/v/attr-uq", "q", "VULNERABLE", "attr-uq", note="unquoted attribute, < > encoded"),
    Endpoint("/v/js-dq", "q", "VULNERABLE", "js-dq", note='JS "string", < > encoded, quotes raw'),
    Endpoint("/v/js-sq", "q", "VULNERABLE", "js-sq", note="JS 'string', < > encoded, quotes raw"),
    Endpoint("/v/js-tpl", "q", "VULNERABLE", "js-tpl", note="JS template literal"),
    Endpoint("/v/js-code", "q", "VULNERABLE", "js-code", note="bare JS expression"),
    Endpoint("/v/script-break", "q", "VULNERABLE", "script", note='quotes escaped, < raw: </script> breaks out'),
    Endpoint("/v/comment", "q", "VULNERABLE", "comment", note="inside an HTML comment"),
    Endpoint("/v/title", "q", "VULNERABLE", "rcdata", note="inside <title>"),
    Endpoint("/v/textarea", "q", "VULNERABLE", "rcdata", note="inside <textarea>"),
    Endpoint("/v/href", "url", "VULNERABLE", "attr-url", note="javascript: in href, needs a click"),
    Endpoint("/v/form", "comment", "VULNERABLE", "html", method="POST", body="comment={v}&lang=en",
             content_type="application/x-www-form-urlencoded", note="POST form, cross-site form delivery"),
    Endpoint("/v/json", "title", "VULNERABLE", "html", method="POST", body='{{"title": {v}, "lang": "en"}}',
             content_type="application/json", note="JSON body, also accepts text/plain"),
    Endpoint("/v/session", "q", "VULNERABLE", "html", cookie=f"session={SESSION}",
             note="needs a session cookie; Lax cookie travels on a top-level GET"),
    Endpoint("/v/json-strict", "title", "LEAD", "html", method="POST", body='{{"title": {v}}}',
             content_type="application/json", note="rejects non-JSON Content-Type: not deliverable cross-site"),
    Endpoint("/v/csrf", "comment", "LEAD", "html", method="POST", body=f"csrf_token={CSRF_TOKEN}&comment={{v}}",
             content_type="application/x-www-form-urlencoded", note="needs a CSRF token: not deliverable"),
    # ---------------------------------------------------------------- safe (must never be CONFIRMED / PAYLOAD INTACT)
    Endpoint("/s/html", "q", "NOT VULNERABLE", "html", note="HTML-escaped"),
    Endpoint("/s/attr-dq", "q", "NOT VULNERABLE", "attr-dq", note="attribute-escaped"),
    Endpoint("/s/attr-sq", "q", "NOT VULNERABLE", "attr-sq", note="attribute-escaped"),
    Endpoint("/s/js", "q", "NOT VULNERABLE", "js-dq", note="HTML-safe JSON in script"),
    Endpoint("/s/json", "q", "NOT VULNERABLE", "non-html", note="application/json response"),
    Endpoint("/s/text", "q", "NOT VULNERABLE", "non-html", note="text/plain + nosniff"),
    Endpoint("/s/textarea", "q", "NOT VULNERABLE", "rcdata", note="escaped inside <textarea>"),
    Endpoint("/s/title", "q", "NOT VULNERABLE", "rcdata", note="escaped inside <title>"),
    Endpoint("/s/comment", "q", "NOT VULNERABLE", "comment", note="'--' and '>' neutralised"),
    Endpoint("/s/href", "url", "NOT VULNERABLE", "attr-url", note="scheme allow-list; others become ./relative"),
    Endpoint("/s/strip", "q", "NOT VULNERABLE", "html", note="< > \" ' removed"),
    Endpoint("/s/encoded-js", "q", "NOT VULNERABLE", "js-dq", note="every non-alphanumeric char \\xNN-escaped"),
    # ---------------------------------------------------------------- mitigated / filtered / scope
    Endpoint("/m/csp", "q", "LEAD", "html", note="raw, but CSP script-src 'none' stops it"),
    Endpoint("/w/waf", "q", "BLOCKED", "html", note="WAF answers 403 to < > \" '"),
    Endpoint("/x/redirect", "q", "ERROR", "-", note="redirects out of scope: must not be followed"),
]


def _page(title: str, body: str, head: str = "") -> str:
    return (f"<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>{title}</title>\n{head}"
            f"<style>body{{font:15px/1.5 system-ui,sans-serif;margin:2rem;color:#111}}</style>\n</head>\n<body>\n"
            f"<header><b>xvenom lab</b> · <a href=\"/\">index</a></header>\n{body}\n</body>\n</html>\n")


def _ltgt(v: str) -> str:
    return v.replace("<", "&lt;").replace(">", "&gt;")


def _js_hex(v: str) -> str:
    return "".join(c if c.isalnum() else f"\\x{ord(c):02x}" if ord(c) < 256 else f"\\u{ord(c):04x}" for c in v)


def _safe_json(v: str) -> str:
    return json.dumps(v).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render(path: str, q: dict[str, str], body_params: dict[str, str], cookies: dict[str, str], ctype: str,
           raw_body: str) -> tuple[int, dict[str, str], str]:
    """Return (status, headers, body) for one lab request."""
    H = {"Content-Type": "text/html; charset=utf-8"}
    v = q.get("q", "")
    if path == "/":
        rows = "".join(f"<tr><td>{e.method}</td><td><a href=\"{e.path}?{e.param}=test\">{e.path}</a></td>"
                       f"<td>{e.param}</td><td>{e.expect}</td><td>{html.escape(e.note)}</td></tr>" for e in ENDPOINTS)
        return 200, H, _page("xvenom lab", f"<h1>xvenom lab</h1><table border=1 cellpadding=4>"
                                           f"<tr><th>method</th><th>path</th><th>param</th><th>gate</th>"
                                           f"<th>note</th></tr>{rows}</table>")
    if path == "/lab.json":
        return 200, {"Content-Type": "application/json"}, json.dumps([e.__dict__ for e in ENDPOINTS], indent=1)
    # ---------------- vulnerable
    if path == "/v/html":
        return 200, H, _page("Search", f"<h2>Results for {v}</h2>\n<p>No results.</p>")
    if path == "/v/attr-dq":
        return 200, H, _page("Search", f'<form><input name="q" value="{_ltgt(v)}"><button>Go</button></form>')
    if path == "/v/attr-sq":
        return 200, H, _page("Search", f"<form><input name='q' value='{_ltgt(v)}'><button>Go</button></form>")
    if path == "/v/attr-uq":
        return 200, H, _page("Search", f"<form><input name=q value={_ltgt(v)}><button>Go</button></form>")
    if path == "/v/js-dq":
        return 200, H, _page("Search", f'<script>\nvar search = "{_ltgt(v)}";\ndocument.title = search;\n</script>')
    if path == "/v/js-sq":
        return 200, H, _page("Search", f"<script>\nvar search = '{_ltgt(v)}';\ndocument.title = search;\n</script>")
    if path == "/v/js-tpl":
        return 200, H, _page("Search", f"<script>\nvar search = `{_ltgt(v)}`;\ndocument.title = search;\n</script>")
    if path == "/v/js-code":
        return 200, H, _page("Search", f"<script>\nvar page = {_ltgt(v) or 1};\n</script>")
    if path == "/v/script-break":
        esc = v.replace("\\", "\\\\").replace('"', '\\"')
        return 200, H, _page("Search", f'<script>\nvar search = "{esc}";\n</script>')
    if path == "/v/comment":
        return 200, H, _page("Search", f"<!-- debug: query={v} -->\n<p>Search page</p>")
    if path == "/v/title":
        return 200, H, _page(f"Results for {v}", "<p>Search page</p>")
    if path == "/v/textarea":
        return 200, H, _page("Feedback", f"<form><textarea name=q>{v}</textarea></form>")
    if path == "/v/href":
        u = q.get("url", "")
        return 200, H, _page("Profile", f'<p>Website: <a id="site" href="{u.replace(chr(34), "&quot;")}">visit</a></p>')
    if path == "/v/form":
        if body_params:
            return 200, H, _page("Comment", f"<p>Thanks! Your comment:</p><div>{body_params.get('comment', '')}</div>")
        return 200, H, _page("Comment", '<form method="POST"><input name="comment"><button>Send</button></form>')
    if path in ("/v/json", "/v/json-strict"):
        if path == "/v/json-strict" and ctype != "application/json":
            return 415, H, _page("Error", "<p>Content-Type must be application/json</p>")
        try:
            data = json.loads(raw_body or "{}")
        except ValueError:
            return 400, H, _page("Error", "<p>Invalid JSON</p>")
        title = data.get("title", "") if isinstance(data, dict) else ""
        return 200, H, _page("Post", f"<article><h1>{title}</h1></article>")
    if path == "/v/session":
        if cookies.get("session") != SESSION:
            return 401, H, _page("Login", "<p>Please log in.</p>")
        return 200, H, _page("Account", f"<p>Welcome back. Your search: {v}</p>")
    if path == "/v/csrf":
        if not body_params:
            return 200, H, _page("Comment", f'<form method="POST"><input type="hidden" name="csrf_token" '
                                           f'value="{CSRF_TOKEN}"><input name="comment"><button>Send</button></form>')
        if body_params.get("csrf_token") != CSRF_TOKEN:
            return 403, H, _page("Error", "<p>Invalid CSRF token.</p>")
        return 200, H, _page("Comment", f"<div>{body_params.get('comment', '')}</div>")
    # ---------------- safe
    if path == "/s/html":
        return 200, H, _page("Search", f"<h2>Results for {html.escape(v)}</h2>")
    if path == "/s/attr-dq":
        return 200, H, _page("Search", f'<input name="q" value="{html.escape(v, quote=True)}">')
    if path == "/s/attr-sq":
        return 200, H, _page("Search", f"<input name='q' value='{html.escape(v, quote=True)}'>")
    if path == "/s/js":
        return 200, H, _page("Search", f"<script>\nvar search = {_safe_json(v)};\n</script>")
    if path == "/s/json":
        return 200, {"Content-Type": "application/json"}, json.dumps({"query": v, "results": []}, ensure_ascii=False)
    if path == "/s/text":
        return 200, {"Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff"}, \
            f"You searched for: {v}\n"
    if path == "/s/textarea":
        return 200, H, _page("Feedback", f"<textarea>{html.escape(v)}</textarea>")
    if path == "/s/title":
        return 200, H, _page(f"Results for {html.escape(v)}", "<p>Search page</p>")
    if path == "/s/comment":
        return 200, H, _page("Search", f"<!-- debug: query={v.replace('--', '').replace('>', '&gt;')} -->")
    if path == "/s/href":
        u = q.get("url", "")
        if ":" in u.split("/")[0] and not u.lower().startswith(("http://", "https://")):
            u = "./" + u
        return 200, H, _page("Profile", f'<a href="{html.escape(u, quote=True)}">visit</a>')
    if path == "/s/strip":
        clean = "".join(c for c in v if c not in "<>\"'")
        return 200, H, _page("Search", f"<h2>Results for {clean}</h2>")
    if path == "/s/encoded-js":
        return 200, H, _page("Search", f'<script>\nvar search = "{_js_hex(v)}";\n</script>')
    # ---------------- mitigated / filtered / scope
    if path == "/m/csp":
        return 200, {**H, "Content-Security-Policy": "script-src 'none'; object-src 'none'"}, \
            _page("Search", f"<h2>Results for {v}</h2>")
    if path == "/w/waf":
        if any(c in v for c in "<>\"'") or "alert" in v.lower():
            return 403, H, _page("403 Forbidden", "<h1>Request blocked</h1><p>Request blocked by web application "
                                                  "firewall.</p>")
        return 200, H, _page("Search", f"<h2>Results for {v}</h2>")
    if path == "/x/redirect":
        return 302, {**H, "Location": f"https://out-of-scope.invalid/search?q={v}"}, ""
    return 404, H, _page("Not found", "<p>Not found</p>")


class _Handler(BaseHTTPRequestHandler):
    server_version = "xvenom-lab/1"

    def _handle(self) -> None:
        parts = urlsplit(self.path)
        q = {k: vs[0] for k, vs in parse_qs(parts.query, keep_blank_values=True).items()}
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        body_params: dict[str, str] = {}
        if raw and ctype == "application/x-www-form-urlencoded":
            body_params = {k: vs[0] for k, vs in parse_qs(raw, keep_blank_values=True).items()}
        cookies: dict[str, str] = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, _, val = part.strip().partition("=")
                cookies[k] = val
        status, headers, body = render(parts.path, q, body_params, cookies, ctype, raw)
        data = body.encode("utf-8")
        self.send_response(status)
        for k, val in headers.items():
            self.send_header(k, val)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = _handle  # noqa: N815
    do_POST = _handle  # noqa: N815
    do_HEAD = _handle  # noqa: N815

    def log_message(self, *args: object) -> None:
        return


class LabServer:
    def __init__(self, port: int = 0) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.block_on_close = False
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread: threading.Thread | None = None

    def start(self) -> LabServer:
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def serve_forever(self) -> None:
        self.httpd.serve_forever()


def templates(base: str):
    """Request templates for every lab endpoint (what the self-test scans)."""
    from urllib.parse import quote

    from xvenom.models import Header, RequestTemplate

    out = []
    for e in ENDPOINTS:
        headers = []
        if e.cookie:
            headers.append(Header(name="Cookie", value=e.cookie))
        if e.method == "GET":
            out.append(RequestTemplate(method="GET", url=f"{base}{e.path}?{e.param}=test", headers=headers))
        else:
            if e.content_type == "application/json":
                body = e.body.format(v=json.dumps("test")) if e.body else ""
            else:
                body = (e.body or "").format(v=quote("test"))
            headers.append(Header(name="Content-Type", value=e.content_type or "application/x-www-form-urlencoded"))
            out.append(RequestTemplate(method=e.method, url=f"{base}{e.path}", headers=headers, body=body))
    return out


def expected(base: str) -> dict[tuple[str, str], Endpoint]:
    """(path, parameter label) -> endpoint, for gate checks."""
    return {(e.path, e.param): e for e in ENDPOINTS}
