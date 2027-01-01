"""Delivery: can a third party make a victim's browser trigger the finding?

Observed, never inferred: xvenom serves an attacker page from its own loopback server (a
different site from the target), opens it in a fresh browser with no cookies, and lets that
page link to or auto-submit the request. Delivery is proven only if the token fires."""

from __future__ import annotations

import html
import json
import secrets
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Literal, cast
from urllib.parse import parse_qsl, urlsplit

from xvenom.browser import BrowserPool
from xvenom.models import Delivery, InjectionPoint, RequestTemplate
from xvenom.net import HttpEngine

DeliveryKind = Literal["link", "cross-site form", "not deliverable", "not tested"]
CSRF_HINTS = ("csrf", "xsrf", "authenticity_token", "_token", "requestverificationtoken", "anti-forgery", "nonce")
STANDARD_HEADERS = {"user-agent", "accept", "accept-language", "accept-encoding", "content-type", "cookie", "origin",
                    "referer", "cache-control", "pragma", "connection", "upgrade-insecure-requests", "dnt",
                    "priority", "te", "host", "content-length", "if-none-match", "if-modified-since"}


class AttackerServer:
    """Serves one-off pages on 127.0.0.1. Only xvenom's own PoC pages; nothing else."""

    def __init__(self) -> None:
        self.pages: dict[str, str] = {}
        pages = self.pages

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                key = self.path.strip("/").split("?")[0]
                body = pages.get(key)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                data = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Referrer-Policy", "unsafe-url")
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args: object) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True  # Chromium keep-alive sockets must not hold up shutdown
        self.server.block_on_close = False
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def host_for(self, target_url: str) -> str:
        """A host on a different site from the target (127.0.0.1 and localhost are different sites)."""
        h = (urlsplit(target_url).hostname or "").lower()
        return "localhost" if h in ("127.0.0.1", "0.0.0.0") else "127.0.0.1"

    def publish(self, html_text: str, target_url: str) -> str:
        key = secrets.token_hex(6)
        self.pages[key] = html_text
        return f"http://{self.host_for(target_url)}:{self.port}/{key}"

    def origin_for(self, target_url: str) -> str:
        return f"http://{self.host_for(target_url)}:{self.port}"


def link_page(url: str) -> str:
    u = html.escape(url, quote=True)
    j = json.dumps(url)
    return (f"<!doctype html><title>xvenom PoC</title><p>Opening <a href=\"{u}\">{u}</a></p>"
            f"<script>location.href = {j};</script>")


def form_page(url: str, fields: list[tuple[str, str]], enctype: str = "application/x-www-form-urlencoded") -> str:
    inputs = "".join(f'<input type="hidden" name="{html.escape(k, True)}" value="{html.escape(v, True)}">'
                     for k, v in fields)
    return (f"<!doctype html><title>xvenom PoC</title>"
            f"<form id=\"f\" method=\"POST\" action=\"{html.escape(url, True)}\" enctype=\"{enctype}\">{inputs}</form>"
            f"<script>document.getElementById('f').submit();</script>")


def json_text_plain_fields(body: str) -> list[tuple[str, str]] | None:
    """A text/plain form body is 'name=value'. Split a JSON object so that the result stays valid
    JSON: name = '{...,"xvpad":"', value = '"}'  ->  {...,"xvpad":"="}."""
    try:
        data = json.loads(body)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    s = json.dumps(data, ensure_ascii=False)
    if not s.endswith("}"):
        return None
    head = s[:-1] + (', ' if len(data) else '') + '"xvpad":"'
    return [(head, '"}')]


def csrf_names(point_names: list[str]) -> list[str]:
    return [n for n in point_names if any(h in n.lower() for h in CSRF_HINTS)]


@dataclass
class DeliveryResult:
    delivery: Delivery
    reproduced: bool  # the token fired again during the delivery check
    poc_html: str | None = None
    not_tested: list[str] = field(default_factory=list)
    loads: int = 0  # browser navigations + requests this check sent to the target


class DeliveryChecker:
    def __init__(self, browser: BrowserPool, http: HttpEngine, has_cookies: bool) -> None:
        self.browser = browser
        self.http = http
        self.has_cookies = has_cookies
        self.server = AttackerServer()

    def close(self) -> None:
        self.server.close()

    def build_page(self, req: RequestTemplate, drop: set[str] | None = None) -> tuple[str | None, str, str]:
        """Return (html, kind, note). kind: link | cross-site form | none."""
        drop = drop or set()
        if req.method == "GET" and not req.body:
            return link_page(req.url), "link", ""
        ct = req.content_type
        if req.method == "POST" and (ct in ("application/x-www-form-urlencoded", "") and req.body is not None
                                     and not req.body.lstrip().startswith(("{", "["))):
            pairs = [(k, v) for k, v in parse_qsl(req.body or "", keep_blank_values=True) if k not in drop]
            return form_page(req.url, pairs), "cross-site form", "form-encoded"
        if req.method == "POST" and ct == "text/plain":
            return form_page(req.url, [(req.body or "", "")], "text/plain"), "cross-site form", "text/plain"
        if req.method == "POST" and ("json" in ct or (req.body or "").lstrip().startswith("{")):
            body = req.body or ""
            if drop:
                try:
                    obj = json.loads(body)
                    for d in drop:
                        obj.pop(d, None)
                    body = json.dumps(obj, ensure_ascii=False)
                except (ValueError, AttributeError):
                    pass
            fields = json_text_plain_fields(body)
            if fields is None:
                return None, "none", "JSON body is not an object"
            return form_page(req.url, fields, "text/plain"), "cross-site form", "JSON sent as text/plain"
        return None, "none", f"{req.method} with Content-Type {ct or 'none'} cannot be sent by a cross-site form"

    async def check(self, req_full: RequestTemplate, token: int, known: set[int], point: InjectionPoint,
                    all_points: list[InjectionPoint], label: str) -> DeliveryResult:
        loads = [0]
        res = await self._check(req_full, token, known, point, all_points, label, loads)
        res.loads = loads[0]
        return res

    async def _check(self, req_full: RequestTemplate, token: int, known: set[int], point: InjectionPoint,
                     all_points: list[InjectionPoint], label: str, loads: list[int]) -> DeliveryResult:
        csrf = set(csrf_names([p.name for p in all_points if p.location != "json" or len(p.path) == 1]))
        custom_headers = [h.name for h in req_full.headers if h.name.lower() not in STANDARD_HEADERS]
        page, kind, note = self.build_page(req_full, drop=csrf)
        if page is None:
            return DeliveryResult(Delivery(kind="not deliverable", text=f"{note}. A page on another site cannot "
                                           "make a victim's browser send this request.",
                                           victim_session=""), reproduced=False)
        url = self.server.publish(page, req_full.url)
        origin = self.server.origin_for(req_full.url)
        # 1) logged-out third-party victim
        loads[0] += 1
        r = await self.browser.confirm(req_full, token, known_tokens=known, session=False, start_url=url,
                                       allow_origin=origin, label=label)
        has_cookies = bool(req_full.header("cookie"))
        session_note = ("Fires for a logged-out visitor." if has_cookies
                        else "No session cookies were supplied for this request.")
        if r.fired and r.origin.lower() == _origin(req_full.url):
            how = "" if r.how in ("", "on load") else f" The victim must interact: the token fired {r.how} on the injected element."
            text = self._fired_text(kind, note, token, r.origin) + how
            return DeliveryResult(Delivery(kind=cast(DeliveryKind, kind), text=text, victim_session=session_note), reproduced=True,
                                  poc_html=page)
        # 2) logged-in victim (session cookie as SameSite=Lax, the browser default)
        if has_cookies:
            loads[0] += 1
            r2 = await self.browser.confirm(req_full, token, known_tokens=known, session=False, lax_cookies=True,
                                            start_url=url, allow_origin=origin, label=label)
            if r2.fired and r2.origin.lower() == _origin(req_full.url):
                text = self._fired_text(kind, note, token, r2.origin) + \
                    " It needs the victim to be logged in."
                return DeliveryResult(
                    Delivery(kind=cast(DeliveryKind, kind), text=text,
                             victim_session="Fires only with a session (your cookies, set as SameSite=Lax)."),
                    reproduced=True, poc_html=page,
                    not_tested=["Whether the real session cookie is SameSite=Strict, which would stop this delivery."])
        # 3) explain why it did not deliver
        reasons: list[str] = []
        if csrf:
            reasons.append(f"the PoC omitted {', '.join(sorted(csrf))}, which another site cannot know; "
                           "the request likely needs a valid CSRF token")
        if note == "JSON sent as text/plain":
            loads[0] += 1
            st = await self._text_plain_status(req_full)
            reasons.append(f"a form on another site cannot send application/json; the same body sent as text/plain "
                           f"{st}")
        if custom_headers:
            reasons.append(f"the original request carried headers another site cannot send ({', '.join(custom_headers)})")
        if has_cookies and not reasons:
            reasons.append("it did not fire without your session, and not with your cookies set as SameSite=Lax")
        if r.error:
            return DeliveryResult(Delivery(kind="not tested", text=f"The cross-site check failed: {r.error}."),
                                  reproduced=False)
        why = ("; ".join(reasons) + ".") if reasons else \
            "a page on another origin sent the same request in a fresh browser and the token did not fire."
        return DeliveryResult(Delivery(kind="not deliverable", text=f"Not deliverable cross-site: {why}",
                                       victim_session=session_note if not has_cookies else
                                       "Did not fire for a logged-out visitor."),
                              reproduced=False, poc_html=page)

    @staticmethod
    def _fired_text(kind: str, note: str, token: int, origin: str) -> str:
        if kind == "link":
            return (f"Link. A page on another origin opened the PoC URL in a fresh browser; "
                    f"token {token} fired in {origin}.")
        extra = f" ({note})" if note else ""
        return (f"Cross-site form{extra}. A page on another origin auto-submitted the request in a fresh browser; "
                f"token {token} fired in {origin}.")

    async def _text_plain_status(self, req: RequestTemplate) -> str:
        alt = req.model_copy(deep=True)
        alt.headers = [h for h in alt.headers if h.name.lower() != "content-type"]
        from xvenom.models import Header
        alt.headers.append(Header(name="Content-Type", value="text/plain"))
        res = await self.http.send(alt)
        if res.error:
            return f"failed ({res.error})"
        return f"was answered with status {res.status}"


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower()
