"""Headless Chromium confirmation. CONFIRMED only when this test case's token fires in the target origin.

The browser always loads the real HTTP response (the request goes out from Chromium; for POST
the navigation is rewritten in flight), so Content-Type, X-Content-Type-Options and CSP headers
apply exactly as they would for a victim. Responses are never injected with set_content()."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:  # Playwright is imported when the browser starts, not when the CLI loads
    from playwright.async_api import Browser, Playwright, Route

from xvenom.models import RequestTemplate
from xvenom.scope import Scope

HOOK_JS = r"""
(() => {
  if (window.__xvenomHooked) return;
  try { Object.defineProperty(window, '__xvenomHooked', {value: true}); } catch (e) {}
  const send = (kind, arg) => {
    try { window.__xvenomReport({kind, arg: String(arg), origin: String(self.origin), href: String(location.href),
                                 top: window === window.top}); } catch (e) {}
  };
  for (const fn of ['alert', 'confirm', 'prompt', 'print']) {
    try {
      const wrapped = function (...a) {
        let v = a.length ? a[0] : '';
        if (Array.isArray(v)) v = v.join('');
        send(fn, v);
        return fn === 'confirm' ? true : (fn === 'prompt' ? '' : undefined);
      };
      Object.defineProperty(window, fn, {value: wrapped, writable: true, configurable: true});
    } catch (e) {}
  }
  document.addEventListener('securitypolicyviolation',
    (e) => send('csp', (e.effectiveDirective || e.violatedDirective) + ' ' + (e.blockedURI || '')), true);
})();
"""

FIND_HITS_JS = r"""
(tok) => {
  let n = 0;
  for (const el of document.querySelectorAll('*')) {
    for (const a of el.attributes) {
      if (a.name !== 'data-xvenom-hit' && a.value.includes(tok)) {
        el.setAttribute('data-xvenom-hit', String(n)); n++; break;
      }
    }
    if (n >= 5) break;
  }
  return n;
}
"""

OVERLAY_JS = r"""
(text) => {
  const d = document.createElement('div');
  d.textContent = text;
  d.setAttribute('style', 'position:fixed;top:0;left:0;right:0;z-index:2147483647;background:#111;color:#7CFC9A;' +
    'font:600 13px/1.6 Consolas,Menlo,monospace;padding:8px 14px;border-bottom:3px solid #22c55e');
  (document.body || document.documentElement).appendChild(d);
}
"""

SKIP_HEADERS = {"host", "content-length", "cookie", "connection", "accept-encoding", "transfer-encoding"}


@dataclass
class ConfirmResult:
    fired: bool = False
    origin: str = ""
    frame_url: str = ""
    how: str = ""  # on load | after focus | after hover | after click
    csp_violations: list[str] = field(default_factory=list)
    csp_header: str | None = None
    other_tokens: list[int] = field(default_factory=list)
    unattributed: list[str] = field(default_factory=list)  # dialogs with no token at all
    error: str | None = None
    screenshot: bytes | None = None
    status: int | None = None
    blocked_requests: list[str] = field(default_factory=list)
    final_url: str = ""


def parse_cookie_header(value: str) -> list[tuple[str, str]]:
    out = []
    for part in value.split(";"):
        if "=" in part:
            k, _, v = part.strip().partition("=")
            if k:
                out.append((k.strip(), v.strip()))
    return out


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower()


class BrowserPool:
    def __init__(self, scope: Scope, pages: int = 3, proxy: str | None = None, insecure: bool = False,
                 user_agent: str | None = None, timeout: float = 15.0,
                 on_log: Callable[[str, str], None] | None = None, limiter: object | None = None) -> None:
        self.scope = scope
        self.limiter = limiter  # net.HostLimiter: browser requests to target hosts count against --rate
        self.proxy = proxy
        self.insecure = insecure or bool(proxy)
        self.user_agent = user_agent
        self.timeout_ms = int(timeout * 1000)
        self.sem = asyncio.Semaphore(max(1, pages))
        self.on_log = on_log or (lambda level, msg: None)
        self._pw: Playwright | None = None
        self._browser: Browser | None = None
        self.loads = 0

    async def start(self) -> None:
        from playwright.async_api import async_playwright

        self._pw = await async_playwright().start()
        launch_args: dict = {"headless": True}
        if self.proxy:
            launch_args["proxy"] = {"server": self.proxy}
        self._browser = await self._pw.chromium.launch(**launch_args)
        # Warm-up: the first page of a fresh Chromium does not get focus in time for autofocus.
        ctx = await self._browser.new_context()
        page = await ctx.new_page()
        await page.goto("about:blank")
        await ctx.close()

    async def stop(self) -> None:
        try:
            if self._browser:
                await self._browser.close()
        finally:
            if self._pw:
                await self._pw.stop()

    async def confirm(self, req: RequestTemplate, token: int, *, known_tokens: set[int] | None = None,
                      session: bool = True, lax_cookies: bool = False, start_url: str | None = None,
                      allow_origin: str | None = None, interaction: bool = True, screenshot: bool = False,
                      label: str = "") -> ConfirmResult:
        """Load `req` (or `start_url`, an attacker page that leads to it) and watch for `token`.

        session=False: a fresh browser with no cookies or custom headers (a third-party victim).
        lax_cookies:   add the hunter's cookies as SameSite=Lax (the browser default) to model a
                       logged-in victim reached from another site."""
        assert self._browser is not None, "browser not started"
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import TimeoutError as PlaywrightTimeout
        known_tokens = known_tokens or set()
        res = ConfirmResult()
        target_origin = _origin(req.url)
        tok_re = re.compile(rf"(?<!\d){token}(?!\d)")
        other_re = re.compile(r"(?<!\d)(\d{5})(?!\d)")
        async with self.sem:
            self.loads += 1
            extra: dict[str, str] = {}
            if session and not start_url:
                extra = {h.name: h.value for h in req.headers if h.name.lower() not in SKIP_HEADERS}
                extra.pop("Content-Type", None)
                extra.pop("content-type", None)
            ctx = await self._browser.new_context(
                ignore_https_errors=self.insecure,
                user_agent=self.user_agent,
                extra_http_headers=extra or None,
                viewport={"width": 1280, "height": 800},
                service_workers="block",
            )
            try:
                cookie_hdr = req.header("cookie")
                if cookie_hdr and (session or lax_cookies):
                    cookies = []
                    for k, v in parse_cookie_header(cookie_hdr):
                        c = {"name": k, "value": v, "url": target_origin + "/"}
                        if lax_cookies:
                            c["sameSite"] = "Lax"
                        cookies.append(c)
                    try:
                        await ctx.add_cookies(cookies)  # type: ignore[arg-type]
                    except PlaywrightError as e:
                        self.on_log("warn", f"could not set cookies in the browser: {e}")
                await ctx.add_init_script(HOOK_JS)

                def on_report(source: dict, data: dict) -> None:
                    arg = str(data.get("arg", ""))
                    kind = data.get("kind")
                    if kind == "csp":
                        res.csp_violations.append(arg)
                        return
                    if tok_re.search(arg):
                        if not res.fired:
                            res.fired = True
                            res.origin = str(data.get("origin", ""))
                            res.frame_url = str(data.get("href", ""))
                    else:
                        others = [int(m) for m in other_re.findall(arg) if int(m) in known_tokens and int(m) != token]
                        for t in others:
                            if t not in res.other_tokens:
                                res.other_tokens.append(t)
                        if not others and len(res.unattributed) < 5:
                            res.unattributed.append(f"{kind}({arg[:60]})")

                await ctx.expose_binding("__xvenomReport", on_report)
                main_override = {"done": False}
                needs_override = (not start_url) and (req.method != "GET" or req.body is not None)

                async def on_route(route: Route) -> None:
                    request = route.request
                    url = request.url
                    if allow_origin and url.lower().startswith(allow_origin.lower()):
                        await route.continue_()
                        return
                    if not self.scope.allows(url):
                        res.blocked_requests.append(url)
                        await route.abort()
                        return
                    if self.limiter is not None:
                        await self.limiter.wait(urlsplit(url).netloc.lower())  # type: ignore[attr-defined]
                    if needs_override and not main_override["done"] and request.is_navigation_request():
                        main_override["done"] = True
                        headers = dict(request.headers)
                        ct = req.header("content-type")
                        if ct:
                            headers["content-type"] = ct
                        await route.continue_(method=req.method, post_data=req.body or "", headers=headers)
                        return
                    await route.continue_()

                await ctx.route("**/*", on_route)
                page = await ctx.new_page()
                await page.bring_to_front()

                def on_dialog(dialog) -> None:  # native dialog that bypassed the hook
                    msg = dialog.message or ""
                    if tok_re.search(msg) and not res.fired:
                        res.fired = True
                        res.origin = _origin(page.url)
                        res.frame_url = page.url
                    asyncio.ensure_future(dialog.dismiss())

                page.on("dialog", on_dialog)
                page.on("console", lambda m: res.csp_violations.append(m.text[:200])
                        if "Content Security Policy" in m.text else None)
                try:
                    resp = await page.goto(start_url or req.url, wait_until="load", timeout=self.timeout_ms)
                    if resp is not None and not start_url:
                        res.status = resp.status
                        res.csp_header = (await resp.all_headers()).get("content-security-policy")
                except PlaywrightTimeout:
                    self.on_log("warn", f"page load timed out ({label or req.url}); checking what ran")
                except PlaywrightError as e:
                    if not res.fired:
                        res.error = _short(str(e))
                if start_url:
                    # wait for the attacker page to hand over to the target
                    for _ in range(40):
                        if _origin(page.url) == target_origin:
                            break
                        await asyncio.sleep(0.1)
                    try:
                        await page.wait_for_load_state("load", timeout=self.timeout_ms)
                    except (PlaywrightTimeout, PlaywrightError):
                        pass
                await self._wait_fire(res, 1.5)
                if not res.fired and interaction and not res.error:
                    await self._interact(page, token, res)
                res.final_url = page.url
                if res.fired:
                    res.how = res.how or "on load"
                    if screenshot:
                        try:
                            await page.evaluate(OVERLAY_JS,
                                                f"xvenom · token {token} fired {res.how} · {label} · origin {res.origin}")
                            res.screenshot = await page.screenshot(type="png")
                        except PlaywrightError:
                            pass
            except PlaywrightError as e:
                if not res.fired:
                    res.error = _short(str(e))
            finally:
                await ctx.close()
        if res.fired and res.origin.lower() != target_origin:
            # executed, but not in the target origin (sandboxed frame, data: URL, other site)
            pass
        return res

    @staticmethod
    async def _wait_fire(res: ConfirmResult, seconds: float) -> None:
        steps = int(seconds / 0.1)
        for _ in range(steps):
            if res.fired:
                return
            await asyncio.sleep(0.1)

    async def _interact(self, page, token: int, res: ConfirmResult) -> None:
        """Focus, hover, then click elements that carry this token, recording which one fired it."""
        from playwright.async_api import Error as PlaywrightError
        try:
            n = await page.evaluate(FIND_HITS_JS, str(token))
        except PlaywrightError:
            return
        for i in range(int(n or 0)):
            loc = page.locator(f'[data-xvenom-hit="{i}"]').first
            for how, action in (("after focus", lambda lc: lc.focus(timeout=1500)),
                                ("after hover", lambda lc: lc.hover(timeout=1500, force=True)),
                                ("after click", lambda lc: lc.click(timeout=1500, force=True, no_wait_after=True))):
                try:
                    await action(loc)
                except PlaywrightError:
                    continue
                await self._wait_fire(res, 0.6)
                if res.fired:
                    res.how = how
                    return


def _short(msg: str) -> str:
    first = msg.strip().splitlines()[0] if msg.strip() else "browser error"
    return first[:160]
