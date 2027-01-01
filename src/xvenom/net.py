"""HTTP engine: per-host rate limits, back-off, scope-checked redirects, evidence capture."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from http.cookiejar import CookieJar
from urllib.parse import urljoin, urlsplit

import httpx

from xvenom import __version__
from xvenom.models import Header, JobOptions, RequestTemplate
from xvenom.request import to_raw_http
from xvenom.scope import Scope

MAX_BODY = 3_000_000
DEFAULT_UA = f"Mozilla/5.0 (compatible; xvenom/{__version__}; authorized security testing)"


class Cancelled(Exception):
    pass


class _NullJar(CookieJar):
    """Responses must not leak cookies into later test cases: state stays exactly as configured."""

    def extract_cookies(self, response, request):
        return None

    def set_cookie(self, cookie):
        return None


@dataclass
class HttpResult:
    request: RequestTemplate
    raw_request: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    url: str = ""
    error: str | None = None  # timeout | reset | connect | proxy | rate-limited | out-of-scope | other
    error_detail: str = ""
    redirect_dropped: str | None = None
    elapsed: float = 0.0

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None


class HostLimiter:
    """Token-spacing limiter: at most `rate` requests/second per host, `global_rate` in total."""

    def __init__(self, rate: float, global_rate: float) -> None:
        self.interval = 1.0 / max(rate, 0.1)
        self.g_interval = 1.0 / max(global_rate, 0.1)
        self._next: dict[str, float] = defaultdict(float)
        self._pause: dict[str, float] = defaultdict(float)
        self._g_next = 0.0
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._g_lock = asyncio.Lock()

    async def wait(self, host: str) -> None:
        loop = asyncio.get_running_loop()
        async with self._locks[host]:
            now = loop.time()
            t = max(now, self._next[host], self._pause[host])
            self._next[host] = t + self.interval
        if t > now:
            await asyncio.sleep(t - now)
        async with self._g_lock:
            now = loop.time()
            g = max(now, self._g_next)
            self._g_next = g + self.g_interval
        if g > now:
            await asyncio.sleep(g - now)

    def pause(self, host: str, seconds: float) -> None:
        loop = asyncio.get_running_loop()
        self._pause[host] = max(self._pause[host], loop.time() + seconds)


class HttpEngine:
    def __init__(self, scope: Scope, opts: JobOptions,
                 on_log: Callable[[str, str], None] | None = None,
                 cancelled: Callable[[], bool] | None = None) -> None:
        self.scope = scope
        self.opts = opts
        self.on_log = on_log or (lambda level, msg: None)
        self.cancelled = cancelled or (lambda: False)
        self.limiter = HostLimiter(opts.rate, opts.global_rate)
        self.requests = 0
        self.dropped: list[str] = []
        verify = not (opts.insecure or opts.proxy)
        self.client = httpx.AsyncClient(
            follow_redirects=False,
            verify=verify,
            proxy=opts.proxy,
            timeout=httpx.Timeout(opts.timeout, connect=min(opts.timeout, 10.0)),
            cookies=httpx.Cookies(_NullJar()),
            headers={"User-Agent": opts.user_agent or DEFAULT_UA,
                     "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
        )

    async def close(self) -> None:
        await self.client.aclose()

    def effective_headers(self, tpl: RequestTemplate) -> list[Header]:
        """Template headers + configured headers (configured wins) + configured cookies."""
        merged: dict[str, Header] = {h.name.lower(): h for h in tpl.headers}
        for h in self.opts.headers:
            merged[h.name.lower()] = h
        if self.opts.cookies:
            existing = merged.get("cookie")
            if existing and self.opts.cookies in existing.value:
                value = existing.value
            else:
                value = f"{existing.value}; {self.opts.cookies}" if existing else self.opts.cookies
            merged["cookie"] = Header(name="Cookie", value=value)
        return list(merged.values())

    def full_request(self, tpl: RequestTemplate) -> RequestTemplate:
        new = tpl.model_copy(deep=True)
        new.headers = self.effective_headers(tpl)
        return new

    async def send(self, tpl: RequestTemplate, max_redirects: int = 5) -> HttpResult:
        req = self.full_request(tpl)
        result = HttpResult(request=req, raw_request=to_raw_http(req))
        allowed, why = self.scope.check(req.url)
        if not allowed:
            result.error, result.error_detail = "out-of-scope", why
            self.dropped.append(req.url)
            self.on_log("warn", f"out of scope, not sent: {req.url} ({why})")
            return result
        current = req
        start = time.monotonic()
        for _hop in range(max_redirects + 1):
            resp = await self._send_once(current, result)
            if resp is None:
                break
            if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                nxt = urljoin(current.url, resp.headers["location"])
                ok, why = self.scope.check(nxt)
                if not ok:
                    result.redirect_dropped = nxt
                    self.dropped.append(nxt)
                    self.on_log("warn", f"redirect to out-of-scope URL dropped: {nxt} ({why})")
                    self._fill(result, resp)
                    break
                method = current.method
                body = current.body
                if resp.status_code == 303 or (resp.status_code in (301, 302) and method == "POST"):
                    method, body = "GET", None
                headers = current.headers
                if urlsplit(nxt).netloc != urlsplit(current.url).netloc:
                    headers = [h for h in headers if h.name.lower() not in ("cookie", "authorization")]
                current = RequestTemplate(method=method, url=nxt, headers=headers, body=body)
                continue
            self._fill(result, resp)
            break
        result.elapsed = time.monotonic() - start
        return result

    @staticmethod
    def _fill(result: HttpResult, resp: httpx.Response) -> None:
        result.status = resp.status_code
        hdrs: dict[str, str] = {}
        for k, v in resp.headers.multi_items():
            k = k.lower()
            hdrs[k] = f"{hdrs[k]}\n{v}" if k in hdrs else v
        result.headers = hdrs
        try:
            text = resp.text
        except (UnicodeDecodeError, LookupError):
            text = resp.content.decode("utf-8", errors="replace")
        result.text = text[:MAX_BODY]
        result.url = str(resp.url)

    async def _send_once(self, req: RequestTemplate, result: HttpResult) -> httpx.Response | None:
        host = urlsplit(req.url).netloc.lower()
        attempts_transport = 0
        attempts_throttle = 0
        while True:
            if self.cancelled():
                raise Cancelled()
            await self.limiter.wait(host)
            self.requests += 1
            try:
                resp = await self.client.request(
                    req.method, req.url,
                    headers=[(h.name, h.value) for h in req.headers],
                    content=req.body.encode("utf-8") if req.body is not None else None,
                )
            except httpx.TimeoutException as e:
                kind, detail = "timeout", str(e) or "request timed out"
            except httpx.ProxyError as e:
                kind, detail = "proxy", str(e)
            except (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError) as e:
                kind, detail = "reset", str(e) or "connection closed by the server"
            except httpx.ConnectError as e:
                msg = str(e)
                kind = "reset" if "reset" in msg.lower() else "connect"
                detail = msg or "connection failed"
            except httpx.HTTPError as e:
                kind, detail = "other", str(e)
            else:
                if resp.status_code in (429, 503) and attempts_throttle < 4:
                    attempts_throttle += 1
                    delay = _retry_after(resp.headers.get("retry-after"), 2.0 * (2 ** (attempts_throttle - 1)))
                    self.limiter.pause(host, delay)
                    self.on_log("warn", f"{host} answered {resp.status_code}; backing off {delay:.0f}s")
                    continue
                if resp.status_code == 429:
                    result.error, result.error_detail = "rate-limited", "429 Too Many Requests after back-off"
                    self._fill(result, resp)
                    return None
                return resp
            attempts_transport += 1
            if attempts_transport <= 1 and kind in ("timeout", "connect", "reset"):
                await asyncio.sleep(1.0)
                continue
            result.error, result.error_detail = kind, detail
            return None


def _retry_after(value: str | None, default: float) -> float:
    if value:
        try:
            return min(max(float(value), 1.0), 30.0)
        except ValueError:
            pass
    return min(default, 30.0)
