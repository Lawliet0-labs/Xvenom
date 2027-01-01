"""Run a job: enumerate parameters, assess them concurrently, stream events, save results."""

from __future__ import annotations

import asyncio
import itertools
import os
import time
import traceback
from collections import OrderedDict, defaultdict
from urllib.parse import urlsplit

from xvenom import jobs
from xvenom.analyze import PointAssessor, ScanContext
from xvenom.browser import BrowserPool
from xvenom.delivery import DeliveryChecker
from xvenom.hits import HitWriter, hit_event
from xvenom.models import InjectionPoint, JobOptions, PointResult, RequestTemplate, Verdict
from xvenom.net import Cancelled, HttpEngine
from xvenom.payloads import TokenPool, load_payload_set
from xvenom.request import dedupe_key, injection_points, point_key, url_without_values
from xvenom.scope import Scope, implicit_scope


def build_scope(opts: JobOptions, templates: list[RequestTemplate]) -> Scope:
    if opts.scope_include:
        return Scope(include=list(opts.scope_include), exclude=list(opts.scope_exclude),
                     label=opts.scope_label or "rules")
    return implicit_scope([t.url for t in templates])


def prepare_targets(templates: list[RequestTemplate], scope: Scope, dedupe: bool = True
                    ) -> tuple[list[RequestTemplate], dict[str, int], list[str]]:
    """Scope-check, dedupe (host + path + parameter names) and drop targets with no parameters."""
    stats = {"total": len(templates), "out_of_scope": 0, "duplicates": 0, "no_params": 0}
    dropped: list[str] = []
    seen: set[tuple[str, ...]] = set()
    out: list[RequestTemplate] = []
    for t in templates:
        ok, why = scope.check(t.url)
        if not ok:
            stats["out_of_scope"] += 1
            dropped.append(f"{t.url} ({why})")
            continue
        if not injection_points(t):
            stats["no_params"] += 1
            continue
        if dedupe:
            k = dedupe_key(t)
            if k in seen:
                stats["duplicates"] += 1
                continue
            seen.add(k)
        out.append(t)
    return out, stats, dropped


def interleave_points(templates: list[RequestTemplate]) -> list[tuple[RequestTemplate, InjectionPoint, list[InjectionPoint]]]:
    """Round-robin across hosts so one slow host does not hold the whole queue."""
    by_host: OrderedDict[str, list] = OrderedDict()
    for t in templates:
        pts = injection_points(t)
        host = urlsplit(t.url).netloc.lower()
        for p in pts:
            by_host.setdefault(host, []).append((t, p, pts))
    out: list[tuple[RequestTemplate, InjectionPoint, list[InjectionPoint]]] = []
    for group in itertools.zip_longest(*by_host.values()):
        out.extend(g for g in group if g is not None)
    return out


def estimate(templates: list[RequestTemplate], cases: int, rate: float) -> dict[str, float]:
    """Honest range: a parameter costs 1 request if not reflected, up to 2 + cases if every case runs."""
    per_host: dict[str, int] = defaultdict(int)
    points = 0
    for t in templates:
        n = len(injection_points(t))
        points += n
        per_host[urlsplit(t.url).netloc.lower()] += n
    busiest = max(per_host.values(), default=0)
    lo = points * 1
    hi = points * (2 + cases)
    return {"points": points, "hosts": len(per_host), "requests_min": lo, "requests_max": hi,
            "seconds_min": busiest * 1 / rate, "seconds_max": busiest * (2 + cases) / rate}


async def run_job(job_id: str, resume: bool = False) -> jobs.JobMeta:
    meta = jobs.load_meta(job_id)
    opts = meta.options
    events = jobs.EventWriter(job_id)
    jobs.clear_cancel(job_id)
    templates = jobs.load_targets(job_id)
    scope = Scope(include=meta.scope_include, exclude=meta.scope_exclude, label=meta.scope_label,
                  implicit=meta.scope_implicit) if meta.scope_include else build_scope(opts, templates)

    def log(level: str, msg: str) -> None:
        events.emit("log", level=level, msg=msg)

    last_check = [0.0, False]

    def cancelled() -> bool:
        now = time.monotonic()
        if now - last_check[0] > 0.5:
            last_check[0] = now
            last_check[1] = jobs.cancel_requested(job_id)
        return bool(last_check[1])

    meta.status = "running"
    meta.started = meta.started if (resume and meta.started) else time.time()
    meta.finished = None
    meta.error = None
    meta.pid = os.getpid()
    jobs.save_meta(meta)

    try:
        payloads = load_payload_set(opts.builtin_payloads, opts.payload_files, opts.default_list)
    except (OSError, ValueError) as e:
        return _fail(meta, events, f"payloads: {e}")
    for w in payloads.warnings:
        log("warn", w)
    meta.test_cases = len(payloads.cases)
    meta.payload_sources = payloads.sources

    done_keys: set[str] = set()
    counts: dict[str, int] = defaultdict(int)
    finding_n = 0
    requests_before = 0
    if resume:
        for r in jobs.iter_results(job_id):
            done_keys.add(r.point_key)
            counts[r.verdict.value] += 1
            finding_n += len(r.findings)
            requests_before += r.requests

    plan = interleave_points(templates)
    meta.total_points = len(plan)
    meta.done_points = len(done_keys)
    jobs.save_meta(meta)
    events.emit("start", points=len(plan), done=len(done_keys), targets=len(templates), resume=resume,
                test_cases=len(payloads.cases), scope=scope.describe())

    http = HttpEngine(scope, opts, on_log=log, cancelled=cancelled)
    browser: BrowserPool | None = None
    delivery: DeliveryChecker | None = None
    if opts.browser:
        browser = BrowserPool(scope, pages=opts.browser_pages, proxy=opts.proxy, insecure=opts.insecure,
                              user_agent=opts.user_agent, timeout=opts.timeout, on_log=log,
                              limiter=http.limiter)
        try:
            await browser.start()
        except Exception as e:  # noqa: BLE001 - surface any launch problem to the hunter
            await http.close()
            msg = str(e).strip().splitlines()[0] if str(e).strip() else repr(e)
            return _fail(meta, events, f"could not start headless Chromium: {msg}. "
                                       f"Run: xvenom setup")
        if opts.delivery:
            delivery = DeliveryChecker(browser, http, has_cookies=bool(opts.cookies or any(
                h.name.lower() == "cookie" for t in templates for h in t.headers)))
    sc = ScanContext(http=http, browser=browser, delivery=delivery, payloads=payloads, tokens=TokenPool(),
                     opts=opts, job_id=job_id, job_dir=jobs.job_dir(job_id), log=log)
    sc.finding_ids = itertools.count(finding_n + 1)

    out = jobs.results_writer(job_id)
    hits = HitWriter(job_id, meta.label, opts.output, resume=resume)
    sem = asyncio.Semaphore(max(1, opts.concurrency))
    lock = asyncio.Lock()
    state = {"done": len(done_keys), "findings": finding_n}
    last_save = [0.0]

    async def one(tpl: RequestTemplate, point: InjectionPoint, pts: list[InjectionPoint]) -> None:
        key = point_key(tpl, point)
        if key in done_keys:
            return
        async with sem:
            if cancelled():
                return
            events.emit("point_start", key=key, host=urlsplit(tpl.url).netloc.lower(),
                        url=url_without_values(tpl, point), parameter=point.label)
            try:
                result = await PointAssessor(sc, tpl, point, pts).assess()
            except Cancelled:
                return
            except Exception as e:  # noqa: BLE001 - one bad parameter must not end the job
                traceback.print_exc()
                parts = urlsplit(tpl.url)
                result = PointResult(point_key=key, endpoint=f"{tpl.method} {parts.scheme}://{parts.netloc}{parts.path}",
                                     method=tpl.method, host=parts.netloc.lower(),
                                     url=url_without_values(tpl, point), parameter=point.label,
                                     location=point.location_label, verdict=Verdict.ERROR,
                                     summary=f"internal error: {type(e).__name__}: {e}"[:200])
            async with lock:
                out.write(result.model_dump_json() + "\n")
                out.flush()
                for f in result.findings:
                    hits.add(f)
                counts[result.verdict.value] += 1
                state["done"] += 1
                state["findings"] += len(result.findings)
                events.emit("point", key=key, verdict=result.verdict.value, host=result.host, url=result.url,
                            method=result.method, parameter=result.parameter, location=result.location,
                            summary=result.summary, findings=[f.id for f in result.findings],
                            delivery=[f.delivery.kind for f in result.findings],
                            hits=[hit_event(f) for f in result.findings],
                            test_cases=result.test_cases_run, requests=result.requests,
                            done=state["done"], total=len(plan), total_requests=requests_before + http.requests,
                            total_findings=state["findings"])
                now = time.monotonic()
                if now - last_save[0] > 1.0:
                    last_save[0] = now
                    meta.done_points = state["done"]
                    meta.counts = dict(counts)
                    meta.requests = requests_before + http.requests
                    meta.findings = state["findings"]
                    jobs.save_meta(meta)

    status: jobs.Status = "done"
    try:
        try:
            await asyncio.gather(*(one(t, p, pts) for t, p, pts in plan))
            if cancelled():
                status = "cancelled"
        except Cancelled:
            status = "cancelled"
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            status = "failed"
            meta.error = f"{type(e).__name__}: {e}"
        # Results are complete: publish them before the (sometimes slow) Chromium shutdown.
        out.close()
        hits.close()
        meta.status = status
        meta.finished = time.time()
        meta.done_points = state["done"]
        meta.counts = dict(counts)
        meta.requests = requests_before + http.requests
        meta.findings = state["findings"]
        jobs.save_meta(meta)
        if http.dropped:
            log("info", f"{len(http.dropped)} out-of-scope request(s) dropped")
        events.emit("end", status=status, counts=dict(counts), requests=meta.requests, findings=meta.findings,
                    duration=meta.finished - (meta.started or meta.finished), error=meta.error)
        events.close()
        if opts.notify and meta.source != "retest":
            from xvenom.notify import desktop_notify
            v = counts.get("VULNERABLE", 0)
            desktop_notify(f"xvenom · job {job_id} {status}",
                           f"{v} vulnerable · {counts.get('LEAD', 0)} lead · {meta.done_points} parameters tested")
    finally:
        if not out.closed:
            out.close()
        hits.close()
        await http.close()
        if browser:
            try:
                await browser.stop()
            except Exception:  # noqa: BLE001
                pass
        if delivery:
            delivery.close()
    return meta


def _fail(meta: jobs.JobMeta, events: jobs.EventWriter, msg: str) -> jobs.JobMeta:
    meta.status = "failed"
    meta.error = msg
    meta.finished = time.time()
    jobs.save_meta(meta)
    events.emit("log", level="error", msg=msg)
    events.emit("end", status="failed", counts={}, requests=0, findings=0, duration=0, error=msg)
    events.close()
    return meta
