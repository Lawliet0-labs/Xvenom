"""Assess one injection point: probe, pick test cases, classify each, confirm in the browser.

Noise and false-positive controls, in order:
  1. a plain-marker probe finds where (and whether) input comes back, and in which context;
  2. a character probe records which characters survive raw, encoded or stripped;
  3. only test cases that fit that context and character set run (unless --all);
  4. a payload counts as intact only if it comes back byte-for-byte at the reflection point, and
     only goes to the browser if the HTML/JS parser puts its proof call where it can run;
  5. CONFIRMED needs this test case's own token to fire, in the target's origin, in a real
     Chromium that loaded the real response; and it must fire a second time (the delivery check
     or a fresh reload) before it is reported;
  6. a parameter stops after its first confirmation (unless --exhaustive)."""

from __future__ import annotations

import html as htmllib
import itertools
import random
import re
import string
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from xvenom import htmlctx
from xvenom.browser import BrowserPool, ConfirmResult
from xvenom.config import restrict
from xvenom.delivery import DeliveryChecker
from xvenom.models import (
    Conclusion,
    Finding,
    InjectionPoint,
    JobOptions,
    Observation,
    PointResult,
    Reflection,
    RequestTemplate,
    TestCase,
    Verdict,
)
from xvenom.net import HttpEngine, HttpResult
from xvenom.payloads import (
    DOUBLE_DECODE,
    PROBE_ITEMS,
    PayloadSet,
    TokenPool,
    expand,
    needs_double_decoding,
    required_chars,
)
from xvenom.remediation import handling_sentence, remediation
from xvenom.request import (
    endpoint_label,
    inject,
    point_key,
    to_curl,
    url_without_values,
)

HTML_TYPES = ("text/html", "application/xhtml+xml", "")
NON_RENDER_TYPES = ("application/json", "text/plain", "application/javascript", "text/javascript", "text/css",
                    "application/xml", "text/xml", "text/csv", "application/octet-stream")
WAF_SIGNS = ("attention required", "cloudflare ray id", "access denied", "request blocked", "request rejected",
             "mod_security", "modsecurity", "web application firewall", "incapsula incident", "sucuri website firewall",
             "the requested url was rejected", "blocked by", "security policy violation", "not acceptable",
             "your request has been blocked", "forbidden")
BLOCK_STATUSES = (403, 406, 419, 451, 501)


@dataclass
class ScanContext:
    http: HttpEngine
    browser: BrowserPool | None
    delivery: DeliveryChecker | None
    payloads: PayloadSet
    tokens: TokenPool
    opts: JobOptions
    job_id: str
    job_dir: Path
    log: Callable[[str, str], None]
    finding_ids: itertools.count = field(default_factory=lambda: itertools.count(1))
    known_tokens: dict[int, str] = field(default_factory=dict)  # token -> test case id

    def new_finding_id(self) -> str:
        return f"{self.job_id}-{next(self.finding_ids)}"


def make_marker(rng: random.Random | None = None) -> str:
    r = rng or random.SystemRandom()
    return "xv" + "".join(r.choice(string.ascii_lowercase + string.digits) for _ in range(6))


def char_probe(marker: str) -> tuple[str, list[str]]:
    seps = [f"q{k:02d}{marker[-2:]}" for k in range(len(PROBE_ITEMS))]
    value = marker + "".join(c + s for c, s in zip(PROBE_ITEMS, seps, strict=True))
    return value, seps


def _encoded_forms(c: str) -> list[str]:
    o = ord(c)
    forms = [f"&#{o};", f"&#x{o:x};", f"&#x{o:02x};", f"%{o:02x}", f"\\x{o:02x}", f"\\u{o:04x}", "\\" + c,
             f"\\{o:o}", htmllib.escape(c, quote=True), f"&#0{o};", f"\\u{{{o:x}}}"]
    named = {"<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;", "&": "&amp;", "`": "&grave;", "/": "&sol;",
             "=": "&equals;", "(": "&lpar;", ")": "&rpar;", "\\": "&bsol;", ";": "&semi;", ":": "&colon;",
             "{": "&lcub;", "}": "&rcub;", " ": "&nbsp;"}
    if c in named:
        forms.append(named[c])
    if c == " ":
        forms += ["+", "%20"]
    return forms


def classify_char(got: str, c: str) -> str:
    if c == DOUBLE_DECODE:
        return "raw" if got.upper() == c else ("decoded" if got == "<" else
                                                "stripped" if got == "" else f"changed:{got[:12]}")
    if got == c:
        return "raw"
    if got == "":
        return "stripped"
    g = got.lower()
    for f in _encoded_forms(c):
        if g == f.lower():
            return f"encoded:{got}"
    if re.fullmatch(rf"&#0*{ord(c)};?", g) or re.fullmatch(rf"&#x0*{ord(c):x};?", g):
        return f"encoded:{got}"
    return f"changed:{got[:12]}"


def parse_char_probe(text: str, offset: int, marker: str, seps: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    low = text.lower()
    pos = offset + len(marker)
    for c, sep in zip(PROBE_ITEMS, seps, strict=True):
        idx = low.find(sep.lower(), pos, pos + 48)
        if idx == -1:
            for rest in PROBE_ITEMS[PROBE_ITEMS.index(c):]:
                out.setdefault(rest, "unknown")
            break
        out[c] = classify_char(text[pos:idx], c)
        pos = idx + len(sep)
    return out


def blocked_reason(res: HttpResult, baseline: HttpResult) -> str | None:
    if res.error == "reset" and baseline.ok:
        return "the connection was reset when the payload was sent"
    if res.status is None or baseline.status is None:
        return None
    low = res.text[:20000].lower()
    base_low = baseline.text[:20000].lower()
    sign = next((s for s in WAF_SIGNS if s in low and s not in base_low), None)
    if res.status != baseline.status and res.status in BLOCK_STATUSES:
        return f"status changed {baseline.status} → {res.status}" + (f' ("{sign}")' if sign else "")
    if sign and res.status == baseline.status and len(res.text) < max(4000, len(baseline.text) // 2):
        return f'a block page replaced the response ("{sign}")'
    return None


def describe_chars(chars: dict[str, str], only: str = '<>"\'`') -> str:
    bits = []
    for c in only:
        v = chars.get(c)
        if not v:
            continue
        if v == "raw":
            bits.append(f"{c} raw")
        elif v.startswith("encoded:"):
            bits.append(f"{c} → {v.split(':', 1)[1]}")
        elif v == "stripped":
            bits.append(f"{c} removed")
        elif v.startswith("changed:"):
            bits.append(f"{c} → {v.split(':', 1)[1]}")
    return ", ".join(bits)


def _renderable(ct: str) -> bool:
    if ct in HTML_TYPES or ct.endswith("+xml") and "xhtml" in ct:
        return True
    return False


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower()


class PointAssessor:
    def __init__(self, sc: ScanContext, tpl: RequestTemplate, point: InjectionPoint,
                 all_points: list[InjectionPoint]) -> None:
        self.sc = sc
        self.tpl = tpl
        self.point = point
        self.all_points = all_points
        self.key = point_key(tpl, point)
        self.observations: list[Observation] = []
        self.findings: list[Finding] = []
        self.requests_before = sc.http.requests
        self.run = 0
        self.skipped = 0
        self.prefixes: set[str] = set()
        self.untokened_loads = 0
        self.sent = 0  # this parameter's own requests (HTTP + browser navigations)

    async def _send(self, req: RequestTemplate) -> HttpResult:
        self.sent += 1
        return await self.sc.http.send(req)

    def obs(self, **kw: object) -> Observation:
        o = Observation(point_key=self.key, **kw)  # type: ignore[arg-type]
        self.observations.append(o)
        return o

    def result(self, verdict: Verdict, summary: str) -> PointResult:
        parts = urlsplit(self.tpl.url)
        return PointResult(
            point_key=self.key, endpoint=endpoint_label(self.tpl), method=self.tpl.method,
            host=parts.netloc.lower(), url=url_without_values(self.tpl, self.point),
            parameter=self.point.label, location=self.point.location_label, verdict=verdict, summary=summary,
            test_cases_run=self.run, test_cases_skipped=self.skipped,
            requests=self.sent,
            observations=self.observations, findings=self.findings,
        )

    # ------------------------------------------------------------------ probing
    async def probe(self) -> tuple[HttpResult, list[Reflection]] | PointResult:
        marker = make_marker()
        req = inject(self.tpl, self.point, marker)
        base = await self._send(req)
        if base.error == "out-of-scope":
            return self.result(Verdict.ERROR, f"out of scope: {base.error_detail}")
        if not base.ok:
            self.obs(test_case="PROBE", purpose="find where the parameter is reflected", conclusion=Conclusion.ERROR,
                     observation=f"The probe request failed: {base.error} ({base.error_detail}).",
                     statement="Not tested.", request_raw=base.raw_request)
            return self.result(Verdict.ERROR, f"probe failed: {base.error}")
        if base.redirect_dropped:
            self.obs(test_case="PROBE", purpose="find where the parameter is reflected", conclusion=Conclusion.SKIPPED,
                     observation=f"The response redirected out of scope ({base.redirect_dropped}); not followed.",
                     statement="Not tested.", status=base.status, request_raw=base.raw_request)
            return self.result(Verdict.ERROR, "redirects out of scope")
        offsets = htmlctx.find_all(base.text, marker)
        # Text just before each reflection: a payload only counts as intact if it lands there too.
        self.prefixes = {base.text[max(0, off - 12):off] for off in offsets}
        if not offsets:
            self.obs(test_case="PROBE", purpose="find where the parameter is reflected",
                     conclusion=Conclusion.NOT_REFLECTED, status=base.status, request_raw=base.raw_request,
                     observation=f"The marker {marker} did not appear in the response (status {base.status}).",
                     statement="Input is not reflected; no test cases needed.")
            return self.result(Verdict.NOT_VULNERABLE, "not reflected")
        ct = base.content_type
        doc = htmlctx.Document(base.text)
        reflections: list[Reflection] = []
        for off in offsets[:8]:
            if _renderable(ct):
                c = doc.context_at(off, marker)
                tags, desc, tag_name, attr = c.tags, c.description, c.tag_name, c.attr_name
            else:
                tags, desc, tag_name, attr = ["non-html"], f"in a {ct} response (not rendered as HTML)", "", ""
            reflections.append(Reflection(offset=off, line=doc.line_of(off), tags=tags, description=desc,
                                          tag_name=tag_name, attr_name=attr,
                                          excerpt=htmlctx.excerpt(base.text, off, len(marker))))
        # character probe
        cmark = make_marker()
        value, seps = char_probe(cmark)
        cres = await self._send(inject(self.tpl, self.point, value))
        creason = blocked_reason(cres, base)
        if creason or not cres.ok:
            for r in reflections:
                r.chars = {c: "unknown" for c in PROBE_ITEMS}
            self.obs(test_case="PROBE-CHARS", purpose="find which characters survive",
                     conclusion=Conclusion.BLOCKED if creason else Conclusion.ERROR,
                     status=cres.status, request_raw=cres.raw_request,
                     observation=(f"The character probe was blocked: {creason}." if creason else
                                  f"The character probe failed: {cres.error}."),
                     statement="Special characters could not be checked.")
            if creason and not self.sc.opts.all_cases:
                return self.result(Verdict.BLOCKED, f"WAF/filter: {creason}")
        else:
            coffs = htmlctx.find_all(cres.text, cmark)
            for i, r in enumerate(reflections):
                if i < len(coffs):
                    r.chars = parse_char_probe(cres.text, coffs[i], cmark, seps)
                else:
                    r.chars = {c: "unknown" for c in PROBE_ITEMS}
        first = reflections[0]
        self.obs(test_case="PROBE", purpose="find where the parameter is reflected",
                 conclusion=Conclusion.INPUT_REFLECTED, status=base.status, request_raw=base.raw_request,
                 context=", ".join(first.tags), response_excerpt=first.excerpt, response_line=first.line,
                 observation=(f"Marker returned {len(offsets)}× ; first {first.description} (line {first.line}). "
                              f"Characters: {describe_chars(first.chars) or 'not checked'}."),
                 statement="Input is reflected. Exploitability unresolved until a test case runs.")
        return base, reflections

    # ------------------------------------------------------------------ selection
    def select(self, reflections: list[Reflection]) -> list[tuple[TestCase, Reflection | None, str]]:
        """Return (test case, reflection to target, skip reason or '')."""
        out: list[tuple[TestCase, Reflection | None, str]] = []
        found = sorted({t for r in reflections for t in r.tags if not t.startswith("attr-url-tail")})
        only = set(self.sc.opts.only_cases)
        for tc in self.sc.payloads.cases:
            if only and tc.id not in only:
                continue
            if self.sc.opts.all_cases or only:
                match = next((r for r in reflections if self._ctx_match(tc, r)), reflections[0] if reflections else None)
                out.append((tc, match, ""))
                continue
            matches = [r for r in reflections if self._ctx_match(tc, r)]
            if not matches:
                out.append((tc, None, f"targets {', '.join(tc.contexts)}; reflection is {', '.join(found)}"))
                continue
            if tc.source != "built-in" and needs_double_decoding(tc.payload):
                matches = [r for r in matches if r.chars.get(DOUBLE_DECODE) == "decoded" or "attr-url" in r.tags]
                if not matches:
                    out.append((tc, None, "needs the server to URL-decode twice; it decodes once"))
                    continue
            need = required_chars(tc)
            ok = [r for r in matches if all(r.chars.get(c) == "raw" for c in need)]
            if not ok:
                r = matches[0]
                bad = [c for c in need if r.chars.get(c) != "raw"]
                out.append((tc, None, "needs " + " ".join(repr(c) for c in bad) + " raw; " +
                            (describe_chars(r.chars, "".join(bad)) or "not returned raw")))
                continue
            out.append((tc, ok[0], ""))
        return out

    @staticmethod
    def _ctx_match(tc: TestCase, r: Reflection) -> bool:
        if "non-html" in r.tags or "script-data" in r.tags and "script" not in tc.contexts:
            return False
        if "any" in tc.contexts:
            return True
        if "unknown" in tc.contexts:
            return False  # context could not be inferred: --all runs it
        return bool(set(tc.contexts) & set(r.tags))

    # ------------------------------------------------------------------ main
    async def assess(self) -> PointResult:
        probed = await self.probe()
        if isinstance(probed, PointResult):
            return probed
        base, reflections = probed
        plan = self.select(reflections)
        to_run = [(tc, r) for tc, r, why in plan if not why]
        agg_ctx = agg_chars = 0
        for tc, _r, why in plan:
            if not why:
                continue
            self.skipped += 1
            if tc.source == "built-in":
                self.obs(test_case=tc.id, purpose=tc.proves, conclusion=Conclusion.SKIPPED,
                         observation=f"Not run: {why}.", statement="Skipped by context matching.")
            elif why.startswith("needs"):
                agg_chars += 1  # includes "needs double decoding"
            else:
                agg_ctx += 1
        if agg_ctx or agg_chars:
            self.obs(test_case="CUSTOM", purpose="custom and default-list payloads", conclusion=Conclusion.SKIPPED,
                     observation=f"Not run: {agg_ctx} target other contexts; {agg_chars} need characters that do not "
                                 f"come back raw.", statement="Skipped by context matching (--all runs them).")
        if not to_run:
            first = reflections[0]
            return self.result(Verdict.NOT_VULNERABLE,
                               f"reflected {first.description}; no test case fits "
                               f"({describe_chars(first.chars) or 'chars unknown'})")
        exhaustive = self.sc.opts.exhaustive
        csp_streak = 0
        blocked_streak = 0
        confirmed_by: str | None = None
        lead_reason = ""
        blocked = errors = 0
        stop_note = ""
        for n, (tc, refl) in enumerate(to_run):
            if not exhaustive and (confirmed_by or csp_streak >= 3 or blocked_streak >= 25):
                left = len(to_run) - n
                self.skipped += left
                why = (f"parameter already confirmed by {confirmed_by}" if confirmed_by else
                       "Content-Security-Policy blocked 3 payloads in a row" if csp_streak >= 3 else
                       "25 requests in a row were blocked")
                stop_note = why
                self.obs(test_case="REST", purpose=f"{left} remaining test case(s)", conclusion=Conclusion.SKIPPED,
                         observation=f"Not run: {why}.", statement="Stopped early (--exhaustive runs every case).")
                break
            self.run += 1
            o = await self.run_case(tc, refl, base)
            blocked_streak = blocked_streak + 1 if o.conclusion == Conclusion.BLOCKED else 0
            if o.conclusion == Conclusion.CONFIRMED:
                confirmed_by = tc.id
            elif o.conclusion == Conclusion.PAYLOAD_INTACT:
                lead_reason = lead_reason or o.statement
                csp_streak = csp_streak + 1 if "Content-Security-Policy" in o.observation else 0
            elif o.conclusion == Conclusion.BLOCKED:
                blocked += 1
            elif o.conclusion == Conclusion.ERROR:
                errors += 1
        # verdict
        vuln = [f for f in self.findings if f.verdict == Verdict.VULNERABLE]
        if vuln:
            f = vuln[0]
            return self.result(Verdict.VULNERABLE, f"{f.test_case} · delivery: {f.delivery.kind}")
        if self.findings:
            f = self.findings[0]
            return self.result(Verdict.LEAD, f"executes but {f.delivery.kind}: {f.test_case} (self-XSS)"
                               if f.delivery.kind == "not deliverable" else
                               f"executes; delivery {f.delivery.kind}: {f.test_case}")
        if lead_reason:
            return self.result(Verdict.LEAD, lead_reason + (f" · stopped: {stop_note}" if stop_note else ""))
        if blocked and (blocked == self.run or blocked_streak >= 25):
            return self.result(Verdict.BLOCKED, f"{blocked} of {self.run} test cases blocked by a WAF/filter"
                               + (" · stopped after 25 in a row" if blocked_streak >= 25 else ""))
        if errors and errors == self.run:
            return self.result(Verdict.ERROR, f"all {errors} test cases failed to send")
        first = reflections[0]
        extra = f" · {blocked} blocked" if blocked else ""
        return self.result(Verdict.NOT_VULNERABLE,
                           f"{self.run} test cases, none fired ({first.description}){extra}")

    async def run_case(self, tc: TestCase, refl: Reflection | None, base: HttpResult) -> Observation:
        token = self.sc.tokens.new(avoid_text=base.text)
        tok = str(token)
        self.sc.known_tokens[token] = tc.id
        tag = (refl.tag_name if refl and refl.tag_name else "title")
        payload = expand(tc.payload, token, tag)
        req = inject(self.tpl, self.point, payload)
        res = await self._send(req)
        builtin = tc.source == "built-in"
        common = dict(test_case=tc.id, purpose=tc.proves, token=token, request_raw=res.raw_request,
                      status=res.status, context=", ".join(refl.tags) if refl else "")
        light = dict(common, request_raw=res.raw_request if builtin else "")  # big lists: keep results small
        reason = blocked_reason(res, base)
        if reason:
            return self.obs(conclusion=Conclusion.BLOCKED, observation=f"The request was rejected: {reason}.",
                            statement="Filtered. Filtering is not the same as safety.", **light)
        if not res.ok:
            return self.obs(conclusion=Conclusion.ERROR, observation=f"Request failed: {res.error} ({res.error_detail}).",
                            statement="Not tested.", **light)
        if res.redirect_dropped:
            return self.obs(conclusion=Conclusion.SKIPPED,
                            observation=f"Redirected out of scope ({res.redirect_dropped}); not followed.",
                            statement="Not tested.", **light)
        text = res.text
        hits: list[int] = []
        pos = text.find(payload)
        while pos != -1 and len(hits) < 20:
            hits.append(pos)
            pos = text.find(payload, pos + 1)
        anchored = [i for i in hits if any(text[max(0, i - len(p)):i] == p for p in self.prefixes)]
        tok_hits: list[int] = []
        if tc.instrumented:
            pos = text.find(tok)
            while pos != -1 and len(tok_hits) < 10:
                tok_hits.append(pos)
                pos = text.find(tok, pos + 1)
        if not hits and not tok_hits:
            return self.obs(conclusion=Conclusion.NOT_REFLECTED, observation="The payload did not come back in the response.",
                            statement="Nothing to conclude.", **light)
        where = refl.description if refl else f"in a {res.content_type or 'untyped'} response"
        doc = htmlctx.Document(text)
        intact = bool(anchored)
        at = anchored[0] if anchored else (hits[0] if hits else tok_hits[0])
        if not _renderable(res.content_type):
            return self.obs(conclusion=Conclusion.INPUT_REFLECTED, response_excerpt=htmlctx.excerpt(text, at, len(payload)),
                            response_line=doc.line_of(at),
                            observation=f"Payload came back, but the response is {res.content_type}; browsers do not "
                                        f"render it as HTML.", statement="Input is reflected. Not executable as served.",
                            **light)
        # Would the proof call run where the parser puts it?
        exe: str | None = None
        if tc.instrumented:
            for t in tok_hits:
                exe = htmlctx.executable_at(doc, t, tok)
                if exe:
                    at = t if not intact else at
                    break
        elif hits:
            exe = htmlctx.executable_in(doc, at, at + len(payload))
        line = doc.line_of(at)
        excerpt = htmlctx.excerpt(text, at, len(payload) if hits else len(tok))
        returned = ("unmodified" if intact else
                    "unmodified but away from the reflection point" if hits else "modified by the application")
        if not exe:
            if intact:
                spot = doc.context_at(tok_hits[0], tok).description if tok_hits else "in an inert position"
                obs = (f"Payload returned unmodified {where} (line {line}), but its proof call lands {spot}, "
                       f"where it cannot run.")
                stmt = "Input is reflected. The payload stays inert here."
            elif hits:
                obs = ("The payload text came back, but not where the input is normally reflected (the text before "
                       "it changed), and the proof call is not in a position that runs.")
                stmt = "Input is reflected. Not counted as intact."
            else:
                how = describe_chars(refl.chars) if refl else ""
                obs = f"Payload came back modified{(': ' + how) if how else ''}."
                stmt = "Input is reflected. Exploitability unresolved: this test case did not survive."
            return self.obs(conclusion=Conclusion.INPUT_REFLECTED, response_excerpt=excerpt if builtin else "", response_line=line,
                            observation=obs, statement=stmt, **light)
        if self.sc.browser is None:
            if intact:
                return self.obs(conclusion=Conclusion.PAYLOAD_INTACT, response_excerpt=excerpt, response_line=line,
                                observation=f"Payload returned unmodified {where} (line {line}); its proof call sits in "
                                            f"{exe}. Browser confirmation is disabled.",
                                statement="Unconfirmed lead: execution not checked.", **common)
            return self.obs(conclusion=Conclusion.INPUT_REFLECTED, response_excerpt=excerpt if builtin else "", response_line=line,
                            observation=f"Payload {returned}; proof call in {exe}. Browser confirmation is disabled.",
                            statement="Input is reflected. Execution not checked.", **light)
        if not tc.instrumented:
            self.untokened_loads += 1
            if self.untokened_loads > 10:
                return self.obs(conclusion=Conclusion.INPUT_REFLECTED, response_excerpt=excerpt if builtin else "", response_line=line,
                                observation=f"Payload {returned}; it sits in {exe}, but it has no token and 10 untokened "
                                            f"payloads were already loaded in Chromium for this parameter.",
                                statement="Input is reflected. Not checked further.", **light)
        full = self.sc.http.full_request(req)
        known = set(self.sc.known_tokens)
        self.sent += 1
        cr = await self.sc.browser.confirm(full, token, known_tokens=known, session=True, screenshot=tc.instrumented,
                                           label=tc.id)
        self._note_other_tokens(cr)
        target_origin = _origin(res.url or req.url)
        if tc.instrumented and cr.fired and cr.origin.lower() == target_origin:
            return await self._confirmed(tc, refl, req, full, res, token, payload, cr, excerpt, line, where, common,
                                         returned)
        if tc.instrumented and cr.fired:
            return self.obs(conclusion=Conclusion.PAYLOAD_INTACT, response_excerpt=excerpt, response_line=line,
                            observation=f"Payload {returned} {where}. Token {token} fired, but in origin "
                                        f"{cr.origin or 'unknown'}, not {target_origin}.",
                            statement="Unconfirmed lead: executed outside the target origin.", **common)
        if cr.csp_violations:
            v = cr.csp_violations[0]
            return self.obs(conclusion=Conclusion.PAYLOAD_INTACT, response_excerpt=excerpt, response_line=line,
                            observation=f"Payload {returned} {where} (line {line}); proof call in {exe}. Chromium "
                                        f"blocked it: Content-Security-Policy violation ({v[:90]}).",
                            statement="Unconfirmed lead: CSP blocked an otherwise runnable payload.", **common)
        if cr.unattributed:
            return self.obs(conclusion=Conclusion.PAYLOAD_INTACT, response_excerpt=excerpt, response_line=line,
                            observation=f"Payload {returned} {where} (line {line}). Chromium saw a dialog with argument "
                                        f"{cr.unattributed[0]!r}, which is not a token, so it is not attributed to this "
                                        f"test case.",
                            statement="Unconfirmed lead: something ran; verify by hand.", **common)
        if cr.error:
            concl = Conclusion.PAYLOAD_INTACT if intact and tc.instrumented else Conclusion.INPUT_REFLECTED
            return self.obs(conclusion=concl, response_excerpt=excerpt, response_line=line,
                            observation=f"Payload {returned} {where} (line {line}); proof call in {exe}. The browser "
                                        f"check failed: {cr.error}.",
                            statement="Execution not checked.", **common)
        if tc.instrumented and intact:
            return self.obs(conclusion=Conclusion.PAYLOAD_INTACT, response_excerpt=excerpt, response_line=line,
                            observation=f"Payload returned unmodified {where} (line {line}); its proof call sits in "
                                        f"{exe}. Chromium loaded the real response; token {token} did not fire on load "
                                        f"or after focus/hover/click on the injected element.",
                            statement="Unconfirmed lead: runnable position, no execution observed.", **common)
        return self.obs(conclusion=Conclusion.INPUT_REFLECTED, response_excerpt=excerpt if builtin else "", response_line=line,
                        observation=f"Payload {returned}; it sits in {exe}, but nothing ran when Chromium loaded it.",
                        statement="Input is reflected. No execution observed.", **light)

    def _note_other_tokens(self, cr: ConfirmResult) -> None:
        for t in cr.other_tokens:
            origin_case = self.sc.known_tokens.get(t, "?")
            self.obs(test_case=origin_case, purpose="token from an earlier request", token=t,
                     conclusion=Conclusion.PAYLOAD_INTACT,
                     observation=f"Token {t} from {origin_case} fired while loading a later request.",
                     statement="Possible stored or cached XSS. Lead only: not attributed to this request.")

    async def _confirmed(self, tc: TestCase, refl: Reflection | None, req: RequestTemplate, full: RequestTemplate,
                         res: HttpResult, token: int, payload: str, cr: ConfirmResult, excerpt: str, line: int,
                         where: str, common: dict, returned: str = "unmodified") -> Observation:
        sc = self.sc
        known = set(sc.known_tokens)
        not_tested = ["What the script can reach (cookies, account actions). Prove it before you claim it."]
        poc_html = None
        if sc.delivery is not None:
            d = await sc.delivery.check(full, token, known, self.point, self.all_points, tc.id)
            delivery, reproduced, poc_html = d.delivery, d.reproduced, d.poc_html
            self.sent += d.loads
            not_tested += d.not_tested
        else:
            from xvenom.models import Delivery
            delivery, reproduced = Delivery(kind="not tested", text="Delivery check disabled."), False
        if not reproduced:
            self.sent += 1
            cr2 = await sc.browser.confirm(full, token, known_tokens=known, session=True, label=tc.id)  # type: ignore[union-attr]
            reproduced = cr2.fired and cr2.origin.lower() == cr.origin.lower()
        if not reproduced:
            return self.obs(conclusion=Conclusion.PAYLOAD_INTACT, response_excerpt=excerpt, response_line=line,
                            observation=f"Payload returned unmodified {where}. Token {token} fired once, but did not "
                                        f"fire again on a second, fresh load.",
                            statement="Unconfirmed lead: execution did not reproduce.", **common)
        verdict = Verdict.VULNERABLE if delivery.kind in ("link", "cross-site form") else Verdict.LEAD
        fid = sc.new_finding_id()
        evidence = sc.job_dir / "evidence" / fid
        evidence.mkdir(parents=True, exist_ok=True)
        (evidence / "request.http").write_text(res.raw_request, encoding="utf-8")
        resp_head = f"HTTP/1.1 {res.status}\n" + "".join(f"{k}: {v}\n" for k, v in res.headers.items()) + "\n"
        (evidence / "response.html").write_text(resp_head + res.text, encoding="utf-8")
        if cr.screenshot:
            (evidence / "screenshot.png").write_bytes(cr.screenshot)
        if poc_html:
            (evidence / "poc.html").write_text(poc_html, encoding="utf-8")
        curl = to_curl(full)
        (evidence / "curl.txt").write_text(curl + "\n", encoding="utf-8")
        for p in evidence.iterdir():
            restrict(p)
        r = refl or Reflection(offset=0, line=line, tags=[], description=where)
        param = self.point.label
        interaction = "none" if cr.how in ("", "on load") else cr.how.replace("after ", "") + " on the injected element"
        csp = cr.csp_header or res.headers.get("content-security-policy")
        opener = "Opening the PoC URL" if req.method == "GET" else "Submitting the PoC form"
        impact = (f"{opener} runs the injected JavaScript in the origin {cr.origin}"
                  + (", with no interaction beyond loading the page." if interaction == "none"
                     else f", after a {interaction}.")
                  + (" No Content-Security-Policy header was present." if not csp
                     else " A Content-Security-Policy header was present but did not stop it."))
        finding = Finding(
            id=fid, point_key=self.key, endpoint=endpoint_label(self.tpl), method=self.tpl.method,
            host=urlsplit(self.tpl.url).netloc.lower(), parameter=param, location=self.point.location_label,
            test_case=tc.id, purpose=tc.proves, token=token,
            flow=f"the server writes the {param} parameter ({self.point.location_label}) into the HTML response",
            context=where, observation=(f"Payload returned {returned} {where} (line {line}). Headless Chromium fired "
                                        f"token {token}, this test case's token, {cr.how or 'on load'}."),
            handling=handling_sentence(r, param), origin=cr.origin, interaction=interaction, csp=csp,
            delivery=delivery, verdict=verdict, impact=impact, not_tested=not_tested,
            remediation=remediation(r, param, fid), payload=payload,
            poc_url=req.url if req.method == "GET" else None, curl=curl,
            poc_html=str(evidence / "poc.html") if poc_html else None, evidence_dir=str(evidence),
            response_line=line, template=self.tpl, point=self.point, job_id=sc.job_id,
        )
        self.findings.append(finding)
        return self.obs(conclusion=Conclusion.CONFIRMED, response_excerpt=excerpt, response_line=line,
                        observation=finding.observation,
                        statement=f"JavaScript execution confirmed in {cr.origin}. Details: xvenom show {fid}",
                        **common)
