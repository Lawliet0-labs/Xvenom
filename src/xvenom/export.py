"""Exports: Markdown report, JSON, JSONL. Session secrets are redacted unless --no-redact."""

from __future__ import annotations

import json
import re
from datetime import datetime

from xvenom import COVERAGE, RELEASE
from xvenom.jobs import JobMeta
from xvenom.models import VERDICT_ORDER, Finding, PointResult, Verdict

SECRET_HEADERS = ("cookie", "authorization", "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
                  "proxy-authorization")
_HDR_LINE = re.compile(r"(?im)^(" + "|".join(SECRET_HEADERS) + r")[ \t]*:[^\r\n]*")
_CURL_H = re.compile(r"""(-H\s+)(['"]?)(""" + "|".join(SECRET_HEADERS) + r""")\s*:\s*[^'"]*\2""", re.I)


def redact(text: str) -> str:
    text = _HDR_LINE.sub(lambda m: f"{m.group(1)}: [REDACTED]", text)
    return _CURL_H.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}: [REDACTED]{m.group(2)}", text)


def _redact_obj(obj: object) -> object:
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        out: dict[str, object] = {}
        for k, v in obj.items():
            if k == "headers" and isinstance(v, list):
                out[k] = [{"name": h.get("name"), "value": "[REDACTED]"}
                          if str(h.get("name", "")).lower() in SECRET_HEADERS else h for h in v]
            elif k == "cookies" and isinstance(v, str) and v:
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact_obj(v)
        return out
    return obj


def to_json(meta: JobMeta, results: list[PointResult], redacted: bool = True) -> str:
    data: object = {"job": meta.model_dump(mode="json"), "results": [r.model_dump(mode="json") for r in results]}
    if redacted:
        data = _redact_obj(data)
    return json.dumps(data, indent=2, ensure_ascii=False)


def to_jsonl(meta: JobMeta, results: list[PointResult], redacted: bool = True) -> str:
    lines = []
    for r in results:
        rec = {"job": meta.id, **r.model_dump(mode="json")}
        lines.append(json.dumps(_redact_obj(rec) if redacted else rec, ensure_ascii=False))
    return "\n".join(lines) + ("\n" if lines else "")


def _code(text: str, lang: str = "") -> str:
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}{lang}\n{text.rstrip()}\n{fence}"


def finding_markdown(f: Finding, redacted: bool = True) -> str:
    r = redact if redacted else (lambda s: s)
    path = f.endpoint.split(" ", 1)[-1]
    out = [f"### {f.id} · {f.xss_type} in `{f.parameter}` on {f.method} {path}", ""]
    out += ["| | |", "|---|---|",
            f"| Verdict | **{f.verdict.value}** (conclusion: CONFIRMED) |",
            f"| Type | {f.xss_type} · {f.cwe} |",
            f"| Endpoint | `{f.endpoint}` |",
            f"| Parameter | `{f.parameter}` ({f.location}) |",
            f"| Test case | {f.test_case} · {f.purpose} |",
            f"| Token | {f.token} |",
            f"| Context | {f.context} |",
            f"| Origin | {f.origin} |",
            f"| Interaction | {f.interaction} |",
            f"| CSP | {('`' + f.csp + '`') if f.csp else 'none'} |", ""]
    d = f.delivery
    out += ["**Delivery:** " + f"{d.kind}. {d.text}" + (f"  \n**Victim session:** {d.victim_session}"
                                                        if d.victim_session else ""), ""]
    out += ["**Steps to reproduce**", ""]
    step = 1
    if f.poc_url:
        out += [f"{step}. Open this URL in a browser:", "", _code(f.poc_url), ""]
        step += 1
    elif f.poc_html:
        out += [f"{step}. Host the auto-submit page from the evidence folder (`poc.html`) on any origin and open "
                f"it in a browser. It sends the request below.", ""]
        step += 1
    out += [f"{step}. Observe the JavaScript dialog showing `{f.token}`. The same request with curl:", "",
            _code(r(f.curl), "bash"), ""]
    out += ["**Observation**", "", f.observation, ""]
    out += ["**How the application handled the data**", "", f.handling, ""]
    out += ["**Demonstrated impact**", "", f.impact, ""]
    out += ["**Not tested**", ""] + [f"- {x}" for x in f.not_tested] + [""]
    out += ["**Remediation**", "", f.remediation, ""]
    line = f" (payload at line {f.response_line} of response.html)" if f.response_line else ""
    out += ["**Evidence**", "", f"`{f.evidence_dir}`: request.http, response.html, screenshot.png, curl.txt"
            + (", poc.html" if f.poc_html else "") + line, ""]
    return "\n".join(out)


def to_markdown(meta: JobMeta, results: list[PointResult], redacted: bool = True) -> str:
    findings = sorted((f for r in results for f in r.findings), key=lambda f: (VERDICT_ORDER[f.verdict], f.id))
    counts: dict[str, int] = {}
    for res in results:
        counts[res.verdict.value] = counts.get(res.verdict.value, 0) + 1
    when = datetime.fromtimestamp(meta.started or meta.created).strftime("%Y-%m-%d %H:%M")
    missing = [k + " XSS" for k, v in COVERAGE.items() if not v]
    out = [f"# xvenom report · job {meta.id}", "",
           f"- **Target:** {meta.label}",
           f"- **Started:** {when} · status {meta.status} · {meta.requests} requests",
           f"- **Coverage ({RELEASE}):** reflected XSS: {COVERAGE['reflected']}. Not covered: {', '.join(missing)}.",
           "- **Results:** " + ", ".join(f"{counts.get(v.value, 0)} {v.value}" for v in
                                         (Verdict.VULNERABLE, Verdict.LEAD, Verdict.NOT_VULNERABLE, Verdict.BLOCKED,
                                          Verdict.ERROR)),
           "", "> VULNERABLE: the test case's own token fired in headless Chromium in the target origin, and a page "
           "on another site delivered it to a fresh browser. LEAD: the payload came back intact or executed but "
           "could not be delivered (self-XSS). NOT VULNERABLE: no test case fired within the coverage above; it is "
           "not proof of safety.", ""]
    if findings:
        out += ["## Findings", ""]
        for f in findings:
            out += [finding_markdown(f, redacted), ""]
    else:
        out += ["## Findings", "", "No confirmed execution.", ""]
    leads = [res for res in results if res.verdict == Verdict.LEAD and not res.findings]
    if leads:
        out += ["## Leads (not confirmed)", "", "| Endpoint | Parameter | Evidence |", "|---|---|---|"]
        out += [f"| `{x.endpoint}` | `{x.parameter}` | {x.summary} |" for x in leads]
        out += [""]
    out += ["## All tested parameters", "", "| Verdict | Endpoint | Parameter | Test cases | Summary |",
            "|---|---|---|---|---|"]
    for res in sorted(results, key=lambda x: (x.host, VERDICT_ORDER[x.verdict], x.endpoint)):
        out.append(f"| {res.verdict.value} | `{res.endpoint}` | `{res.parameter}` | {res.test_cases_run} run, "
                   f"{res.test_cases_skipped} skipped | {res.summary.replace('|', '/')} |")
    out.append("")
    return "\n".join(out)
