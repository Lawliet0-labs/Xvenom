"""Core data types shared by the engine, the job store and the UI."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Conclusion(str, Enum):
    """What one test case's evidence supports. Fixed vocabulary (brief section 3),
    plus SKIPPED and ERROR so that an untested case is never reported as a clean one."""

    NOT_REFLECTED = "NOT REFLECTED"
    INPUT_REFLECTED = "INPUT REFLECTED"
    PAYLOAD_INTACT = "PAYLOAD INTACT"
    BLOCKED = "BLOCKED"
    CONFIRMED = "CONFIRMED"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


class Verdict(str, Enum):
    """Per-parameter result shown to the hunter."""

    VULNERABLE = "VULNERABLE"  # browser-confirmed AND deliverable to a victim
    LEAD = "LEAD"  # payload intact, or executes but is not deliverable (self-XSS)
    NOT_VULNERABLE = "NOT VULNERABLE"  # no test case fired (within this release's coverage)
    BLOCKED = "BLOCKED"  # filtered by a WAF / block page; not tested
    ERROR = "ERROR"  # could not be tested (timeout, reset, rate limited)


VERDICT_ORDER = {
    Verdict.VULNERABLE: 0,
    Verdict.LEAD: 1,
    Verdict.BLOCKED: 2,
    Verdict.ERROR: 3,
    Verdict.NOT_VULNERABLE: 4,
}


class TestCase(BaseModel):
    __test__ = False  # not a pytest class

    id: str
    type: Literal["R", "S", "D"] = "R"
    contexts: list[str] = Field(default_factory=lambda: ["any"])
    payload: str
    proves: str = ""
    interaction: Literal["none", "focus", "hover", "click"] = "none"
    requires: list[str] | None = None  # characters that must come back raw; computed if None
    source: str = "built-in"
    instrumented: bool = True  # False when no token call could be placed in a custom payload


class Header(BaseModel):
    name: str
    value: str


class RequestTemplate(BaseModel):
    method: str = "GET"
    url: str
    headers: list[Header] = Field(default_factory=list)
    body: str | None = None

    def header(self, name: str) -> str | None:
        low = name.lower()
        for h in self.headers:
            if h.name.lower() == low:
                return h.value
        return None

    @property
    def content_type(self) -> str:
        return (self.header("content-type") or "").split(";")[0].strip().lower()


class InjectionPoint(BaseModel):
    location: Literal["query", "form", "json"]
    name: str
    path: list[str | int] = Field(default_factory=list)  # JSON path; [name] for query/form
    original: str = ""

    @property
    def label(self) -> str:
        if self.location == "json":
            return ".".join(str(p) for p in self.path)
        return self.name

    @property
    def location_label(self) -> str:
        return {"query": "query string", "form": "form body", "json": "JSON body"}[self.location]


class Reflection(BaseModel):
    """One place where the probe marker came back in the response."""

    offset: int
    line: int
    tags: list[str]  # context tags, e.g. ["attr-dq", "attr-url"]
    description: str  # human sentence: 'inside value="…" of <input name="q">'
    tag_name: str = ""  # enclosing element for rcdata/rawtext/attribute contexts
    attr_name: str = ""
    chars: dict[str, str] = Field(default_factory=dict)  # char -> raw | stripped | encoded:<form> | changed:<text> | unknown
    excerpt: str = ""


class Observation(BaseModel):
    point_key: str
    test_case: str  # test case id, or PROBE
    purpose: str = ""
    token: int | None = None
    conclusion: Conclusion
    observation: str  # facts only
    statement: str = ""  # one-sentence conclusion
    context: str = ""
    status: int | None = None
    request_raw: str = ""
    response_excerpt: str = ""
    response_line: int | None = None


class Delivery(BaseModel):
    kind: Literal["link", "cross-site form", "not deliverable", "not tested"]
    text: str
    victim_session: str = ""


class Finding(BaseModel):
    id: str  # <job>-<n>
    point_key: str
    endpoint: str
    method: str
    host: str
    parameter: str
    location: str
    test_case: str
    purpose: str
    token: int
    xss_type: str = "Reflected XSS"
    flow: str
    cwe: str = "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"
    context: str
    observation: str
    handling: str
    origin: str
    interaction: str
    csp: str | None = None
    delivery: Delivery
    verdict: Verdict
    impact: str
    not_tested: list[str]
    remediation: str
    payload: str
    poc_url: str | None = None
    curl: str
    poc_html: str | None = None
    evidence_dir: str
    response_line: int | None = None
    also_fired: list[str] = Field(default_factory=list)
    template: RequestTemplate | None = None  # original request (for retest)
    point: InjectionPoint | None = None
    job_id: str = ""


class PointResult(BaseModel):
    point_key: str
    endpoint: str  # METHOD URL-without-values
    method: str
    host: str
    url: str
    parameter: str
    location: str
    verdict: Verdict
    summary: str  # one line for live output / tables
    test_cases_run: int = 0
    test_cases_skipped: int = 0
    requests: int = 0
    observations: list[Observation] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)


class JobOptions(BaseModel):
    rate: float = 10.0
    global_rate: float = 50.0
    concurrency: int = 6
    browser_pages: int = 3
    timeout: float = 15.0
    proxy: str | None = None
    insecure: bool = False
    headers: list[Header] = Field(default_factory=list)
    cookies: str | None = None
    user_agent: str | None = None
    all_cases: bool = False
    exhaustive: bool = False  # keep testing a parameter after it is confirmed
    builtin_payloads: bool = True
    default_list: bool = True  # bundled data/payloads/xss.txt
    payload_files: list[str] = Field(default_factory=list)
    scope_include: list[str] = Field(default_factory=list)
    scope_exclude: list[str] = Field(default_factory=list)
    scope_label: str = ""
    dedupe: bool = True
    scheme: str = "https"
    program: str | None = None
    browser: bool = True
    delivery: bool = True
    notify: bool = True
    only_cases: list[str] = Field(default_factory=list)  # retest: run just these test cases
    output: str | None = None  # -o: also append VULNERABLE findings to this file (absolute path)
