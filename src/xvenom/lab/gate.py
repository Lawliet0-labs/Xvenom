"""Release gate: every vulnerable lab endpoint is CONFIRMED; no safe endpoint gets CONFIRMED or PAYLOAD INTACT."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from xvenom.lab.server import ENDPOINTS
from xvenom.models import Conclusion, PointResult

STRONG = {Conclusion.CONFIRMED, Conclusion.PAYLOAD_INTACT}


@dataclass
class GateRow:
    path: str
    param: str
    expect: str
    got: str
    passed: bool
    note: str


def evaluate(results: list[PointResult]) -> tuple[list[GateRow], bool]:
    expected = {(e.path, e.param): e for e in ENDPOINTS}
    rows: list[GateRow] = []
    seen: set[tuple[str, str]] = set()
    for r in results:
        path = urlsplit(r.endpoint.split(" ", 1)[-1]).path
        key = (path, r.parameter)
        concl = {o.conclusion for o in r.observations}
        e = expected.get(key)
        if e is None:
            ok = r.verdict.value == "NOT VULNERABLE" and not (concl & STRONG)
            rows.append(GateRow(path, r.parameter, "NOT VULNERABLE", r.verdict.value, ok, "extra parameter"))
            continue
        seen.add(key)
        ok = r.verdict.value == e.expect
        note = e.note
        if path.startswith("/v/") and Conclusion.CONFIRMED not in concl:
            ok = False
            note = "no CONFIRMED observation · " + note
        if path.startswith("/s/") and concl & STRONG:
            ok = False
            note = "safe endpoint reached " + "/".join(sorted(c.value for c in concl & STRONG)) + " · " + note
        rows.append(GateRow(path, r.parameter, e.expect, r.verdict.value, ok, note))
    for key, e in expected.items():
        if key not in seen:
            rows.append(GateRow(e.path, e.param, e.expect, "not tested", False, e.note))
    rows.sort(key=lambda g: (g.path[:3], g.path, g.param))
    return rows, all(g.passed for g in rows)
