"""Release gate: the scanner against the local lab, with real Chromium (marked 'browser')."""

import asyncio

import pytest

from xvenom import jobs
from xvenom.engine import run_job
from xvenom.lab.gate import evaluate
from xvenom.lab.server import LabServer, templates
from xvenom.models import Conclusion, JobOptions


@pytest.mark.browser
def test_release_gate():
    lab = LabServer().start()
    try:
        opts = JobOptions(rate=50, global_rate=100, concurrency=6, browser_pages=4, timeout=10, notify=False,
                          scope_include=[f"127.0.0.1:{lab.port}"], scope_label="lab")
        meta = jobs.create_job(templates(lab.base), opts, label="pytest gate", source="list")
        final = asyncio.run(run_job(meta.id))
        assert final.status == "done", final.error
        results = list(jobs.iter_results(meta.id))
        rows, ok = evaluate(results)
        failed = [(r.path, r.param, r.expect, r.got, r.note) for r in rows if not r.passed]
        assert ok, failed
        # every CONFIRMED finding has its evidence on disk
        for r in results:
            for f in r.findings:
                files = {p.name for p in __import__("pathlib").Path(f.evidence_dir).iterdir()}
                assert {"request.http", "response.html", "screenshot.png", "curl.txt"} <= files
        # the out-of-scope redirect was dropped, never requested
        red = [r for r in results if r.endpoint.endswith("/x/redirect")][0]
        assert red.verdict.value == "ERROR"
        assert not any(o.conclusion == Conclusion.CONFIRMED for r in results if "/s/" in r.endpoint
                       for o in r.observations)
    finally:
        lab.stop()
