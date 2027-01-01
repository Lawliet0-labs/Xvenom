"""vulnerable.txt and the live link lines."""

import pytest

from xvenom import hits, jobs
from xvenom.launch import UserError, build_options
from xvenom.models import Delivery, Finding, JobOptions, Verdict
from xvenom.request import parse_url
from xvenom.ui.render import Unwrapped, hit_lines


def _finding(n: int = 1, verdict: Verdict = Verdict.VULNERABLE, method: str = "GET", payload: str = "<svg onload=alert(1)>",
             job: str = "ab12") -> Finding:
    get = method == "GET"
    return Finding(
        id=f"{job}-{n}", point_key="k", endpoint=f"{method} https://x.test/s", method=method, host="x.test",
        parameter="q", location="query string" if get else "form body", test_case="R-HTML-TAG-001", purpose="",
        token=1, flow="", context="", observation="", handling="", origin="https://x.test", interaction="none",
        delivery=Delivery(kind="link" if verdict == Verdict.VULNERABLE else "not deliverable", text=""),
        verdict=verdict, impact="", not_tested=[], remediation="", payload=payload,
        poc_url="https://x.test/s?q=%3Csvg%20onload%3Dalert%281%29%3E" if get else None,
        curl="curl -H 'Cookie: session=SECRET' https://x.test/s",
        poc_html=None if get else "/jobs/ab12/evidence/ab12-1/poc.html", evidence_dir="/jobs/ab12/evidence/ab12-1",
    )


def _job() -> str:
    return jobs.create_job([parse_url("https://x.test/s?q=1")], JobOptions(), label="t", source="url").id


def test_entry_has_link_and_payload_but_no_session_secrets():
    text = hits.entry(_finding())
    assert "link     https://x.test/s?q=%3Csvg%20onload%3Dalert%281%29%3E" in text
    assert "payload  <svg onload=alert(1)>" in text
    assert "xvenom show ab12-1" in text
    assert "SECRET" not in text and "curl" not in text


def test_post_entry_points_to_the_poc_page():
    text = hits.entry(_finding(method="POST"))
    assert "request  POST https://x.test/s" in text and "poc.html" in text and "link " not in text


def test_writer_keeps_only_vulnerable_and_copies_to_output(tmp_path):
    jid = _job()
    out = tmp_path / "vulns.txt"
    w = hits.HitWriter(jid, "https://x.test/s?q=1", str(out))
    w.add(_finding(1))
    w.add(_finding(2, verdict=Verdict.LEAD))
    # readable while the scan is still running
    assert "[ab12-1]" in hits.job_file(jid).read_text(encoding="utf-8")
    w.close()
    for p in (hits.job_file(jid), out):
        t = p.read_text(encoding="utf-8")
        assert t.startswith("# xvenom") and "[ab12-1] VULNERABLE" in t and "ab12-2" not in t
    assert w.count == 1


def test_resume_appends_without_a_second_header(tmp_path):
    jid = _job()
    hits.HitWriter(jid, "t").close()
    w = hits.HitWriter(jid, "t", resume=True)
    w.add(_finding(1))
    w.close()
    assert hits.job_file(jid).read_text(encoding="utf-8").count("# xvenom") == 1


def test_control_characters_never_reach_the_file_or_terminal():
    text = hits.entry(_finding(payload="<svg\nonload=alert(1)>\x1b[31m"))
    assert "\x1b" not in text and "<svg\\nonload=alert(1)>\\u001b[31m" in text
    lines = hit_lines(hits.hit_event(_finding(payload="a\x1bb")))
    assert all("\x1b" not in line.plain for line in lines)


def test_live_lines_show_link_and_payload_unwrapped():
    lines = hit_lines(hits.hit_event(_finding()))
    assert all(isinstance(line, Unwrapped) for line in lines)
    assert "https://x.test/s?q=%3Csvg" in lines[0].plain and "payload  <svg onload=alert(1)>" in lines[1].plain
    lead = hit_lines(hits.hit_event(_finding(verdict=Verdict.LEAD)))
    assert "lead only" in lead[-1].plain


def test_bad_output_path_is_refused_before_the_scan(tmp_path):
    with pytest.raises(UserError, match="does not exist"):
        build_options(output=str(tmp_path / "missing" / "v.txt"), saved_payloads=False)
    with pytest.raises(UserError, match="is a folder"):
        build_options(output=str(tmp_path), saved_payloads=False)
    opts = build_options(output=str(tmp_path / "v.txt"), saved_payloads=False)
    assert opts.output == str((tmp_path / "v.txt").resolve())
