from xvenom.payloads import (
    TokenPool,
    expand,
    infer_contexts,
    instrument,
    load_builtin,
    load_custom,
    load_payload_set,
    needs_double_decoding,
    required_chars,
    resolve_payload_path,
)


def test_builtin_ids_unique_and_instrumented():
    cases = load_builtin()
    assert len(cases) >= 40
    assert len({c.id for c in cases}) == len(cases)
    assert all(c.instrumented for c in cases)
    assert any(c.id == "R-ATTR-DQ-004" for c in cases)


def test_expand():
    assert expand("<svg onload={{XSS}}>", 12345) == "<svg onload=alert(12345)>"
    assert expand("<a {{XSS_BT}}>", 12345) == "<a alert`12345`>"
    assert expand("</{{TAG}}>{{TOKEN}}", 7, "title") == "</title>7"
    assert expand("${{{XSS}}}", 1) == "${alert(1)}"


def test_instrument_keeps_name_and_encoding():
    cases = {
        "<img src=x onerror=confirm(1)>": "<img src=x onerror=confirm({{TOKEN}})>",
        "<svg onload=alert(String.fromCharCode(88,83,83))>": "<svg onload=alert({{TOKEN}})>",
        "<a onclick=alert&#x28;1&#x29;>": "<a onclick=alert&#x28;{{TOKEN}}&#x29;>",
        "<a onclick=alert&#40x&#41>": "<a onclick=alert&#40;{{TOKEN}}&#41>",
        "x%3Dalert%281%29": "x%3Dalert%28{{TOKEN}}%29",
        "<svg onload=prompt`1`>": "<svg onload=prompt`{{TOKEN}}`>",
        "<body onload=print()>": "<body onload=print({{TOKEN}})>",
        "<script>confirm/**/()</script>": "<script>confirm/**/({{TOKEN}})</script>",
        "<script>alert?.(1)</script>": "<script>alert?.({{TOKEN}})</script>",
    }
    for raw, want in cases.items():
        tpl, ok = instrument(raw)
        assert ok and tpl == want, raw


def test_instrument_refuses_what_never_runs():
    for raw in ("<ScRipt>ALeRt('hi')</ScRipt>", "xalert(1)", "<img src=x>", "top['al'+'ert'](1)"):
        assert instrument(raw)[1] is False, raw


def test_infer_contexts():
    assert infer_contexts("<svg onload=alert(1)>") == ["html"]
    assert "attr-dq" in infer_contexts('"><svg onload=alert(1)>')
    assert "attr-sq" in infer_contexts("';alert(1)//")
    assert infer_contexts("javascript:alert(1)") == ["attr-url"]
    assert "attr-url" in infer_contexts("javascript&#x3A;alert(1)")
    assert "comment" in infer_contexts("--><svg onload=alert(1)>")
    assert "rcdata" in infer_contexts("</title><svg onload=alert(1)>")
    assert "html" in infer_contexts("%253Csvg%2520onload%253Dalert(1)%253E")
    assert infer_contexts("PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==") == ["unknown"]


def test_required_chars():
    tc = load_builtin()[0]
    assert set(required_chars(tc)) >= {"<", ">", "=", "(", ")"}


def test_double_decoding_flag():
    assert needs_double_decoding("%3Cscript%3E")
    assert not needs_double_decoding("javascript:alert%281%29")


def test_default_list_bundled_and_ordered():
    ps = load_payload_set()
    sources = [c.source for c in ps.cases]
    assert sources[0] == "built-in"
    assert any(s.startswith("xss.txt:") for s in sources)
    first_custom = next(i for i, c in enumerate(ps.cases) if c.source != "built-in")
    custom = ps.cases[first_custom:]
    # tokened payloads run before untokened ones
    flags = [c.instrumented for c in custom]
    assert flags == sorted(flags, reverse=True)
    assert len({expand(c.payload, 1, "x") for c in ps.cases}) == len(ps.cases)
    fast = load_payload_set(default_list=False)
    assert all(c.source == "built-in" for c in fast.cases)


def test_own_payload_file_runs_first(tmp_path):
    f = tmp_path / "mine.txt"
    f.write_text("<details open ontoggle=confirm(7)>\n<b>no call</b>\n", encoding="utf-8")
    ps = load_payload_set(files=[str(f)])
    src = [c.source.split(":")[0] for c in ps.cases]
    assert src[0] == "mine.txt" and ps.cases[0].instrumented  # the user's tokened payload first
    assert src[1] == "built-in"
    first_default = src.index("xss.txt")
    assert "built-in" not in src[first_default:]
    # a payload that cannot prove execution runs after every tokened one
    untokened = next(i for i, c in enumerate(ps.cases) if c.source.startswith("mine.txt") and not c.instrumented)
    assert all(not c.instrumented for c in ps.cases[untokened:])


def test_bundled_names_resolve():
    assert resolve_payload_path("xsspollygots").name == "xsspollygots.txt"
    assert resolve_payload_path("xss.txt").name == "xss.txt"


def test_custom_plain_text(tmp_path):
    f = tmp_path / "mine.txt"
    f.write_text("# comment\n<svg onload=alert(1)>\n<svg onload=alert(1)>\n<b>no call</b>\n", encoding="utf-8")
    cases, warnings = load_custom(f)
    assert [c.id for c in cases] == ["C-MINE-002", "C-MINE-004"]
    assert cases[0].instrumented and not cases[1].instrumented
    assert any("duplicate" in w for w in warnings)


def test_custom_yaml(tmp_path):
    f = tmp_path / "team.yml"
    f.write_text("test_cases:\n  - id: T-1\n    contexts: [attr-dq]\n    payload: '\" onfocus={{XSS}} autofocus x=\"'\n",
                 encoding="utf-8")
    cases, _ = load_custom(f)
    assert cases[0].id == "T-1" and cases[0].contexts == ["attr-dq"]


def test_token_pool_unique_and_avoids_baseline():
    pool = TokenPool(seed=1)
    toks = {pool.new() for _ in range(500)}
    assert len(toks) == 500
    pool2 = TokenPool(seed=2)
    first = TokenPool(seed=2).new()
    assert pool2.new(avoid_text=str(first)) != first
