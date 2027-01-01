from xvenom.analyze import blocked_reason, char_probe, classify_char, parse_char_probe
from xvenom.models import RequestTemplate
from xvenom.net import HttpResult


def test_classify_char():
    assert classify_char("<", "<") == "raw"
    assert classify_char("&lt;", "<") == "encoded:&lt;"
    assert classify_char("&#x27;", "'") == "encoded:&#x27;"
    assert classify_char('\\"', '"') == 'encoded:\\"'
    assert classify_char("", "<") == "stripped"
    assert classify_char("<", "%3C") == "decoded"
    assert classify_char("%3C", "%3C") == "raw"


def test_char_probe_roundtrip():
    value, seps = char_probe("xvabc123")
    echoed = value.replace("<", "&lt;").replace('"', "&quot;")
    chars = parse_char_probe(echoed, 0, "xvabc123", seps)
    assert chars["<"] == "encoded:&lt;" and chars['"'] == "encoded:&quot;" and chars["'"] == "raw"


def _res(status, text="", error=None):
    return HttpResult(request=RequestTemplate(url="https://x/"), raw_request="", status=status, text=text, error=error)


def test_blocked_reason():
    base = _res(200, "<h1>ok</h1>" * 50)
    assert blocked_reason(_res(403, "Request blocked by web application firewall"), base)
    assert blocked_reason(_res(200, "<h1>ok</h1>" * 50), base) is None
    assert blocked_reason(_res(None, error="reset"), base)
