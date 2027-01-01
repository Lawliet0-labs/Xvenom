import json

from xvenom.request import dedupe_key, inject, injection_points, parse_raw_request, parse_url, to_curl

RAW = (
    "POST /api/post?lang=en HTTP/1.1\r\n"
    "Host: shop.example.com\r\n"
    "Cookie: sid=abc\r\n"
    "Content-Type: application/json\r\n"
    "Content-Length: 40\r\n\r\n"
    '{"title": "hi", "meta": {"tags": ["a"]}}'
)


def test_raw_request():
    t = parse_raw_request(RAW)
    assert t.method == "POST" and t.url == "https://shop.example.com/api/post?lang=en"
    assert t.header("cookie") == "sid=abc" and t.header("content-length") is None
    labels = [p.label for p in injection_points(t)]
    assert labels == ["lang", "title", "meta.tags.0"]


def test_inject_json_keeps_structure():
    t = parse_raw_request(RAW)
    p = [p for p in injection_points(t) if p.label == "meta.tags.0"][0]
    new = inject(t, p, '"><x>')
    assert json.loads(new.body)["meta"]["tags"][0] == '"><x>'
    assert json.loads(new.body)["title"] == "hi"


def test_inject_query_and_form():
    t = parse_url("https://x.com/s?q=1&page=2")
    q = injection_points(t)[0]
    assert inject(t, q, "<a b>").url == "https://x.com/s?q=%3Ca%20b%3E&page=2"
    f = parse_raw_request("POST /c HTTP/1.1\nHost: x.com\nContent-Type: application/x-www-form-urlencoded\n\n"
                          "csrf=t&comment=hi")
    c = [p for p in injection_points(f) if p.name == "comment"][0]
    assert inject(f, c, "v", drop={"csrf"}).body == "comment=v"


def test_dedupe_and_curl():
    a = parse_url("https://x.com/s?q=1&page=2")
    b = parse_url("https://x.com/s?page=9&q=zzz")
    assert dedupe_key(a) == dedupe_key(b)
    t = parse_raw_request(RAW)
    assert "Cookie: sid=abc" in to_curl(t) and "[REDACTED]" in to_curl(t, redact=True)
