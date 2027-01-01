from xvenom.export import redact


def test_redact_headers_and_curl():
    raw = "GET / HTTP/1.1\r\nHost: x\r\nCookie: sid=secret\r\nAuthorization: Bearer abc\r\n\r\n"
    out = redact(raw)
    assert "secret" not in out and "abc" not in out and "Host: x" in out
    curl = "curl -i -s -H 'Cookie: sid=secret' -H 'Accept: */*' https://x/"
    out = redact(curl)
    assert "secret" not in out and "Accept: */*" in out
