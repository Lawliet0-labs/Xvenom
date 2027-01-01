from xvenom.scope import Scope, implicit_scope, load_scope_file


def test_wildcards_ports_and_excludes():
    s = Scope(include=["*.example.com", "example.com", "api.test.io:8443"], exclude=["admin.example.com"])
    assert s.allows("https://shop.example.com/x")
    assert s.allows("https://example.com/")
    assert not s.allows("https://evilexample.com/")
    assert not s.allows("https://admin.example.com/")
    assert s.allows("https://api.test.io:8443/v1")
    assert not s.allows("https://api.test.io/v1")


def test_url_patterns():
    s = Scope(include=["https://example.com/app/*"])
    assert s.allows("https://example.com/app/search?q=1")
    assert not s.allows("https://example.com/other")
    assert not s.allows("http://example.com/app/x")


def test_implicit():
    s = implicit_scope(["http://127.0.0.1:8765/a?q=1", "https://x.com/b"])
    assert s.implicit and s.allows("http://127.0.0.1:8765/z") and not s.allows("http://127.0.0.1:9999/")


def test_scope_files(tmp_path):
    t = tmp_path / "scope.txt"
    t.write_text("*.example.com\n!internal.example.com\n", encoding="utf-8")
    s = load_scope_file(t)
    assert s.allows("https://a.example.com/") and not s.allows("https://internal.example.com/")
    y = tmp_path / "scope.yml"
    y.write_text("include: ['example.org']\nexclude: ['https://example.org/logout*']\n", encoding="utf-8")
    s = load_scope_file(y)
    assert s.allows("https://example.org/") and not s.allows("https://example.org/logout?x=1")
