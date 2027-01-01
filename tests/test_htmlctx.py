import pytest

from xvenom.htmlctx import Document, executable_at, executable_in

M = "xvmark1"


@pytest.mark.parametrize("html,tags", [
    (f"<h2>Results for {M}</h2>", ["html"]),
    (f'<input name="q" value="{M}">', ["attr-dq"]),
    (f"<input name='q' value='{M}'>", ["attr-sq"]),
    (f"<input name=q value={M}>", ["attr-uq"]),
    (f"<input {M}>", ["tag"]),
    (f'<a href="{M}">x</a>', ["attr-dq", "attr-url"]),
    (f"<a onclick=\"go('{M}')\">x</a>", ["attr-dq", "attr-event", "js-sq"]),
    (f"<!-- {M} -->", ["comment"]),
    (f"<!-- a --!> {M}", ["html"]),
    (f"<title>{M}</title>", ["rcdata"]),
    (f"<textarea>{M}</textarea>", ["rcdata"]),
    (f"<style>.a{{}} {M}</style>", ["rawtext"]),
    (f'<script>var s = "{M}";</script>', ["script", "js-dq"]),
    (f"<script>var s = '{M}';</script>", ["script", "js-sq"]),
    (f"<script>var s = `a${{1}}{M}`;</script>", ["script", "js-tpl"]),
    (f"<script>var n = {M};</script>", ["script", "js-code"]),
    (f"<script>var r = /{M}/;</script>", ["script", "js-regex"]),
    (f"<script>var r = a / {M};</script>", ["script", "js-code"]),
    (f"<script>// {M}\n</script>", ["script", "js-comment-line"]),
    (f"<script>/* {M} */</script>", ["script", "js-comment-block"]),
    (f'<script type="application/json">{{"a":"{M}"}}</script>', ["script", "script-data"]),
    (f"<script>x</script><p>{M}</p>", ["html"]),
    (f"<script>var a='</scriptx>'; {M}</script>", ["script", "js-code"]),
    (f"<div title='a>b'>{M}</div>", ["html"]),
])
def test_contexts(html, tags):
    doc = Document(html)
    assert doc.context_at(html.find(M), M).tags == tags


def test_line_numbers():
    doc = Document("a\nb\nc" + M)
    assert doc.line_of(doc.text.find(M)) == 3


T = "12345"


@pytest.mark.parametrize("html,runs", [
    (f"<h2><svg onload=alert({T})></h2>", True),
    (f'<input value="<svg onload=alert({T})>">', False),
    (f'<script>var s = "";alert({T})//";</script>', True),
    (f'<script>var s = "\\";alert({T})//";</script>', False),
    (f"<script>var s = `${{alert({T})}}`;</script>", True),
    (f'<a href="javascript:alert({T})">x</a>', True),
    (f'<a href="./javascript:alert({T})">x</a>', False),
    (f'<a href="jav&#x09;ascript:alert({T})">x</a>', True),
    (f"<a onclick=\"go('alert({T})')\">x</a>", False),
    (f"<!-- <svg onload=alert({T})> -->", False),
    (f"<textarea><svg onload=alert({T})></textarea>", False),
    (f'<script type="application/json">{{"a":"alert({T})"}}</script>', False),
    (f"<svg><animate attributeName=href values=javascript:alert({T}) />", True),
    (f'<iframe srcdoc="&lt;img src=x onerror=alert({T})&gt;">', True),
    (f"<p>alert({T})</p>", False),
    (f'<input value="x" autofocus onfocus=alert({T}) x="">', True),
])
def test_executable_at(html, runs):
    doc = Document(html)
    assert bool(executable_at(doc, html.find(T), T)) is runs


def test_executable_in_untokened():
    h = '<p><script>top["al"+"ert"](1)</script></p>'
    assert executable_in(Document(h), h.find("<script"), h.find("</p>"))
    h = '<input value="<script>x</script>">'
    assert executable_in(Document(h), h.find("<script"), h.find('">')) is None
