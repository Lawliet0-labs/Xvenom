"""Locate reflections and decide their output context.

Uses an offset-preserving tokenizer that follows the WHATWG HTML tokenization states that
matter for injection (data, tag open, attribute name/value in its three quoting forms,
comments, RCDATA, RAWTEXT, script data, PLAINTEXT), plus the JavaScript lexer for script
data and event-handler attributes. Regexes are not used to decide context."""

from __future__ import annotations

import html as htmllib
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from urllib.parse import unquote

from xvenom import jsctx

RCDATA_TAGS = {"title", "textarea"}
RAWTEXT_TAGS = {"style", "xmp", "iframe", "noembed", "noframes", "noscript"}
URL_ATTRS = {"href", "src", "action", "formaction", "data", "poster", "background", "cite",
             "codebase", "longdesc", "xlink:href", "srcset", "lowsrc", "dynsrc", "ping"}
JS_SCRIPT_TYPES = {"", "text/javascript", "application/javascript", "module", "text/ecmascript",
                   "application/ecmascript", "text/jscript", "text/livescript", "application/x-javascript"}
WS = " \t\n\f\r"
SVG_ANIM_ATTRS = {"values", "to", "from", "by"}  # <animate attributeName=href values=javascript:...>
SCRIPT_SCHEMES = ("javascript:", "vbscript:")


def _url_clean(value: str) -> str:
    """What the URL parser sees: entities decoded, tabs/newlines removed, leading C0/space stripped."""
    v = re.sub(r"[\t\n\r]", "", htmllib.unescape(value))
    return v.lstrip("".join(chr(c) for c in range(0x21)))


@dataclass
class Segment:
    start: int
    end: int
    kind: str  # data | tag | attr | comment | rcdata | rawtext | script | plaintext | other
    tag: str = ""
    attr: str = ""
    quote: str = ""  # " ' or '' (unquoted) for attr
    attrs: dict[str, str] = field(default_factory=dict)  # attributes of the enclosing tag (for descriptions)
    script_js: bool = True


def _tag_end_scan(s: str, j: int) -> tuple[int, str, list[tuple[str, int, int, str]], dict[str, str]]:
    """Parse a start/end tag beginning at s[j] == '<'. Returns
    (index after '>', tag name, [(attr name, value start, value end, quote)], attrs dict)."""
    n = len(s)
    i = j + 1
    if i < n and s[i] == "/":
        i += 1
    k = i
    while k < n and s[k] not in WS + "/>":
        k += 1
    name = s[i:k].lower()
    i = k
    attrs: list[tuple[str, int, int, str]] = []
    adict: dict[str, str] = {}
    while i < n:
        while i < n and (s[i] in WS or s[i] == "/"):
            i += 1
        if i >= n:
            break
        if s[i] == ">":
            return i + 1, name, attrs, adict
        # attribute name ('=' as first char is part of the name per spec)
        k = i + 1
        while k < n and s[k] not in WS + "/>=":
            k += 1
        aname = s[i:k].lower()
        i = k
        while i < n and s[i] in WS:
            i += 1
        if i < n and s[i] == "=":
            i += 1
            while i < n and s[i] in WS:
                i += 1
            if i < n and s[i] in "\"'":
                q = s[i]
                end = s.find(q, i + 1)
                end = n if end == -1 else end
                attrs.append((aname, i + 1, end, q))
                adict.setdefault(aname, s[i + 1:end])
                i = end + 1
            else:
                k = i
                while k < n and s[k] not in WS + ">":
                    k += 1
                attrs.append((aname, i, k, ""))
                adict.setdefault(aname, s[i:k])
                i = k
        else:
            attrs.append((aname, i, i, "none"))
            adict.setdefault(aname, "")
    return n, name, attrs, adict


def _find_end_tag(s: str, start: int, tag: str) -> int:
    low = s.lower()
    needle = "</" + tag
    i = start
    while True:
        i = low.find(needle, i)
        if i == -1:
            return len(s)
        after = i + len(needle)
        if after >= len(s) or s[after] in WS + "/>":
            return i
        i = after


def _comment_end(s: str, j: int) -> tuple[int, int]:
    """For a comment starting at s[j] == '<!--', return (content end, index after the comment)."""
    n = len(s)
    if s.startswith("<!-->", j):
        return j + 4, j + 5
    if s.startswith("<!--->", j):
        return j + 4, j + 6
    m = j + 4
    while True:
        m2 = s.find("--", m)
        if m2 == -1:
            return n, n
        if s.startswith("-->", m2):
            return m2, m2 + 3
        if s.startswith("--!>", m2):
            return m2, m2 + 4
        m = m2 + 1


def tokenize(s: str) -> list[Segment]:
    segs: list[Segment] = []
    n = len(s)
    i = 0
    text_start = 0

    def add(start: int, end: int, kind: str, **kw: object) -> None:
        if end > start or kind == "attr":
            segs.append(Segment(start, end, kind, **kw))  # type: ignore[arg-type]

    while i < n:
        j = s.find("<", i)
        if j == -1:
            break
        nxt = s[j + 1] if j + 1 < n else ""
        if s.startswith("<!--", j):
            add(text_start, j, "data")
            k = j + 4
            end, after = _comment_end(s, j)
            add(j, k, "other")
            add(k, end, "comment")
            i = text_start = after
            continue
        if nxt == "/" and j + 2 < n and s[j + 2] == ">":
            add(text_start, j, "data")
            i = text_start = j + 3  # '</>' is dropped by the tokenizer
            continue
        if nxt in ("!", "?") or (nxt == "/" and not (j + 2 < n and s[j + 2].isalpha())):
            # doctype / CDATA / bogus comment: runs to the next '>'
            add(text_start, j, "data")
            k = s.find(">", j)
            k = n if k == -1 else k
            add(j + 2, k, "comment" if nxt in "?/" else "other")
            i = text_start = k + 1
            continue
        if nxt.isalpha() or (nxt == "/" and j + 2 < n and s[j + 2].isalpha()):
            add(text_start, j, "data")
            end_tag = nxt == "/"
            tag_end, name, attrs, adict = _tag_end_scan(s, j)
            cur = j
            for aname, vs, ve, q in attrs:
                if q == "none":
                    continue
                add(cur, vs, "tag", tag=name, attrs=adict)
                segs.append(Segment(vs, ve, "attr", tag=name, attr=aname, quote=q, attrs=adict))
                cur = ve
            add(cur, tag_end, "tag", tag=name, attrs=adict)
            i = text_start = tag_end
            if end_tag:
                continue
            if name in RCDATA_TAGS or name in RAWTEXT_TAGS or name == "script":
                close = _find_end_tag(s, tag_end, name)
                kind = "rcdata" if name in RCDATA_TAGS else ("rawtext" if name in RAWTEXT_TAGS else "script")
                stype = adict.get("type", "").strip().lower()
                add(tag_end, close, kind, tag=name, attrs=adict, script_js=stype in JS_SCRIPT_TYPES)
                i = text_start = close
            elif name == "plaintext":
                add(tag_end, n, "plaintext", tag=name)
                i = text_start = n
            continue
        i = j + 1  # a lone '<' is text
    add(text_start, n, "data")
    segs.sort(key=lambda sg: (sg.start, sg.end))
    return segs


@dataclass
class Context:
    tags: list[str]
    description: str
    tag_name: str = ""
    attr_name: str = ""


def _describe_tag(seg: Segment) -> str:
    bits = [seg.tag]
    for key in ("name", "id", "type"):
        if key in seg.attrs and key != seg.attr:
            bits.append(f'{key}="{seg.attrs[key][:30]}"')
            break
    return "<" + " ".join(bits) + ">"


class Document:
    def __init__(self, text: str) -> None:
        self.text = text
        self.segments = tokenize(text)
        self._starts = [sg.start for sg in self.segments]
        self._newlines: list[int] = [i for i, ch in enumerate(text) if ch == "\n"]

    def line_of(self, offset: int) -> int:
        return bisect_right(self._newlines, offset - 1) + 1

    def segment_at(self, offset: int) -> Segment | None:
        idx = bisect_right(self._starts, offset) - 1
        while idx >= 0:
            sg = self.segments[idx]
            if sg.start <= offset < sg.end:
                return sg
            if sg.end <= offset and sg.kind != "attr":
                break
            idx -= 1
        return None

    def context_at(self, offset: int, marker: str = "") -> Context:
        sg = self.segment_at(offset)
        if sg is None or sg.kind == "data":
            return Context(["html"], "in HTML text")
        if sg.kind == "comment":
            return Context(["comment"], "inside an HTML comment")
        if sg.kind == "rcdata":
            return Context(["rcdata"], f"inside <{sg.tag}> (text only)", tag_name=sg.tag)
        if sg.kind == "rawtext":
            return Context(["rawtext"], f"inside <{sg.tag}> (raw text)", tag_name=sg.tag)
        if sg.kind == "plaintext":
            return Context(["plaintext"], "inside <plaintext>", tag_name="plaintext")
        if sg.kind == "script":
            if not sg.script_js:
                return Context(["script", "script-data"], f'inside <script type="{sg.attrs.get("type", "")}"> (not run as JavaScript)', tag_name="script")
            body = self.text[sg.start:sg.end]
            kind = jsctx.context_at(body, offset - sg.start)
            tag = jsctx.kind_to_tag(kind)
            human = {
                "js-dq": "inside a double-quoted JavaScript string",
                "js-sq": "inside a single-quoted JavaScript string",
                "js-tpl": "inside a JavaScript template literal",
                "js-code": "in JavaScript code",
                "js-comment-line": "inside a JavaScript line comment",
                "js-comment-block": "inside a JavaScript block comment",
                "js-regex": "inside a JavaScript regular expression",
            }.get(tag, "inside a <script> block")
            return Context(["script", tag], f"{human} in a <script> block", tag_name="script")
        if sg.kind == "attr":
            qname = {'"': "attr-dq", "'": "attr-sq", "": "attr-uq"}[sg.quote]
            tags = [qname]
            qdesc = {'"': f'{sg.attr}="…"', "'": f"{sg.attr}='…'", "": f"{sg.attr}=… (unquoted)"}[sg.quote]
            desc = f"inside {qdesc} of {_describe_tag(sg)}"
            value = self.text[sg.start:sg.end]
            rel = offset - sg.start
            if sg.attr in URL_ATTRS and value[:rel].strip() == "":
                tags.append("attr-url")
                desc += " at the start of a URL"
            elif sg.attr in URL_ATTRS:
                tags.append("attr-url-tail")
            if sg.attr.startswith("on"):
                tags.append("attr-event")
                decoded = htmllib.unescape(value)
                pos = decoded.find(marker) if marker else -1
                if pos >= 0:
                    tags.append(jsctx.kind_to_tag(jsctx.context_at(decoded, pos)))
                desc += " (an event handler)"
            if sg.attr == "style":
                tags.append("attr-style")
            if sg.attr == "srcdoc":
                tags.append("attr-srcdoc")
            return Context(tags, desc, tag_name=sg.tag, attr_name=sg.attr)
        if sg.kind == "tag":
            return Context(["tag"], f"inside the tag {_describe_tag(sg)} (outside any attribute value)", tag_name=sg.tag)
        return Context(["other"], "inside markup (doctype or processing instruction)")


def _js_runs(code: str, needle: str) -> bool:
    """True if `needle` sits in executable JavaScript (not in a string or comment) within `code`."""
    pos = code.find(needle)
    if pos < 0:
        return True  # cannot locate it (encoded): the browser decides
    return jsctx.context_at(code, pos) == "code"


def executable_at(doc: Document, offset: int, needle: str) -> str | None:
    """Where the proof call at `offset` would run, or None if the parser puts it somewhere inert
    (HTML text, a plain attribute value, a comment, a JS string, a non-JS script block)."""
    sg = doc.segment_at(offset)
    if sg is None:
        return None
    if sg.kind == "script":
        if not sg.script_js:
            return None
        body = doc.text[sg.start:sg.end]
        return "JavaScript code in a <script> block" if jsctx.context_at(body, offset - sg.start) == "code" else None
    if sg.kind != "attr":
        return None
    value = doc.text[sg.start:sg.end]
    name = sg.attr
    if name.startswith("on"):
        return f"the {name} event handler of <{sg.tag}>" if _js_runs(htmllib.unescape(value), needle) else None
    if name == "srcdoc":
        inner = htmllib.unescape(value)
        pos = inner.find(needle)
        return "an iframe srcdoc document" if pos < 0 or executable_at(Document(inner), pos, needle) else None
    clean = _url_clean(value)
    low = clean.lower()
    if name in URL_ATTRS or name in SVG_ANIM_ATTRS:
        for scheme in SCRIPT_SCHEMES:
            at = 0 if low.startswith(scheme) else (low.find(scheme) if name in SVG_ANIM_ATTRS else -1)
            if at >= 0:
                body = unquote(clean[at + len(scheme):])
                return f"a {scheme} URL in {name} of <{sg.tag}>" if _js_runs(body, needle) else None
        if low.startswith("data:") and name in URL_ATTRS:
            return f"a data: URL in {name} of <{sg.tag}>"
    return None


def executable_in(doc: Document, start: int, end: int) -> str | None:
    """For a payload with no token: did it create (or land in) something that can run?"""
    for sg in doc.segments:
        if sg.end <= start or sg.start >= end:
            continue
        if sg.kind == "attr":
            created = sg.start >= start
            value = doc.text[sg.start:sg.end]
            if sg.attr.startswith("on") and created:
                return f"the {sg.attr} event handler of <{sg.tag}>"
            if sg.attr == "srcdoc" and created:
                return "an iframe srcdoc document"
            low = _url_clean(value).lower()
            if (sg.attr in URL_ATTRS or sg.attr in SVG_ANIM_ATTRS) and (
                    low.startswith(SCRIPT_SCHEMES) or (sg.attr in SVG_ANIM_ATTRS and "javascript:" in low)):
                return f"a script URL in {sg.attr} of <{sg.tag}>"
        elif sg.kind == "script" and sg.script_js:
            if sg.start >= start:
                return "a <script> block"
            body = doc.text[sg.start:sg.end]
            a, b = start - sg.start, end - sg.start
            for js in jsctx.lex(body):
                if js.kind == "code" and js.start < b and js.end > a and body[max(js.start, a):min(js.end, b)].strip():
                    return "JavaScript code in a <script> block"
    return None


def find_all(text: str, needle: str) -> list[int]:
    out = []
    low = text.lower()
    nd = needle.lower()
    i = low.find(nd)
    while i != -1:
        out.append(i)
        i = low.find(nd, i + 1)
    return out


def excerpt(text: str, offset: int, length: int, radius: int = 90) -> str:
    a = max(0, offset - radius)
    b = min(len(text), offset + length + radius)
    return ("…" if a > 0 else "") + text[a:b].replace("\r", "") + ("…" if b < len(text) else "")
