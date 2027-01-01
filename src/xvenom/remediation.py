"""Remediation text specific to how the application handled the input. No generic advice."""

from __future__ import annotations

from xvenom.models import Reflection

_NAMES = {"<": "<", ">": ">", '"': '"', "'": "'", "`": "`", "/": "/", "\\": "\\", "=": "=", " ": "space"}


def _raw(r: Reflection, chars: str) -> list[str]:
    return [c for c in chars if r.chars.get(c) == "raw"]


def _enc(r: Reflection, chars: str) -> list[str]:
    return [c for c in chars if r.chars.get(c, "").startswith("encoded")]


def _fmt(chars: list[str]) -> str:
    shown = [_NAMES.get(c, c) for c in chars]
    if len(shown) <= 1:
        return "".join(shown)
    return ", ".join(shown[:-1]) + " and " + shown[-1]


def handling_sentence(r: Reflection, param: str) -> str:
    """'q is written into a double-quoted HTML attribute. < and > are HTML-encoded; " is returned raw ...'"""
    where = {
        "html": "into HTML text",
        "comment": "into an HTML comment",
        "rcdata": f"into a <{r.tag_name}> element",
        "rawtext": f"into a <{r.tag_name}> element",
        "attr-dq": "into a double-quoted HTML attribute",
        "attr-sq": "into a single-quoted HTML attribute",
        "attr-uq": "into an unquoted HTML attribute",
        "tag": "inside an HTML tag",
        "js-dq": "into a double-quoted JavaScript string",
        "js-sq": "into a single-quoted JavaScript string",
        "js-tpl": "into a JavaScript template literal",
        "js-code": "directly into JavaScript code",
        "js-comment-block": "into a JavaScript comment",
        "js-comment-line": "into a JavaScript comment",
    }
    tags = r.tags
    place = next((where[t] for t in tags if t in where and t.startswith("js")), None) or \
        next((where[t] for t in tags if t in where), "into the response")
    if "attr-url" in tags:
        place = f"at the start of the {r.attr_name} URL attribute"
    parts = [f"{param} is written {place}."]
    key = '<>"\'`'
    enc = _enc(r, key)
    raw = _raw(r, key)
    stripped = [c for c in key if r.chars.get(c) == "stripped"]
    if enc:
        forms = sorted({r.chars[c].split(":", 1)[1] for c in enc if ":" in r.chars[c]})
        parts.append(f"{_fmt(enc)} {'are' if len(enc) > 1 else 'is'} encoded ({' '.join(forms)})")
    if stripped:
        parts.append(f"{_fmt(stripped)} {'are' if len(stripped) > 1 else 'is'} removed")
    if raw:
        parts.append(f"{_fmt(raw)} {'are' if len(raw) > 1 else 'is'} returned raw")
    if len(parts) > 1:
        return parts[0] + " " + "; ".join(parts[1:]) + "."
    return parts[0]


def remediation(r: Reflection, param: str, finding_id: str) -> str:
    tags = set(r.tags)
    tail = f" Then run: xvenom retest {finding_id}"
    if "attr-url" in tags:
        return (f"Validate the scheme of {param} before writing it into {r.attr_name} (allow only http: and https:, "
                f"reject javascript: and data:), and encode it for the attribute context." + tail)
    if "attr-event" in tags:
        return (f"Do not build the {r.attr_name} handler from {param}. Attach the handler in a script file and read "
                f"the value from a data- attribute (HTML-attribute encoded), so the input never becomes code." + tail)
    if tags & {"js-dq", "js-sq", "js-tpl", "js-code", "js-comment-block", "js-comment-line", "script"}:
        if r.chars.get("<") == "raw" and "script" in tags:
            extra = (" < is returned raw inside the script block, so </script> ends it: escape < as \\u003c "
                     "(most JSON serializers have an HTML-safe option).")
        else:
            extra = ""
        return (f"Do not concatenate {param} into inline JavaScript. Serialize it with a JSON encoder that escapes "
                f"quotes, backslashes and < (\\u0022, \\u005c, \\u003c), or move it into a data- attribute and read it "
                f"from script." + extra + tail)
    if tags & {"attr-dq", "attr-sq", "attr-uq", "tag"}:
        quote = {"attr-dq": '"', "attr-sq": "'"}.get(next((t for t in tags if t in ("attr-dq", "attr-sq")), ""), "")
        if "attr-uq" in tags or "tag" in tags:
            return (f"Quote the attribute that holds {param} and encode {param} for the HTML-attribute context "
                    f"(\" → &quot;, ' → &#x27;, & → &amp;, < → &lt;), preferably through the template engine's "
                    f"auto-escaping." + tail)
        enc = _enc(r, "<>")
        partial = (f" The current filter encodes {_fmt(enc)} but not {quote}." if enc and r.chars.get(quote) == "raw"
                   else "")
        return (f"Encode {param} for the HTML-attribute context at output (\" → &quot;, ' → &#x27;, & → &amp;), "
                f"preferably through the template engine's auto-escaping instead of a custom filter." + partial + tail)
    if tags & {"comment", "rcdata", "rawtext"}:
        return (f"Encode {param} for HTML text before writing it (< → &lt;, > → &gt;, & → &amp;) so it cannot close "
                f"the surrounding {'comment' if 'comment' in tags else '<' + r.tag_name + '>'} element." + tail)
    return (f"Encode {param} for HTML text at output (< → &lt;, > → &gt;, & → &amp;, \" → &quot;), preferably "
            f"through the template engine's auto-escaping." + tail)
