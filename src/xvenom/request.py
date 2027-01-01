"""Parse targets (URL, raw Burp/Caido request, URL list), find injection points, inject values."""

from __future__ import annotations

import json
import shlex
from copy import deepcopy
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from xvenom.models import Header, InjectionPoint, RequestTemplate

HOP_HEADERS = {"host", "content-length", "connection", "transfer-encoding", "accept-encoding"}


def parse_url(url: str) -> RequestTemplate:
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if not parts.hostname:
        raise ValueError(f"not a URL: {url}")
    return RequestTemplate(method="GET", url=url)


def parse_raw_request(text: str, scheme: str = "https") -> RequestTemplate:
    """Parse a raw HTTP/1.x request as saved by Burp ('Copy to file') or Caido."""
    text = text.replace("\r\n", "\n")
    head, _, body = text.partition("\n\n")
    lines = [ln for ln in head.split("\n") if ln.strip() != ""]
    if not lines:
        raise ValueError("empty request")
    try:
        method, target, *_ = lines[0].split()
    except ValueError as e:
        raise ValueError(f"bad request line: {lines[0]!r}") from e
    headers: list[Header] = []
    host = ""
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        name, _, value = ln.partition(":")
        name, value = name.strip(), value.strip()
        if name.lower() == "host":
            host = value
        if name.lower() in HOP_HEADERS:
            continue
        headers.append(Header(name=name, value=value))
    if target.startswith("http://") or target.startswith("https://"):
        url = target
    else:
        if not host:
            raise ValueError("raw request has no Host header")
        url = f"{scheme}://{host}{target}"
    body_s = body if body.strip() else None
    if body_s is not None:
        body_s = body_s.rstrip("\n")
    return RequestTemplate(method=method.upper(), url=url, headers=headers, body=body_s)


def parse_url_list(text: str) -> tuple[list[RequestTemplate], list[str]]:
    """One URL per line; '#' comments. Returns (templates, invalid lines)."""
    out: list[RequestTemplate] = []
    bad: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            out.append(parse_url(s))
        except ValueError:
            bad.append(s)
    return out, bad


def _json_leaves(obj: Any, path: list[str | int]) -> list[tuple[list[str | int], Any]]:
    leaves: list[tuple[list[str | int], Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            leaves.extend(_json_leaves(v, path + [k]))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            leaves.extend(_json_leaves(v, path + [i]))
    elif isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
        leaves.append((path, obj))
    return leaves


def injection_points(tpl: RequestTemplate) -> list[InjectionPoint]:
    points: list[InjectionPoint] = []
    for name, value in parse_qsl(urlsplit(tpl.url).query, keep_blank_values=True):
        if not any(p.location == "query" and p.name == name for p in points):
            points.append(InjectionPoint(location="query", name=name, path=[name], original=value))
    if tpl.body is not None and tpl.method not in ("GET", "HEAD"):
        ct = tpl.content_type
        if ct == "application/x-www-form-urlencoded" or (not ct and "=" in tpl.body and "{" not in tpl.body[:1]):
            for name, value in parse_qsl(tpl.body, keep_blank_values=True):
                if not any(p.location == "form" and p.name == name for p in points):
                    points.append(InjectionPoint(location="form", name=name, path=[name], original=value))
        elif "json" in ct or tpl.body.lstrip().startswith(("{", "[")):
            try:
                data = json.loads(tpl.body)
            except ValueError:
                data = None
            if data is not None:
                for path, value in _json_leaves(data, []):
                    points.append(InjectionPoint(location="json", name=str(path[-1]) if path else "$",
                                                 path=path, original=str(value)))
    return points


def _set_json(obj: Any, path: list[str | int], value: str) -> Any:
    if not path:
        return value
    cur = obj
    for key in path[:-1]:
        cur = cur[key]
    cur[path[-1]] = value
    return obj


def _replace_pairs(pairs: list[tuple[str, str]], name: str, value: str) -> list[tuple[str, str]]:
    out = []
    done = False
    for k, v in pairs:
        if k == name and not done:
            out.append((k, value))
            done = True
        else:
            out.append((k, v))
    return out


def _encode_pairs(pairs: list[tuple[str, str]]) -> str:
    return urlencode(pairs, quote_via=quote, safe="")


def inject(tpl: RequestTemplate, point: InjectionPoint, value: str,
           drop: set[str] | None = None) -> RequestTemplate:
    """Return a copy of the template with `value` at the injection point.
    `drop` removes other parameters with those names (used by the CSRF delivery check)."""
    new = tpl.model_copy(deep=True)
    drop = drop or set()
    if point.location == "query":
        parts = urlsplit(new.url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        pairs = [p for p in _replace_pairs(pairs, point.name, value) if p[0] not in drop]
        new.url = urlunsplit((parts.scheme, parts.netloc, parts.path, _encode_pairs(pairs), parts.fragment))
    elif point.location == "form":
        pairs = parse_qsl(new.body or "", keep_blank_values=True)
        pairs = [p for p in _replace_pairs(pairs, point.name, value) if p[0] not in drop]
        new.body = _encode_pairs(pairs)
    elif point.location == "json":
        data = json.loads(new.body or "null")
        data = _set_json(deepcopy(data), point.path, value)
        if isinstance(data, dict):
            for d in drop:
                data.pop(d, None)
        new.body = json.dumps(data, ensure_ascii=False)
    return new


def endpoint_label(tpl: RequestTemplate) -> str:
    parts = urlsplit(tpl.url)
    return f"{tpl.method} {parts.scheme}://{parts.netloc}{parts.path or '/'}"


def dedupe_key(tpl: RequestTemplate) -> tuple[str, ...]:
    """Same host + path + parameter names = same test target (wayback-style lists repeat these)."""
    parts = urlsplit(tpl.url)
    names = tuple(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}))
    body_names: tuple[str, ...] = ()
    if tpl.body:
        body_names = tuple(sorted(p.label for p in injection_points(tpl) if p.location != "query"))
    return (tpl.method, parts.scheme, (parts.netloc or "").lower(), parts.path or "/", *names, "|", *body_names)


def point_key(tpl: RequestTemplate, point: InjectionPoint) -> str:
    return f"{endpoint_label(tpl)} [{point.location}:{point.label}]"


def url_without_values(tpl: RequestTemplate, point: InjectionPoint) -> str:
    """Endpoint URL with the tested parameter left empty, e.g. https://x/search?q="""
    parts = urlsplit(tpl.url)
    if point.location == "query":
        return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}?{point.name}="
    return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"


def to_raw_http(tpl: RequestTemplate, extra_headers: list[Header] | None = None) -> str:
    parts = urlsplit(tpl.url)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    lines = [f"{tpl.method} {target} HTTP/1.1", f"Host: {parts.netloc}"]
    for h in list(tpl.headers) + list(extra_headers or []):
        lines.append(f"{h.name}: {h.value}")
    raw = "\r\n".join(lines) + "\r\n\r\n"
    if tpl.body:
        raw += tpl.body
    return raw


def to_curl(tpl: RequestTemplate, redact: bool = False) -> str:
    args = ["curl", "-i", "-s"]
    if tpl.method != "GET":
        args += ["-X", tpl.method]
    for h in tpl.headers:
        val = h.value
        if redact and h.name.lower() in ("cookie", "authorization"):
            val = "[REDACTED]"
        args += ["-H", f"{h.name}: {val}"]
    if tpl.body is not None and tpl.method not in ("GET", "HEAD"):
        args += ["--data-raw", tpl.body]
    args.append(tpl.url)
    return " ".join(shlex.quote(a) for a in args)
