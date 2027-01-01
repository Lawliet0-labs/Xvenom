"""Test-case loading (built-in YAML, the bundled default list, custom YAML or plain text) and expansion.

Run order: the hunter's own files (--payloads, saved files, the menu's payload file) first, then the
built-in context-matched cases, then the bundled default list (data/payloads/xss.txt). Payloads that
carry a token run before any that cannot be confirmed. Identical payloads run once, as the built-in
case when one exists."""

from __future__ import annotations

import html as htmllib
import random
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from urllib.parse import unquote

import yaml

from xvenom.models import TestCase

# Characters whose survival decides whether a payload can work. Probed once per parameter.
SPECIAL_CHARS = ["<", ">", '"', "'", "`", "/", "=", "(", ")", " ", "\\", ";", "{", "}", ":"]
# Also probed: does the server URL-decode a second time? ("%3C" coming back as "<")
DOUBLE_DECODE = "%3C"
PROBE_ITEMS = SPECIAL_CHARS + [DOUBLE_DECODE]
_NEEDS_DOUBLE = re.compile(r"%(25|3c|3e|22|27)", re.I)


def needs_double_decoding(payload: str) -> bool:
    return bool(_NEEDS_DOUBLE.search(payload))

PLACEHOLDERS = ("{{XSS}}", "{{XSS_BT}}", "{{TOKEN}}", "{{TAG}}")
DEFAULT_LIST = "xss.txt"
PROOF_FUNCS = ("alert", "confirm", "prompt")


def expand(payload: str, token: int, tag: str = "x") -> str:
    """Fill the placeholders of a payload template for one execution."""
    return (
        payload.replace("{{XSS_BT}}", f"alert`{token}`")
        .replace("{{XSS}}", f"alert({token})")
        .replace("{{TOKEN}}", str(token))
        .replace("{{TAG}}", tag)
    )


def required_chars(tc: TestCase) -> list[str]:
    if tc.requires is not None:
        return list(tc.requires)
    sample = expand(tc.payload, 123456, "title")
    return [c for c in SPECIAL_CHARS if c in sample]


def _match_paren(s: str, i: int) -> int:
    """s[i] == '('. Index of the matching ')', skipping quoted strings; -1 if unbalanced."""
    depth = 0
    quote = ""
    j = i
    while j < len(s):
        ch = s[j]
        if quote:
            if ch == "\\":
                j += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


_NAME = re.compile(r"(alert|confirm|prompt|print)\b")
_ENC_PREFIX = re.compile(r"(%[0-9a-fA-F]{2}|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4})$")
_GAP = re.compile(r"(?:\s|/\*.*?\*/|\?\.)*")
_OPEN = re.compile(r"\(|%28|&#0*40;?|&#x0*28;?|&lpar;|\\x28|\\u0028|\\u\{28\}|%26%230*40(?:%3B)?|%26%23x0*28(?:%3B)?",
                   re.I)
_CLOSE = re.compile(r"\)|%29|&#0*41;?|&#x0*29;?|&rpar;|\\x29|\\u0029|\\u\{29\}|%26%230*41(?:%3B)?|%26%23x0*29(?:%3B)?",
                    re.I)
_BT = re.compile(r"`|%60|&#0*96;?|&#x0*60;?|&grave;|&DiacriticalGrave;|\\x60|\\u0060", re.I)


def instrument(raw: str) -> tuple[str, bool]:
    """Put this test case's token into a custom payload that has no placeholder.

    The proof call keeps its own name and encoding; only its argument becomes the token:
    confirm(1) -> confirm({{TOKEN}}), alert&#x28;1&#x29; -> alert&#x28;{{TOKEN}}&#x29;,
    alert`1` -> alert`{{TOKEN}}`, print() -> print({{TOKEN}}). So a filter-bypass payload stays
    a bypass. JavaScript is case-sensitive: ALeRt(1) never runs and is left alone. Returns
    (template, instrumented). An uninstrumented payload still runs but can never be CONFIRMED:
    without its own token a dialog could not be attributed to it."""
    if any(p in raw for p in ("{{XSS}}", "{{XSS_BT}}", "{{TOKEN}}")):
        return raw, True
    out: list[str] = []
    i = 0
    n = 0
    pos = 0
    while True:
        m = _NAME.search(raw, pos)
        if not m:
            break
        pos = m.end()
        before = raw[:m.start()]
        if before and (before[-1].isalnum() or before[-1] in "_$") and not _ENC_PREFIX.search(before):
            continue
        j = _GAP.match(raw, m.end()).end()  # type: ignore[union-attr]
        if raw.startswith("(", j):
            close = _match_paren(raw, j)
            if close == -1:
                continue
            arg_start, arg_end, after = j + 1, close, close + 1
        else:
            op = _OPEN.match(raw, j)
            if op:
                cl = _CLOSE.search(raw, op.end())
                if not cl:
                    continue
                arg_start, arg_end, after = op.end(), cl.start(), cl.end()
            else:
                bt = _BT.match(raw, j)
                if not bt or m.group(1) == "print":
                    continue
                cl = _BT.search(raw, bt.end())
                if not cl:
                    continue
                arg_start, arg_end, after = bt.end(), cl.start(), cl.end()
        opener = raw[j:arg_start]
        sep = ""
        if re.fullmatch(r"&#x?0*[0-9a-f]+", opener, re.I):
            sep = ";"  # an unterminated numeric entity would swallow the token's digits
        elif re.fullmatch(r"%26%23x?0*[0-9a-f]+", opener, re.I):
            sep = "%3B"
        out.append(raw[i:arg_start] + sep + "{{TOKEN}}" + raw[arg_end:after])
        i = pos = after
        n += 1
    out.append(raw[i:])
    return "".join(out), n > 0


_TAG_OPEN = re.compile(r"<[a-zA-Z!/]")
_HANDLER = re.compile(r"\bon[a-z]+\s*=", re.I)
_CLOSERS = {
    "comment": re.compile(r"--!?>"),
    "script": re.compile(r"</script", re.I),
    "rcdata": re.compile(r"</(title|textarea)", re.I),
    "rawtext": re.compile(r"</(style|noscript|xmp|iframe|noembed|noframes)", re.I),
    "js-comment-block": re.compile(r"\*/"),
}


def infer_contexts(payload: str) -> list[str]:
    """Contexts a plain-text payload can break out of, read from its own characters.

    Only decides which reflections the payload is tried against (to save requests); whether it
    ran is still decided by Chromium. Shapes it cannot place (base64 blobs, fragments) get
    'unknown' and run only with --all."""
    s = payload.strip()
    probe = s
    for _ in range(3):  # payloads meant for double (or triple) URL decoding
        if "%" not in probe:
            break
        probe = unquote(probe)
    ctx: list[str] = []
    first_tag = _TAG_OPEN.search(probe)
    if first_tag:
        ctx.append("html")
    for name, rx in _CLOSERS.items():
        if rx.search(probe):
            ctx.append(name)
    head = probe[: first_tag.start()] if first_tag else probe
    if '"' in head:
        ctx += ["attr-dq", "js-dq"]
    if "'" in head:
        ctx += ["attr-sq", "js-sq"]
    if "`" in head or "${" in head:
        ctx.append("js-tpl")
    low = re.sub(r"[\s\x00-\x20]", "", htmllib.unescape(probe).lower())
    if low.startswith(("javascript:", "vbscript:", "data:")) or "javascript:" in low[:40]:
        ctx.append("attr-url")
    if _HANDLER.search(head):
        ctx += ["attr-uq", "tag"]
    if not first_tag and not ctx and re.search(r"[\w$\]\)]\s*(\?\.)?\s*[(`]", probe):
        ctx += ["js-code", "attr-event"]
    seen: list[str] = []
    for c in ctx:
        if c not in seen:
            seen.append(c)
    return seen or ["unknown"]  # runs only with --all; a YAML file can say contexts: [any]


@dataclass
class PayloadSet:
    cases: list[TestCase]
    warnings: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    duplicates: int = 0

    @property
    def builtin_count(self) -> int:
        return sum(1 for c in self.cases if c.source == "built-in")

    @property
    def custom_count(self) -> int:
        return len(self.cases) - self.builtin_count

    @property
    def uninstrumented(self) -> int:
        return sum(1 for c in self.cases if not c.instrumented)


def load_builtin() -> list[TestCase]:
    text = resources.files("xvenom").joinpath("data/builtin.yml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    return [TestCase(**tc, source="built-in") for tc in data["test_cases"]]


def bundled_dir() -> Path:
    return Path(str(resources.files("xvenom").joinpath("data/payloads")))


def bundled_lists() -> list[Path]:
    d = bundled_dir()
    return sorted(p for p in d.iterdir() if p.is_file() and p.suffix in (".txt", ".yml", ".yaml")) if d.is_dir() else []


def resolve_payload_path(name: str | Path) -> Path:
    """A path, or the name of a bundled list ('xss.txt', 'xsspollygots')."""
    p = Path(name).expanduser()
    if p.is_file():
        return p
    for cand in (bundled_dir() / str(name), bundled_dir() / f"{name}.txt"):
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"payload file not found: {p} (bundled lists: "
                            f"{', '.join(x.name for x in bundled_lists()) or 'none'})")


def _slug(path: Path) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "", path.stem).upper()[:12]
    return s or "CUSTOM"


def load_custom(path: str | Path, summarize: bool = False) -> tuple[list[TestCase], list[str]]:
    """Load a payload file: .yml/.yaml in the built-in schema, anything else as plain text."""
    p = resolve_payload_path(path)
    warnings: list[str] = []
    cases: list[TestCase] = []
    slug = _slug(p)
    no_token: list[str] = []
    if p.suffix.lower() in (".yml", ".yaml"):
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        items = data.get("test_cases", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        width = max(3, len(str(len(items))))
        for n, item in enumerate(items, 1):
            if isinstance(item, str):
                item = {"payload": item}
            tpl, ok = instrument(str(item["payload"]))
            tc = TestCase(
                id=str(item.get("id") or f"C-{slug}-{n:0{width}d}"),
                type=item.get("type", "R"),
                contexts=item.get("contexts") or infer_contexts(expand(tpl, 12345)),
                payload=tpl,
                proves=item.get("proves", f"custom payload from {p.name} item {n}"),
                interaction=item.get("interaction", "none"),
                requires=item.get("requires"),
                source=f"{p.name}#{n}",
                instrumented=ok,
            )
            if not ok:
                no_token.append(f"{tc.id} ({p.name} item {n})")
            cases.append(tc)
    else:
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        width = max(3, len(str(len(lines))))
        seen: set[str] = set()
        dup = 0
        for lineno, line in enumerate(lines, 1):
            raw = line.rstrip("\r\n")
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            if raw in seen:
                dup += 1
                continue
            seen.add(raw)
            tpl, ok = instrument(raw)
            tc = TestCase(
                id=f"C-{slug}-{lineno:0{width}d}",
                contexts=infer_contexts(expand(tpl, 12345)),
                payload=tpl,
                proves=f"custom payload from {p.name} line {lineno}",
                source=f"{p.name}:{lineno}",
                instrumented=ok,
            )
            if not ok:
                no_token.append(f"{tc.id} ({p.name} line {lineno})")
            cases.append(tc)
        if dup:
            warnings.append(f"{p.name}: {dup} duplicate line(s) skipped")
    if no_token:
        if summarize and len(no_token) > 3:
            warnings.append(f"{p.name}: {len(no_token)} of {len(cases)} payloads have no alert/confirm/prompt/print "
                            "call to carry a token; they can reach PAYLOAD INTACT at most")
        else:
            warnings += [f"{x}: no alert/confirm/prompt/print call to carry the token; it can reach PAYLOAD INTACT "
                         "at most" for x in no_token]
    return cases, warnings


def load_payload_set(builtin: bool = True, files: list[str] | None = None,
                     default_list: bool = True) -> PayloadSet:
    groups: list[list[TestCase]] = [load_builtin() if builtin else [], [], []]
    warnings: list[str] = []
    sources = ["built-in"] if builtin else []
    default_path = bundled_dir() / DEFAULT_LIST
    explicit = [f for f in (files or [])]
    for f in explicit:
        custom, w = load_custom(f, summarize=True)
        warnings.extend(w)
        sources.append(str(f))
        groups[1].extend(custom)
    if default_list and default_path.is_file() and not any(
            Path(f).name == DEFAULT_LIST and resolve_payload_path(f).resolve() == default_path.resolve()
            for f in explicit):
        custom, w = load_custom(default_path, summarize=True)
        warnings.extend(w)
        sources.append(f"{DEFAULT_LIST} (default list)")
        groups[2].extend(custom)
    for g in groups[1:]:
        g.sort(key=lambda c: not c.instrumented)  # stable: file order within each half
    cases: list[TestCase] = []
    ids: set[str] = set()
    templates: set[str] = set()
    dups = 0
    for g in groups:
        for c in g:
            key = expand(c.payload, 99999, "x")
            if key in templates:
                dups += 1
                continue
            templates.add(key)
            if c.id in ids:
                c.id = f"{c.id}-{len(ids)}"
            ids.add(c.id)
            cases.append(c)
    if dups:
        warnings.append(f"{dups} payload(s) identical to an earlier test case were skipped")
    # Duplicates above resolve in favour of the built-in version (richer metadata). Run order is
    # different: the user's own files first, so their payloads are what gets tried and confirmed,
    # then the built-in cases and the bundled list; payloads with no token to prove execution last.
    kept = {id(c) for c in cases}

    def pick(group: list[TestCase], instrumented: bool) -> list[TestCase]:
        return [c for c in group if id(c) in kept and c.instrumented == instrumented]

    cases = (pick(groups[1], True) + [c for c in groups[0] if id(c) in kept] + pick(groups[2], True)
             + pick(groups[1], False) + pick(groups[2], False))
    if not cases:
        raise ValueError("no test cases loaded (built-in disabled and no payload files given)")
    return PayloadSet(cases=cases, warnings=warnings, sources=sources, duplicates=dups)


class TokenPool:
    """Unique numeric tokens per job. A token never appears in a baseline response."""

    def __init__(self, seed: int | None = None) -> None:
        self._rng = random.Random(seed) if seed is not None else random.SystemRandom()
        self._used: set[int] = set()

    def new(self, avoid_text: str = "") -> int:
        while True:
            t = self._rng.randint(10000, 99999)
            if t in self._used or str(t) in avoid_text:
                continue
            self._used.add(t)
            return t
