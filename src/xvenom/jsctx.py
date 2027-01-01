"""A small JavaScript lexer: tells whether an offset is in code, a string, a template, a comment or a regex.

It follows the ECMAScript lexical grammar closely enough for context detection: string and
template literals (with nested ${...}), line/block comments, and the usual regex-vs-division
rule (a '/' starts a regex unless the previous significant token can end an expression)."""

from __future__ import annotations

from dataclasses import dataclass

# Tokens after which '/' is division, not a regex.
_EXPR_END_KEYWORDS = {"this", "super", "null", "true", "false", "undefined"}
_REGEX_AFTER_KEYWORDS = {"return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw",
                         "case", "do", "else", "yield", "await"}


@dataclass
class JsSegment:
    start: int
    end: int
    kind: str  # code | js-dq | js-sq | js-tpl | js-comment-line | js-comment-block | js-regex


def lex(src: str) -> list[JsSegment]:
    segs: list[JsSegment] = []
    n = len(src)
    i = 0
    code_start = 0
    # stack of brace depths for template literal substitutions: each entry is the brace depth
    # at which the ${ ... } started; when we close back to it we resume the template.
    tpl_stack: list[int] = []
    depth = 0
    prev_sig = ""  # previous significant token text (for regex detection)

    def flush_code(upto: int) -> None:
        if upto > code_start:
            segs.append(JsSegment(code_start, upto, "code"))

    def regex_allowed() -> bool:
        if prev_sig == "":
            return True
        if prev_sig in _REGEX_AFTER_KEYWORDS:
            return True
        if prev_sig in _EXPR_END_KEYWORDS:
            return False
        last = prev_sig[-1]
        if last.isalnum() or last in "_$)]}\"'`":
            return False
        return True

    def read_template(start: int) -> int:
        """Read template characters from `start` (just after ` or }) until ` or ${. Returns index after."""
        j = start
        while j < n:
            c = src[j]
            if c == "\\":
                j += 2
                continue
            if c == "`":
                segs.append(JsSegment(start, j, "js-tpl"))
                return j + 1
            if c == "$" and j + 1 < n and src[j + 1] == "{":
                segs.append(JsSegment(start, j, "js-tpl"))
                return -(j + 2)  # negative: entered a substitution
            j += 1
        segs.append(JsSegment(start, n, "js-tpl"))
        return n

    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c in "\"'":
            flush_code(i)
            j = i + 1
            while j < n and src[j] != c and src[j] not in "\n\r":
                j += 2 if src[j] == "\\" else 1
            segs.append(JsSegment(i + 1, min(j, n), "js-dq" if c == '"' else "js-sq"))
            i = j + 1
            code_start = i
            prev_sig = c
            continue
        if c == "`":
            flush_code(i)
            r = read_template(i + 1)
            if r < 0:
                tpl_stack.append(depth)
                depth += 1
                i = -r
            else:
                i = r
                prev_sig = "`"
            code_start = i
            continue
        if c == "/" and nxt == "/":
            flush_code(i)
            j = src.find("\n", i)
            j = n if j == -1 else j
            segs.append(JsSegment(i + 2, j, "js-comment-line"))
            i = j
            code_start = i
            continue
        if c == "/" and nxt == "*":
            flush_code(i)
            j = src.find("*/", i + 2)
            end = n if j == -1 else j
            segs.append(JsSegment(i + 2, end, "js-comment-block"))
            i = n if j == -1 else j + 2
            code_start = i
            continue
        if c == "/" and regex_allowed():
            flush_code(i)
            j = i + 1
            in_class = False
            while j < n and src[j] not in "\n\r":
                ch = src[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif ch == "/" and not in_class:
                    break
                j += 1
            segs.append(JsSegment(i + 1, min(j, n), "js-regex"))
            j += 1
            while j < n and (src[j].isalpha()):
                j += 1
            i = j
            code_start = i
            prev_sig = ")"  # a regex literal ends an expression
            continue
        if c == "{":
            depth += 1
            prev_sig = "{"
            i += 1
            continue
        if c == "}":
            depth -= 1
            if tpl_stack and depth == tpl_stack[-1]:
                tpl_stack.pop()
                flush_code(i)
                r = read_template(i + 1)
                if r < 0:
                    tpl_stack.append(depth)
                    depth += 1
                    i = -r
                else:
                    i = r
                    prev_sig = "`"
                code_start = i
                continue
            prev_sig = "}"
            i += 1
            continue
        if c.isspace():
            i += 1
            continue
        if c.isalnum() or c in "_$":
            j = i
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            prev_sig = src[i:j]
            i = j
            continue
        prev_sig = c
        i += 1
    flush_code(n)
    return segs


def context_at(src: str, offset: int) -> str:
    """Context kind at `offset` ('code' if not inside a literal or comment)."""
    for seg in lex(src):
        if seg.start <= offset < seg.end or (seg.start == seg.end == offset):
            return seg.kind
    return "code"


def kind_to_tag(kind: str) -> str:
    return "js-code" if kind == "code" else kind
