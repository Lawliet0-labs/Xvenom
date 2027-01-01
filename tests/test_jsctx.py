from xvenom.jsctx import context_at


def at(src: str, needle: str = "X") -> str:
    return context_at(src, src.find(needle))


def test_strings_and_code():
    assert at('var a = "X";') == "js-dq"
    assert at("var a = 'X';") == "js-sq"
    assert at("var a = X;") == "code"
    assert at('var a = "\\"X";') == "js-dq"


def test_template_nesting():
    assert at("var a = `pre X`;") == "js-tpl"
    assert at("var a = `${ X }`;") == "code"
    assert at("var a = `${ {b: 1} } X`;") == "js-tpl"
    assert at("var a = `${ `in X` }`;") == "js-tpl"


def test_comments():
    assert at("// X\nfoo()") == "js-comment-line"
    assert at("/* X */") == "js-comment-block"
    assert at("/* a */ X") == "code"


def test_regex_vs_division():
    assert at("x = /X/;") == "js-regex"
    assert at("x = a / X;") == "code"
    assert at("return /X/.test(s)") == "js-regex"
    assert at("x = (a) / X") == "code"
