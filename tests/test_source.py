"""Unit tests for the regex-engine helpers in bofcheck.source."""

from __future__ import annotations

import pytest

from bofcheck.source import (
    SourceContext,
    dest_name,
    find_calls,
    literal_length,
    mask_source,
    split_args,
    string_literal_value,
)

TRICKY = r'''int a = 1; // strcpy(x)
const char *s = "esc \" strcpy(y) \\";
char c = '\''; /* gets(
z) */ int b = strcat(d, "x, y");
'''


def test_mask_keeps_offsets_and_blanks_comments_and_literals() -> None:
    src = mask_source(TRICKY)
    assert len(src.masked) == len(TRICKY)
    assert [i for i, ch in enumerate(TRICKY) if ch == "\n"] == \
        [i for i, ch in enumerate(src.masked) if ch == "\n"]
    assert "strcpy" not in src.masked and "gets" not in src.masked
    assert "strcat(" in src.masked  # code outside literals is untouched
    assert [(c.line, c.text.split("(")[0]) for c in src.comments] == [
        (1, "// strcpy"), (3, "/* gets")]


def test_line_col_and_line_text() -> None:
    src = mask_source("a\nbc\r\n  strcpy(x, y);\n")
    offset = src.text.index("strcpy")
    assert src.line_col(offset) == (3, 3)
    assert src.offset_of(3, 3) == offset
    assert src.line_text(2) == "bc"


def test_find_calls_extracts_arguments() -> None:
    src = mask_source(TRICKY)
    (call,) = find_calls(src, frozenset({"strcpy", "gets", "strcat"}))
    assert call.name == "strcat"
    assert call.args == ("d", '"x, y"')


def test_split_args_handles_nesting() -> None:
    text = "f(a(b, c), d[1, 2], {3, 4}, )"
    args, close = split_args(text, text, 1)  # type: ignore[misc]
    assert args == ["a(b, c)", "d[1, 2]", "{3, 4}", ""]
    assert close == len(text) - 1
    assert split_args("f()", "f()", 1) == ([], 2)
    assert split_args("f(a", "f(a", 1) is None


@pytest.mark.parametrize(("expr", "value"), [
    ('"%s"', "%s"),
    ('"%d " "%31s"', "%d %31s"),
    ('L"wide"', "wide"),
    ('  "a\\"b"  ', 'a\\"b'),
    ("fmt", None),
    ('"%" PRIu64', None),
])
def test_string_literal_value(expr: str, value: str | None) -> None:
    assert string_literal_value(expr) == value


def test_literal_length_counts_escapes_once() -> None:
    assert literal_length(r"ab\n\x41\0") == 5


CTX_CODE = """\
#define LEN 32
#define HEX 0x10
#define WRAPPED (8)
char g[LEN * 2];
void f(void) {
    char a[LEN], b[HEX];
    char lit[] = "hello";
    unsigned char raw[WRAPPED];
    wchar_t w[5];
    char *p = malloc(LEN + 8);
    char *q;
    char *arr[4];
    MARK;
}
"""


@pytest.fixture(scope="module")
def ctx() -> SourceContext:
    return SourceContext.build(mask_source(CTX_CODE))


@pytest.fixture(scope="module")
def mark(ctx: SourceContext) -> int:
    return ctx.src.text.index("MARK")


@pytest.mark.parametrize(("name", "size"), [
    ("g", 64), ("a", 32), ("b", 16), ("lit", 6), ("raw", 8), ("p", 40),
    ("w", None), ("q", None), ("arr", None), ("missing", None),
])
def test_buffer_byte_sizes(ctx: SourceContext, mark: int, name: str, size: int | None) -> None:
    assert ctx.byte_size(name, mark) == size


def test_wide_buffer_counts_elements(ctx: SourceContext, mark: int) -> None:
    buf = ctx.buffer_at("w", mark)
    assert buf is not None and buf.wide and buf.count == 5 and buf.elem_size is None


@pytest.mark.parametrize(("expr", "value"), [
    ("64", 64), ("0x20", 32), ("10u", 10), ("LEN", 32), ("LEN - 1", 31),
    ("sizeof a", 32), ("sizeof(a) - 1", 31), ("sizeof (g) / 2", 32),
    ("(size_t)LEN", 32), ("sizeof(char) * 4", 4), ("2 * (LEN + 1)", 66),
    ("sizeof p", None), ("n", None), ("strlen(a)", None), ("LEN / 0", None),
])
def test_eval_int(ctx: SourceContext, mark: int, expr: str, value: int | None) -> None:
    assert ctx.eval_int(expr, mark) == value


@pytest.mark.parametrize(("expr", "name"), [
    ("buf", "buf"), ("&buf[0]", "buf"), ("s.name", "name"), ("p->name", "name"),
    ("(char *)buf", "buf"), ("buf + 1", None), ("*pp", None), ("f()", None),
])
def test_dest_name(expr: str, name: str | None) -> None:
    assert dest_name(expr) == name
