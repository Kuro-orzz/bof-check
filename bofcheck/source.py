"""Lightweight C source handling shared by both scan engines.

* :func:`mask_source` blanks comments and string/char literal contents while keeping
  every offset and newline, so regexes never match inside them.
* :func:`find_calls` is the regex fallback engine for call detection.
* :class:`SourceContext` knows buffer declarations and ``#define`` constants, and
  evaluates simple size expressions (``64``, ``N``, ``sizeof buf - 1``...).

This is deliberately not a C parser: anything it cannot resolve is reported as
unknown, and callers must then keep the conservative verdict.
"""

from __future__ import annotations

import ast
import bisect
import re
from dataclasses import dataclass, field

# ------------------------------------------------------------------ masking


@dataclass(frozen=True)
class Comment:
    line: int
    text: str


@dataclass
class MaskedSource:
    text: str
    masked: str
    comments: list[Comment]
    line_starts: list[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.line_starts:
            self.line_starts = [0] + [m.end() for m in re.finditer("\n", self.text)]

    def line_col(self, offset: int) -> tuple[int, int]:
        """1-based (line, column) of a character offset."""
        index = bisect.bisect_right(self.line_starts, offset) - 1
        return index + 1, offset - self.line_starts[index] + 1

    def offset_of(self, line: int, column: int) -> int:
        return self.line_starts[line - 1] + column - 1

    def line_text(self, line: int) -> str:
        start = self.line_starts[line - 1]
        end = self.text.find("\n", start)
        return self.text[start : end if end != -1 else len(self.text)].rstrip("\r")


def mask_source(text: str) -> MaskedSource:
    """Blank comments and literal contents (same length, newlines preserved)."""
    out = list(text)
    comments: list[Comment] = []
    i, n, line = 0, len(text), 1

    def blank(start: int, end: int) -> None:
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
        elif text.startswith("//", i):
            end = i
            while end < n and text[end] != "\n":  # backslash-newline continues the comment
                end += 2 if text.startswith("\\\n", end) else 1
            comments.append(Comment(line, text[i:end]))
            line += text.count("\n", i, end)
            blank(i, end)
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            comments.append(Comment(line, text[i:end]))
            line += text.count("\n", i, end)
            blank(i, end)
            i = end
        elif ch in "\"'":
            end = i + 1
            while end < n and text[end] != ch and text[end] != "\n":
                end += 2 if text[end] == "\\" else 1
            end = min(end, n - 1)
            blank(i + 1, end)  # keep the quotes so literals stay visible as tokens
            line += text.count("\n", i, end)
            i = end + 1
        else:
            i += 1
    return MaskedSource(text=text, masked="".join(out), comments=comments)


# ------------------------------------------------------------------ call detection

_CALL_KEYWORDS = frozenset({"return", "else", "do", "case", "sizeof", "typeof", "__typeof__"})
_TYPE_WORDS = frozenset(
    {"char", "int", "void", "long", "short", "unsigned", "signed", "float", "double",
     "const", "volatile", "static", "extern", "inline", "struct", "FILE", "wchar_t",
     "size_t", "ssize_t", "_Bool", "bool"}
)
_IDENT = re.compile(r"[A-Za-z_]\w*")


@dataclass(frozen=True)
class CallSite:
    """A call of a KB function: name position and argument texts."""

    name: str
    offset: int  # character offset of the function name
    args: tuple[str, ...]


def _prev_token(masked: str, index: int) -> tuple[str, int]:
    """Return the token that ends right before ``index`` and its start offset."""
    j = index - 1
    while j >= 0 and masked[j].isspace():
        j -= 1
    if j < 0:
        return "", -1
    if masked[j].isalnum() or masked[j] == "_":
        k = j
        while k > 0 and (masked[k - 1].isalnum() or masked[k - 1] == "_"):
            k -= 1
        return masked[k : j + 1], k
    if masked[j] == ">" and j > 0 and masked[j - 1] == "-":
        return "->", j - 1
    return masked[j], j


def _is_declaration(masked: str, name_start: int) -> bool:
    """Heuristic: `type name(` or `type *name(` is a declaration/definition, not a call."""
    token, start = _prev_token(masked, name_start)
    if _IDENT.fullmatch(token):
        return token not in _CALL_KEYWORDS
    if token == "*":
        while token == "*":
            token, start = _prev_token(masked, start)
        return token in _TYPE_WORDS or token.endswith("_t")
    return False


def split_args(masked: str, text: str, open_paren: int) -> tuple[list[str], int] | None:
    """Split the argument list starting at ``open_paren``; returns (args, close_index)."""
    depth, start, spans = 0, open_paren + 1, []
    for k in range(open_paren, len(masked)):
        ch = masked[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                spans.append((start, k))
                args = [text[a:b].strip() for a, b in spans]
                return ([] if args == [""] else args), k
        elif ch == "," and depth == 1:
            spans.append((start, k))
            start = k + 1
    return None


def find_calls(src: MaskedSource, names: frozenset[str]) -> list[CallSite]:
    """Regex engine: real calls of ``names`` (not members, declarations, comments, strings)."""
    if not names:
        return []
    pattern = re.compile(r"\b(" + "|".join(sorted(map(re.escape, names))) + r")\s*\(")
    calls: list[CallSite] = []
    for m in pattern.finditer(src.masked):
        token, _ = _prev_token(src.masked, m.start())
        if token in {".", "->"}:
            continue  # struct member: obj.read(), p->read()
        if _is_declaration(src.masked, m.start()):
            continue
        parsed = split_args(src.masked, src.text, m.end() - 1)
        args = tuple(parsed[0]) if parsed else ()
        calls.append(CallSite(m.group(1), m.start(), args))
    return calls


# ------------------------------------------------------------------ string literals

_LITERAL_SEQ = re.compile(r'\s*(?:(?:L|u8|u|U)?"(?:[^"\\\n]|\\.)*"\s*)+')
_LITERAL_PART = re.compile(r'(?:L|u8|u|U)?"((?:[^"\\\n]|\\.)*)"')


def string_literal_value(expr: str) -> str | None:
    """Value of a (possibly concatenated) string literal, escapes kept as written."""
    if not _LITERAL_SEQ.fullmatch(expr):
        return None
    return "".join(_LITERAL_PART.findall(expr))


def literal_length(raw: str) -> int:
    """Length in characters of a literal body, counting each escape as one."""
    return len(re.sub(r"\\(x[0-9A-Fa-f]+|[0-7]{1,3}|.)", "_", raw))


# ------------------------------------------------------------------ buffers & sizes

_BYTE_TYPES = r"(?:unsigned\s+char|signed\s+char|char|uint8_t|int8_t|u_char)"
_ELEM_TYPES = rf"(?P<type>{_BYTE_TYPES}|wchar_t)"
_DECL_STMT = re.compile(rf"\b{_ELEM_TYPES}\b(?P<decls>[^;{{}}()]*(?:\([^;{{}}]*\))?[^;{{}}]*)[;)]")
_ARRAY_DECL = re.compile(r"(?<![\w*])\s*(?P<name>[A-Za-z_]\w*)\s*\[\s*(?P<count>[^\]]*)\]")
_POINTER_DECL = re.compile(r"\*\s*(?:const\s+)?(?P<name>[A-Za-z_]\w*)")
_PARAM_DECL = re.compile(
    rf"\b{_ELEM_TYPES}\s*(?:const\s+)?\*\s*(?:const\s+)?(?P<name>[A-Za-z_]\w*)"
)
_DEFINE = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+(\w+)[ \t]+\(?\s*(0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\s*\)?[ \t]*$",
    re.M,
)
_ALLOC = re.compile(
    r"\b(?P<name>[A-Za-z_]\w*)\s*=\s*(?:\([^()]*\)\s*)?"
    r"(?P<fn>malloc|calloc)\s*\((?P<args>[^;]*)\)\s*;"
)


@dataclass(frozen=True)
class Buffer:
    """What is known about one declaration of a buffer name."""

    name: str
    offset: int
    elem_size: int | None  # 1 for byte types, None for wchar_t (platform dependent)
    count: int | None  # number of elements, None if unknown (pointer / unresolved)
    count_expr: str = ""
    is_array: bool = False
    wide: bool = False


@dataclass
class SourceContext:
    """Per-file knowledge used to evaluate argument sizes."""

    src: MaskedSource
    defines: dict[str, int] = field(default_factory=dict)
    buffers: dict[str, list[Buffer]] = field(default_factory=dict)

    @classmethod
    def build(cls, src: MaskedSource) -> SourceContext:
        ctx = cls(src=src)
        for m in _DEFINE.finditer(src.masked):
            ctx.defines[m.group(1)] = int(m.group(2), 0)
        ctx._collect_declarations()
        return ctx

    def _add(self, buf: Buffer) -> None:
        self.buffers.setdefault(buf.name, []).append(buf)

    def _collect_declarations(self) -> None:
        masked, text = self.src.masked, self.src.text
        for stmt in _DECL_STMT.finditer(masked):
            elem_type = stmt.group("type")
            wide = elem_type == "wchar_t"
            elem_size = None if wide else 1
            decls_start = stmt.start("decls")
            for d in _ARRAY_DECL.finditer(stmt.group("decls")):
                count_expr = d.group("count").strip()
                offset = decls_start + d.start("name")
                count = self.eval_int(count_expr) if count_expr else None
                if not count_expr:  # char s[] = "literal";
                    after = text[decls_start + d.end() :]
                    lit = re.match(r'\s*=\s*((?:L?"(?:[^"\\\n]|\\.)*"\s*)+)', after)
                    if lit:
                        value = string_literal_value(lit.group(1))
                        count = literal_length(value) + 1 if value is not None else None
                self._add(Buffer(d.group("name"), offset, elem_size, count, count_expr,
                                 is_array=True, wide=wide))
            for p in _POINTER_DECL.finditer(stmt.group("decls")):
                self._add(Buffer(p.group("name"), decls_start + p.start("name"), elem_size,
                                 None, wide=wide))
        for p in _PARAM_DECL.finditer(masked):  # parameters such as (char *dst, ...)
            self._add(Buffer(p.group("name"), p.start("name"), None, None,
                             wide=p.group("type") == "wchar_t"))
        for m in _ALLOC.finditer(masked):
            args = [a.strip() for a in text[m.start("args") : m.end("args")].split(",")]
            values = [self.eval_int(a) for a in args]
            count = None
            if m.group("fn") == "malloc" and len(values) == 1:
                count = values[0]
            elif m.group("fn") == "calloc" and len(values) == 2 and None not in values:
                count = values[0] * values[1]  # type: ignore[operator]
            self._add(Buffer(m.group("name"), m.start("name"), 1, count, ", ".join(args)))

    # -------------------------------------------------------------- lookups

    def buffer_at(self, expr: str, offset: int) -> Buffer | None:
        """Buffer named by ``expr``, using the nearest preceding declaration."""
        name = dest_name(expr)
        if name is None:
            return None
        candidates = self.buffers.get(name, [])
        before = [b for b in candidates if b.offset < offset]
        if before:
            # `char *p = malloc(64)` yields a pointer and an allocation at the same
            # offset: prefer the entry whose size is known.
            return max(before, key=lambda b: (b.offset, b.count is not None))
        # Only globals/members declared later: usable when all of them agree.
        if candidates and len({(b.elem_size, b.count, b.is_array) for b in candidates}) == 1:
            return candidates[0]
        return None

    def byte_size(self, expr: str, offset: int) -> int | None:
        buf = self.buffer_at(expr, offset)
        if buf is None or buf.count is None or buf.elem_size is None:
            return None
        return buf.count * buf.elem_size

    # -------------------------------------------------------------- expressions

    def eval_int(self, expr: str, offset: int | None = None) -> int | None:
        """Evaluate a small integer expression; None when anything is unknown."""
        expr = expr.strip()
        if not expr:
            return None

        def sizeof(m: re.Match[str]) -> str:
            operand = (m.group(1) or m.group(2) or "").strip()
            if re.fullmatch(_BYTE_TYPES, operand):
                return "1"
            if offset is not None:
                buf = self.buffer_at(operand, offset)
                if buf and buf.is_array and buf.count is not None and buf.elem_size:
                    return str(buf.count * buf.elem_size)
            return "?"

        expr = re.sub(r"\(\s*(?:const\s+)?(?:size_t|ssize_t|int|long|unsigned(?:\s+int|\s+long)?)"
                      r"\s*\)", "", expr)  # integer casts
        expr = re.sub(r"\bsizeof\s*(?:\(\s*([^()]*?)\s*\)|\s([A-Za-z_][\w.\->]*))", sizeof, expr)
        expr = re.sub(r"\b(0[xX][0-9A-Fa-f]+|\d+)[uUlL]*\b", lambda m: str(int(m.group(1), 0)),
                      expr)
        expr = re.sub(r"\b[A-Za-z_]\w*\b",
                      lambda m: str(self.defines.get(m.group(0), "?")), expr)
        if "?" in expr or not re.fullmatch(r"[\d\s+\-*/()]+", expr):
            return None
        return _safe_eval(expr.replace("/", "//"))


def dest_name(expr: str) -> str | None:
    """Identifier a destination expression refers to (`buf`, `&buf[0]`, `s.name`)."""
    e = re.sub(r"^\(\s*[\w\s]+\*\s*\)\s*", "", expr.strip())  # drop a pointer cast
    e = re.sub(r"^&\s*(.*?)\s*\[\s*0\s*\]$", r"\1", e)
    if not re.fullmatch(r"[A-Za-z_]\w*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*)*", e):
        return None
    return re.split(r"\s*(?:\.|->)\s*", e)[-1]


def _safe_eval(expr: str) -> int | None:
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError:
        return None

    def ev(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub | ast.UAdd):
            v = ev(node.operand)
            return -v if isinstance(node.op, ast.USub) else v
        if isinstance(node, ast.BinOp):
            a, b = ev(node.left), ev(node.right)
            if isinstance(node.op, ast.Add):
                return a + b
            if isinstance(node.op, ast.Sub):
                return a - b
            if isinstance(node.op, ast.Mult):
                return a * b
            if isinstance(node.op, ast.FloorDiv) and b:
                return a // b
        raise ValueError(ast.dump(node))

    try:
        return ev(tree)
    except ValueError:
        return None
