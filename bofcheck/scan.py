"""Scan C files for calls of knowledge-base functions and assign a verdict per call.

Call detection uses libclang when it is installed and the file parses cleanly,
otherwise a regex engine over comment/literal-masked source (see ``source.py``).
Argument analysis (step 3.2) only ever *refines* a ``maybe`` verdict when the
arguments make the answer certain; when in doubt the verdict stays ``maybe``.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from functools import cache
from pathlib import Path

from bofcheck.kb import FunctionEntry, KnowledgeBase, Verdict
from bofcheck.source import (
    CallSite,
    MaskedSource,
    SourceContext,
    dest_name,
    find_calls,
    mask_source,
    string_literal_value,
)

DEFAULT_EXTENSIONS = (".c", ".h")
_IGNORE = re.compile(r"bofcheck:\s*ignore\b(?:\s*[-:]\s*(?P<reason>.*?))?\s*(?:\*/)?\s*$", re.S)


class Engine(StrEnum):
    AUTO = "auto"
    CLANG = "clang"
    REGEX = "regex"


class ScanError(Exception):
    """Unusable scan target or engine."""


@dataclass
class Finding:
    path: str  # display path (POSIX separators)
    line: int
    column: int
    function: str
    verdict: Verdict  # after argument analysis
    kb_verdict: Verdict
    access: str
    category: str
    condition: str | None  # KB condition
    analysis: str  # why this call got its verdict
    safe_alternative: tuple[str, ...]
    cwe: tuple[int, ...]
    snippet: str
    engine: str
    needs_manual_review: bool = False
    suppressed: bool = False
    suppress_reason: str | None = None
    fingerprint: str = ""
    is_new: bool | None = None  # set when compared with a baseline
    flawfinder: bool | None = None  # set with --with-flawfinder


@dataclass
class FileScan:
    path: str
    engine: str
    note: str | None
    findings: list[Finding]


@dataclass
class ScanResult:
    targets: list[str]
    files: list[FileScan]
    kb_version: int
    started: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    baseline_file: str | None = None
    flawfinder_only: list[dict[str, str]] = field(default_factory=list)
    flawfinder_note: str | None = None

    @property
    def findings(self) -> list[Finding]:
        return [f for fs in self.files for f in fs.findings]

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]

    def count(self, verdict: Verdict) -> int:
        return sum(1 for f in self.active if f.verdict is verdict)

    def failing(self, fail_on: Verdict = Verdict.TRUE) -> list[Finding]:
        """Findings that make the exit code non-zero."""
        threshold = fail_on.rank
        hits = [f for f in self.active if f.verdict.rank >= max(threshold, 1)]
        if self.baseline_file is not None:
            hits = [f for f in hits if f.is_new]
        return hits


# ------------------------------------------------------------------ argument analysis


@dataclass(frozen=True)
class Analysis:
    verdict: Verdict
    note: str
    needs_review: bool = False


def _arg(call: CallSite, index: int) -> str | None:
    return call.args[index] if index < len(call.args) else None


_SCANF_CONV = re.compile(
    r"%(?P<suppress>\*)?(?P<width>\d+)?(?P<alloc>m)?(?P<length>hh|h|ll|l|j|z|t|L|q)?"
    r"(?P<conv>\[|[A-Za-z%])"
)


def _scanf_conversions(fmt: str) -> list[re.Match[str]]:
    convs, pos = [], 0
    while (m := _SCANF_CONV.search(fmt, pos)) is not None:
        pos = m.end()
        if m.group("conv") == "[":  # skip the scanset; `]` right after `[` or `[^` is literal
            k = pos + (1 if fmt[pos : pos + 1] == "^" else 0)
            k += 1 if fmt[k : k + 1] == "]" else 0
            close = fmt.find("]", k)
            pos = len(fmt) if close == -1 else close + 1
        convs.append(m)
    return convs


def _analyze_scanf(entry: FunctionEntry, call: CallSite, ctx: SourceContext) -> Analysis:
    fmt_index = entry.args["format"]
    assert isinstance(fmt_index, int)
    fmt_expr = _arg(call, fmt_index)
    fmt = string_literal_value(fmt_expr) if fmt_expr else None
    if fmt is None:
        return Analysis(Verdict.MAYBE, "Format không phải string literal: không kiểm tra được "
                        "`%s`/`%[` có width hay không.")
    va_list = entry.name.startswith("v")  # vscanf family: destinations are in a va_list
    arg_index = fmt_index + 1
    results: list[Analysis] = []
    for conv in _scanf_conversions(fmt):
        kind = conv.group("conv")
        if kind == "%":
            continue
        dest_index = arg_index
        if not conv.group("suppress"):
            arg_index += 1
        if kind not in ("s", "S", "[") or conv.group("suppress"):
            continue
        spec = conv.group(0) if kind != "[" else conv.group(0) + "...]"
        if conv.group("alloc"):
            results.append(Analysis(Verdict.FALSE, f"`{spec}` dùng `m`: hàm tự cấp phát."))
            continue
        width = conv.group("width")
        if width is None:
            results.append(Analysis(Verdict.TRUE, f"`{spec}` không có width: đọc không giới hạn "
                                    "vào buffer đích."))
            continue
        w = int(width)
        dest = None if va_list else _arg(call, dest_index)
        buf = ctx.buffer_at(dest, call.offset) if dest else None
        cap = buf.count if buf and buf.count is not None else None
        if cap is None:
            results.append(Analysis(Verdict.FALSE, f"`{spec}` có width {w} (chưa xác minh được "
                                    "kích thước buffer đích)."))
        elif w + 1 > cap:
            results.append(Analysis(Verdict.TRUE, f"`{spec}` ghi tới {w + 1} phần tử (kể cả "
                                    f"`'\\0'`) nhưng `{dest}` chỉ có {cap}."))
        else:
            results.append(Analysis(Verdict.FALSE, f"`{spec}`: width {w} ≤ {cap} − 1 "
                                    f"(kích thước `{dest}`)."))
    if not results:
        return Analysis(Verdict.FALSE, "Format không có `%s`/`%[`: không ghi chuỗi vào buffer.")
    worst = max(r.verdict.rank for r in results)
    verdict = next(r.verdict for r in results if r.verdict.rank == worst)
    return Analysis(verdict, " ".join(r.note for r in results))


_NULL_ARG = re.compile(r"\(?\s*(?:\(\s*\w+\s*\*\s*\)\s*)?(?:NULL|0|nullptr)\s*\)?")


def _analyze_realpath(entry: FunctionEntry, call: CallSite, ctx: SourceContext) -> Analysis:
    dest = _arg(call, 1)
    if dest is None:
        return Analysis(Verdict.MAYBE, "Không đọc được đối số `resolved_path`.")
    if _NULL_ARG.fullmatch(dest):
        return Analysis(Verdict.FALSE, "`resolved_path` = NULL: hàm tự `malloc` buffer.")
    buf = ctx.buffer_at(dest, call.offset)
    if buf and buf.is_array and "PATH_MAX" in buf.count_expr:
        return Analysis(Verdict.FALSE, f"`{dest}` khai báo `[{buf.count_expr}]`: đủ cho "
                        "realpath (với điều kiện PATH_MAX là hằng).")
    if buf and buf.count is not None:
        return Analysis(Verdict.MAYBE, f"`{dest}` có {buf.count} byte; cần ≥ PATH_MAX "
                        "(4096 trên Linux).")
    return Analysis(Verdict.MAYBE, entry.condition or "")


def _element_count_patterns(expr: str, dest: str, count: int | None) -> str:
    """Rewrite `sizeof(d)/sizeof(d[0])`-style element counts of ``dest`` to a number."""
    if count is None:
        return expr
    d = re.escape(dest)
    pattern = (rf"sizeof\s*\(?\s*{d}\s*\)?\s*/\s*sizeof\s*(?:\(\s*(?:{d}\s*\[\s*0\s*\]|\*\s*{d}"
               rf"|wchar_t)\s*\)|\*\s*{d}|{d}\s*\[\s*0\s*\])")
    return re.sub(pattern, str(count), expr)


def _sizeof_pointer(expr: str, ctx: SourceContext, offset: int) -> str | None:
    m = re.fullmatch(r"\s*sizeof\s*\(?\s*([A-Za-z_]\w*)\s*\)?\s*", expr)
    if m:
        buf = ctx.buffer_at(m.group(1), offset)
        if buf is not None and not buf.is_array:
            return m.group(1)
    return None


def _analyze_bounded(entry: FunctionEntry, call: CallSite, ctx: SourceContext) -> Analysis:
    dest_index, size_index = entry.args["dest"], entry.args["size"]
    assert isinstance(dest_index, int)
    dest = _arg(call, dest_index)
    size_indexes = size_index if isinstance(size_index, tuple) else (size_index,)
    size_exprs = [_arg(call, i) for i in size_indexes]
    if dest is None or None in size_exprs:
        return Analysis(Verdict.MAYBE, "Không đọc được đủ đối số để kiểm tra kích thước.")
    n_text = " * ".join(f"({e})" if len(size_exprs) > 1 else e for e in size_exprs if e)
    wide = entry.name.startswith("wcs")
    buf = ctx.buffer_at(dest, call.offset)
    name = dest_name(dest) or dest

    # Unit of the bound: wcs* count wchar_t elements, everything else counts bytes.
    if wide:
        cap = buf.count if buf and buf.is_array else None
        if buf and buf.is_array and re.fullmatch(rf"\s*sizeof\s*\(?\s*{re.escape(name)}\s*\)?\s*",
                                                 n_text):
            return Analysis(Verdict.TRUE, f"n = `{n_text}` tính theo **byte** nhưng `{entry.name}`"
                            " đếm theo wchar_t: n lớn gấp sizeof(wchar_t) lần số phần tử.")
        n_text_eval = _element_count_patterns(n_text, name, cap)
        if entry.name == "wcsncat" and re.fullmatch(
                rf"\s*\d+\s*-\s*wcslen\s*\(\s*{re.escape(name)}\s*\)\s*-\s*1\s*", n_text_eval):
            return Analysis(Verdict.FALSE, "Dùng đúng mẫu `số phần tử − wcslen(dest) − 1`.")
        n = ctx.eval_int(n_text_eval, call.offset)
    else:
        cap = ctx.byte_size(dest, call.offset)
        if entry.name == "strncat" and re.fullmatch(
                rf"\s*sizeof\s*\(?\s*{re.escape(name)}\s*\)?\s*-\s*strlen\s*\(\s*{re.escape(name)}"
                r"\s*\)\s*-\s*1\s*", n_text):
            return Analysis(Verdict.FALSE, "Dùng đúng mẫu `sizeof(dest) − strlen(dest) − 1`.")
        n = ctx.eval_int(n_text, call.offset)

    pointer = _sizeof_pointer(n_text, ctx, call.offset)
    if pointer:
        return Analysis(Verdict.MAYBE, f"`{n_text}` là kích thước **con trỏ** `{pointer}`, "
                        "không phải kích thước buffer.", needs_review=True)
    if cap is None or n is None:
        missing = []
        if cap is None:
            missing.append(f"kích thước `{dest}`")
        if n is None:
            missing.append(f"giá trị `{n_text}`")
        return Analysis(Verdict.MAYBE, f"Không suy được {' và '.join(missing)}. "
                        f"{entry.condition or ''}".strip())

    unit = "phần tử" if wide else "byte"
    facts = f"n = {n}, `{dest}` = {cap} {unit}"
    if entry.name in ("strncpy", "stpncpy", "wcsncpy"):
        if n > cap:
            return Analysis(Verdict.TRUE, f"{facts}: n > kích thước đích.")
        if n == cap:
            return Analysis(Verdict.MAYBE, f"{facts}: không tràn khi copy, nhưng nguồn dài ≥ n "
                            "thì đích không có `'\\0'`.")
        return Analysis(Verdict.FALSE, f"{facts}: n < kích thước đích (nhớ tự gán `'\\0'`).")
    if entry.name in ("strncat", "wcsncat"):
        if n >= cap:
            return Analysis(Verdict.TRUE, f"{facts}: n ≥ kích thước đích, tràn kể cả khi đích "
                            "đang rỗng.")
        return Analysis(Verdict.MAYBE, f"{facts}: chỉ an toàn khi độ dài hiện tại của đích + n "
                        f"< {cap}.")
    if n > cap:
        return Analysis(Verdict.TRUE, f"{facts}: ghi tới {n} {unit} vào buffer {cap} {unit}.")
    return Analysis(Verdict.FALSE, f"{facts}: n ≤ kích thước đích.")


def analyze_call(entry: FunctionEntry, call: CallSite, ctx: SourceContext) -> Analysis:
    """Verdict for one call; only refines KB ``maybe`` entries."""
    if entry.verdict is Verdict.FALSE:
        return Analysis(Verdict.FALSE, "Hàm chỉ đọc, không ghi vào buffer.")
    if entry.verdict is Verdict.TRUE:
        return Analysis(Verdict.TRUE, entry.reason)
    if entry.name == "realpath":
        return _analyze_realpath(entry, call, ctx)
    if "format" in entry.args and "dest" not in entry.args:
        return _analyze_scanf(entry, call, ctx)
    if "dest" in entry.args and "size" in entry.args:
        return _analyze_bounded(entry, call, ctx)
    return Analysis(Verdict.MAYBE, entry.condition or "")


# ------------------------------------------------------------------ libclang engine


@cache
def clang_available() -> bool:
    try:
        import clang.cindex as ci

        ci.Index.create()
    except Exception:  # missing module or shared library
        return False
    return True


@cache
def _clang_base_args() -> tuple[str, ...]:
    args = ["-x", "c", "-std=gnu11", "-Wno-implicit-function-declaration", "-ferror-limit=0"]
    compiler = shutil.which("gcc") or shutil.which("cc")
    if compiler is None:
        return tuple(args)
    try:
        machine = subprocess.run([compiler, "-dumpmachine"], capture_output=True, text=True,
                                 timeout=10).stdout.strip()
        probe = subprocess.run([compiler, "-E", "-x", "c", "-", "-v"], input="",
                               capture_output=True, text=True, timeout=10).stderr
    except (OSError, subprocess.SubprocessError):
        return tuple(args)
    if sys.platform == "win32" and machine:
        args.append(f"--target={machine}")  # use the MinGW headers, not MSVC ones
    inside = False
    for line in probe.splitlines():
        if line.startswith("#include <...> search starts here"):
            inside = True
        elif line.startswith("End of search list"):
            break
        elif inside:
            directory = Path(line.strip()).resolve()
            # GCC's private headers (stddef.h, mm_malloc.h...) go last so that clang's
            # own builtin headers win and only the missing ones come from GCC.
            flag = "-idirafter" if "/lib/gcc/" in directory.as_posix() else "-isystem"
            args += [flag, str(directory)]
    return tuple(args)


def _clang_calls(path: Path, raw: bytes, names: frozenset[str],
                 extra_args: tuple[str, ...]) -> list[CallSite] | str:
    """Calls found by libclang, or an error message when the AST may be incomplete."""
    import clang.cindex as ci

    tu = ci.Index.create().parse(str(path), args=list(_clang_base_args() + extra_args))
    errors = [d for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error]
    if errors:
        return f"{len(errors)} lỗi parse, ví dụ: {errors[0].spelling}"
    target = os.path.normcase(str(path.resolve()))
    ascii_only = raw.isascii()

    def char_offset(byte_offset: int) -> int:
        if ascii_only:
            return byte_offset
        return len(raw[:byte_offset].decode("utf-8", errors="replace"))

    def same_file(location: ci.SourceLocation) -> bool:
        return location.file is not None and os.path.normcase(
            str(Path(location.file.name).resolve())) == target

    calls: list[CallSite] = []
    for cursor in tu.cursor.walk_preorder():
        if cursor.kind != ci.CursorKind.CALL_EXPR or cursor.spelling not in names:
            continue
        if not same_file(cursor.location):
            continue
        ref = cursor.referenced
        if ref is None or ref.kind != ci.CursorKind.FUNCTION_DECL:
            continue  # call through a struct member or function pointer
        definition = ref.get_definition()
        if definition is not None and same_file(definition.location):
            continue  # the file defines its own function with this name
        args = []
        for a in cursor.get_arguments():
            start, end = a.extent.start, a.extent.end
            if same_file(start) and end.offset > start.offset:
                args.append(raw[start.offset : end.offset].decode("utf-8", errors="replace"))
            else:
                args.append(" ".join(t.spelling for t in a.get_tokens()))
        calls.append(CallSite(cursor.spelling, char_offset(cursor.location.offset),
                              tuple(a.strip() for a in args)))
    return calls


# ------------------------------------------------------------------ driver


def _suppressions(src: MaskedSource) -> dict[int, str]:
    lines: dict[int, str] = {}
    for comment in src.comments:
        body = comment.text.lstrip("/").lstrip("*").strip()
        m = _IGNORE.match(body)
        if m:
            lines[comment.line] = (m.group("reason") or "").strip()
    return lines


def display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def scan_file(path: Path, kb: KnowledgeBase, engine: Engine = Engine.AUTO,
              clang_args: tuple[str, ...] = ()) -> FileScan:
    raw = path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    src = mask_source(text)
    ctx = SourceContext.build(src)
    shown = display_path(path)

    note = None
    calls: list[CallSite] | None = None
    engine_used = Engine.REGEX.value
    if engine is not Engine.REGEX:
        if clang_available():
            result = _clang_calls(path, raw, kb.names, clang_args)
            if isinstance(result, list):
                calls, engine_used = result, Engine.CLANG.value
            elif engine is Engine.CLANG:
                raise ScanError(f"{shown}: libclang không parse được ({result})")
            else:
                note = f"libclang: {result} → dùng engine regex."
        elif engine is Engine.CLANG:
            raise ScanError("libclang không khả dụng (pip install libclang)")
    if calls is None:
        calls = find_calls(src, kb.names)

    ignored = _suppressions(src)
    findings: list[Finding] = []
    for call in sorted(calls, key=lambda c: c.offset):
        entry = kb.get(call.name)
        assert entry is not None
        line, column = src.line_col(call.offset)
        analysis = analyze_call(entry, call, ctx)
        findings.append(Finding(
            path=shown, line=line, column=column, function=call.name,
            verdict=analysis.verdict, kb_verdict=entry.verdict, access=entry.access,
            category=entry.category, condition=entry.condition, analysis=analysis.note,
            safe_alternative=entry.safe_alternative, cwe=entry.cwe,
            snippet=src.line_text(line).strip(), engine=engine_used,
            needs_manual_review=analysis.needs_review or entry.needs_manual_review,
            suppressed=line in ignored, suppress_reason=ignored.get(line),
        ))
    return FileScan(path=shown, engine=engine_used, note=note, findings=findings)


def collect_files(paths: list[Path], recursive: bool,
                  extensions: tuple[str, ...] = DEFAULT_EXTENSIONS) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            pattern = p.rglob("*") if recursive else p.glob("*")
            files += sorted(f for f in pattern if f.is_file() and f.suffix in extensions)
        else:
            raise ScanError(f"không tìm thấy: {p}")
    unique: dict[Path, None] = {}
    for f in files:
        unique.setdefault(f.resolve(), None)
    return list(unique)


def scan_paths(paths: list[Path], kb: KnowledgeBase, *, recursive: bool = False,
               engine: Engine = Engine.AUTO, clang_args: tuple[str, ...] = (),
               extensions: tuple[str, ...] = DEFAULT_EXTENSIONS) -> ScanResult:
    files = collect_files(paths, recursive, extensions)
    if not files:
        raise ScanError("không có file nào để quét (đuôi: " + ", ".join(extensions) + ")")
    scans = [scan_file(f, kb, engine, clang_args) for f in files]
    return ScanResult(targets=[display_path(p) for p in paths], files=scans,
                      kb_version=kb.version)
