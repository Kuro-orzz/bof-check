"""Scanner behaviour: call detection without false positives (3.1), argument
analysis (3.2) and inline suppression (3.3). Most tests run on both engines."""

from __future__ import annotations

import pytest
from conftest import FIXTURES, ScanCode, summary

from bofcheck.kb import KnowledgeBase, Verdict
from bofcheck.scan import Engine, ScanError, clang_available, collect_files, scan_file

# ------------------------------------------------------------------ fixtures from the prompt


def test_dangerous_fixture_reports_true(kb: KnowledgeBase, engine: Engine) -> None:
    findings = scan_file(FIXTURES / "dangerous.c", kb, engine).findings
    assert summary(findings) == [("gets", "true"), ("strcpy", "true")]


def test_safe_fixture_has_no_true(kb: KnowledgeBase, engine: Engine) -> None:
    findings = scan_file(FIXTURES / "safe_only.c", kb, engine).findings
    assert all(f.verdict is not Verdict.TRUE for f in findings)
    assert summary(findings) == [("strncmp", "false")]


def test_no_false_positive_fixture(kb: KnowledgeBase, engine: Engine) -> None:
    findings = scan_file(FIXTURES / "no_false_positive.c", kb, engine).findings
    assert summary(findings) == [("strcmp", "false")]
    suppressed = [f for f in findings if f.suppressed]
    assert [(f.function, f.suppress_reason) for f in suppressed] == [("strcpy", "literal fits")]


# ------------------------------------------------------------------ 3.1 call detection


def test_calls_in_comments_and_strings_are_ignored(scan_code: ScanCode, engine: Engine) -> None:
    code = r'''
    void f(void) {
        // strcpy(a, b);
        /* gets(buf);
           sprintf(buf, "%s", x); */
        const char *s = "strcpy(a, b) \" gets(x)";
        char c = '"';
        const char *t = "strcat(a, b)";
        (void)s; (void)c; (void)t;
    }
    '''
    assert scan_code(code, engine) == []


def test_member_calls_are_ignored(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    struct ops { ssize_t (*read)(int, void *, size_t); char *(*strcpy)(char *, const char *); };
    void f(struct ops o, struct ops *p, char *d) {
        char buf[4];
        o.read(0, buf, 100);
        p->read(0, buf, 100);
        p -> strcpy(d, "x");
        o . strcpy(d, "x");
    }
    """
    assert scan_code(code, engine) == []


def test_identifiers_containing_kb_names_are_ignored(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    char *my_strcpy(char *d, const char *s) { return d; }
    void getsx(char *b) { (void)b; }
    void f(char *d) { my_strcpy(d, "x"); getsx(d); }
    """
    assert scan_code(code, engine) == []


def test_declarations_are_not_calls(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    char *strcpy(char *dst, const char *src);
    extern char *
    strcat(char *dst, const char *src);
    int read(int fd, char *buf, int n) { (void)fd; (void)buf; return n; }
    """
    assert scan_code(code, engine, prelude=False) == []


def test_calls_after_keywords_and_casts_are_found(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    char *f(char *d, const char *s, int c) {
        if (c) strcpy(d, s);
        (void)strcat(d, s);
        return c ? strcpy(d, s) : d;
    }
    char *g(char *d, const char *s) { return strcpy(d, s); }
    """
    assert summary(scan_code(code, engine)) == [("strcpy", "true"), ("strcat", "true"),
                                                ("strcpy", "true"), ("strcpy", "true")]


def test_multiline_call_and_location(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    void f(char *d, const char *s) {
        strcpy(
            d,
            s);
    }
    """
    (finding,) = scan_code(code, engine, prelude=False)
    assert (finding.line, finding.column) == (3, 5)
    assert finding.snippet == "strcpy("


def test_macro_alias_only_found_by_clang(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    #define COPY strcpy
    void f(char *d, const char *s) { COPY(d, s); }
    """
    expected = [("strcpy", "true")] if engine is Engine.CLANG else []
    assert summary(scan_code(code, engine)) == expected


def test_clang_skips_functions_defined_in_the_file(scan_code: ScanCode) -> None:
    if not clang_available():
        pytest.skip("libclang is not installed")
    code = """
    static int read(int fd, char *buf, int n) { (void)fd; (void)buf; return n; }
    int f(void) { char b[4]; return read(0, b, 99); }
    """
    assert scan_code(code, Engine.CLANG, prelude=False) == []


def test_auto_engine_falls_back_to_regex(kb: KnowledgeBase, tmp_path) -> None:
    if not clang_available():
        pytest.skip("libclang is not installed")
    path = tmp_path / "broken.c"
    path.write_text("void f(char *d, const char *s) { strcpy(d, s) }\n", encoding="utf-8")
    scan = scan_file(path, kb, Engine.AUTO)
    assert scan.engine == "regex" and scan.note and "libclang" in scan.note
    assert summary(scan.findings) == [("strcpy", "true")]
    with pytest.raises(ScanError):
        scan_file(path, kb, Engine.CLANG)


# ------------------------------------------------------------------ 3.3 inline suppression


def test_inline_ignore_comments(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    void f(char *d, const char *s) {
        strcpy(d, s); // bofcheck: ignore - length checked by caller
        strcat(d, s); /* bofcheck: ignore */
        gets(d);
    }
    """
    findings = scan_code(code, engine)
    assert [(f.function, f.suppressed, f.suppress_reason) for f in findings] == [
        ("strcpy", True, "length checked by caller"),
        ("strcat", True, ""),
        ("gets", False, None),
    ]


# ------------------------------------------------------------------ verdicts from the KB


def test_control_functions_are_false(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    int f(const char *a, const char *b) {
        return strcmp(a, b) + (int)strlen(a) + strncmp(a, b, 3) + memcmp(a, b, 2);
    }
    """
    assert summary(scan_code(code, engine)) == [
        ("strcmp", "false"), ("strlen", "false"), ("strncmp", "false"), ("memcmp", "false")]


def test_true_functions_are_never_downgraded(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    void f(void) { char buf[64]; strcpy(buf, "ok"); sprintf(buf, "%d", 1); }
    """
    assert summary(scan_code(code, engine)) == [("strcpy", "true"), ("sprintf", "true")]


# ------------------------------------------------------------------ 3.2 scanf family

SCANF_SETUP = """
void f(const char *src, const char *fmt) {
    char name[32];
    int n;
    char *p;
    %s;
    (void)n; (void)p;
}
"""


@pytest.mark.parametrize(("call", "expected"), [
    ('scanf("%s", name)', "true"),
    ('scanf("%31s", name)', "false"),
    ('scanf("%32s", name)', "true"),
    ('scanf("%d %s", &n, name)', "true"),
    ('scanf("%d %31s", &n, name)', "false"),
    ('scanf("%*s %31s", name)', "false"),
    ('scanf("%%s %31s", name)', "false"),
    ('scanf("%[^\\n]", name)', "true"),
    ('scanf("%31[^\\n]", name)', "false"),
    ('scanf("%31[]a-z]", name)', "false"),
    ('scanf("%d", &n)', "false"),
    ('sscanf(src, "%ms", &p)', "false"),
    ('sscanf(src, "%" "s", name)', "true"),
    ('fscanf(stdin, "%s", name)', "true"),
    ("scanf(fmt, name)", "maybe"),
])
def test_scanf_format_analysis(scan_code: ScanCode, engine: Engine, call: str,
                               expected: str) -> None:
    findings = scan_code(SCANF_SETUP % call, engine)
    assert [f.verdict.value for f in findings if "scanf" in f.function] == [expected]


def test_scanf_width_without_known_buffer_is_downgraded(scan_code: ScanCode,
                                                        engine: Engine) -> None:
    (finding,) = scan_code('void f(char *dst) { scanf("%15s", dst); }', engine)
    assert finding.verdict is Verdict.FALSE
    assert "chưa xác minh" in finding.analysis


# ------------------------------------------------------------------ 3.2 size-bounded functions

BOUNDED_SETUP = """
#define BIG 128
#define SMALL 8
void f(char *dst, const char *src) {
    char buf[64];
    char small[SMALL];
    char *heap = malloc(16);
    char *zeroed = calloc(4, 8);
    wchar_t w[10];
    char *ptr = buf;
    %s;
    (void)dst; (void)heap; (void)zeroed; (void)ptr; (void)w;
}
"""


@pytest.mark.parametrize(("call", "function", "expected"), [
    ("fgets(buf, sizeof buf, stdin)", "fgets", "false"),
    ("fgets(buf, sizeof(buf), stdin)", "fgets", "false"),
    ("fgets(buf, 65, stdin)", "fgets", "true"),
    ("fgets(buf, BIG, stdin)", "fgets", "true"),
    ("fgets(buf, (int)sizeof buf, stdin)", "fgets", "false"),
    ("memcpy(small, src, 8)", "memcpy", "false"),
    ("memcpy(small, src, SMALL + 1)", "memcpy", "true"),
    ("memcpy(small, src, strlen(src))", "memcpy", "maybe"),
    ("memcpy(&small[0], src, 9)", "memcpy", "true"),
    ("memcpy(heap, src, 64)", "memcpy", "true"),
    ("memcpy(heap, src, 16)", "memcpy", "false"),
    ("memcpy(zeroed, src, 33)", "memcpy", "true"),
    ("memcpy(dst, src, 4)", "memcpy", "maybe"),
    ("memset(buf, 0, sizeof buf)", "memset", "false"),
    ("memmove(buf, src, 2 * sizeof buf)", "memmove", "true"),
    ("read(0, buf, 128)", "read", "true"),
    ("read(0, buf, sizeof buf - 1)", "read", "false"),
    ("fread(buf, 1, sizeof buf, stdin)", "fread", "false"),
    ("fread(buf, 2, 64, stdin)", "fread", "true"),
    ("strncpy(small, src, sizeof small)", "strncpy", "maybe"),
    ("strncpy(small, src, sizeof small - 1)", "strncpy", "false"),
    ("strncpy(small, src, 16)", "strncpy", "true"),
    ("strncat(buf, src, sizeof buf)", "strncat", "true"),
    ("strncat(buf, src, sizeof buf - strlen(buf) - 1)", "strncat", "false"),
    ("strncat(buf, src, sizeof(buf) - strlen(buf) - 1)", "strncat", "false"),
    ("strncat(buf, src, 10)", "strncat", "maybe"),
    ('wcsncpy(w, L"abc", sizeof w)', "wcsncpy", "true"),
    ('wcsncpy(w, L"abc", sizeof w / sizeof w[0])', "wcsncpy", "maybe"),
    ('wcsncpy(w, L"abc", sizeof(w) / sizeof(wchar_t) - 1)', "wcsncpy", "false"),
    ('wcsncpy(w, L"abc", 11)', "wcsncpy", "true"),
])
def test_bounded_call_analysis(scan_code: ScanCode, engine: Engine, call: str, function: str,
                               expected: str) -> None:
    findings = [f for f in scan_code(BOUNDED_SETUP % call, engine) if f.function == function]
    assert [f.verdict.value for f in findings] == [expected], findings[0].analysis


def test_sizeof_pointer_needs_review(scan_code: ScanCode, engine: Engine) -> None:
    (finding,) = scan_code(BOUNDED_SETUP % "fgets(ptr, sizeof ptr, stdin)", engine)
    assert finding.verdict is Verdict.MAYBE
    assert finding.needs_manual_review
    assert "con trỏ" in finding.analysis


def test_nearest_declaration_wins(scan_code: ScanCode, engine: Engine) -> None:
    code = """
    void a(void) { char buf[100]; fgets(buf, 80, stdin); }
    void b(void) { char buf[10];  fgets(buf, 80, stdin); }
    """
    assert summary(scan_code(code, engine)) == [("fgets", "false"), ("fgets", "true")]


def test_unknown_values_keep_maybe_with_reason(scan_code: ScanCode, engine: Engine) -> None:
    (finding,) = scan_code("void f(char *d, const char *s, size_t n) { memcpy(d, s, n); }",
                           engine)
    assert finding.verdict is Verdict.MAYBE
    assert "Không suy được" in finding.analysis


@pytest.mark.parametrize(("setup", "call", "expected"), [
    ("", "realpath(path, NULL)", "false"),
    ("", "realpath(path, (char *)NULL)", "false"),
    ("char rbuf[PATH_MAX];", "realpath(path, rbuf)", "false"),
    ("char rbuf[100];", "realpath(path, rbuf)", "maybe"),
    ("", "realpath(path, out)", "maybe"),
])
def test_realpath_analysis(scan_code: ScanCode, engine: Engine, setup: str, call: str,
                           expected: str) -> None:
    code = f"char *realpath(const char *, char *);\n" \
           f"void f(const char *path, char *out) {{ {setup} {call}; }}\n"
    findings = [f for f in scan_code(code, engine) if f.function == "realpath"]
    assert [f.verdict.value for f in findings] == [expected]


# ------------------------------------------------------------------ file collection


def test_collect_files(tmp_path) -> None:
    (tmp_path / "sub").mkdir()
    for name in ("a.c", "b.h", "notes.txt", "sub/c.c"):
        (tmp_path / name).write_text("", encoding="utf-8")
    top = {p.name for p in collect_files([tmp_path], recursive=False)}
    deep = {p.name for p in collect_files([tmp_path], recursive=True)}
    assert top == {"a.c", "b.h"}
    assert deep == {"a.c", "b.h", "c.c"}
    assert {p.name for p in collect_files([tmp_path], True, (".c",))} == {"a.c", "c.c"}
    with pytest.raises(ScanError):
        collect_files([tmp_path / "missing"], recursive=False)
