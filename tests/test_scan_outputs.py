"""Baseline (3.3), report formats and exit codes (3.4), flawfinder cross-check."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from conftest import FIXTURES

from bofcheck import flawfinder
from bofcheck.baseline import BaselineError, apply_baseline, assign_fingerprints, write_baseline
from bofcheck.cli import main
from bofcheck.kb import KnowledgeBase, Verdict
from bofcheck.report_scan import default_output, render_json, render_markdown, render_sarif
from bofcheck.scan import Engine, ScanResult, scan_paths

VULN = """\
#include <string.h>
void f(char *d, const char *s) {
    strcpy(d, s);
    strcpy(d, s);
    strcat(d, s);
}
"""


def _scan(paths: list[Path], kb: KnowledgeBase) -> ScanResult:
    result = scan_paths(paths, kb, engine=Engine.REGEX)
    assign_fingerprints(result.findings)
    return result


# ------------------------------------------------------------------ baseline


def test_baseline_survives_line_shifts_and_flags_new(tmp_path: Path, kb: KnowledgeBase) -> None:
    src, base = tmp_path / "v.c", tmp_path / "base.json"
    src.write_text(VULN, encoding="utf-8")
    assert write_baseline(_scan([src], kb), base) == 3

    src.write_text("/* moved */\n\n" + VULN, encoding="utf-8")
    result = _scan([src], kb)
    assert apply_baseline(result, base) == 0
    assert result.failing() == []

    src.write_text(VULN.replace("strcat(d, s);", "strcat(d, s);\n    strcpy(d, s);"),
                   encoding="utf-8")
    result = _scan([src], kb)
    assert apply_baseline(result, base) == 1  # third identical strcpy line is new
    (new,) = result.failing()
    assert (new.function, new.line, new.is_new) == ("strcpy", 6, True)


def test_baseline_ignores_suppressed_and_false(tmp_path: Path, kb: KnowledgeBase) -> None:
    src, base = tmp_path / "v.c", tmp_path / "base.json"
    src.write_text(
        "void f(char *d, const char *s) {\n"
        "    strcpy(d, s); // bofcheck: ignore - ok\n"
        "    (void)strcmp(d, s);\n"
        "}\n", encoding="utf-8")
    assert write_baseline(_scan([src], kb), base) == 0
    assert json.loads(base.read_text(encoding="utf-8"))["findings"] == []


def test_baseline_errors(tmp_path: Path, kb: KnowledgeBase) -> None:
    result = _scan([FIXTURES / "dangerous.c"], kb)
    with pytest.raises(BaselineError, match="chưa có baseline"):
        apply_baseline(result, tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text('{"version": 99}', encoding="utf-8")
    with pytest.raises(BaselineError, match="phiên bản"):
        apply_baseline(result, bad)


# ------------------------------------------------------------------ exit codes via the CLI


def _cli(*args: str | Path) -> int:
    return main([str(a) for a in args])


@pytest.mark.parametrize(("fixture", "extra", "code"), [
    ("dangerous.c", [], 1),
    ("safe_only.c", [], 0),
    ("no_false_positive.c", [], 0),
    ("maybe_only.c", [], 0),
    ("maybe_only.c", ["--fail-on", "maybe"], 1),
])
def test_scan_exit_codes(tmp_path: Path, fixture: str, extra: list[str], code: int) -> None:
    assert _cli("scan", FIXTURES / fixture, "--report-dir", tmp_path, *extra) == code
    assert (tmp_path / f"scan-{Path(fixture).stem}.md").is_file()


def test_cli_baseline_flow(tmp_path: Path) -> None:
    work = tmp_path / "src"
    work.mkdir()
    shutil.copy(FIXTURES / "dangerous.c", work / "a.c")
    base = tmp_path / "base.json"
    out = tmp_path / "out"
    assert _cli("scan", work, "--baseline", base, "--report-dir", out) == 2  # no baseline yet
    assert _cli("baseline", "update", work, "--file", base) == 0
    assert _cli("scan", work, "--baseline", base, "--report-dir", out) == 0
    shutil.copy(FIXTURES / "dangerous.c", work / "b.c")
    assert _cli("scan", work, "--baseline", base, "--report-dir", out) == 1


def test_cli_rejects_output_with_several_formats(tmp_path: Path,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    code = _cli("scan", FIXTURES / "dangerous.c", "--format", "md", "--format", "json",
                "-o", tmp_path / "x")
    assert code == 2 and "--output" in capsys.readouterr().err


def test_cli_writes_all_formats(tmp_path: Path) -> None:
    assert _cli("scan", FIXTURES, "--format", "md", "--format", "json", "--format", "sarif",
                "--report-dir", tmp_path) == 1
    names = {p.name for p in tmp_path.iterdir()}
    assert names == {"scan-fixtures.md", "scan-fixtures.json", "scan-fixtures.sarif"}


# ------------------------------------------------------------------ formats


@pytest.fixture
def fixtures_result(kb: KnowledgeBase) -> ScanResult:
    return _scan([FIXTURES], kb)


def test_default_output_names(fixtures_result: ScanResult, kb: KnowledgeBase) -> None:
    assert default_output(fixtures_result, "sarif") == Path("reports/scan-fixtures.sarif")
    single = _scan([FIXTURES / "dangerous.c"], kb)
    assert default_output(single, "md", Path("out")) == Path("out/scan-dangerous.md")


def test_markdown_report(fixtures_result: ScanResult) -> None:
    md = render_markdown(fixtures_result)
    assert "| file:line | Hàm | Gây BOF? | Loại | Điều kiện / phân tích | Hàm thay thế |" in md
    assert "exit code 1" in md
    assert "## Dòng đã bỏ qua" in md and "literal fits" in md
    assert "```c" in md and "strcpy(buf, src);" in md
    assert "không báo ≠ an toàn" in md or "Giới hạn" in md


def test_json_report(fixtures_result: ScanResult) -> None:
    data = json.loads(render_json(fixtures_result))
    assert data["summary"]["true"] == 2
    assert data["summary"]["suppressed"] == 1
    assert data["summary"]["failing"] == 2
    assert all(f["fingerprint"] for f in data["findings"])
    assert {f["function"] for f in data["findings"] if f["verdict"] == "false"} \
        >= {"strcmp", "strncmp"}


def test_sarif_report(fixtures_result: ScanResult, kb: KnowledgeBase) -> None:
    sarif = json.loads(render_sarif(fixtures_result, kb))
    assert sarif["version"] == "2.1.0" and "sarif-2.1.0" in sarif["$schema"]
    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert {r["id"] for r in rules} == {"BOF-gets", "BOF-strcpy", "BOF-memcpy"}
    for result in run["results"]:
        rule = rules[result["ruleIndex"]]
        assert rule["id"] == result["ruleId"]
        assert result["partialFingerprints"]["bofcheck/v1"]
        region = result["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1 and region["startColumn"] >= 1
    levels = {(r["ruleId"], r["level"]) for r in run["results"]}
    assert levels == {("BOF-gets", "error"), ("BOF-strcpy", "error"),
                      ("BOF-memcpy", "warning")}
    suppressed = [r for r in run["results"] if "suppressions" in r]
    assert len(suppressed) == 1
    assert suppressed[0]["suppressions"][0]["justification"] == "literal fits"
    assert not any("strcmp" in r["ruleId"] for r in run["results"])  # false is not reported
    assert "external/cwe/cwe-787" in rules[0]["properties"]["tags"]


# ------------------------------------------------------------------ flawfinder


def test_flawfinder_merge(monkeypatch: pytest.MonkeyPatch, kb: KnowledgeBase) -> None:
    result = _scan([FIXTURES / "dangerous.c"], kb)
    path = result.findings[0].path
    rows = [
        {"File": str(FIXTURES / "dangerous.c"), "Line": "7", "Name": "strcpy", "Level": "4",
         "Category": "buffer", "CWEs": "CWE-120"},
        {"File": str(FIXTURES / "dangerous.c"), "Line": "5", "Name": "char", "Level": "2",
         "Category": "buffer", "CWEs": "CWE-119!/CWE-120"},
    ]
    monkeypatch.setattr(flawfinder, "run_flawfinder", lambda files: rows)
    flawfinder.merge_flawfinder(result, [])
    assert {f.function: f.flawfinder for f in result.findings} == {"gets": False, "strcpy": True}
    assert result.flawfinder_only == [{
        "path": path, "line": "5", "function": "char", "level": "2", "category": "buffer",
        "warning": "", "cwe": "CWE-119!/CWE-120"}]
    md = render_markdown(result, Verdict.TRUE, kb.names)
    assert "flawfinder cũng thấy | 1" in md and "## Đối chiếu flawfinder" in md


def test_flawfinder_missing_is_reported(monkeypatch: pytest.MonkeyPatch,
                                        kb: KnowledgeBase) -> None:
    def boom(files: list[Path]) -> list[dict[str, str]]:
        raise flawfinder.FlawfinderError("không tìm thấy flawfinder")

    result = _scan([FIXTURES / "dangerous.c"], kb)
    monkeypatch.setattr(flawfinder, "run_flawfinder", boom)
    flawfinder.merge_flawfinder(result, [])
    assert result.flawfinder_note == "không tìm thấy flawfinder"
    assert all(f.flawfinder is None for f in result.findings)
