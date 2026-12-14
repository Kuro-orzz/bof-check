"""Tests for the knowledge base loader/validator and the KB report."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from bofcheck.cli import main
from bofcheck.kb import DEFAULT_KB_PATH, KBError, Verdict, load_kb, parse_kb
from bofcheck.report_kb import render_kb_report

REQUIRED = (
    "gets", "scanf", "fscanf", "sscanf", "sprintf", "vsprintf", "strcpy", "stpcpy", "wcscpy",
    "strncpy", "strcat", "wcscat", "strncat", "memcpy", "memmove", "read", "fread", "recv",
    "fgets", "getwd", "realpath",
)
CONTROLS = ("strcmp", "strlen", "strncmp", "memcmp")


@pytest.fixture(scope="module")
def raw_kb() -> dict:
    return yaml.safe_load(DEFAULT_KB_PATH.read_text(encoding="utf-8"))


def _entry(**overrides) -> dict:
    base = {
        "name": "strcpy",
        "overflow_possible": True,
        "access": "write",
        "category": "copy",
        "condition": None,
        "reason": "no bound",
        "safe_alternative": ["strlcpy"],
        "availability": {"always": True},
        "cwe": [787],
        "sources": ["https://cwe.mitre.org/data/definitions/787.html"],
    }
    base.update(overrides)
    return base


def _errors(*entries: dict) -> list[str]:
    with pytest.raises(KBError) as info:
        parse_kb({"functions": list(entries)})
    return info.value.errors


# ------------------------------------------------------------------ real KB


def test_real_kb_is_valid_and_complete() -> None:
    kb = load_kb()
    assert set(REQUIRED) <= kb.names
    for name in CONTROLS:
        entry = kb.get(name)
        assert entry is not None and entry.verdict is Verdict.FALSE
        assert entry.access == "read"


def test_real_kb_verdicts_match_classification_rule() -> None:
    kb = load_kb()
    for name in ("gets", "strcpy", "strcat", "sprintf", "vsprintf"):
        assert kb.get(name).verdict is Verdict.TRUE, name
    for name in ("scanf", "strncpy", "strncat", "memcpy", "fgets", "read", "recv"):
        assert kb.get(name).verdict is Verdict.MAYBE, name
    for entry in kb.by_verdict(Verdict.MAYBE):
        assert entry.condition, entry.name
    for entry in kb.functions:
        assert entry.sources, entry.name


def test_scanner_arg_hints_present_for_maybe_functions() -> None:
    kb = load_kb()
    assert kb.get("scanf").args == {"format": 0}
    assert kb.get("sscanf").args == {"format": 1}
    assert kb.get("fgets").args == {"dest": 0, "size": 1}
    assert kb.get("fread").args["size"] == (1, 2)


# ------------------------------------------------------------------ validation


def test_maybe_requires_condition() -> None:
    errors = _errors(_entry(overflow_possible="maybe", condition=None))
    assert any("requires a condition" in e for e in errors)


def test_sources_required_and_must_be_urls() -> None:
    assert any("sources" in e for e in _errors(_entry(sources=[])))
    assert any("not an http(s) URL" in e for e in _errors(_entry(sources=["cwe 787"])))


def test_rejects_bad_enum_values_and_unknown_keys() -> None:
    errors = _errors(_entry(overflow_possible="yes", category="network", access="rw", typo=1))
    joined = "\n".join(errors)
    assert "overflow_possible must be" in joined
    assert "unknown category" in joined
    assert "access must be" in joined
    assert "unknown key(s): typo" in joined


def test_rejects_duplicates_and_inconsistent_access() -> None:
    assert any("duplicate" in e for e in _errors(_entry(), _entry()))
    errors = _errors(_entry(overflow_possible=False, access="write", safe_alternative=[]))
    assert any("inconsistent with access 'write'" in e for e in errors)


def test_overflowing_function_needs_alternative() -> None:
    errors = _errors(_entry(safe_alternative=[]))
    assert any("safe_alternative" in e for e in errors)


def test_rejects_bad_args() -> None:
    errors = _errors(_entry(args={"dest": -1, "foo": 0, "format": [0, 1]}))
    joined = "\n".join(errors)
    assert "args.dest" in joined and "unknown args key 'foo'" in joined
    assert "args.format" in joined


def test_collects_all_errors_at_once(raw_kb: dict) -> None:
    data = copy.deepcopy(raw_kb)
    data["functions"][0]["sources"] = []
    data["functions"][1]["condition"] = None  # scanf is 'maybe'
    with pytest.raises(KBError) as info:
        parse_kb(data)
    assert len(info.value.errors) == 2


# ------------------------------------------------------------------ report


def test_report_structure() -> None:
    kb = load_kb()
    report = render_kb_report(kb)
    assert "| Hàm | Gây BOF? | Loại | Điều kiện | Hàm an toàn thay thế | Ghi chú availability |" \
        in report
    for title in ("Nhập dữ liệu", "Sao chép chuỗi", "Nối chuỗi", "Định dạng vào buffer",
                  "Bộ nhớ", "Đường dẫn"):
        assert f"### {title}" in report
    assert "## Hàm đối chứng không gây BOF" in report
    assert "glibc ≥ 2.38" in report and "Annex K" in report
    for entry in kb.functions:
        assert f"`{entry.name}`" in report


def test_controls_only_in_control_section() -> None:
    report = render_kb_report(load_kb())
    main_part, control_part = report.split("## Hàm đối chứng không gây BOF")
    for name in CONTROLS:
        assert f"| `{name}` |" not in main_part
        assert f"| `{name}` |" in control_part


def test_report_sources_are_deduplicated() -> None:
    kb = load_kb()
    report = render_kb_report(kb)
    refs = report.split("## Nguồn tham khảo")[1]
    listed = [line.split("<", 2)[2].rstrip(">") for line in refs.splitlines() if "ref-" in line]
    assert len(listed) == len(set(listed)) == len(kb.all_sources())


def test_cli_report_and_bad_kb(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "r.md"
    assert main(["report", "-o", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# Hàm C")

    bad = tmp_path / "bad.yaml"
    bad.write_text("functions: [{name: x}]\n", encoding="utf-8")
    assert main(["--kb", str(bad), "build-kb"]) == 2
    assert "missing key(s)" in capsys.readouterr().err
