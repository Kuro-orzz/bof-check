"""Scan reports: Markdown (Vietnamese, for people), JSON and SARIF 2.1.0 (for tools)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from bofcheck import __version__
from bofcheck.kb import KnowledgeBase, Verdict
from bofcheck.report_kb import ACCESS_LABELS, VERDICT_LABELS, _cell, _code_list
from bofcheck.scan import Finding, ScanResult

FORMATS = ("md", "json", "sarif")
_EXT = {"md": "md", "json": "json", "sarif": "sarif"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://cwe.mitre.org/data/definitions/120.html"


def default_output(result: ScanResult, fmt: str, directory: Path = Path("reports")) -> Path:
    if len(result.targets) == 1:
        target = Path(result.targets[0])
        stem = target.stem if target.suffix else (target.name or "scan")
    else:
        stem = "multi"
    return directory / f"scan-{stem}.{_EXT[fmt]}"


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.path, f.line, f.column))


# ------------------------------------------------------------------ Markdown


def render_markdown(result: ScanResult, fail_on: Verdict = Verdict.TRUE,
                    kb_names: frozenset[str] = frozenset()) -> str:
    active, suppressed = result.active, [f for f in result.findings if f.suppressed]
    baseline = result.baseline_file is not None
    with_ff = any(f.flawfinder is not None for f in result.findings)
    failing = result.failing(fail_on)
    targets = ", ".join(f"`{t}`" for t in result.targets)

    out = [
        f"# Báo cáo quét buffer overflow: {targets}",
        "",
        f"> bof-check {__version__} · KB phiên bản {result.kb_version} · {result.started} · "
        f"{len(result.files)} file",
        "",
        "## Tóm tắt",
        "",
        "| Gây BOF? | Số lời gọi |",
        "|---|---|",
    ]
    for verdict in (Verdict.TRUE, Verdict.MAYBE, Verdict.FALSE):
        out.append(f"| {VERDICT_LABELS[verdict]} | {result.count(verdict)} |")
    out.append(f"| Đã bỏ qua (`bofcheck: ignore`) | {len(suppressed)} |")
    if baseline:
        new = sum(1 for f in active if f.is_new and f.verdict.rank >= 1)
        out.append(f"| Mới so với baseline (`{result.baseline_file}`) | {new} |")
    if with_ff:
        both = sum(1 for f in active if f.flawfinder)
        out.append(f"| flawfinder cũng thấy | {both} |")
    out.append("")
    rule = "finding **mới** " if baseline else ""
    threshold = "**Có**" if fail_on is Verdict.TRUE else "**Có** hoặc *Có thể*"
    if failing:
        out.append(f"**Kết luận:** có {len(failing)} {rule}lời gọi mức {threshold} → exit code 1.")
    else:
        out.append(f"**Kết luận:** không có {rule}lời gọi mức {threshold} → exit code 0. "
                   "Lưu ý: *không báo ≠ an toàn* (xem Giới hạn).")

    out += ["", "## Danh sách lời gọi", ""]
    if not active:
        out.append("Không tìm thấy lời gọi nào tới hàm trong knowledge base.")
    else:
        header = "| file:line | Hàm | Gây BOF? | Loại | Điều kiện / phân tích | Hàm thay thế |"
        sep = "|---|---|---|---|---|---|"
        if baseline:
            header, sep = header + " Mới? |", sep + "---|"
        if with_ff:
            header, sep = header + " flawfinder |", sep + "---|"
        out += [header, sep]
        for f in _sorted(active):
            review = " ⚠️ cần xem lại" if f.needs_manual_review else ""
            row = (f"| `{f.path}:{f.line}` | `{f.function}` | {VERDICT_LABELS[f.verdict]}{review} "
                   f"| {ACCESS_LABELS[f.access]} | {_cell(f.analysis)} "
                   f"| {_code_list(f.safe_alternative)} |")
            if baseline:
                row += " mới |" if f.is_new else " đã biết |"
            if with_ff:
                row += " ✔ |" if f.flawfinder else " — |"
            out.append(row)

    risky = [f for f in _sorted(active) if f.verdict is not Verdict.FALSE]
    if risky:
        out += ["", "## Chi tiết các lời gọi có thể tràn"]
        for f in risky:
            out += [
                "",
                f"### `{f.path}:{f.line}`: `{f.function}` ({VERDICT_LABELS[f.verdict]})",
                "",
                "```c",
                f"{f.line:>5} | {f.snippet}",
                "```",
                "",
                f"- **Phân tích:** {f.analysis}",
            ]
            if f.verdict is not f.kb_verdict:
                out.append(f"- Verdict KB gốc: {VERDICT_LABELS[f.kb_verdict]}; đã điều chỉnh "
                           "nhờ soi đối số.")
            if f.condition:
                out.append(f"- **Điều kiện tràn (KB):** {f.condition}")
            out.append(f"- **Thay thế an toàn:** {_code_list(f.safe_alternative)}")
            out.append("- **CWE:** " + ", ".join(f"CWE-{c}" for c in f.cwe))

    if suppressed:
        out += ["", "## Dòng đã bỏ qua", "", "| file:line | Hàm | Gây BOF? | Lý do |",
                "|---|---|---|---|"]
        for f in _sorted(suppressed):
            out.append(f"| `{f.path}:{f.line}` | `{f.function}` | {VERDICT_LABELS[f.verdict]} "
                       f"| {_cell(f.suppress_reason) if f.suppress_reason else '*(không ghi)*'} |")

    if result.flawfinder_note or result.flawfinder_only:
        out += ["", "## Đối chiếu flawfinder", ""]
        if result.flawfinder_note:
            out.append(f"Không chạy được flawfinder: {result.flawfinder_note}")
        if result.flawfinder_only:
            out += ["Chỉ flawfinder báo. Mục có hàm trong KB đáng xem lại: có thể là lời gọi "
                    "qua macro/con trỏ hàm mà bofcheck bỏ sót, hoặc báo nhầm của flawfinder "
                    "(vd khai báo member). Các mục còn lại (mảng `char` cố định, format "
                    "string...) nằm ngoài phạm vi.", "",
                    "| file:line | Tên | Hàm trong KB? | Mức | Nhóm | CWE |",
                    "|---|---|---|---|---|---|"]
            for r in result.flawfinder_only:
                in_kb = "**có**" if kb_names and r["function"] in kb_names else "không"
                out.append(f"| `{r['path']}:{r['line']}` | `{r['function']}` | {in_kb} "
                           f"| {r['level']} | {_cell(r['category'])} | {_cell(r['cwe'])} |")

    out += ["", "## Ghi chú", ""]
    for fs in result.files:
        note = f": {fs.note}" if fs.note else ""
        out.append(f"- `{fs.path}`: engine **{fs.engine}**{note}")
    out += [
        "- Verdict tra từ knowledge base (`bofcheck report`), không phụ thuộc phiên bản "
        "compiler; với nhóm *Có thể*, scanner chỉ hạ/nâng verdict khi đối số literal cho "
        "phép kết luận chắc chắn.",
        "- **Giới hạn:** scanner bỏ sót lời gọi qua con trỏ hàm, hàm bọc tự viết, và (với "
        "engine regex) macro như `#define COPY strcpy`. Nó không chứng minh tràn thật.",
        "",
    ]
    return "\n".join(out)


# ------------------------------------------------------------------ JSON


def _finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "path": f.path, "line": f.line, "column": f.column, "function": f.function,
        "verdict": f.verdict.value, "kb_verdict": f.kb_verdict.value, "access": f.access,
        "category": f.category, "condition": f.condition, "analysis": f.analysis,
        "safe_alternative": list(f.safe_alternative), "cwe": list(f.cwe), "snippet": f.snippet,
        "engine": f.engine, "needs_manual_review": f.needs_manual_review,
        "suppressed": f.suppressed, "suppress_reason": f.suppress_reason,
        "fingerprint": f.fingerprint, "is_new": f.is_new, "flawfinder": f.flawfinder,
    }


def render_json(result: ScanResult, fail_on: Verdict = Verdict.TRUE) -> str:
    data = {
        "tool": "bof-check",
        "version": __version__,
        "kb_version": result.kb_version,
        "started": result.started,
        "targets": result.targets,
        "files": [{"path": fs.path, "engine": fs.engine, "note": fs.note} for fs in result.files],
        "summary": {
            "true": result.count(Verdict.TRUE),
            "maybe": result.count(Verdict.MAYBE),
            "false": result.count(Verdict.FALSE),
            "suppressed": sum(1 for f in result.findings if f.suppressed),
            "failing": len(result.failing(fail_on)),
            "baseline": result.baseline_file,
        },
        "findings": [_finding_dict(f) for f in _sorted(result.findings)],
        "flawfinder_only": result.flawfinder_only,
        "flawfinder_note": result.flawfinder_note,
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


# ------------------------------------------------------------------ SARIF 2.1.0


def render_sarif(result: ScanResult, kb: KnowledgeBase) -> str:
    """SARIF 2.1.0: one rule ``BOF-<function>`` per KB function; true=error, maybe=warning."""
    reported = [f for f in _sorted(result.findings) if f.verdict is not Verdict.FALSE]
    names = sorted({f.function for f in reported})
    rules, index = [], {}
    for i, name in enumerate(names):
        entry = kb.get(name)
        assert entry is not None
        index[name] = i
        rules.append({
            "id": f"BOF-{name}",
            "name": f"BufferOverflow_{name}",
            "shortDescription": {"text": f"Lời gọi {name} có thể gây buffer overflow"},
            "fullDescription": {"text": entry.reason},
            "help": {
                "text": "Thay thế an toàn: " + ", ".join(entry.safe_alternative),
                "markdown": "Thay thế an toàn: " + _code_list(entry.safe_alternative),
            },
            "helpUri": entry.sources[0],
            "defaultConfiguration": {
                "level": "error" if entry.verdict is Verdict.TRUE else "warning"},
            "properties": {
                "tags": ["security", "buffer-overflow", *(f"external/cwe/cwe-{c}" for c in
                                                         entry.cwe)],
                "precision": "high" if entry.verdict is Verdict.TRUE else "medium",
            },
        })
    results = []
    for f in reported:
        item: dict[str, Any] = {
            "ruleId": f"BOF-{f.function}",
            "ruleIndex": index[f.function],
            "level": "error" if f.verdict is Verdict.TRUE else "warning",
            "message": {"text": f"{f.function}: {f.analysis}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": f.line, "startColumn": f.column,
                               "snippet": {"text": f.snippet}},
                },
            }],
            "partialFingerprints": {"bofcheck/v1": f.fingerprint},
            "properties": {"kbVerdict": f.kb_verdict.value, "engine": f.engine},
        }
        if f.suppressed:
            item["suppressions"] = [{"kind": "inSource",
                                     "justification": f.suppress_reason or ""}]
        if f.is_new is not None:
            item["baselineState"] = "new" if f.is_new else "unchanged"
        results.append(item)
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "bof-check", "version": __version__,
                                "informationUri": INFO_URI, "rules": rules}},
            "originalUriBaseIds": {"%SRCROOT%": {"uri": Path.cwd().resolve().as_uri() + "/"}},
            "results": results,
        }],
    }
    return json.dumps(sarif, ensure_ascii=False, indent=2) + "\n"


def write_scan_report(result: ScanResult, kb: KnowledgeBase, fmt: str, output: Path,
                      fail_on: Verdict = Verdict.TRUE) -> Path:
    if fmt == "md":
        content = render_markdown(result, fail_on, kb.names)
    elif fmt == "json":
        content = render_json(result, fail_on)
    elif fmt == "sarif":
        content = render_sarif(result, kb)
    else:
        raise ValueError(f"unknown format {fmt!r}")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(content, encoding="utf-8", newline="\n")
    return output
