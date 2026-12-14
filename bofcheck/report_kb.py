"""Render the human-readable KB report (``reports/bof-functions.md``).

Report text is Vietnamese; code and comments stay in English.
"""

from __future__ import annotations

from pathlib import Path

from bofcheck.kb import Availability, FunctionEntry, KnowledgeBase, Verdict

DEFAULT_REPORT_PATH = Path("reports") / "bof-functions.md"

CATEGORY_TITLES: dict[str, str] = {
    "input": "Nhập dữ liệu (input)",
    "copy": "Sao chép chuỗi (copy)",
    "concat": "Nối chuỗi (concat)",
    "format-to-buffer": "Định dạng vào buffer (format-to-buffer)",
    "memory": "Bộ nhớ & đọc dữ liệu thô (memory)",
    "path": "Đường dẫn (path)",
}

VERDICT_LABELS: dict[Verdict, str] = {
    Verdict.TRUE: "**Có**",
    Verdict.MAYBE: "Có thể",
    Verdict.FALSE: "Không",
}

ACCESS_LABELS: dict[str, str] = {"write": "ghi (write)", "read": "đọc (read)", "none": "—"}


def _cell(text: str | None) -> str:
    """Make text safe for a single Markdown table cell."""
    if not text:
        return "—"
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _code_list(items: tuple[str, ...]) -> str:
    # Plain identifiers get code formatting; free-text hints stay as text.
    if not items:
        return "—"
    return ", ".join(f"`{x}`" if x.isidentifier() else _cell(x) for x in items)


def availability_summary(av: Availability) -> str:
    parts: list[str] = []
    if av.standard:
        parts.append(av.standard)
    if av.removed_in:
        parts.append(f"**bị loại ở {av.removed_in}**")
    if av.note:
        parts.append(av.note)
    if not parts:
        return "Có ở mọi nền tảng" if av.always else "—"
    return "; ".join(parts)


def _cwe_links(cwe: tuple[int, ...]) -> str:
    return ", ".join(f"[CWE-{n}](https://cwe.mitre.org/data/definitions/{n}.html)" for n in cwe)


def _source_refs(entry: FunctionEntry, numbering: dict[str, int]) -> str:
    return " ".join(f"[[{numbering[u]}]](#ref-{numbering[u]})" for u in entry.sources)


def _main_table(entries: list[FunctionEntry]) -> list[str]:
    lines = [
        "| Hàm | Gây BOF? | Loại | Điều kiện | Hàm an toàn thay thế | Ghi chú availability |",
        "|---|---|---|---|---|---|",
    ]
    for e in entries:
        lines.append(
            f"| `{e.name}` | {VERDICT_LABELS[e.verdict]} | {ACCESS_LABELS[e.access]} "
            f"| {_cell(e.condition)} | {_code_list(e.safe_alternative)} "
            f"| {_cell(availability_summary(e.availability))} |"
        )
    return lines


def _details(entries: list[FunctionEntry], numbering: dict[str, int]) -> list[str]:
    lines: list[str] = []
    for e in entries:
        review = " ⚠️ *cần xem lại thủ công*" if e.needs_manual_review else ""
        lines.append(
            f"- **`{e.name}`**{review}: {e.reason} {_cwe_links(e.cwe)}. "
            f"Nguồn: {_source_refs(e, numbering)}"
        )
    return lines


def render_kb_report(kb: KnowledgeBase) -> str:
    """Return the full Markdown report for ``kb``."""
    sources = kb.all_sources()
    numbering = {url: i for i, url in enumerate(sources, start=1)}
    overflowing = [f for f in kb.functions if f.verdict is not Verdict.FALSE]
    controls = kb.by_verdict(Verdict.FALSE)

    out: list[str] = [
        "# Hàm C có thể gây buffer overflow và hàm thay thế an toàn",
        "",
        f"> Sinh tự động từ `functions.yaml` (KB phiên bản {kb.version}"
        + (f", cập nhật {kb.generated}" if kb.generated else "")
        + "). Đừng sửa tay: sửa KB rồi chạy `bofcheck report`.",
        "",
        "## Tóm tắt",
        "",
        "| Gây BOF? | Số hàm | Hàm |",
        "|---|---|---|",
    ]
    for verdict in (Verdict.TRUE, Verdict.MAYBE, Verdict.FALSE):
        group = kb.by_verdict(verdict)
        names = ", ".join(f"`{f.name}`" for f in group) or "—"
        out.append(f"| {VERDICT_LABELS[verdict]} | {len(group)} | {names} |")

    out += [
        "",
        "## Cách đọc báo cáo",
        "",
        "- **Có**: hàm không có tham số nào giới hạn số byte ghi vào đích "
        "(không size, không width, không chế độ tự cấp phát). Input đủ dài là tràn.",
        "- **Có thể**: hàm có giới hạn (size, count, width của `scanf`, chế độ `NULL`) "
        "nhưng tràn khi giới hạn bị thiếu hoặc khai sai. Cột *Điều kiện* nói rõ khi nào.",
        "- **Không**: hàm đối chứng, chỉ đọc nên không thể ghi tràn (xem mục riêng bên dưới).",
        "- Khả năng tràn là **ngữ nghĩa của hàm**, không phụ thuộc phiên bản compiler. "
        "Cột *availability* chỉ cho biết hàm còn khai báo/dùng được ở đâu.",
        "- Tràn trên stack ([CWE-121](https://cwe.mitre.org/data/definitions/121.html)) "
        "hay heap ([CWE-122](https://cwe.mitre.org/data/definitions/122.html)) do **vị trí "
        "của buffer đích** quyết định, không do hàm: cùng một hàm gây được cả hai.",
        "",
        "## Lưu ý về hàm thay thế",
        "",
        "- **`strlcpy` / `strlcat`** (và `wcslcpy` / `wcslcat`): có sẵn trên OpenBSD "
        "(từ 2.4), FreeBSD, NetBSD, macOS; **glibc ≥ 2.38** (2023); được chuẩn hóa trong "
        "**POSIX.1-2024**. Với glibc cũ hơn có thể dùng `libbsd` (`<bsd/string.h>`, "
        "`-lbsd`). Chúng không tràn nhưng vẫn có thể **cắt cụt**: kiểm tra giá trị trả về "
        "≥ size.",
        "- **Các hàm `_s`** (`strcpy_s`, `gets_s`, `memcpy_s`…) thuộc **Annex K của C11, "
        "là tùy chọn** (chỉ có khi `__STDC_LIB_EXT1__` được định nghĩa). MSVC cung cấp "
        "(bản của Microsoft khác Annex K ở vài điểm); **glibc không cung cấp**.",
        "- **`snprintf` / `vsnprintf`** an toàn khi tham số size đúng bằng kích thước đích; "
        "giá trị trả về ≥ size nghĩa là kết quả đã bị cắt.",
        "- **`strncpy` / `strncat` không phải hàm thay thế hợp lệ** cho `strcpy` / `strcat`: "
        "SDL của Microsoft cũng cấm chúng (bản thân chúng nằm trong nhóm *Có thể*).",
        "",
        "## Bảng chính theo nhóm",
    ]

    for category in kb.categories:
        group = [f for f in overflowing if f.category == category]
        if not group:
            continue
        group.sort(key=lambda f: -f.verdict.rank)  # stable: keeps KB order within a verdict
        out += ["", f"### {CATEGORY_TITLES.get(category, category)}", ""]
        out += _main_table(group)
        out += ["", "Lý do:", ""]
        out += _details(group, numbering)

    out += [
        "",
        "## Hàm đối chứng không gây BOF",
        "",
        "Các hàm này **chỉ đọc** bộ nhớ, không ghi vào buffer nào, nên không thể gây buffer "
        "overflow kiểu ghi. Chúng có mặt để chứng minh scanner không báo bừa và để so sánh. "
        "Nếu chuỗi thiếu `'\\0'` hoặc `n` quá lớn thì chúng có thể **đọc vượt** biên "
        "(over-read, CWE-125/126): đó là lỗi khác, ngoài phạm vi báo cáo này.",
        "",
        "| Hàm | Loại | Vì sao không gây BOF | CWE liên quan (over-read) | Nguồn |",
        "|---|---|---|---|---|",
    ]
    for e in controls:
        out.append(
            f"| `{e.name}` | {ACCESS_LABELS[e.access]} | {_cell(e.reason)} "
            f"| {_cwe_links(e.cwe)} | {_source_refs(e, numbering)} |"
        )

    out += ["", "## Nguồn tham khảo", ""]
    for url, i in numbering.items():
        out.append(f'{i}. <a id="ref-{i}"></a><{url}>')
    out.append("")
    return "\n".join(out)


def write_kb_report(kb: KnowledgeBase, output: Path = DEFAULT_REPORT_PATH) -> Path:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_kb_report(kb), encoding="utf-8", newline="\n")
    return output
