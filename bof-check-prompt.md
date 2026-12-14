# Prompt cho Claude Code: bof-check — tổng hợp & kiểm tra hàm C gây buffer overflow

> Paste toàn bộ vào Claude Code trong thư mục trống. Dự án nhỏ, đơn giản, chỉ tập trung **buffer overflow**.
> `[TÙY CHỈNH]` sửa trước khi chạy.

---

## Mục tiêu

Hai việc:
1. **Tự tra cứu và tổng hợp** danh sách các hàm C **có khả năng gây buffer overflow** và **hàm phiên bản an toàn** tương ứng, lưu thành knowledge base + **xuất một báo cáo** (`reports/bof-functions.md`) cho người đọc.
2. **Scanner**: cho một file `.c`, phát hiện lời gọi các hàm đó và **xuất báo cáo quét** (`reports/scan-<file>.md`): hàm nào xuất hiện, có gây BOF không, hàm thay thế an toàn.

Chỉ phạm vi **buffer overflow** (stack & heap đều do cùng các hàm này). Không làm format string, UAF, integer... (khác cơ chế, để dự án khác).

## Nhận định nền tảng (thiết kế dựa trên đây)

- Khả năng tràn là **bản chất ngữ nghĩa của hàm** (ghi/đọc không kiểm soát theo size đích), **không phụ thuộc compiler version**. libc không đổi cài đặt hàm cũ; standard mới chỉ *thêm* hàm an toàn (`strcpy_s`, `gets_s`, `strlcpy`). → verdict "gây BOF / không" tra từ knowledge base là đủ.
- Compiler version chỉ ảnh hưởng **tính khả dụng** (hàm còn khai báo/link được không, có deprecated không) — đây là phần tùy chọn.
- Không cần ma trận cờ hardening.

## Phạm vi & đạo đức

Chỉ **phát hiện, phân loại và cảnh báo** cho mục đích giáo dục/phòng thủ. Không viết exploit, shellcode, hay kỹ thuật khai thác. Scanner cho verdict dựa trên tri thức về hàm, không chạy mã người dùng.

## Định vị (ghi rõ trong README)

Đã có `flawfinder`, `cppcheck`, `clang-tidy` (`clang-analyzer-security.insecureAPI.*`) làm việc quét hàm nguy hiểm. Giá trị riêng của `bof-check` **không** phải là phát hiện tốt hơn, mà là: knowledge base **có trích nguồn** + ánh xạ **hàm an toàn thay thế** + báo cáo gọn tiếng Việt. README nói thẳng điều này, không nhận là bộ phát hiện vượt trội. Có thể thêm chế độ tùy chọn `--with-flawfinder`: gọi `flawfinder` rồi **gộp/đối chiếu** kết quả với scanner (đánh dấu finding nào cả hai cùng thấy), thay vì cạnh tranh.

## Giới hạn (ghi rõ trong README)

Scanner cú pháp **sẽ bỏ sót**, người dùng phải hiểu "không báo ≠ an toàn":
- lời gọi qua **con trỏ hàm** hoặc **macro** (`#define COPY strcpy`) — trừ khi dùng libclang trên mã đã preprocess;
- **hàm bọc tự viết** (`my_copy()` gọi `strcpy` bên trong);
- không **chứng minh tràn thật**, chỉ tra tri thức về hàm;
- verdict **không phụ thuộc compiler version** (version chỉ ảnh hưởng availability ở Bước 4).

---

## BƯỚC 1 — Tự tra cứu & dựng knowledge base (`functions.yaml`)

Bạn (Claude Code) **tự dùng web search** để tổng hợp danh sách, **không chép danh sách cứng từ prompt này**. Đối chiếu tối thiểu các nguồn uy tín sau (ưu tiên nguồn gốc, ghi lại URL để trích dẫn trong KB):

- MITRE CWE: CWE-242 (Use of Inherently Dangerous Function), CWE-676 (Use of Potentially Dangerous Function), CWE-120/121/122 (buffer overflow), CWE-787 (out-of-bounds write), CWE-125/126 (out-of-bounds read).
- SEI CERT C: MSC24-C (deprecated/obsolescent functions), STR31-C, STR07-C.
- Microsoft SDL **Banned Function Calls** + `banned.h` (bảng hàm cấm ↔ hàm thay thế).
- OpenBSD `strlcpy`/`strlcat` (man page + paper Miller & de Raadt 1999) cho hàm thay thế an toàn.
- man7.org / cppreference cho chữ ký hàm và ghi chú an toàn; ghi chú availability (vd `gets` bị bỏ khỏi C11; `strlcpy`/`strlcat` vào glibc 2.38).

Với **mỗi hàm**, tạo một mục trong `functions.yaml`:

```yaml
- name: strcpy
  overflow_possible: true        # true | maybe | false
  access: write                  # write | read | none
  category: copy                 # input | copy | concat | format-to-buffer | memory | path
  condition: null                # nếu chỉ tràn trong điều kiện nhất định thì mô tả ở đây
  reason: "Copy tới khi gặp '\\0' nguồn, không kiểm tra size đích."
  safe_alternative: ["snprintf", "strlcpy"]
  availability: { always: true } # hoặc { removed_in: "C11", note: "..." }
  cwe: [676, 787]
  sources: ["https://...cwe.../676", "https://...sdl banned..."]
```

Quy ước phân loại phải nhất quán và kiểm chứng được:
- `overflow_possible: true` — luôn/gần như luôn tràn khi input đủ dài (vd `gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`).
- `overflow_possible: maybe` — chỉ tràn khi dùng sai; **bắt buộc** điền `condition`. Ví dụ: `scanf/fscanf/sscanf` (chỉ khi `%s`/`%[` không có width), `strncpy/strncat` (bound sai / không `\0`), `memcpy/memmove/read/fread/recv` (size > buffer), `fgets` (size > sizeof buffer).
- `overflow_possible: false` — **hàm đối chứng**, không ghi tràn được: `strcmp`, `strlen`, `strncmp`, `memcmp` (chỉ đọc; nếu thiếu `\0` thì là over-read READ, không phải BOF-write). Đưa vào để chứng minh scanner không báo bừa và để report có cột so sánh.

Danh sách tối thiểu phải phủ (tự xác minh & bổ sung nếu thấy thiếu): `gets, scanf, fscanf, sscanf, sprintf, vsprintf, strcpy, stpcpy, wcscpy, strncpy, strcat, wcscat, strncat, memcpy, memmove, read, fread, recv, fgets, getwd, realpath` + nhóm đối chứng `strcmp, strlen, strncmp, memcmp`.

`kb.py`: đọc + validate schema (mọi `maybe` phải có `condition`; mọi mục phải có `sources`).

## BƯỚC 2 — Báo cáo tổng hợp (`reports/bof-functions.md`)

`report_kb.py` sinh báo cáo người-đọc từ `functions.yaml`:
- Bảng chính: `Hàm | Gây BOF? | Loại (write/read) | Điều kiện | Hàm an toàn thay thế | Ghi chú availability`.
- Nhóm theo `category` (input / copy / concat / format-to-buffer / memory / path).
- Mục riêng "Hàm đối chứng không gây BOF" cho nhóm `false`, giải thích vì sao (chỉ đọc).
- Phần "Nguồn tham khảo" gom các URL đã trích (khử trùng lặp).
- Ghi rõ: `strlcpy/strlcat` cần glibc ≥ 2.38 hoặc BSD; các hàm `_s` (Annex K) là tùy chọn của C11, MSVC có, glibc không.

## BƯỚC 3 — Scanner (`scan.py`) + báo cáo quét

Đây là bước **check**, làm đơn giản: quét một `.c` (hoặc thư mục `--recursive`), tìm **lời gọi** hàm có trong KB.

**3.1 Nhận diện lời gọi (chống báo sai — bắt buộc):**
- Ưu tiên **libclang** (thấy đúng call + đối số, tự khỏi lo comment/macro). Không có thì fallback regex `\bname\s*\(`.
- Với fallback regex **phải**: (a) loại bỏ comment (`// ... /* ... */`) và string/char literal trước khi match; (b) không tính khi trước tên có `.` hoặc `->` (truy cập thành viên) hay là *định nghĩa/khai báo* hàm trùng tên, chỉ tính **lời gọi** thật.

**3.2 Soi đối số cho nhóm `maybe`** (tăng độ chính xác):
- `scanf/fscanf/sscanf`: đọc format string literal — có `%s`/`%[` **không** width → `true`; có width (`%31s`) → hạ xuống an toàn.
- `fgets/read/fread/recv/memcpy/strncat`: nếu suy được size vs `sizeof(buf)` từ đối số literal thì kết luận; không suy được → giữ `maybe`, ghi lý do. Không chắc thì **không** ép `true`.

**3.3 Bỏ qua & baseline (để dùng được thật trong dự án):**
- Comment inline chặn một dòng: `// bofcheck: ignore - <lý do>` → dòng đó không báo (vẫn log là đã suppress).
- File `.bofcheck-baseline.json`: lưu các finding đã biết; chạy `--baseline` thì exit code chỉ ≠0 khi có finding **mới** so với baseline. Lệnh `bofcheck baseline update` ghi lại baseline hiện tại.

**3.4 Đầu ra nhiều định dạng:**
- `reports/scan-<file>.md`: bảng `file:line | hàm | gây BOF? | loại | điều kiện | hàm thay thế` + trích dòng mã liên quan + tóm tắt đếm true/maybe/false.
- `--format json`: máy đọc được.
- `--format sarif`: xuất **SARIF 2.1.0** để finding hiện trong GitHub code scanning / VS Code (mỗi finding map `ruleId = BOF-<tên hàm>`, `level = error|warning` theo true/maybe).
- **Exit code** ≠0 nếu có ít nhất một `true` (hoặc finding mới khi dùng `--baseline`).

## BƯỚC 4 (tùy chọn) — Availability theo compiler version (`availability.py`, Docker)

Chỉ để trả lời "require compiler version": hàm còn dùng được ở version nào.
- Mỗi `(hàm, compiler, version)` trong `[TÙY CHỈNH: gcc 9/11/13/14, clang 14/17/18]`: sinh snippet gọi hàm, compile `-c -std=c11` (không cờ hardening), ghi `declared / warns_deprecated / links`.
- Xuất `reports/availability.md`: bảng hàm × version → `ok | deprecated | unavailable`, làm nổi bật mốc biến mất (vd `gets`).
- Không có Docker → bỏ qua, phần lõi vẫn chạy. **Xác minh tag image tồn tại trên Docker Hub trước**.

---

## Cấu trúc repo

```
bof-check/
├── README.md
├── functions.yaml              # knowledge base (sinh ở Bước 1)
├── bofcheck/
│   ├── kb.py                   # đọc + validate functions.yaml
│   ├── scan.py                 # quét .c
│   ├── report_kb.py            # Bước 2: báo cáo tổng hợp hàm
│   ├── report_scan.py          # Bước 3: báo cáo quét (md | json | sarif)
│   ├── baseline.py             # Bước 3: tạo/so baseline
│   ├── availability.py         # Bước 4 (tùy chọn, Docker)
│   └── cli.py                  # `bofcheck build-kb | report | scan <file> | baseline update | availability`
├── samples/                    # .c ví dụ (có hàm nguy hiểm / chỉ hàm an toàn)
├── reports/                    # đầu ra: bof-functions.md, scan-*.md/.sarif, availability.md
└── tests/
    ├── fixtures/
    └── test_scan.py
```

## CLI / Makefile

```
bofcheck report                          # sinh reports/bof-functions.md từ functions.yaml
bofcheck scan samples/vuln.c             # quét 1 file -> reports/scan-vuln.md + exit code
bofcheck scan src/ --recursive
bofcheck scan src/ --format sarif        # xuất SARIF cho CI/IDE
bofcheck scan src/ --baseline            # chỉ fail khi có finding mới
bofcheck baseline update src/            # ghi lại .bofcheck-baseline.json
bofcheck scan src/ --with-flawfinder     # (tùy chọn) gộp/đối chiếu với flawfinder
bofcheck availability                    # (tùy chọn) bảng khả dụng theo version
make test
```

## Quy trình cho bạn (Claude Code)

1. **Lập kế hoạch ngắn** rồi làm Bước 1: web search các nguồn trên, dựng `functions.yaml` đầy đủ (gồm nhóm `false` đối chứng), mỗi mục có `sources`. Cho tôi xem KB trước khi đi tiếp.
2. `kb.py` + `report_kb.py` → sinh `reports/bof-functions.md`. Cho tôi xem báo cáo.
3. `scan.py` + `report_scan.py` + `baseline.py` (gồm 3.1 chống báo sai, 3.2 soi đối số, 3.3 ignore/baseline, 3.4 md/json/sarif); test trên `samples/`:
   - file dùng `strcpy/gets` → báo `true`, exit≠0;
   - file chỉ dùng `snprintf/strlcpy/strncmp` → không báo `true`, exit 0;
   - `strcmp` → `false`; `strcpy` trong comment/string → **không** báo; `obj.read()` → **không** báo.
4. `tests/` (pytest, fixtures nhỏ) — phủ cả các ca chống báo sai ở trên.
5. (Tùy chọn) `availability.py` + Docker; xác minh tag tồn tại trước.
6. README: cách chạy, cách đọc 2 loại báo cáo, **Định vị** (bổ sung cho flawfinder, không thay thế) và **Giới hạn** (bỏ sót con trỏ hàm/macro/hàm bọc; không chứng minh tràn thật; verdict không phụ thuộc compiler version).

Quy ước: Python ≥3.11, type hints, `ruff` + `pytest`, code/comment tiếng Anh, README & báo cáo tiếng Việt. Mơ hồ thì ghi `needs_manual_review` thay vì đoán.

## `[TÙY CHỈNH]`
- Bật/tắt Bước 4 (availability) và danh sách version gcc/clang.
- Ngôn ngữ báo cáo (mặc định tiếng Việt).
