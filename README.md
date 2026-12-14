# bof-check

Tổng hợp và kiểm tra các hàm C **có thể gây buffer overflow (BOF)**, kèm **hàm thay thế an toàn**.

Dự án làm hai việc:

1. **Knowledge base có trích nguồn** ([functions.yaml](functions.yaml)): 33 hàm, mỗi hàm có verdict (*gây BOF / có thể / không*), điều kiện tràn, hàm thay thế, CWE và URL nguồn (MITRE CWE, SEI CERT C, Microsoft SDL, OpenBSD, man7, cppreference). Từ đó sinh báo cáo cho người đọc: [reports/bof-functions.md](reports/bof-functions.md).
2. **Scanner**: quét file `.c`/`.h`, tìm lời gọi các hàm trong KB và xuất báo cáo quét (`reports/scan-<tên>.md`, JSON hoặc SARIF). Kết quả cho biết hàm nào xuất hiện, có gây BOF không, và nên thay bằng hàm nào.

Phạm vi **chỉ là buffer overflow** (stack lẫn heap: cùng các hàm này gây ra cả hai). Format string, use-after-free, tràn số nguyên… có cơ chế khác nên không nằm ở đây.

> **Mục đích giáo dục và phòng thủ.** bof-check chỉ phát hiện, phân loại và cảnh báo. Nó không chạy mã của người dùng, không viết exploit hay shellcode.

## Định vị: bổ sung cho flawfinder, không thay thế

Đã có những công cụ quét hàm nguy hiểm tốt và lâu đời: [flawfinder](https://dwheeler.com/flawfinder/), [cppcheck](https://cppcheck.sourceforge.io/), `clang-tidy` (`clang-analyzer-security.insecureAPI.*`). **bof-check không nhận là phát hiện tốt hơn chúng.** Giá trị riêng của nó là:

- **Knowledge base có trích nguồn:** mỗi verdict đều dẫn về tài liệu gốc, nên bạn kiểm chứng được và sửa được.
- **Ánh xạ sang hàm an toàn**, kèm ghi chú khả dụng (glibc ≥ 2.38, POSIX.1-2024, Annex K…).
- **Báo cáo gọn bằng tiếng Việt.** Với các hàm *có thể* tràn, scanner soi đối số để nói rõ *tại sao* (ví dụ `n = 256, line = 64 byte`).

Muốn có cả hai thì dùng `--with-flawfinder`. Lệnh này chạy flawfinder trên cùng các file, đánh dấu finding mà **cả hai cùng thấy**, và liệt kê riêng những gì **chỉ flawfinder thấy**. Trên `samples/`, phép đối chiếu cho thấy flawfinder báo nhầm khai báo member `int (*read)(...)`. Ngược lại, flawfinder bắt được chỗ gán `strcpy` cho một con trỏ hàm, còn bofcheck bỏ sót vì lời gọi sau đó đi qua con trỏ. Đó là lý do nên chạy cả hai.

## Cài đặt

Cần Python ≥ 3.11. Từ thư mục repo:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Trên Linux/macOS thì dùng `.venv/bin/python`. Có hai gói tùy chọn:

- `pip install libclang`: bật engine libclang, phát hiện lời gọi chính xác hơn (xem [Engine](#engine-phát-hiện-lời-gọi)).
- `pip install flawfinder`: cho `--with-flawfinder`.

## Cách chạy

| Lệnh | Việc làm |
|---|---|
| `bofcheck build-kb` | Validate `functions.yaml` và in tóm tắt |
| `bofcheck report` | Sinh `reports/bof-functions.md` |
| `bofcheck scan samples/vuln.c` | Quét một file → `reports/scan-vuln.md`, exit code ≠ 0 nếu có lời gọi **gây BOF** |
| `bofcheck scan src/ --recursive` | Quét cả thư mục, kể cả thư mục con (`.c`, `.h`; đổi bằng `--ext`) |
| `bofcheck scan src/ --format sarif` | Xuất SARIF 2.1.0 cho CI/IDE (lặp `--format` để xuất nhiều định dạng) |
| `bofcheck scan src/ --format json` | JSON cho máy đọc |
| `bofcheck baseline update src/` | Ghi các finding hiện có vào `.bofcheck-baseline.json` |
| `bofcheck scan src/ --baseline` | Chỉ fail khi có finding **mới** so với baseline |
| `bofcheck scan src/ --fail-on maybe` | Fail cả khi chỉ có finding *Có thể* |
| `bofcheck scan src/ --with-flawfinder` | Gộp và đối chiếu với flawfinder |
| `bofcheck scan src/ --engine regex` | Ép dùng engine regex (`auto` / `clang` / `regex`) |
| `bofcheck availability` | (Tùy chọn) Bảng khả dụng theo compiler/libc, cần Docker |

Nếu chưa cài bằng `pip install -e`, thay `bofcheck` bằng `python -m bofcheck`. Trên Linux/macOS có [Makefile](Makefile): `make test`, `make lint`, `make report`, `make scan`, `make availability`.

**Exit code:** `0` không có finding làm fail; `1` có lời gọi mức **Có** (hoặc finding mới khi dùng `--baseline`, hoặc *Có thể* khi dùng `--fail-on maybe`); `2` lỗi cách dùng, KB không hợp lệ, hoặc thiếu file baseline.

## Đọc báo cáo tổng hợp (`reports/bof-functions.md`)

Báo cáo sinh tự động từ KB. Muốn đổi nội dung thì sửa `functions.yaml` rồi chạy `bofcheck report`.

- **Gây BOF? = Có:** hàm **không có tham số nào giới hạn** số byte ghi vào đích (không size, không width, không chế độ tự cấp phát), ví dụ `gets`, `strcpy`, `strcat`, `sprintf`. Input đủ dài là tràn.
- **Có thể:** hàm có giới hạn nhưng tràn khi giới hạn bị thiếu hoặc khai sai, ví dụ `scanf("%s")` không width, `fgets(buf, 256, f)` với `buf[64]`, `strncat(d, s, sizeof d)`. Cột *Điều kiện* nói rõ khi nào.
- **Không (hàm đối chứng):** `strcmp`, `strlen`, `strncmp`, `memcmp` chỉ đọc. Thiếu `'\0'` có thể khiến chúng *đọc vượt* biên (CWE-125/126), nhưng đó không phải BOF kiểu ghi. Chúng có mặt để chứng minh scanner không báo bừa.
- Bảng chia theo nhóm `input / copy / concat / format-to-buffer / memory / path`. Mỗi hàm có lý do, CWE và số tham chiếu tới mục **Nguồn tham khảo** cuối báo cáo.
- Cột *availability* chỉ là ghi chú: hàm còn khai báo hay dùng được ở đâu. Nó **không** ảnh hưởng verdict.

## Đọc báo cáo quét (`reports/scan-<tên>.md`)

1. **Tóm tắt:** số lời gọi theo verdict, số dòng đã bỏ qua, số finding mới (khi có baseline), và dòng **Kết luận** cho biết exit code.
2. **Danh sách lời gọi:** `file:line | Hàm | Gây BOF? | Loại | Điều kiện / phân tích | Hàm thay thế`. Cột *phân tích* là lý do của **lời gọi cụ thể đó**, ví dụ `` `%31s`: width 31 ≤ 32 − 1 `` hoặc `n = 128, line = 64 byte`. Dấu ⚠️ *cần xem lại* đánh dấu chỗ mơ hồ, ví dụ `sizeof` của một con trỏ.
3. **Chi tiết:** với mỗi lời gọi *Có* hoặc *Có thể*, báo cáo trích dòng mã, phân tích, điều kiện tràn theo KB, hàm thay thế và CWE. Nếu soi đối số đã đổi verdict so với KB, báo cáo ghi rõ.
4. **Dòng đã bỏ qua**, **Đối chiếu flawfinder** (nếu dùng), và **Ghi chú** (engine đã dùng cho từng file).

**Soi đối số (nhóm *Có thể*).** Scanner chỉ đổi verdict khi đối số là literal, `#define`, `sizeof` của mảng hoặc `malloc(n)` cho phép kết luận **chắc chắn**. Không suy được thì giữ *Có thể* và ghi lý do. Nó không bao giờ đoán thành *Có*.

| Hàm | Quy tắc |
|---|---|
| `scanf` / `fscanf` / `sscanf` (+ `v*`) | `%s` / `%[` không width → **Có**; width > kích thước buffer − 1 → **Có**; có width vừa đủ, hoặc có width nhưng không biết kích thước buffer → **Không**; `%ms` → Không; format không phải literal → *Có thể* |
| `fgets`, `memcpy`, `memmove`, `memset`, `bcopy`, `read`, `fread`, `recv` | n > kích thước đích → **Có**; n ≤ kích thước đích → **Không** |
| `strncpy` / `stpncpy` / `wcsncpy` | n > đích → **Có**; n = đích → *Có thể* (thiếu `'\0'`); n < đích → Không |
| `strncat` / `wcsncat` | n ≥ đích → **Có**; mẫu `sizeof(d) - strlen(d) - 1` → Không; còn lại → *Có thể* |
| `wcs*` | n = `sizeof(wbuf)` (tính theo byte, không theo `wchar_t`) → **Có** |
| `realpath` | đối số thứ hai `NULL` hoặc buffer `[PATH_MAX]` → Không; buffer khác → *Có thể* |

**JSON** chứa cùng dữ liệu, kèm `fingerprint` ổn định cho mỗi finding. **SARIF 2.1.0**: mỗi hàm là một rule `BOF-<tên hàm>`, verdict *Có* → `error`, *Có thể* → `warning`; verdict *Không* không được xuất. Dòng bị bỏ qua mang `suppressions`, finding mang `partialFingerprints`, và khi dùng baseline thì có thêm `baselineState`.

## Bỏ qua một dòng và baseline

Muốn chặn cảnh báo cho một dòng, đặt comment **trên cùng dòng** với lời gọi:

```c
strcpy(buf, "ok"); // bofcheck: ignore - literal "ok" vừa buf[16]
```

Dòng đó không tính vào exit code nhưng vẫn được ghi vào mục *Dòng đã bỏ qua*. Hãy luôn ghi lý do.

Với code có sẵn nhiều finding, hãy chụp baseline rồi chỉ chặn finding **mới**:

```powershell
bofcheck baseline update src/ --recursive   # ghi .bofcheck-baseline.json
bofcheck scan src/ --recursive --baseline   # exit 1 chỉ khi có finding mới mức Có
```

Fingerprint không dựa vào số dòng: nó băm đường dẫn, tên hàm, nội dung dòng đã chuẩn hóa khoảng trắng, và thứ tự xuất hiện. Nhờ vậy sửa code ở chỗ khác không làm finding cũ bị coi là mới. Finding bị bỏ qua hoặc có verdict *Không* không vào baseline. Nên commit file baseline. Lưu ý: engine libclang thấy được nhiều lời gọi hơn regex (qua macro), nên hãy tạo baseline và quét bằng **cùng một engine**.

## Tích hợp CI (GitHub code scanning)

```yaml
- run: pip install -e . libclang
- id: bofcheck
  run: bofcheck scan src --recursive --baseline --format sarif --format md
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: reports/scan-src.sarif
    category: bof-check
- if: steps.bofcheck.outcome == 'failure'
  run: exit 1
```

Trong VS Code, mở file `.sarif` bằng extension *SARIF Viewer* để xem finding ngay trong mã.

## Engine phát hiện lời gọi

- **libclang** (mặc định nếu đã cài và file parse sạch). Nó thấy đúng lời gọi trên AST: bỏ qua comment, chuỗi, member `obj.read()`, con trỏ hàm và hàm cùng tên do chính file định nghĩa, và **thấy cả lời gọi qua macro** (`#define COPY strcpy`). Đường dẫn include được dò từ `gcc -v`; trên Windows, bofcheck dùng header MinGW. Thêm cờ bằng `--clang-arg=-Iinclude`.
- **regex** (dự phòng). Trước khi khớp `\bname\s*\(`, nó che comment và nội dung chuỗi/ký tự. Nó bỏ qua tên đứng sau `.` / `->` và bỏ qua khai báo/định nghĩa (`type name(`), chỉ tính lời gọi thật. Khi file có lỗi parse libclang, engine `auto` tự chuyển sang regex và ghi lý do vào báo cáo. Với `--engine clang` thì lỗi parse làm lệnh thất bại.

Kích thước buffer được suy từ khai báo `char/wchar_t/uint8_t x[N]` (N là số hoặc `#define`), từ `char s[] = "..."`, và từ `p = malloc(n)` / `calloc(a, b)`. Khai báo **gần nhất phía trên** lời gọi được dùng (xấp xỉ phạm vi). Con trỏ hoặc tham số thì coi là không rõ kích thước.

## Bảng availability (tùy chọn, cần Docker)

`bofcheck availability` trả lời câu hỏi "hàm còn dùng được ở compiler/libc nào". Với mỗi hàm KB và một số hàm thay thế (`strlcpy`, `getline`, các hàm `_s`…), nó compile `-std=c11 -c` (không cờ hardening) để xem hàm có được **khai báo** không và có cảnh báo **deprecated** không, rồi link thử để xem libc còn giữ symbol không. Kết quả ghi vào `reports/availability.md` và `.json`.

- Image mặc định: `gcc:9/11/13/14` (chính thức) và `silkeh/clang:14/17/18` (cộng đồng; clang không có image chính thức). Tổng khoảng 3 GB tải về, khoảng 9 GB trên đĩa. Tag được kiểm tra bằng `docker manifest inspect` trước khi chạy; tag không tồn tại thì bỏ qua và ghi vào báo cáo.
- Chọn image khác: `--image gcc:12`. Thêm compiler trên máy: `--local gcc`. Không có Docker: `--no-docker --local gcc`. Phần lõi của dự án không cần Docker.
- Kết quả đo thực tế cho thấy khả dụng phụ thuộc **libc và header** nhiều hơn compiler. `gets` không được khai báo dưới C11 ở mọi image glibc nhưng vẫn link được kèm cảnh báo của linker. `strlcpy`/`strlcat` chỉ có từ glibc 2.41 trong các image đã đo; mốc chính thức là glibc 2.38. Annex K (`strcpy_s`…) chỉ có trên MinGW/MSVC.

## Giới hạn

**Không báo ≠ an toàn.** Scanner phân tích cú pháp và tra tri thức về hàm. Nó **sẽ bỏ sót**:

- lời gọi qua **con trỏ hàm** (`fn = strcpy; fn(a, b);`), và với engine regex thì cả lời gọi qua **macro** (`#define COPY strcpy`);
- **hàm bọc tự viết**: `my_copy()` gọi `strcpy` bên trong thì chỉ dòng `strcpy` được báo, các chỗ gọi `my_copy()` thì không;
- hàm không có trong `functions.yaml`, và mã chưa qua preprocess (với engine regex).

Ngoài ra:

- Scanner **không chứng minh tràn thật**: verdict nói lời gọi *có thể* gây tràn theo ngữ nghĩa của hàm, không chạy hay mô phỏng chương trình.
- **Verdict không phụ thuộc phiên bản compiler.** libc không đổi cài đặt các hàm cũ; chuẩn mới chỉ *thêm* hàm an toàn. Phiên bản compiler/libc chỉ ảnh hưởng availability (bảng tùy chọn ở trên).
- Phần soi đối số là heuristic: không theo luồng dữ liệu, không hiểu phạm vi khối chính xác, không tính `sizeof(wchar_t)`. Chỗ không chắc thì giữ *Có thể*.
- Engine regex nhận diện khai báo bằng heuristic (`type name(`), nên có thể nhầm trong mã viết bất thường. Cài libclang để chính xác hơn.

Xem [samples/limitations.c](samples/limitations.c) để thấy các trường hợp này.

## Cập nhật knowledge base

Thêm hoặc sửa mục trong `functions.yaml` theo schema ghi ở đầu file, rồi chạy `bofcheck build-kb`. Validator từ chối KB nếu:

- mục `maybe` thiếu `condition`, hoặc thiếu `sources`, hoặc nguồn không phải URL;
- trùng tên, hoặc có key lạ;
- verdict không khớp `access` (hàm gây tràn phải là `write`);
- hàm gây tràn không có hàm thay thế;
- `args` sai.

Trường `args` (vị trí `dest`, `size`, `format`) giúp scanner soi đối số mà không cần sửa code. Chỗ còn mơ hồ thì đặt `needs_manual_review: true` thay vì đoán. Thêm hàm mới thì cũng thêm một probe trong `bofcheck/availability.py`; test sẽ báo nếu thiếu.

## Cấu trúc repo

```
functions.yaml            knowledge base (verdict, điều kiện, hàm thay thế, CWE, nguồn)
bofcheck/
  kb.py                   đọc + validate KB
  report_kb.py            báo cáo tổng hợp hàm
  source.py               che comment/chuỗi, tìm lời gọi (regex), suy kích thước buffer
  scan.py                 engine libclang/regex, soi đối số, verdict từng lời gọi
  report_scan.py          báo cáo quét: md | json | sarif
  baseline.py             fingerprint, tạo/so baseline
  flawfinder.py           đối chiếu với flawfinder (tùy chọn)
  availability.py         bảng khả dụng theo compiler/libc (tùy chọn, Docker)
  cli.py                  bofcheck build-kb | report | scan | baseline update | availability
samples/                  vuln.c, safe.c, false_positive.c, limitations.c
reports/                  đầu ra
tests/                    pytest + fixtures/ (chạy mỗi ca với cả engine regex và libclang)
```

## Phát triển

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check bofcheck tests
```

Quy ước: Python ≥ 3.11, type hints, `ruff` + `pytest`, code và comment tiếng Anh, README và báo cáo tiếng Việt. Test của engine libclang tự skip khi chưa cài `libclang`.

## Nguồn chính

- MITRE CWE: [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-242](https://cwe.mitre.org/data/definitions/242.html), [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html)
- SEI CERT C: [MSC24-C](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/recommendations/miscellaneous-msc/msc24-c), [STR31-C](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/characters-and-strings-str/str31-c), [STR07-C](https://wiki.sei.cmu.edu/confluence/display/c/STR07-C.+Use+the+bounds-checking+interfaces+for+string+manipulation)
- [Microsoft SDL Banned Function Calls](https://learn.microsoft.com/en-us/previous-versions/bb288454(v=msdn.10))
- [OpenBSD strlcpy(3)](https://man.openbsd.org/strlcpy), [Miller & de Raadt, USENIX 1999](https://www.usenix.org/legacy/event/usenix99/full_papers/millert/millert_html/index.html)

Danh sách đầy đủ, có đánh số, nằm ở cuối [reports/bof-functions.md](reports/bof-functions.md).
