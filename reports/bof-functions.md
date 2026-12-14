# Hàm C có thể gây buffer overflow và hàm thay thế an toàn

> Sinh tự động từ `functions.yaml` (KB phiên bản 1, cập nhật 2026-12-13). Đừng sửa tay: sửa KB rồi chạy `bofcheck report`.

## Tóm tắt

| Gây BOF? | Số hàm | Hàm |
|---|---|---|
| **Có** | 9 | `gets`, `strcpy`, `stpcpy`, `wcscpy`, `strcat`, `wcscat`, `sprintf`, `vsprintf`, `getwd` |
| Có thể | 20 | `scanf`, `fscanf`, `sscanf`, `vscanf`, `vfscanf`, `vsscanf`, `fgets`, `strncpy`, `stpncpy`, `wcsncpy`, `strncat`, `wcsncat`, `memcpy`, `memmove`, `memset`, `bcopy`, `read`, `fread`, `recv`, `realpath` |
| Không | 4 | `strcmp`, `strncmp`, `strlen`, `memcmp` |

## Cách đọc báo cáo

- **Có**: hàm không có tham số nào giới hạn số byte ghi vào đích (không size, không width, không chế độ tự cấp phát). Input đủ dài là tràn.
- **Có thể**: hàm có giới hạn (size, count, width của `scanf`, chế độ `NULL`) nhưng tràn khi giới hạn bị thiếu hoặc khai sai. Cột *Điều kiện* nói rõ khi nào.
- **Không**: hàm đối chứng, chỉ đọc nên không thể ghi tràn (xem mục riêng bên dưới).
- Khả năng tràn là **ngữ nghĩa của hàm**, không phụ thuộc phiên bản compiler. Cột *availability* chỉ cho biết hàm còn khai báo/dùng được ở đâu.
- Tràn trên stack ([CWE-121](https://cwe.mitre.org/data/definitions/121.html)) hay heap ([CWE-122](https://cwe.mitre.org/data/definitions/122.html)) do **vị trí của buffer đích** quyết định, không do hàm: cùng một hàm gây được cả hai.

## Lưu ý về hàm thay thế

- **`strlcpy` / `strlcat`** (và `wcslcpy` / `wcslcat`): có sẵn trên OpenBSD (từ 2.4), FreeBSD, NetBSD, macOS; **glibc ≥ 2.38** (2023); được chuẩn hóa trong **POSIX.1-2024**. Với glibc cũ hơn có thể dùng `libbsd` (`<bsd/string.h>`, `-lbsd`). Chúng không tràn nhưng vẫn có thể **cắt cụt**: kiểm tra giá trị trả về ≥ size.
- **Các hàm `_s`** (`strcpy_s`, `gets_s`, `memcpy_s`…) thuộc **Annex K của C11, là tùy chọn** (chỉ có khi `__STDC_LIB_EXT1__` được định nghĩa). MSVC cung cấp (bản của Microsoft khác Annex K ở vài điểm); **glibc không cung cấp**.
- **`snprintf` / `vsnprintf`** an toàn khi tham số size đúng bằng kích thước đích; giá trị trả về ≥ size nghĩa là kết quả đã bị cắt.
- **`strncpy` / `strncat` không phải hàm thay thế hợp lệ** cho `strcpy` / `strcat`: SDL của Microsoft cũng cấm chúng (bản thân chúng nằm trong nhóm *Có thể*).

## Bảng chính theo nhóm

### Nhập dữ liệu (input)

| Hàm | Gây BOF? | Loại | Điều kiện | Hàm an toàn thay thế | Ghi chú availability |
|---|---|---|---|---|---|
| `gets` | **Có** | ghi (write) | — | `fgets`, `getline`, `gets_s` | C89; **bị loại ở C11**; glibc ≥ 2.16 không khai báo khi biên dịch theo C11; man-pages đánh dấu `[[deprecated]]`. |
| `scanf` | Có thể | ghi (write) | Format có `%s` hoặc `%[...]` không ghi width (hoặc width > kích thước buffer − 1). | scanf với width (vd `%31s`), fgets + sscanf, `scanf_s` | C89; scanf_s thuộc Annex K (tùy chọn): MSVC có, glibc không. |
| `fscanf` | Có thể | ghi (write) | Format có `%s` hoặc `%[...]` không ghi width (hoặc width > kích thước buffer − 1). | fscanf với width (vd `%31s`), fgets + sscanf, `fscanf_s` | C89; fscanf_s thuộc Annex K (tùy chọn). |
| `sscanf` | Có thể | ghi (write) | Format có `%s` hoặc `%[...]` không ghi width (hoặc width > kích thước buffer − 1). | sscanf với width (vd `%31s`), `sscanf_s` | C89; sscanf_s thuộc Annex K (tùy chọn). |
| `vscanf` | Có thể | ghi (write) | Format có `%s` hoặc `%[...]` không ghi width. | vscanf với width, `vscanf_s` | C99 |
| `vfscanf` | Có thể | ghi (write) | Format có `%s` hoặc `%[...]` không ghi width. | vfscanf với width, `vfscanf_s` | C99 |
| `vsscanf` | Có thể | ghi (write) | Format có `%s` hoặc `%[...]` không ghi width. | vsscanf với width, `vsscanf_s` | C99 |
| `fgets` | Có thể | ghi (write) | Tham số size lớn hơn kích thước thật của buffer (vd `fgets(buf, 256, fp)` với char buf[64]). | `fgets(buf, sizeof buf, fp)`, `getline` | C89 |

Lý do:

- **`gets`**: Đọc stdin tới `'\n'`/EOF, không có tham số size đích; không thể dùng an toàn (CWE-242). [CWE-242](https://cwe.mitre.org/data/definitions/242.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[7]](#ref-7) [[20]](#ref-20) [[21]](#ref-21) [[9]](#ref-9) [[12]](#ref-12)
- **`scanf`**: `%s`/`%[` không width đọc tới khoảng trắng, không giới hạn số byte ghi vào đối số đích. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[22]](#ref-22) [[23]](#ref-23) [[1]](#ref-1) [[12]](#ref-12)
- **`fscanf`**: Giống scanf nhưng đọc từ FILE*; `%s` không width không giới hạn số byte ghi. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[22]](#ref-22) [[23]](#ref-23) [[9]](#ref-9)
- **`sscanf`**: Giống scanf nhưng đọc từ chuỗi; chuỗi nguồn dài hơn buffer đích sẽ tràn khi `%s` không width. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[24]](#ref-24) [[23]](#ref-23) [[12]](#ref-12)
- **`vscanf`**: Biến thể va_list của scanf, cùng cơ chế tràn. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[22]](#ref-22) [[25]](#ref-25)
- **`vfscanf`**: Biến thể va_list của fscanf, cùng cơ chế tràn. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[22]](#ref-22) [[25]](#ref-25)
- **`vsscanf`**: Biến thể va_list của sscanf, cùng cơ chế tràn. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[22]](#ref-22) [[25]](#ref-25)
- **`fgets`**: fgets ghi tối đa size−1 byte + `'\0'`; an toàn khi size ≤ `sizeof(buf)`, tràn nếu size khai sai. [CWE-805](https://cwe.mitre.org/data/definitions/805.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[26]](#ref-26) [[27]](#ref-27) [[28]](#ref-28) [[10]](#ref-10)

### Sao chép chuỗi (copy)

| Hàm | Gây BOF? | Loại | Điều kiện | Hàm an toàn thay thế | Ghi chú availability |
|---|---|---|---|---|---|
| `strcpy` | **Có** | ghi (write) | — | `strlcpy`, `snprintf`, `strcpy_s` | C89 |
| `stpcpy` | **Có** | ghi (write) | — | `strlcpy`, `snprintf` | POSIX.1-2008; Không thuộc ISO C; không có trên MSVC. |
| `wcscpy` | **Có** | ghi (write) | — | `wcslcpy`, `wcscpy_s`, `swprintf` | C95 (Amendment 1); wcslcpy: POSIX.1-2024, glibc ≥ 2.38. |
| `strncpy` | Có thể | ghi (write) | n > `sizeof(dest)`; hoặc n = `sizeof(dest)` và nguồn dài ≥ n → đích KHÔNG kết thúc `'\0'`, gây over-read/overflow ở thao tác sau. | `strlcpy`, `snprintf`, `strncpy_s` | C89 |
| `stpncpy` | Có thể | ghi (write) | n > `sizeof(dest)`, hoặc nguồn dài ≥ n làm đích không có `'\0'`. | `strlcpy`, `snprintf` | POSIX.1-2008; Không thuộc ISO C. |
| `wcsncpy` | Có thể | ghi (write) | n (tính theo wchar_t, KHÔNG phải byte) > số phần tử của dest; hay dùng nhầm `sizeof(dest)` (byte) làm n. | `wcslcpy`, `wcsncpy_s` | C95 (Amendment 1) |

Lý do:

- **`strcpy`**: Copy tới khi gặp `'\0'` nguồn, không kiểm tra size đích. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[8]](#ref-8) [[1]](#ref-1) [[29]](#ref-29) [[10]](#ref-10) [[13]](#ref-13)
- **`stpcpy`**: Như strcpy (trả con trỏ tới cuối chuỗi đích), không có tham số size đích. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[30]](#ref-30) [[1]](#ref-1)
- **`wcscpy`**: Bản wide-char của strcpy: copy tới `L'\0'`, không kiểm tra size đích. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[31]](#ref-31) [[32]](#ref-32) [[12]](#ref-12)
- **`strncpy`**: Có bound n nhưng không đảm bảo `'\0'`; SDL cấm (không được dùng làm hàm thay thế cho strcpy). [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-170](https://cwe.mitre.org/data/definitions/170.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[33]](#ref-33) [[34]](#ref-34) [[35]](#ref-35) [[16]](#ref-16) [[12]](#ref-12)
- **`stpncpy`**: Giống strncpy (POSIX), cùng vấn đề bound/null-termination. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-170](https://cwe.mitre.org/data/definitions/170.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[36]](#ref-36) [[35]](#ref-35)
- **`wcsncpy`**: Bản wide-char của strncpy; thêm bẫy đơn vị n là ký tự rộng. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-170](https://cwe.mitre.org/data/definitions/170.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[37]](#ref-37) [[38]](#ref-38)

### Nối chuỗi (concat)

| Hàm | Gây BOF? | Loại | Điều kiện | Hàm an toàn thay thế | Ghi chú availability |
|---|---|---|---|---|---|
| `strcat` | **Có** | ghi (write) | — | `strlcat`, `snprintf`, `strcat_s` | C89 |
| `wcscat` | **Có** | ghi (write) | — | `wcslcat`, `wcscat_s` | C95 (Amendment 1); wcslcat: POSIX.1-2024, glibc ≥ 2.38. |
| `strncat` | Có thể | ghi (write) | n > `sizeof(dest)` − `strlen(dest)` − 1 (n là số byte TỐI ĐA nối thêm, không phải size đích; strncat luôn ghi thêm `'\0'`). Lỗi hay gặp: `strncat(d, s, sizeof d)`. | `strlcat`, `strncat_s`, `snprintf` | C89 |
| `wcsncat` | Có thể | ghi (write) | n > (số phần tử dest − `wcslen(dest)` − 1), tính theo wchar_t. | `wcslcat`, `wcsncat_s` | C95 (Amendment 1) |

Lý do:

- **`strcat`**: Nối nguồn vào sau `'\0'` của đích, không biết dung lượng còn lại của đích. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[39]](#ref-39) [[1]](#ref-1) [[12]](#ref-12) [[40]](#ref-40)
- **`wcscat`**: Bản wide-char của strcat, không biết dung lượng còn lại của đích. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[41]](#ref-41) [[42]](#ref-42) [[12]](#ref-12)
- **`strncat`**: Ngữ nghĩa n dễ hiểu sai → off-by-one hoặc tràn; SDL cấm. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-193](https://cwe.mitre.org/data/definitions/193.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[43]](#ref-43) [[44]](#ref-44) [[16]](#ref-16) [[12]](#ref-12)
- **`wcsncat`**: Bản wide-char của strncat, cùng bẫy ngữ nghĩa n. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-193](https://cwe.mitre.org/data/definitions/193.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[45]](#ref-45) [[46]](#ref-46)

### Định dạng vào buffer (format-to-buffer)

| Hàm | Gây BOF? | Loại | Điều kiện | Hàm an toàn thay thế | Ghi chú availability |
|---|---|---|---|---|---|
| `sprintf` | **Có** | ghi (write) | — | `snprintf`, `sprintf_s` | C89 |
| `vsprintf` | **Có** | ghi (write) | — | `vsnprintf`, `vsprintf_s` | C89 |

Lý do:

- **`sprintf`**: Ghi kết quả định dạng vào buffer mà không có tham số size đích; độ dài kết quả phụ thuộc dữ liệu. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[47]](#ref-47) [[48]](#ref-48) [[12]](#ref-12) [[11]](#ref-11)
- **`vsprintf`**: Biến thể va_list của sprintf, không có size đích. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[49]](#ref-49) [[50]](#ref-50) [[12]](#ref-12)

### Bộ nhớ & đọc dữ liệu thô (memory)

| Hàm | Gây BOF? | Loại | Điều kiện | Hàm an toàn thay thế | Ghi chú availability |
|---|---|---|---|---|---|
| `memcpy` | Có thể | ghi (write) | n > kích thước dest (n thường lấy từ dữ liệu ngoài / độ dài nguồn). | `memcpy_s`, kiểm tra n ≤ `sizeof(dest)` trước khi gọi | C89 |
| `memmove` | Có thể | ghi (write) | n > kích thước dest. | `memmove_s`, kiểm tra n ≤ `sizeof(dest)` trước khi gọi | C89 |
| `memset` | Có thể | ghi (write) | n > kích thước vùng nhớ s (vd `memset(p, 0, sizeof(*p) * count)` với count sai). | `memset_s`, `explicit_bzero`, kiểm tra n ≤ `sizeof(dest)` | C89 |
| `bcopy` | Có thể | ghi (write) | n > kích thước dest (chú ý: thứ tự đối số là (src, dest, n), ngược memcpy). | `memmove`, `memmove_s` | 4.3BSD / POSIX.1-2001 (LEGACY); **bị loại ở POSIX.1-2008**; Không có trên MSVC. |
| `read` | Có thể | ghi (write) | count > kích thước buf. | `read(fd, buf, sizeof buf)` | POSIX.1-2001; MSVC dùng _read. |
| `fread` | Có thể | ghi (write) | size × nmemb > kích thước ptr. | `fread(buf, 1, sizeof buf, fp)`, `fread_s` | C89; fread_s là hàm riêng của MSVC. |
| `recv` | Có thể | ghi (write) | len > kích thước buf (dữ liệu mạng do bên ngoài kiểm soát). | `recv(fd, buf, sizeof buf, flags)` | POSIX.1-2001; Windows: Winsock recv (cùng chữ ký, len là int). |

Lý do:

- **`memcpy`**: Copy đúng n byte, không biết size đích; an toàn chỉ khi n ≤ `sizeof(dest)`. SDL bổ sung vào danh sách cấm (2009). [CWE-805](https://cwe.mitre.org/data/definitions/805.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[51]](#ref-51) [[28]](#ref-28) [[13]](#ref-13)
- **`memmove`**: Như memcpy (cho phép vùng chồng lấn), không kiểm tra size đích. [CWE-805](https://cwe.mitre.org/data/definitions/805.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[52]](#ref-52) [[28]](#ref-28)
- **`memset`**: Ghi n byte, không kiểm tra kích thước vùng đích. [CWE-805](https://cwe.mitre.org/data/definitions/805.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[53]](#ref-53) [[28]](#ref-28)
- **`bcopy`**: Hàm BSD cũ tương đương memmove, không kiểm tra size đích. [CWE-805](https://cwe.mitre.org/data/definitions/805.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[54]](#ref-54) [[28]](#ref-28)
- **`read`**: Đọc tối đa count byte từ fd vào buf; tràn nếu count khai lớn hơn buf. [CWE-805](https://cwe.mitre.org/data/definitions/805.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[55]](#ref-55) [[28]](#ref-28)
- **`fread`**: Đọc size×nmemb byte vào ptr, không kiểm tra kích thước vùng đích. [CWE-805](https://cwe.mitre.org/data/definitions/805.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[56]](#ref-56) [[57]](#ref-57) [[28]](#ref-28)
- **`recv`**: Nhận tối đa len byte từ socket vào buf; tràn nếu len khai lớn hơn buf. [CWE-805](https://cwe.mitre.org/data/definitions/805.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[58]](#ref-58) [[28]](#ref-28)

### Đường dẫn (path)

| Hàm | Gây BOF? | Loại | Điều kiện | Hàm an toàn thay thế | Ghi chú availability |
|---|---|---|---|---|---|
| `getwd` | **Có** | ghi (write) | — | `getcwd` | 4.2BSD / POSIX.1-2001 (LEGACY); **bị loại ở POSIX.1-2008**; glibc đánh dấu deprecated; không có trên MSVC. |
| `realpath` | Có thể | ghi (write) | resolved_path khác NULL và buffer < PATH_MAX (hoặc PATH_MAX không xác định). Truyền NULL thì hàm tự malloc → an toàn. | `realpath(path, NULL)` rồi `free()` | POSIX.1-2001; MSVC dùng _fullpath. |

Lý do:

- **`getwd`**: Không có tham số size; mặc định buf ≥ PATH_MAX, nhưng PATH_MAX có thể không phải hằng → không đảm bảo an toàn. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-120](https://cwe.mitre.org/data/definitions/120.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[59]](#ref-59) [[8]](#ref-8)
- **`realpath`**: Bản POSIX.1-2001 'broken by design': không có cách xác định size buffer đích phù hợp. [CWE-676](https://cwe.mitre.org/data/definitions/676.html), [CWE-787](https://cwe.mitre.org/data/definitions/787.html). Nguồn: [[60]](#ref-60) [[8]](#ref-8)

## Hàm đối chứng không gây BOF

Các hàm này **chỉ đọc** bộ nhớ, không ghi vào buffer nào, nên không thể gây buffer overflow kiểu ghi. Chúng có mặt để chứng minh scanner không báo bừa và để so sánh. Nếu chuỗi thiếu `'\0'` hoặc `n` quá lớn thì chúng có thể **đọc vượt** biên (over-read, CWE-125/126): đó là lỗi khác, ngoài phạm vi báo cáo này.

| Hàm | Loại | Vì sao không gây BOF | CWE liên quan (over-read) | Nguồn |
|---|---|---|---|---|
| `strcmp` | đọc (read) | Chỉ đọc hai chuỗi để so sánh, không ghi vào buffer nào. Thiếu `'\0'` chỉ gây over-read (CWE-126), không phải BOF-write. | [CWE-126](https://cwe.mitre.org/data/definitions/126.html) | [[61]](#ref-61) [[6]](#ref-6) [[62]](#ref-62) |
| `strncmp` | đọc (read) | Chỉ đọc tối đa n ký tự để so sánh, không ghi. | [CWE-125](https://cwe.mitre.org/data/definitions/125.html) | [[63]](#ref-63) [[5]](#ref-5) |
| `strlen` | đọc (read) | Chỉ đọc tới `'\0'` để đếm độ dài, không ghi. Thiếu `'\0'` → over-read (CWE-126); có thể dùng strnlen. | [CWE-126](https://cwe.mitre.org/data/definitions/126.html) | [[64]](#ref-64) [[6]](#ref-6) [[62]](#ref-62) |
| `memcmp` | đọc (read) | Chỉ đọc n byte của hai vùng để so sánh, không ghi. n quá lớn → over-read (CWE-125), không phải BOF-write. | [CWE-125](https://cwe.mitre.org/data/definitions/125.html) | [[65]](#ref-65) [[5]](#ref-5) |

## Nguồn tham khảo

1. <a id="ref-1"></a><https://cwe.mitre.org/data/definitions/120.html>
2. <a id="ref-2"></a><https://cwe.mitre.org/data/definitions/121.html>
3. <a id="ref-3"></a><https://cwe.mitre.org/data/definitions/122.html>
4. <a id="ref-4"></a><https://cwe.mitre.org/data/definitions/787.html>
5. <a id="ref-5"></a><https://cwe.mitre.org/data/definitions/125.html>
6. <a id="ref-6"></a><https://cwe.mitre.org/data/definitions/126.html>
7. <a id="ref-7"></a><https://cwe.mitre.org/data/definitions/242.html>
8. <a id="ref-8"></a><https://cwe.mitre.org/data/definitions/676.html>
9. <a id="ref-9"></a><https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/recommendations/miscellaneous-msc/msc24-c>
10. <a id="ref-10"></a><https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/characters-and-strings-str/str31-c>
11. <a id="ref-11"></a><https://wiki.sei.cmu.edu/confluence/display/c/STR07-C.+Use+the+bounds-checking+interfaces+for+string+manipulation>
12. <a id="ref-12"></a><https://learn.microsoft.com/en-us/previous-versions/bb288454(v=msdn.10)>
13. <a id="ref-13"></a><https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/28719-banned-api-usage-use-updated-function-replacement>
14. <a id="ref-14"></a><https://www.microsoft.com/en-us/security/blog/2012/08/30/microsofts-free-security-tools-banned-h/>
15. <a id="ref-15"></a><https://man.openbsd.org/strlcpy>
16. <a id="ref-16"></a><https://www.usenix.org/legacy/event/usenix99/full_papers/millert/millert_html/index.html>
17. <a id="ref-17"></a><https://sourceware.org/bugzilla/show_bug.cgi?id=178>
18. <a id="ref-18"></a><https://pubs.opengroup.org/onlinepubs/9799919799/functions/strlcpy.html>
19. <a id="ref-19"></a><https://open-std.org/JTC1/sc22/wg14/www/docs/n1967.htm>
20. <a id="ref-20"></a><https://man7.org/linux/man-pages/man3/gets.3.html>
21. <a id="ref-21"></a><https://en.cppreference.com/w/c/io/gets>
22. <a id="ref-22"></a><https://man7.org/linux/man-pages/man3/scanf.3.html>
23. <a id="ref-23"></a><https://en.cppreference.com/w/c/io/fscanf>
24. <a id="ref-24"></a><https://man7.org/linux/man-pages/man3/sscanf.3.html>
25. <a id="ref-25"></a><https://en.cppreference.com/w/c/io/vfscanf>
26. <a id="ref-26"></a><https://man7.org/linux/man-pages/man3/fgets.3.html>
27. <a id="ref-27"></a><https://en.cppreference.com/w/c/io/fgets>
28. <a id="ref-28"></a><https://cwe.mitre.org/data/definitions/805.html>
29. <a id="ref-29"></a><https://man7.org/linux/man-pages/man3/strcpy.3.html>
30. <a id="ref-30"></a><https://man7.org/linux/man-pages/man3/stpcpy.3.html>
31. <a id="ref-31"></a><https://man7.org/linux/man-pages/man3/wcscpy.3.html>
32. <a id="ref-32"></a><https://en.cppreference.com/w/c/string/wide/wcscpy>
33. <a id="ref-33"></a><https://man7.org/linux/man-pages/man3/strncpy.3.html>
34. <a id="ref-34"></a><https://en.cppreference.com/w/c/string/byte/strncpy>
35. <a id="ref-35"></a><https://cwe.mitre.org/data/definitions/170.html>
36. <a id="ref-36"></a><https://man7.org/linux/man-pages/man3/stpncpy.3.html>
37. <a id="ref-37"></a><https://man7.org/linux/man-pages/man3/wcsncpy.3.html>
38. <a id="ref-38"></a><https://en.cppreference.com/w/c/string/wide/wcsncpy>
39. <a id="ref-39"></a><https://man7.org/linux/man-pages/man3/strcat.3.html>
40. <a id="ref-40"></a><https://man.openbsd.org/strlcat>
41. <a id="ref-41"></a><https://man7.org/linux/man-pages/man3/wcscat.3.html>
42. <a id="ref-42"></a><https://en.cppreference.com/w/c/string/wide/wcscat>
43. <a id="ref-43"></a><https://man7.org/linux/man-pages/man3/strncat.3.html>
44. <a id="ref-44"></a><https://cwe.mitre.org/data/definitions/193.html>
45. <a id="ref-45"></a><https://man7.org/linux/man-pages/man3/wcsncat.3.html>
46. <a id="ref-46"></a><https://en.cppreference.com/w/c/string/wide/wcsncat>
47. <a id="ref-47"></a><https://man7.org/linux/man-pages/man3/sprintf.3.html>
48. <a id="ref-48"></a><https://en.cppreference.com/w/c/io/fprintf>
49. <a id="ref-49"></a><https://man7.org/linux/man-pages/man3/vsprintf.3.html>
50. <a id="ref-50"></a><https://en.cppreference.com/w/c/io/vfprintf>
51. <a id="ref-51"></a><https://man7.org/linux/man-pages/man3/memcpy.3.html>
52. <a id="ref-52"></a><https://man7.org/linux/man-pages/man3/memmove.3.html>
53. <a id="ref-53"></a><https://man7.org/linux/man-pages/man3/memset.3.html>
54. <a id="ref-54"></a><https://man7.org/linux/man-pages/man3/bcopy.3.html>
55. <a id="ref-55"></a><https://man7.org/linux/man-pages/man2/read.2.html>
56. <a id="ref-56"></a><https://man7.org/linux/man-pages/man3/fread.3.html>
57. <a id="ref-57"></a><https://en.cppreference.com/w/c/io/fread>
58. <a id="ref-58"></a><https://man7.org/linux/man-pages/man2/recv.2.html>
59. <a id="ref-59"></a><https://man7.org/linux/man-pages/man3/getwd.3.html>
60. <a id="ref-60"></a><https://man7.org/linux/man-pages/man3/realpath.3.html>
61. <a id="ref-61"></a><https://man7.org/linux/man-pages/man3/strcmp.3.html>
62. <a id="ref-62"></a><https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/characters-and-strings-str/str32-c>
63. <a id="ref-63"></a><https://man7.org/linux/man-pages/man3/strncmp.3.html>
64. <a id="ref-64"></a><https://man7.org/linux/man-pages/man3/strlen.3.html>
65. <a id="ref-65"></a><https://man7.org/linux/man-pages/man3/memcmp.3.html>
