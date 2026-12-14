# Báo cáo quét buffer overflow: `samples`

> bof-check 0.1.0 · KB phiên bản 1 · 2026-12-13T17:15:55 · 4 file

## Tóm tắt

| Gây BOF? | Số lời gọi |
|---|---|
| **Có** | 12 |
| Có thể | 2 |
| Không | 10 |
| Đã bỏ qua (`bofcheck: ignore`) | 1 |
| flawfinder cũng thấy | 17 |

**Kết luận:** có 12 lời gọi mức **Có** → exit code 1.

## Danh sách lời gọi

| file:line | Hàm | Gây BOF? | Loại | Điều kiện / phân tích | Hàm thay thế | flawfinder |
|---|---|---|---|---|---|---|
| `samples/false_positive.c:25` | `strcmp` | Không | đọc (read) | Hàm chỉ đọc, không ghi vào buffer. | — | — |
| `samples/limitations.c:10` | `strcpy` | **Có** | ghi (write) | Copy tới khi gặp `'\0'` nguồn, không kiểm tra size đích. | `strlcpy`, `snprintf`, `strcpy_s` | ✔ |
| `samples/limitations.c:17` | `strcpy` | **Có** | ghi (write) | Copy tới khi gặp `'\0'` nguồn, không kiểm tra size đích. | `strlcpy`, `snprintf`, `strcpy_s` | — |
| `samples/safe.c:13` | `fgets` | Không | ghi (write) | n = 64, `msg` = 64 byte: n ≤ kích thước đích. | `fgets(buf, sizeof buf, fp)`, `getline` | — |
| `samples/safe.c:15` | `strncmp` | Không | đọc (read) | Hàm chỉ đọc, không ghi vào buffer. | — | — |
| `samples/safe.c:15` | `strlen` | Không | đọc (read) | Hàm chỉ đọc, không ghi vào buffer. | — | ✔ |
| `samples/vuln.c:15` | `gets` | **Có** | ghi (write) | Đọc stdin tới `'\n'`/EOF, không có tham số size đích; không thể dùng an toàn (CWE-242). | `fgets`, `getline`, `gets_s` | ✔ |
| `samples/vuln.c:16` | `strcpy` | **Có** | ghi (write) | Copy tới khi gặp `'\0'` nguồn, không kiểm tra size đích. | `strlcpy`, `snprintf`, `strcpy_s` | ✔ |
| `samples/vuln.c:17` | `strcat` | **Có** | ghi (write) | Nối nguồn vào sau `'\0'` của đích, không biết dung lượng còn lại của đích. | `strlcat`, `snprintf`, `strcat_s` | ✔ |
| `samples/vuln.c:18` | `sprintf` | **Có** | ghi (write) | Ghi kết quả định dạng vào buffer mà không có tham số size đích; độ dài kết quả phụ thuộc dữ liệu. | `snprintf`, `sprintf_s` | ✔ |
| `samples/vuln.c:20` | `scanf` | **Có** | ghi (write) | `%s` không có width: đọc không giới hạn vào buffer đích. | scanf với width (vd `%31s`), fgets + sscanf, `scanf_s` | ✔ |
| `samples/vuln.c:21` | `scanf` | Không | ghi (write) | `%31s`: width 31 ≤ 32 − 1 (kích thước `name`). | scanf với width (vd `%31s`), fgets + sscanf, `scanf_s` | ✔ |
| `samples/vuln.c:22` | `scanf` | **Có** | ghi (write) | `%63s` ghi tới 64 phần tử (kể cả `'\0'`) nhưng `name` chỉ có 32. | scanf với width (vd `%31s`), fgets + sscanf, `scanf_s` | ✔ |
| `samples/vuln.c:24` | `fgets` | **Có** | ghi (write) | n = 256, `line` = 64 byte: ghi tới 256 byte vào buffer 64 byte. | `fgets(buf, sizeof buf, fp)`, `getline` | — |
| `samples/vuln.c:25` | `fgets` | Không | ghi (write) | n = 64, `line` = 64 byte: n ≤ kích thước đích. | `fgets(buf, sizeof buf, fp)`, `getline` | — |
| `samples/vuln.c:26` | `read` | **Có** | ghi (write) | n = 128, `line` = 64 byte: ghi tới 128 byte vào buffer 64 byte. | `read(fd, buf, sizeof buf)` | ✔ |
| `samples/vuln.c:27` | `memcpy` | Có thể | ghi (write) | Không suy được giá trị `strlen(input)`. n > kích thước dest (n thường lấy từ dữ liệu ngoài / độ dài nguồn). | `memcpy_s`, kiểm tra n ≤ `sizeof(dest)` trước khi gọi | ✔ |
| `samples/vuln.c:27` | `strlen` | Không | đọc (read) | Hàm chỉ đọc, không ghi vào buffer. | — | ✔ |
| `samples/vuln.c:29` | `strncpy` | Có thể | ghi (write) | n = 32, `name` = 32 byte: không tràn khi copy, nhưng nguồn dài ≥ n thì đích không có `'\0'`. | `strlcpy`, `snprintf`, `strncpy_s` | ✔ |
| `samples/vuln.c:30` | `strncat` | **Có** | ghi (write) | n = 128, `out` = 128 byte: n ≥ kích thước đích, tràn kể cả khi đích đang rỗng. | `strlcat`, `strncat_s`, `snprintf` | ✔ |
| `samples/vuln.c:31` | `strncat` | Không | ghi (write) | Dùng đúng mẫu `sizeof(dest) − strlen(dest) − 1`. | `strlcat`, `strncat_s`, `snprintf` | ✔ |
| `samples/vuln.c:31` | `strlen` | Không | đọc (read) | Hàm chỉ đọc, không ghi vào buffer. | — | ✔ |
| `samples/vuln.c:34` | `memcpy` | **Có** | ghi (write) | n = 64, `heap` = 16 byte: ghi tới 64 byte vào buffer 16 byte. | `memcpy_s`, kiểm tra n ≤ `sizeof(dest)` trước khi gọi | ✔ |
| `samples/vuln.c:37` | `strcmp` | Không | đọc (read) | Hàm chỉ đọc, không ghi vào buffer. | — | — |

## Chi tiết các lời gọi có thể tràn

### `samples/limitations.c:10`: `strcpy` (**Có**)

```c
   10 | strcpy(dst, src);
```

- **Phân tích:** Copy tới khi gặp `'\0'` nguồn, không kiểm tra size đích.
- **Thay thế an toàn:** `strlcpy`, `snprintf`, `strcpy_s`
- **CWE:** CWE-676, CWE-120, CWE-787

### `samples/limitations.c:17`: `strcpy` (**Có**)

```c
   17 | COPY(a, src);
```

- **Phân tích:** Copy tới khi gặp `'\0'` nguồn, không kiểm tra size đích.
- **Thay thế an toàn:** `strlcpy`, `snprintf`, `strcpy_s`
- **CWE:** CWE-676, CWE-120, CWE-787

### `samples/vuln.c:15`: `gets` (**Có**)

```c
   15 | gets(line);                              /* true: no bound at all */
```

- **Phân tích:** Đọc stdin tới `'\n'`/EOF, không có tham số size đích; không thể dùng an toàn (CWE-242).
- **Thay thế an toàn:** `fgets`, `getline`, `gets_s`
- **CWE:** CWE-242, CWE-120, CWE-787

### `samples/vuln.c:16`: `strcpy` (**Có**)

```c
   16 | strcpy(name, input);                     /* true: no destination size */
```

- **Phân tích:** Copy tới khi gặp `'\0'` nguồn, không kiểm tra size đích.
- **Thay thế an toàn:** `strlcpy`, `snprintf`, `strcpy_s`
- **CWE:** CWE-676, CWE-120, CWE-787

### `samples/vuln.c:17`: `strcat` (**Có**)

```c
   17 | strcat(out, name);                       /* true */
```

- **Phân tích:** Nối nguồn vào sau `'\0'` của đích, không biết dung lượng còn lại của đích.
- **Thay thế an toàn:** `strlcat`, `snprintf`, `strcat_s`
- **CWE:** CWE-676, CWE-120, CWE-787

### `samples/vuln.c:18`: `sprintf` (**Có**)

```c
   18 | sprintf(out, "Hello %s", input);         /* true */
```

- **Phân tích:** Ghi kết quả định dạng vào buffer mà không có tham số size đích; độ dài kết quả phụ thuộc dữ liệu.
- **Thay thế an toàn:** `snprintf`, `sprintf_s`
- **CWE:** CWE-676, CWE-120, CWE-787

### `samples/vuln.c:20`: `scanf` (**Có**)

```c
   20 | scanf("%s", name);                       /* true: %s without width */
```

- **Phân tích:** `%s` không có width: đọc không giới hạn vào buffer đích.
- Verdict KB gốc: Có thể; đã điều chỉnh nhờ soi đối số.
- **Điều kiện tràn (KB):** Format có `%s` hoặc `%[...]` không ghi width (hoặc width > kích thước buffer − 1).
- **Thay thế an toàn:** scanf với width (vd `%31s`), fgets + sscanf, `scanf_s`
- **CWE:** CWE-676, CWE-120, CWE-787

### `samples/vuln.c:22`: `scanf` (**Có**)

```c
   22 | scanf("%63s", name);                     /* true: width 63 > name[32] - 1 */
```

- **Phân tích:** `%63s` ghi tới 64 phần tử (kể cả `'\0'`) nhưng `name` chỉ có 32.
- Verdict KB gốc: Có thể; đã điều chỉnh nhờ soi đối số.
- **Điều kiện tràn (KB):** Format có `%s` hoặc `%[...]` không ghi width (hoặc width > kích thước buffer − 1).
- **Thay thế an toàn:** scanf với width (vd `%31s`), fgets + sscanf, `scanf_s`
- **CWE:** CWE-676, CWE-120, CWE-787

### `samples/vuln.c:24`: `fgets` (**Có**)

```c
   24 | fgets(line, 256, stdin);                 /* true: 256 > sizeof line */
```

- **Phân tích:** n = 256, `line` = 64 byte: ghi tới 256 byte vào buffer 64 byte.
- Verdict KB gốc: Có thể; đã điều chỉnh nhờ soi đối số.
- **Điều kiện tràn (KB):** Tham số size lớn hơn kích thước thật của buffer (vd `fgets(buf, 256, fp)` với char buf[64]).
- **Thay thế an toàn:** `fgets(buf, sizeof buf, fp)`, `getline`
- **CWE:** CWE-805, CWE-787

### `samples/vuln.c:26`: `read` (**Có**)

```c
   26 | read(0, line, 128);                      /* true: 128 > 64 */
```

- **Phân tích:** n = 128, `line` = 64 byte: ghi tới 128 byte vào buffer 64 byte.
- Verdict KB gốc: Có thể; đã điều chỉnh nhờ soi đối số.
- **Điều kiện tràn (KB):** count > kích thước buf.
- **Thay thế an toàn:** `read(fd, buf, sizeof buf)`
- **CWE:** CWE-805, CWE-120, CWE-787

### `samples/vuln.c:27`: `memcpy` (Có thể)

```c
   27 | memcpy(out, input, strlen(input));       /* maybe: length not known */
```

- **Phân tích:** Không suy được giá trị `strlen(input)`. n > kích thước dest (n thường lấy từ dữ liệu ngoài / độ dài nguồn).
- **Điều kiện tràn (KB):** n > kích thước dest (n thường lấy từ dữ liệu ngoài / độ dài nguồn).
- **Thay thế an toàn:** `memcpy_s`, kiểm tra n ≤ `sizeof(dest)` trước khi gọi
- **CWE:** CWE-805, CWE-787

### `samples/vuln.c:29`: `strncpy` (Có thể)

```c
   29 | strncpy(name, input, sizeof name);       /* maybe: may lack '\0' */
```

- **Phân tích:** n = 32, `name` = 32 byte: không tràn khi copy, nhưng nguồn dài ≥ n thì đích không có `'\0'`.
- **Điều kiện tràn (KB):** n > `sizeof(dest)`; hoặc n = `sizeof(dest)` và nguồn dài ≥ n → đích KHÔNG kết thúc `'\0'`, gây over-read/overflow ở thao tác sau.
- **Thay thế an toàn:** `strlcpy`, `snprintf`, `strncpy_s`
- **CWE:** CWE-676, CWE-170, CWE-787

### `samples/vuln.c:30`: `strncat` (**Có**)

```c
   30 | strncat(out, input, sizeof out);         /* true: n >= sizeof out */
```

- **Phân tích:** n = 128, `out` = 128 byte: n ≥ kích thước đích, tràn kể cả khi đích đang rỗng.
- Verdict KB gốc: Có thể; đã điều chỉnh nhờ soi đối số.
- **Điều kiện tràn (KB):** n > `sizeof(dest)` − `strlen(dest)` − 1 (n là số byte TỐI ĐA nối thêm, không phải size đích; strncat luôn ghi thêm `'\0'`). Lỗi hay gặp: `strncat(d, s, sizeof d)`.
- **Thay thế an toàn:** `strlcat`, `strncat_s`, `snprintf`
- **CWE:** CWE-676, CWE-193, CWE-787

### `samples/vuln.c:34`: `memcpy` (**Có**)

```c
   34 | memcpy(heap, input, 64);                 /* true: 64 > malloc(16) */
```

- **Phân tích:** n = 64, `heap` = 16 byte: ghi tới 64 byte vào buffer 16 byte.
- Verdict KB gốc: Có thể; đã điều chỉnh nhờ soi đối số.
- **Điều kiện tràn (KB):** n > kích thước dest (n thường lấy từ dữ liệu ngoài / độ dài nguồn).
- **Thay thế an toàn:** `memcpy_s`, kiểm tra n ≤ `sizeof(dest)` trước khi gọi
- **CWE:** CWE-805, CWE-787

## Dòng đã bỏ qua

| file:line | Hàm | Gây BOF? | Lý do |
|---|---|---|---|
| `samples/false_positive.c:23` | `strcpy` | **Có** | literal "ok" fits buf[16] |

## Đối chiếu flawfinder

Chỉ flawfinder báo. Mục có hàm trong KB đáng xem lại: có thể là lời gọi qua macro/con trỏ hàm mà bofcheck bỏ sót, hoặc báo nhầm của flawfinder (vd khai báo member). Các mục còn lại (mảng `char` cố định, format string...) nằm ngoài phạm vi.

| file:line | Tên | Hàm trong KB? | Mức | Nhóm | CWE |
|---|---|---|---|---|---|
| `samples/false_positive.c:7` | `read` | **có** | 1 | buffer | CWE-120, CWE-20 |
| `samples/false_positive.c:8` | `strcpy` | **có** | 4 | buffer | CWE-120 |
| `samples/false_positive.c:17` | `char` | không | 2 | buffer | CWE-119!/CWE-120 |
| `samples/limitations.c:7` | `strcpy` | **có** | 4 | buffer | CWE-120 |
| `samples/limitations.c:14` | `char` | không | 2 | buffer | CWE-119!/CWE-120 |
| `samples/limitations.c:15` | `strcpy` | **có** | 4 | buffer | CWE-120 |
| `samples/safe.c:8` | `char` | không | 2 | buffer | CWE-119!/CWE-120 |
| `samples/safe.c:9` | `char` | không | 2 | buffer | CWE-119!/CWE-120 |
| `samples/safe.c:12` | `snprintf` | không | 0 | format | CWE-134 |
| `samples/vuln.c:11` | `char` | không | 2 | buffer | CWE-119!/CWE-120 |
| `samples/vuln.c:12` | `char` | không | 2 | buffer | CWE-119!/CWE-120 |
| `samples/vuln.c:13` | `char` | không | 2 | buffer | CWE-119!/CWE-120 |

## Ghi chú

- `samples/false_positive.c`: engine **clang**
- `samples/limitations.c`: engine **clang**
- `samples/safe.c`: engine **clang**
- `samples/vuln.c`: engine **clang**
- Verdict tra từ knowledge base (`bofcheck report`), không phụ thuộc phiên bản compiler; với nhóm *Có thể*, scanner chỉ hạ/nâng verdict khi đối số literal cho phép kết luận chắc chắn.
- **Giới hạn:** scanner bỏ sót lời gọi qua con trỏ hàm, hàm bọc tự viết, và (với engine regex) macro như `#define COPY strcpy`. Nó không chứng minh tràn thật.
