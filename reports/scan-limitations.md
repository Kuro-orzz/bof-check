# Báo cáo quét buffer overflow: `samples/limitations.c`

> bof-check 0.1.0 · KB phiên bản 1 · 2026-12-13T17:15:57 · 1 file

## Tóm tắt

| Gây BOF? | Số lời gọi |
|---|---|
| **Có** | 2 |
| Có thể | 0 |
| Không | 0 |
| Đã bỏ qua (`bofcheck: ignore`) | 0 |

**Kết luận:** có 2 lời gọi mức **Có** → exit code 1.

## Danh sách lời gọi

| file:line | Hàm | Gây BOF? | Loại | Điều kiện / phân tích | Hàm thay thế |
|---|---|---|---|---|---|
| `samples/limitations.c:10` | `strcpy` | **Có** | ghi (write) | Copy tới khi gặp `'\0'` nguồn, không kiểm tra size đích. | `strlcpy`, `snprintf`, `strcpy_s` |
| `samples/limitations.c:17` | `strcpy` | **Có** | ghi (write) | Copy tới khi gặp `'\0'` nguồn, không kiểm tra size đích. | `strlcpy`, `snprintf`, `strcpy_s` |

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

## Ghi chú

- `samples/limitations.c`: engine **clang**
- Verdict tra từ knowledge base (`bofcheck report`), không phụ thuộc phiên bản compiler; với nhóm *Có thể*, scanner chỉ hạ/nâng verdict khi đối số literal cho phép kết luận chắc chắn.
- **Giới hạn:** scanner bỏ sót lời gọi qua con trỏ hàm, hàm bọc tự viết, và (với engine regex) macro như `#define COPY strcpy`. Nó không chứng minh tràn thật.
