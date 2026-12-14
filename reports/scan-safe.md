# Báo cáo quét buffer overflow: `samples/safe.c`

> bof-check 0.1.0 · KB phiên bản 1 · 2026-12-13T17:15:57 · 1 file

## Tóm tắt

| Gây BOF? | Số lời gọi |
|---|---|
| **Có** | 0 |
| Có thể | 0 |
| Không | 3 |
| Đã bỏ qua (`bofcheck: ignore`) | 0 |

**Kết luận:** không có lời gọi mức **Có** → exit code 0. Lưu ý: *không báo ≠ an toàn* (xem Giới hạn).

## Danh sách lời gọi

| file:line | Hàm | Gây BOF? | Loại | Điều kiện / phân tích | Hàm thay thế |
|---|---|---|---|---|---|
| `samples/safe.c:13` | `fgets` | Không | ghi (write) | n = 64, `msg` = 64 byte: n ≤ kích thước đích. | `fgets(buf, sizeof buf, fp)`, `getline` |
| `samples/safe.c:15` | `strncmp` | Không | đọc (read) | Hàm chỉ đọc, không ghi vào buffer. | — |
| `samples/safe.c:15` | `strlen` | Không | đọc (read) | Hàm chỉ đọc, không ghi vào buffer. | — |

## Ghi chú

- `samples/safe.c`: engine **clang**
- Verdict tra từ knowledge base (`bofcheck report`), không phụ thuộc phiên bản compiler; với nhóm *Có thể*, scanner chỉ hạ/nâng verdict khi đối số literal cho phép kết luận chắc chắn.
- **Giới hạn:** scanner bỏ sót lời gọi qua con trỏ hàm, hàm bọc tự viết, và (với engine regex) macro như `#define COPY strcpy`. Nó không chứng minh tràn thật.
