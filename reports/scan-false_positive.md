# Báo cáo quét buffer overflow: `samples/false_positive.c`

> bof-check 0.1.0 · KB phiên bản 1 · 2026-12-13T17:15:57 · 1 file

## Tóm tắt

| Gây BOF? | Số lời gọi |
|---|---|
| **Có** | 0 |
| Có thể | 0 |
| Không | 1 |
| Đã bỏ qua (`bofcheck: ignore`) | 1 |

**Kết luận:** không có lời gọi mức **Có** → exit code 0. Lưu ý: *không báo ≠ an toàn* (xem Giới hạn).

## Danh sách lời gọi

| file:line | Hàm | Gây BOF? | Loại | Điều kiện / phân tích | Hàm thay thế |
|---|---|---|---|---|---|
| `samples/false_positive.c:25` | `strcmp` | Không | đọc (read) | Hàm chỉ đọc, không ghi vào buffer. | — |

## Dòng đã bỏ qua

| file:line | Hàm | Gây BOF? | Lý do |
|---|---|---|---|
| `samples/false_positive.c:23` | `strcpy` | **Có** | literal "ok" fits buf[16] |

## Ghi chú

- `samples/false_positive.c`: engine **clang**
- Verdict tra từ knowledge base (`bofcheck report`), không phụ thuộc phiên bản compiler; với nhóm *Có thể*, scanner chỉ hạ/nâng verdict khi đối số literal cho phép kết luận chắc chắn.
- **Giới hạn:** scanner bỏ sót lời gọi qua con trỏ hàm, hàm bọc tự viết, và (với engine regex) macro như `#define COPY strcpy`. Nó không chứng minh tràn thật.
