# Khả dụng của hàm theo compiler / libc

> Sinh bởi `bofcheck availability` lúc 2026-12-13T17:48:56. Bảng này chỉ trả lời *hàm còn khai báo/link được không*; **không** ảnh hưởng verdict gây BOF trong `reports/bof-functions.md`.

## Môi trường đo

| Toolchain | Compiler | libc / target |
|---|---|---|
| `local:gcc` | gcc.EXE (MinGW-W64 x86_64-ucrt-posix-seh, built by Brecht Sanders, r1) 15.1.0 | x86_64-w64-mingw32 |
| `gcc:9` | gcc (GCC) 9.5.0 | ldd (Debian GLIBC 2.31-13+deb11u9) 2.31 |
| `gcc:11` | gcc (GCC) 11.5.0 | ldd (Debian GLIBC 2.31-13+deb11u10) 2.31 |
| `gcc:13` | gcc (GCC) 13.5.0 | ldd (Debian GLIBC 2.36-9+deb12u14) 2.36 |
| `gcc:14` | gcc (GCC) 14.4.0 | ldd (Debian GLIBC 2.41-12+deb13u5) 2.41 |
| `silkeh/clang:14` | Debian clang version 14.0.6 | ldd (Debian GLIBC 2.31-13+deb11u14) 2.31 |
| `silkeh/clang:17` | Debian clang version 17.0.6 (++20231208085813+6009708b4367-1~exp1~20231208085906.81) | ldd (Debian GLIBC 2.36-9+deb12u14) 2.36 |
| `silkeh/clang:18` | Debian clang version 18.1.8 (++20240731024826+3b5b5c1ec4a3-1~exp1~20240731144843.145) | ldd (Debian GLIBC 2.36-9+deb12u14) 2.36 |

## Cách đo

- **Khai báo:** compile `-std=c11 -c -Werror=implicit-function-declaration`, không cờ hardening. Snippet có `#define _DEFAULT_SOURCE` để thấy cả hàm POSIX/BSD; hàm Annex K có thêm `__STDC_WANT_LIB_EXT1__ 1`.
- **Link:** build thử `-std=gnu11 -fno-builtin` (cho phép khai báo ngầm) để xem libc còn export symbol không và linker có cảnh báo không.
- `ok`: khai báo, không cảnh báo. `deprecated`: khai báo nhưng compiler hoặc linker cảnh báo. `unavailable`: header không khai báo dưới `-std=c11`. **†** = không khai báo nhưng **vẫn link được** (symbol còn giữ để tương thích ngược).
- Khả dụng phụ thuộc **header + libc đi kèm image** nhiều hơn phiên bản compiler: xem cột libc ở trên.

## Mốc thay đổi

- `strlcpy`: unavailable ở `gcc:13` → **ok** ở `gcc:14` (libc: glibc 2.36 → glibc 2.41)
- `strlcat`: unavailable ở `gcc:13` → **ok** ở `gcc:14` (libc: glibc 2.36 → glibc 2.41)
- `wcslcpy`: unavailable ở `gcc:13` → **ok** ở `gcc:14` (libc: glibc 2.36 → glibc 2.41)

## Hàm trong knowledge base

| Hàm | Gây BOF? | `local:gcc` | `gcc:9` | `gcc:11` | `gcc:13` | `gcc:14` | `silkeh/clang:14` | `silkeh/clang:17` | `silkeh/clang:18` |
|---|---|---|---|---|---|---|---|---|---|
| `gets` | true | ok | **unavailable** † | **unavailable** † | **unavailable** † | **unavailable** † | **unavailable** † | **unavailable** † | **unavailable** † |
| `scanf` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `fscanf` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `sscanf` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `vscanf` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `vfscanf` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `vsscanf` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `fgets` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `strcpy` | true | ok | ok | ok | ok | ok | ok | ok | ok |
| `stpcpy` | true | **unavailable** | ok | ok | ok | ok | ok | ok | ok |
| `wcscpy` | true | ok | ok | ok | ok | ok | ok | ok | ok |
| `strncpy` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `stpncpy` | maybe | **unavailable** | ok | ok | ok | ok | ok | ok | ok |
| `wcsncpy` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `strcat` | true | ok | ok | ok | ok | ok | ok | ok | ok |
| `wcscat` | true | ok | ok | ok | ok | ok | ok | ok | ok |
| `strncat` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `wcsncat` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `sprintf` | true | ok | ok | ok | ok | ok | ok | ok | ok |
| `vsprintf` | true | ok | ok | ok | ok | ok | ok | ok | ok |
| `memcpy` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `memmove` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `memset` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `bcopy` | maybe | **unavailable** | ok | ok | ok | ok | ok | ok | ok |
| `read` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `fread` | maybe | ok | ok | ok | ok | ok | ok | ok | ok |
| `recv` | maybe | **unavailable** | ok | ok | ok | ok | ok | ok | ok |
| `getwd` | true | **unavailable** | **deprecated** | **deprecated** | **deprecated** | **deprecated** | **deprecated** | **deprecated** | **deprecated** |
| `realpath` | maybe | **unavailable** | ok | ok | ok | ok | ok | ok | ok |
| `strcmp` | false | ok | ok | ok | ok | ok | ok | ok | ok |
| `strncmp` | false | ok | ok | ok | ok | ok | ok | ok | ok |
| `strlen` | false | ok | ok | ok | ok | ok | ok | ok | ok |
| `memcmp` | false | ok | ok | ok | ok | ok | ok | ok | ok |

## Hàm thay thế an toàn

| Hàm | `local:gcc` | `gcc:9` | `gcc:11` | `gcc:13` | `gcc:14` | `silkeh/clang:14` | `silkeh/clang:17` | `silkeh/clang:18` |
|---|---|---|---|---|---|---|---|---|
| `strlcpy` | **unavailable** | **unavailable** | **unavailable** | **unavailable** | ok | **unavailable** | **unavailable** | **unavailable** |
| `strlcat` | **unavailable** | **unavailable** | **unavailable** | **unavailable** | ok | **unavailable** | **unavailable** | **unavailable** |
| `wcslcpy` | **unavailable** | **unavailable** | **unavailable** | **unavailable** | ok | **unavailable** | **unavailable** | **unavailable** |
| `snprintf` | ok | ok | ok | ok | ok | ok | ok | ok |
| `getline` | **unavailable** | ok | ok | ok | ok | ok | ok | ok |
| `strcpy_s` | ok | **unavailable** | **unavailable** | **unavailable** | **unavailable** | **unavailable** | **unavailable** | **unavailable** |
| `gets_s` | ok | **unavailable** | **unavailable** | **unavailable** | **unavailable** | **unavailable** | **unavailable** | **unavailable** |
| `memcpy_s` | ok | **unavailable** | **unavailable** | **unavailable** | **unavailable** | **unavailable** | **unavailable** | **unavailable** |

## Cảnh báo của linker

- `gets` @ `gcc:9`: linker cảnh báo *the `gets' function is dangerous and should not be used.*
- `gets` @ `gcc:11`: linker cảnh báo *the `gets' function is dangerous and should not be used.*
- `gets` @ `gcc:13`: linker cảnh báo *the `gets' function is dangerous and should not be used.*
- `gets` @ `gcc:14`: linker cảnh báo *the `gets' function is dangerous and should not be used.*
- `gets` @ `silkeh/clang:14`: linker cảnh báo *the `gets' function is dangerous and should not be used.*
- `gets` @ `silkeh/clang:17`: linker cảnh báo *the `gets' function is dangerous and should not be used.*
- `gets` @ `silkeh/clang:18`: linker cảnh báo *the `gets' function is dangerous and should not be used.*
- `getwd` @ `gcc:9`: linker cảnh báo *the `getwd' function is dangerous and should not be used.*
- `getwd` @ `gcc:11`: linker cảnh báo *the `getwd' function is dangerous and should not be used.*
- `getwd` @ `gcc:13`: linker cảnh báo *the `getwd' function is dangerous and should not be used.*
- `getwd` @ `gcc:14`: linker cảnh báo *the `getwd' function is dangerous and should not be used.*
- `getwd` @ `silkeh/clang:14`: linker cảnh báo *the `getwd' function is dangerous and should not be used.*
- `getwd` @ `silkeh/clang:17`: linker cảnh báo *the `getwd' function is dangerous and should not be used.*
- `getwd` @ `silkeh/clang:18`: linker cảnh báo *the `getwd' function is dangerous and should not be used.*
