#include <string.h>

void f(char *dst, const char *src) {
    memcpy(dst, src, strlen(src));
}
