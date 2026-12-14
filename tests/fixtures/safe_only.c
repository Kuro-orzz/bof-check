#include <stdio.h>
#include <string.h>

size_t strlcpy(char *dst, const char *src, size_t size);

int f(const char *a, const char *src) {
    char buf[16];
    strlcpy(buf, src, sizeof buf);
    snprintf(buf, sizeof buf, "%s", src);
    return strncmp(a, buf, sizeof buf);
}
