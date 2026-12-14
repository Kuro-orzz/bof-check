/* Known blind spots (see README "Giới hạn").
 * - COPY(...) is strcpy through a macro: found by the libclang engine only.
 * - copy_name() wraps strcpy: the call inside is reported, callers of the wrapper are not.
 * - fn(...) calls through a function pointer: never reported. */
#include <string.h>

#define COPY strcpy

static void copy_name(char *dst, const char *src) {
    strcpy(dst, src);
}

void use(const char *src) {
    char a[8], b[8], c[8];
    char *(*fn)(char *, const char *) = strcpy;

    COPY(a, src);
    copy_name(b, src);
    fn(c, src);
}
