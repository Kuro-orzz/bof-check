#include <stdio.h>
#include <string.h>

/* strcpy(a, b); gets(buf); */
struct io { int (*read)(int fd, char *buf, int n); };

int f(struct io obj, struct io *p, const char *a) {
    char buf[8];
    const char *s = "strcpy(buf, a) and \"gets(buf)\"";   // strcat(x, y)
    char q = '(';
    obj.read(0, buf, 99);
    p->read(0, buf, 99);
    strcpy(buf, "ok"); // bofcheck: ignore - literal fits
    return strcmp(a, s) + q;
}
