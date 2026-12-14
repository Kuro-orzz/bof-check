/* Anti false-positive sample: nothing here may be reported as `true`.
 * strcpy(dst, src) and gets(buf) in this comment must be ignored. */
#include <stdio.h>
#include <string.h>

struct reader {
    int (*read)(void *ctx, char *buf, int len);   /* member named like read() */
    char *(*strcpy)(char *, const char *);
};

// gets(line); strcat(a, b);  <- line comment, ignored
char *my_strcpy(char *dst, const char *src);      /* wrapper name, not strcpy */

int demo(struct reader *r, struct reader obj, char *dst, const char *src) {
    const char *doc = "call strcpy(a, b) or gets(x) here";   /* string literal */
    char c = '(';
    char buf[16];

    r->read(NULL, buf, sizeof buf);                /* member call via -> */
    obj.read(NULL, buf, sizeof buf);               /* member call via . */
    obj.strcpy(dst, src);                          /* member call */
    my_strcpy(dst, src);                           /* different function */
    strcpy(buf, "ok"); // bofcheck: ignore - literal "ok" fits buf[16]
    puts(doc);
    return strcmp(dst, src) + c;                   /* false: read-only */
}
