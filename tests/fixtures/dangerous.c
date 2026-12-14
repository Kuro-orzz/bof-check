#include <stdio.h>
#include <string.h>

void f(const char *src) {
    char buf[16];
    gets(buf);
    strcpy(buf, src);
}
