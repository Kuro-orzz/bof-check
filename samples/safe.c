/* Sample using only bounded APIs: no `true` finding, exit code 0. */
#include <stdio.h>
#include <string.h>

size_t strlcpy(char *dst, const char *src, size_t size); /* glibc >= 2.38 / BSD */

int check(const char *user, const char *input) {
    char name[32];
    char msg[64];

    strlcpy(name, input, sizeof name);
    snprintf(msg, sizeof msg, "Hello %s", name);
    if (fgets(msg, sizeof msg, stdin) == NULL)
        return -1;
    return strncmp(user, name, sizeof name) == 0 && strlen(msg) > 0;
}
