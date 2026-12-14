/* Sample with dangerous calls: bofcheck must report `true` and exit non-zero.
 * Educational only: the program is never run by bof-check. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NAME_LEN 32

void greet(const char *input) {
    char name[NAME_LEN];
    char line[64];
    char out[128];

    gets(line);                              /* true: no bound at all */
    strcpy(name, input);                     /* true: no destination size */
    strcat(out, name);                       /* true */
    sprintf(out, "Hello %s", input);         /* true */

    scanf("%s", name);                       /* true: %s without width */
    scanf("%31s", name);                     /* false: width 31 fits name[32] */
    scanf("%63s", name);                     /* true: width 63 > name[32] - 1 */

    fgets(line, 256, stdin);                 /* true: 256 > sizeof line */
    fgets(line, sizeof line, stdin);         /* false */
    read(0, line, 128);                      /* true: 128 > 64 */
    memcpy(out, input, strlen(input));       /* maybe: length not known */

    strncpy(name, input, sizeof name);       /* maybe: may lack '\0' */
    strncat(out, input, sizeof out);         /* true: n >= sizeof out */
    strncat(out, input, sizeof out - strlen(out) - 1); /* false: correct idiom */

    char *heap = malloc(16);
    memcpy(heap, input, 64);                 /* true: 64 > malloc(16) */
    free(heap);

    if (strcmp(name, "admin") == 0)          /* false: read-only */
        puts(out);
}
