/* Read-hook test with plain libc calls, run under Frida and hook.js.
   Expected in memgrind.log: 9 "Memory Overrun", 3 "Illegal Access" and
   3 leaks (a, b and s). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char *a = malloc(16); memset(a, 'A', 16);   /* equal, non-terminated */
    char *b = malloc(16); memset(b, 'A', 16);

    /* out-of-bounds reads -> OVERRUN (both operands on 2-sided calls) */
    volatile int sink = 0;
    sink += memcmp (a, b, 64);   /* 2 */
    sink += bcmp   (a, b, 64);   /* 2 */
    sink += strncmp(a, b, 64);   /* 2 */
    sink += (memchr(a, 'Z', 64) != NULL);  /* 1 */
    sink += memcmp (a, b, 17);   /* 2  (off-by-one boundary) */

    /* use-after-free reads -> ILLEGAL ACCESS */
    char *f1 = malloc(32); strcpy(f1, "tok"); free(f1);
    sink += strcmp(f1, "tok");                 /* 1 */
    char *f2 = malloc(32); strcpy(f2, "key"); free(f2);
    sink += (memchr(f2, 'k', 32) != NULL);     /* 1 */
    char *f3 = malloc(32); strcpy(f3, "abc"); free(f3);
    sink += (int)strlen(f3);                   /* 1 */

    /* must stay SILENT */
    sink += memcmp(a, b, 16);
    sink += (memchr(a, 'A', 16) != NULL);
    char *s = malloc(16); strcpy(s, "hello");
    sink += strcmp(s, "hello");
    sink += (int)strlen(s);

    printf("done (%d)\n", sink);
    return 0;
}
