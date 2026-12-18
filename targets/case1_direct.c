/* Case-1 read-hook test, direct-entry (no Frida needed): calls the rhemd_*
   exports the same way hook.js's GOT redirect would. Each block below is one
   assertion about what memgrind should (or must NOT) report. */
#include <stdio.h>
#include <string.h>
extern void  rhemd_init(void);
extern void  rhemd_generate_report(int);
extern void *rhemd_malloc(size_t);
extern void  rhemd_free(void*);
extern int   rhemd_memcmp(const void*, const void*, size_t);
extern int   rhemd_bcmp(const void*, const void*, size_t);
extern int   rhemd_strcmp(const char*, const char*);
extern int   rhemd_strncmp(const char*, const char*, size_t);
extern void *rhemd_memchr(const void*, int, size_t);
extern size_t rhemd_strlen(const char*);

/* every block gets RHEMD_REDZONE (64) bytes of slack after it */
int main(void) {
    rhemd_init();


    char *a = rhemd_malloc(16); memset(a, 'A', 16);   /* no NUL */
    char *b = rhemd_malloc(16); memset(b, 'A', 16);

    /* ---- POSITIVE: out-of-bounds reads (expect OVERRUN) ---- */
    rhemd_memcmp (a, b, 64);     /* +2 overrun (both operands) */
    rhemd_bcmp   (a, b, 64);     /* +2 overrun */
    rhemd_strncmp(a, b, 64);     /* +2 overrun, scans past 16 */
    rhemd_memchr (a, 'Z', 64);   /* +1 overrun ('Z' absent -> scans all 64) */
    rhemd_memcmp (a, b, 17);     /* +2 overrun, off by one */
    /* subtotal: 9 overruns */

    /* ---- POSITIVE: use-after-free reads (expect ILLEGAL ACCESS) ---- */
    char *f1 = rhemd_malloc(32); strcpy(f1, "tok"); rhemd_free(f1);
    rhemd_strcmp (f1, "tok");    /* +1 illegal (literal operand is skipped) */
    char *f2 = rhemd_malloc(32); strcpy(f2, "key"); rhemd_free(f2);
    rhemd_memchr (f2, 'k', 32);  /* +1 illegal */
    char *f3 = rhemd_malloc(32); strcpy(f3, "abc"); rhemd_free(f3);
    rhemd_strlen (f3);           /* +1 illegal */
    /* subtotal: 3 illegal access */

    /* ---- NEGATIVE: must stay SILENT (no report) ---- */
    rhemd_memcmp (a, b, 16);     /* exact fit */
    rhemd_memchr (a, 'A', 16);   /* match at index 0 -> reads 1 byte, not 16 */
    char *s = rhemd_malloc(16); strcpy(s, "hello");   /* terminated */
    rhemd_strcmp (s, "hello");   /* both terminated within bounds */
    rhemd_strlen (s);            /* terminated within bounds */

    rhemd_generate_report(0);
    return 0;
}
