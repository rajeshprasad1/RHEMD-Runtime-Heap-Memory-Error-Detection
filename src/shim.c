/***************************************************************************
 * RHEMD - Runtime Heap Memory Error Detection
 *
 * shim.c - the run-time half of RHEMD, built into librhemd.so.
 *
 * scripts/hook.js points the target's GOT entries for malloc, free, memcpy,
 * strcpy and friends at the rhemd_* functions in this file. Each one checks
 * the call against memgrind's block records, reports what it finds with the
 * source line of the call, and then calls the real libc function.
 ***************************************************************************/

#define _GNU_SOURCE /* dladdr, dl_iterate_phdr, pthread_getattr_np */
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <sys/mman.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/time.h>
#include "memgrind.h"

/* the _FORTIFY_SOURCE variants */
extern void *__memcpy_chk(void *dest, const void *src, size_t n, size_t destlen);
extern void *__memmove_chk(void *dest, const void *src, size_t n, size_t destlen);
extern void *__memset_chk(void *dest, int c, size_t n, size_t destlen);
extern char *__strcpy_chk(char *dest, const char *src, size_t destlen);
extern char *__strncpy_chk(char *dest, const char *src, size_t n, size_t destlen);
extern char *__strcat_chk(char *dest, const char *src, size_t destlen);
extern void __chk_fail(void) __attribute__((noreturn));

#define EXPORT __attribute__((visibility("default")))

/*
 * One global lock. Each exported hook takes it once and drops it before
 * calling libc. The *_unlocked helpers expect the caller to hold it. It is
 * never held across anything that can enter Frida's JavaScript.
 */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
#define LOCK()   pthread_mutex_lock(&g_lock)
#define UNLOCK() pthread_mutex_unlock(&g_lock)

/* slack after every block, so small overflows do not hit glibc's headers */
#define RHEMD_REDZONE 64

typedef enum memgrind_error_detect_t error_kind_t;

/*
 * The target's line table, read once from `objdump --dwarf=decodedline` in
 * rhemd_init(). Rows from /usr/ headers are dropped so that inlined fortify
 * wrappers do not hide the caller's line.
 */
typedef struct {
    uintptr_t addr;   /* link-time address */
    int       line;   /* 0 for end of sequence */
    int       seq;
} line_row_t;

static line_row_t *g_lines;
static size_t      g_nlines;
static int         g_lines_loaded;

static uintptr_t g_main_bias, g_main_lo = UINTPTR_MAX, g_main_hi;

static int main_module_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size; (void)data;
    g_main_bias = info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD) continue;
        uintptr_t lo = info->dlpi_addr + ph->p_vaddr;
        uintptr_t hi = lo + ph->p_memsz;
        if (lo < g_main_lo) g_main_lo = lo;
        if (hi > g_main_hi) g_main_hi = hi;
    }
    return 1;   /* the first entry is the main program */
}

static int line_row_cmp(const void *pa, const void *pb) {
    const line_row_t *a = pa, *b = pb;
    if (a->addr != b->addr) return (a->addr < b->addr) ? -1 : 1;
    /* end of sequence first, so a sequence starting at the same address
       keeps its line */
    if ((a->line == 0) != (b->line == 0)) return (a->line == 0) ? -1 : 1;
    return (a->seq < b->seq) ? -1 : (a->seq > b->seq);
}

static void line_table_load_unlocked(void) {
    if (g_lines_loaded) return;
    g_lines_loaded = 1;
    dl_iterate_phdr(main_module_cb, NULL);

    char cmd[128];
    snprintf(cmd, sizeof(cmd), "objdump --dwarf=decodedline /proc/%d/exe 2>/dev/null", (int)getpid());
    FILE *p = popen(cmd, "r");
    if (!p) return;

    size_t cap = 0;
    int in_system_header = 0, seq = 0;
    char buf[1024];
    while (fgets(buf, sizeof(buf), p)) {
        size_t len = strlen(buf);
        while (len && isspace((unsigned char)buf[len - 1])) buf[--len] = '\0';
        if (len == 0) continue;

        /* a file name line, with a "CU: " prefix on some binutils */
        if (buf[len - 1] == ':' && !isspace((unsigned char)buf[0])) {
            const char *path = (strncmp(buf, "CU: ", 4) == 0) ? buf + 4 : buf;
            in_system_header = (strncmp(path, "/usr/", 5) == 0);
            continue;
        }

        /* <file> <line|-> 0x<addr> ... */
        char name[512], line_str[32];
        unsigned long addr;
        if (sscanf(buf, "%511s %31s 0x%lx", name, line_str, &addr) != 3) continue;

        int line;
        if (strcmp(line_str, "-") == 0) {
            line = 0;
        } else {
            char *end;
            long v = strtol(line_str, &end, 10);
            if (*end != '\0' || v <= 0 || v > INT_MAX) continue;
            if (in_system_header) continue;
            line = (int)v;
        }

        if (g_nlines == cap) {
            size_t new_cap = cap ? cap * 2 : 1024;
            line_row_t *grown = realloc(g_lines, new_cap * sizeof(*grown));
            if (!grown) break;
            g_lines = grown;
            cap = new_cap;
        }
        g_lines[g_nlines].addr = addr;
        g_lines[g_nlines].line = line;
        g_lines[g_nlines].seq  = seq++;
        g_nlines++;
    }
    pclose(p);

    if (g_nlines > 1) qsort(g_lines, g_nlines, sizeof(*g_lines), line_row_cmp);
}

/* returns 0 outside the main module or without debug info */
static int line_of_unlocked(void *return_address) {
    if (!return_address || g_nlines == 0) return 0;
    uintptr_t a = (uintptr_t)return_address - 1;   /* back into the call */
    if (a < g_main_lo || a >= g_main_hi) return 0;
    uintptr_t off = a - g_main_bias;

    size_t lo = 0, hi = g_nlines;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_lines[mid].addr <= off) lo = mid + 1;
        else hi = mid;
    }
    return (lo == 0) ? 0 : g_lines[lo - 1].line;
}

static void report_at_exit(int exit_code, void *unused);

/*
 * rhemd_init() is called by hook.js before the GOT is patched, and by
 * case1_direct's main(). Calling it twice is harmless.
 */
static int g_inited;

EXPORT void rhemd_init(void) {
    LOCK();
    if (!g_inited) {
        g_inited = 1;
        memgrind_mem_debug_init();
        line_table_load_unlocked();
        /* registered before main(), so it runs after the program's own
           atexit handlers */
        on_exit(report_at_exit, NULL);
    }
    UNLOCK();
}

static void report_at(error_kind_t error, void *return_address) {
    if (error == MEMGRIND_NO_ERROR) return;
    memgrind_generate_report(error, line_of_unlocked(return_address));
}

#define report_detail(error, return_address, ...) \
    memgrind_report_detail((error), line_of_unlocked(return_address), __VA_ARGS__)

/*
 * Freed blocks are quarantined: memgrind keeps the record, marked freed, and
 * the memory never goes back to glibc. That keeps stale pointers and double
 * frees detectable.
 */
static int find_block_unlocked(const void *ptr, memgrind_block_t *b) {
    return ptr != NULL && memgrind_find_block((void *)ptr, b);
}

static size_t offset_in(const memgrind_block_t *b, const void *ptr) {
    return (size_t)((const char *)ptr - (const char *)b->start);
}

static void track_alloc_unlocked(void *ptr, int size, void *caller) {
    if (!ptr || size < 0) return;
    if (memgrind_check_for_oom(size)) {
        report_detail(MEMGRIND_OOM_DETECT, caller, "allocating %d bytes", size);
    }
    memgrind_track_block(ptr, (unsigned int)size, RHEMD_REDZONE, line_of_unlocked(caller));
}

static error_kind_t track_free_unlocked(void *ptr) {
    if (!ptr) return MEMGRIND_NO_ERROR;
    return memgrind_mark_freed(ptr) ? MEMGRIND_NO_ERROR : MEMGRIND_DOUBLE_FREE_DETECT;
}

static int live_block_size_unlocked(void *ptr) {
    memgrind_block_t b;
    if (!find_block_unlocked(ptr, &b) || b.freed || b.start != ptr) return -1;
    return b.size;
}

static error_kind_t check_bounds_unlocked(const memgrind_block_t *b, const void *ptr, size_t n) {
    if (n == 0) return MEMGRIND_NO_ERROR;
    if (b->freed) return MEMGRIND_ILLEGAL_ACCESS_DETECT;
    return (offset_in(b, ptr) + n > (size_t)b->size) ? MEMGRIND_OVERRUN_DETECT : MEMGRIND_NO_ERROR;
}

/*
 * Writes are cut short at the end of the redzone, for live and freed blocks
 * alike, so glibc's metadata survives.
 */
static size_t write_limit_unlocked(const memgrind_block_t *b, const void *dest) {
    return (size_t)b->size + (size_t)b->redzone - offset_in(b, dest);
}

/* returns the write limit, or SIZE_MAX if ptr is not in a tracked block */
static size_t check_access_unlocked(const void *ptr, size_t n, int is_write, void *caller) {
    memgrind_block_t b;
    char             access[80];
    char             where[64];

    if (!find_block_unlocked(ptr, &b)) return SIZE_MAX;
    error_kind_t error = check_bounds_unlocked(&b, ptr, n);
    if (error != MEMGRIND_NO_ERROR) {
        size_t offset = offset_in(&b, ptr);
        if (offset == 0) {
            snprintf(access, sizeof(access), "%s of %zu byte%s %s",
                     is_write ? "write" : "read", n, (n == 1) ? "" : "s", is_write ? "into" : "from");
        } else {
            snprintf(access, sizeof(access), "%s of %zu byte%s at offset %zu %s",
                     is_write ? "write" : "read", n, (n == 1) ? "" : "s", offset, is_write ? "into" : "from");
        }
        if (b.freed && b.alloc_line > 0) {
            snprintf(where, sizeof(where), "a freed %d-byte block allocated at line %d", b.size, b.alloc_line);
        } else if (b.freed) {
            snprintf(where, sizeof(where), "a freed %d-byte block", b.size);
        } else if (b.alloc_line > 0) {
            snprintf(where, sizeof(where), "a %d-byte block allocated at line %d", b.size, b.alloc_line);
        } else {
            snprintf(where, sizeof(where), "a %d-byte block", b.size);
        }
        report_detail(error, caller, "%s %s", access, where);
    }
    return write_limit_unlocked(&b, ptr);
}

static void check_read(const void *ptr, size_t n, void *caller) {
    check_access_unlocked(ptr, n, 0, caller);
}

static size_t check_write(void *dest, size_t n, void *caller) {
    return check_access_unlocked(dest, n, 1, caller);
}

static size_t min_size(size_t a, size_t b) {
    return (a < b) ? a : b;
}

/*
 * Memory and string hooks. They are reached through the PLT, so
 * __builtin_return_address(0) is the target's call site.
 */

EXPORT void *rhemd_memcpy(void *dest, const void *src, size_t n) {
    void *caller = __builtin_return_address(0);
    LOCK();
    check_read(src, n, caller);
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    return memcpy(dest, src, min_size(n, limit));
}

EXPORT void *rhemd___memcpy_chk(void *dest, const void *src, size_t n, size_t destlen) {
    void *caller = __builtin_return_address(0);
    LOCK();
    check_read(src, n, caller);
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    return __memcpy_chk(dest, src, min_size(n, limit), destlen);
}

EXPORT void *rhemd_memmove(void *dest, const void *src, size_t n) {
    void *caller = __builtin_return_address(0);
    LOCK();
    check_read(src, n, caller);
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    return memmove(dest, src, min_size(n, limit));
}

EXPORT void *rhemd___memmove_chk(void *dest, const void *src, size_t n, size_t destlen) {
    void *caller = __builtin_return_address(0);
    LOCK();
    check_read(src, n, caller);
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    return __memmove_chk(dest, src, min_size(n, limit), destlen);
}

EXPORT void *rhemd_memset(void *dest, int c, size_t n) {
    void *caller = __builtin_return_address(0);
    LOCK();
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    return memset(dest, c, min_size(n, limit));
}

EXPORT void *rhemd___memset_chk(void *dest, int c, size_t n, size_t destlen) {
    void *caller = __builtin_return_address(0);
    LOCK();
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    return __memset_chk(dest, c, min_size(n, limit), destlen);
}

/* len includes the NUL. Cuts the copy at limit but always terminates. */
static void copy_string_limited(char *dest, const char *src, size_t len, size_t limit) {
    size_t n = min_size(len, limit);
    memcpy(dest, src, n - 1);
    dest[n - 1] = '\0';
}

static size_t strncpy_read_len(const char *src, size_t n) {
    size_t len = strnlen(src, n);
    return (len < n) ? len + 1 : n;
}

EXPORT char *rhemd_strcpy(char *dest, const char *src) {
    void *caller = __builtin_return_address(0);
    size_t n = strlen(src) + 1;
    LOCK();
    check_read(src, n, caller);
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    if (n <= limit) return strcpy(dest, src);
    copy_string_limited(dest, src, n, limit);
    return dest;
}

EXPORT char *rhemd___strcpy_chk(char *dest, const char *src, size_t destlen) {
    void *caller = __builtin_return_address(0);
    size_t n = strlen(src) + 1;
    LOCK();
    check_read(src, n, caller);
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    if (n <= limit) return __strcpy_chk(dest, src, destlen);
    if (n > destlen) __chk_fail();   /* as __strcpy_chk would */
    copy_string_limited(dest, src, n, limit);
    return dest;
}

EXPORT char *rhemd_strncpy(char *dest, const char *src, size_t n) {
    void *caller = __builtin_return_address(0);
    LOCK();
    check_read(src, strncpy_read_len(src, n), caller);
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    return strncpy(dest, src, min_size(n, limit));
}

EXPORT char *rhemd___strncpy_chk(char *dest, const char *src, size_t n, size_t destlen) {
    void *caller = __builtin_return_address(0);
    LOCK();
    check_read(src, strncpy_read_len(src, n), caller);
    size_t limit = check_write(dest, n, caller);
    UNLOCK();
    return __strncpy_chk(dest, src, min_size(n, limit), destlen);
}

static void strcat_limited(char *dest, const char *src, size_t dest_len, size_t n, size_t limit) {
    if (dest_len < limit) copy_string_limited(dest + dest_len, src, n, limit - dest_len);
}

EXPORT char *rhemd_strcat(char *dest, const char *src) {
    void *caller = __builtin_return_address(0);
    size_t n = strlen(src) + 1;
    size_t dest_len = strlen(dest);
    LOCK();
    check_read(src, n, caller);
    size_t limit = check_write(dest, dest_len + n, caller);
    UNLOCK();
    if (dest_len + n <= limit) return strcat(dest, src);
    strcat_limited(dest, src, dest_len, n, limit);
    return dest;
}

EXPORT char *rhemd___strcat_chk(char *dest, const char *src, size_t destlen) {
    void *caller = __builtin_return_address(0);
    size_t n = strlen(src) + 1;
    size_t dest_len = strlen(dest);
    LOCK();
    check_read(src, n, caller);
    size_t limit = check_write(dest, dest_len + n, caller);
    UNLOCK();
    if (dest_len + n > destlen) __chk_fail();
    if (dest_len + n <= limit) return __strcat_chk(dest, src, destlen);
    strcat_limited(dest, src, dest_len, n, limit);
    return dest;
}

/*
 * Read-only hooks: no write limit, only a check of what gets read. The
 * *_read_len helpers count exactly the bytes the libc call would touch.
 */
static size_t strcmp_read_len(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] == b[i] && a[i] != '\0') i++;
    return i + 1;
}

static size_t strncmp_read_len(const char *a, const char *b, size_t n) {
    size_t i = 0;
    while (i < n && a[i] == b[i] && a[i] != '\0') i++;
    return (i < n) ? i + 1 : n;
}

static size_t memchr_read_len(const void *s, int c, size_t n) {
    const unsigned char *p = s;
    unsigned char ch = (unsigned char)c;
    size_t i = 0;
    while (i < n && p[i] != ch) i++;
    return (i < n) ? i + 1 : n;
}

/* memcmp and bcmp may read all n bytes, so all n are checked */
EXPORT int rhemd_memcmp(const void *a, const void *b, size_t n) {
    void *caller = __builtin_return_address(0);
    LOCK();
    check_read(a, n, caller);
    check_read(b, n, caller);
    UNLOCK();
    return memcmp(a, b, n);
}

EXPORT int rhemd_bcmp(const void *a, const void *b, size_t n) {
    void *caller = __builtin_return_address(0);
    LOCK();
    check_read(a, n, caller);
    check_read(b, n, caller);
    UNLOCK();
    return bcmp(a, b, n);
}

EXPORT int rhemd_strcmp(const char *a, const char *b) {
    void *caller = __builtin_return_address(0);
    size_t n = strcmp_read_len(a, b);
    LOCK();
    check_read(a, n, caller);
    check_read(b, n, caller);
    UNLOCK();
    return strcmp(a, b);
}

EXPORT int rhemd_strncmp(const char *a, const char *b, size_t n) {
    void *caller = __builtin_return_address(0);
    size_t read = strncmp_read_len(a, b, n);
    LOCK();
    check_read(a, read, caller);
    check_read(b, read, caller);
    UNLOCK();
    return strncmp(a, b, n);
}

EXPORT void *rhemd_memchr(const void *s, int c, size_t n) {
    void *caller = __builtin_return_address(0);
    size_t read = memchr_read_len(s, c, n);
    LOCK();
    check_read(s, read, caller);
    UNLOCK();
    return (void *)memchr(s, c, n);
}

EXPORT size_t rhemd_strlen(const char *s) {
    void *caller = __builtin_return_address(0);
    size_t n = strlen(s) + 1;
    LOCK();
    check_read(s, n, caller);
    UNLOCK();
    return n - 1;
}

/*
 * Allocator hooks. The lock is held across the libc call, so no other thread
 * can see a block that is not tracked yet. A block of n bytes is allocated
 * as n + RHEMD_REDZONE and recorded as n.
 *
 * tracked_size() returns -1 for a size too big to track; such calls are
 * passed through unchanged.
 */
static int tracked_size(size_t n) {
    return (n <= (size_t)INT_MAX - RHEMD_REDZONE) ? (int)n : -1;
}

static void *malloc_unlocked(size_t n, void *caller) {
    int size = tracked_size(n);
    if (size < 0) return malloc(n);
    void *p = malloc((size_t)size + RHEMD_REDZONE);
    if (p) track_alloc_unlocked(p, size, caller);
    return p;
}

EXPORT void *rhemd_malloc(size_t n) {
    void *caller = __builtin_return_address(0);
    LOCK();
    void *p = malloc_unlocked(n, caller);
    UNLOCK();
    return p;
}

EXPORT void *rhemd_valloc(size_t n) {
    void *caller = __builtin_return_address(0);
    int size = tracked_size(n);
    if (size < 0) return valloc(n);
    LOCK();
    void *p = valloc((size_t)size + RHEMD_REDZONE);
    if (p) track_alloc_unlocked(p, size, caller);
    UNLOCK();
    return p;
}

EXPORT void *rhemd_calloc(size_t count, size_t each) {
    void *caller = __builtin_return_address(0);
    /* -1 when count * each overflows */
    int size = (each == 0 || count <= SIZE_MAX / each) ? tracked_size(count * each) : -1;
    if (size < 0) return calloc(count, each);
    LOCK();
    void *p = calloc(1, (size_t)size + RHEMD_REDZONE);
    if (p) track_alloc_unlocked(p, size, caller);
    UNLOCK();
    return p;
}

EXPORT int rhemd_posix_memalign(void **memptr, size_t alignment, size_t n) {
    void *caller = __builtin_return_address(0);
    int size = tracked_size(n);
    if (size < 0) return posix_memalign(memptr, alignment, n);
    LOCK();
    int ret = posix_memalign(memptr, alignment, (size_t)size + RHEMD_REDZONE);
    if (ret == 0 && *memptr) track_alloc_unlocked(*memptr, size, caller);
    UNLOCK();
    return ret;
}

/*
 * realloc is done as malloc + copy + free instead of glibc's realloc, so the
 * old address stays quarantined.
 */
EXPORT void *rhemd_realloc(void *old_ptr, size_t n) {
    void *caller = __builtin_return_address(0);
    void *p = NULL;
    memgrind_block_t old;
    LOCK();
    int known = find_block_unlocked(old_ptr, &old) && old.start == old_ptr;
    if (old_ptr == NULL) {
        p = malloc_unlocked(n, caller);
    } else if (known && !old.freed) {
        if (n > 0) {
            p = malloc_unlocked(n, caller);
            if (p == NULL) {   /* out of memory: the old block is untouched */
                UNLOCK();
                return NULL;
            }
            memcpy(p, old_ptr, min_size((size_t)old.size, n));
        }
        report_at(track_free_unlocked(old_ptr), caller);
    } else if (find_block_unlocked(old_ptr, &old) && !known) {
        /* an interior pointer: glibc would abort, so fail instead */
        report_detail(MEMGRIND_INVALID_FREE_DETECT, caller, "realloc of %p, which is %zu bytes into a %d-byte block",
                      old_ptr, offset_in(&old, old_ptr), old.size);
    } else if (known && old.freed) {
        report_detail(MEMGRIND_DOUBLE_FREE_DETECT, caller, "realloc of a block that was already freed");
        /* never hand a quarantined address back to glibc */
        if (n > 0) p = malloc_unlocked(n, caller);
    } else {
        p = realloc(old_ptr, n);   /* a buffer libc allocated itself */
    }
    UNLOCK();
    return p;
}

/* libc calls that allocate memory for the target */

EXPORT char *rhemd_strdup(const char *s) {
    void *caller = __builtin_return_address(0);
    size_t n = strlen(s) + 1;
    LOCK();
    check_read(s, n, caller);
    char *copy = malloc_unlocked(n, caller);
    UNLOCK();
    if (copy) memcpy(copy, s, n);
    return copy;
}

EXPORT char *rhemd_strndup(const char *s, size_t max) {
    void *caller = __builtin_return_address(0);
    size_t len = strnlen(s, max);
    LOCK();
    check_read(s, strncpy_read_len(s, max), caller);
    char *copy = malloc_unlocked(len + 1, caller);
    UNLOCK();
    if (copy) {
        memcpy(copy, s, len);
        copy[len] = '\0';
    }
    return copy;
}

/*
 * getline() and asprintf() buffers come from libc's own malloc, so they are
 * registered after the call, without a redzone. If libc moved the buffer,
 * the old record is dropped rather than quarantined: libc owns that memory.
 */
static void track_libc_buffer_unlocked(void *old, size_t old_size, void *now, size_t size, void *caller) {
    memgrind_block_t b;
    if (now == NULL) return;
    if (old != NULL && old != now && find_block_unlocked(old, &b) && b.start == old) {
        memgrind_forget_block(old);
    }
    if (find_block_unlocked(now, &b) && b.start == now) {
        if (old == now && size == old_size) return;
        memgrind_forget_block(now);
    }
    if (size <= (size_t)INT_MAX) {
        memgrind_track_block(now, (unsigned int)size, 0, line_of_unlocked(caller));
    }
}

EXPORT ssize_t rhemd_getdelim(char **lineptr, size_t *n, int delim, FILE *stream) {
    void *caller = __builtin_return_address(0);
    char *old = *lineptr;
    size_t old_size = *n;
    /* not under the lock: it may wait for input */
    ssize_t len = getdelim(lineptr, n, delim, stream);
    LOCK();
    track_libc_buffer_unlocked(old, old_size, *lineptr, *n, caller);
    UNLOCK();
    return len;
}

EXPORT ssize_t rhemd_getline(char **lineptr, size_t *n, FILE *stream) {
    void *caller = __builtin_return_address(0);
    char *old = *lineptr;
    size_t old_size = *n;
    ssize_t len = getline(lineptr, n, stream);
    LOCK();
    track_libc_buffer_unlocked(old, old_size, *lineptr, *n, caller);
    UNLOCK();
    return len;
}

static int track_asprintf(char **strp, int len, void *caller) {
    if (len >= 0) {
        LOCK();
        track_libc_buffer_unlocked(NULL, 0, *strp, (size_t)len + 1, caller);
        UNLOCK();
    }
    return len;
}

EXPORT int rhemd_vasprintf(char **strp, const char *format, va_list args) {
    void *caller = __builtin_return_address(0);
    return track_asprintf(strp, vasprintf(strp, format, args), caller);
}

EXPORT int rhemd_asprintf(char **strp, const char *format, ...) {
    void *caller = __builtin_return_address(0);
    va_list args;
    va_start(args, format);
    int len = vasprintf(strp, format, args);
    va_end(args);
    return track_asprintf(strp, len, caller);
}

/*
 * Each thread's stack bounds, looked up on first use. On the main thread,
 * pthread_getattr_np() reads /proc/self/maps.
 */
static __thread char *t_stack_lo, *t_stack_hi;

static int on_my_stack(void *p) {
    if (t_stack_hi == NULL) {
        pthread_attr_t attr;
        void *stack;
        size_t stack_size;
        if (pthread_getattr_np(pthread_self(), &attr) != 0) return 0;
        if (pthread_attr_getstack(&attr, &stack, &stack_size) == 0) {
            t_stack_lo = stack;
            t_stack_hi = (char *)stack + stack_size;
        }
        pthread_attr_destroy(&attr);
    }
    return (char *)p >= t_stack_lo && (char *)p < t_stack_hi;
}

/* true if p is mapped, and is neither on the stack nor in a loaded image */
static int could_be_heap(void *p) {
    int saved_errno = errno;
    int heap = 1;
    Dl_info info;
    uintptr_t page = (uintptr_t)p & ~((uintptr_t)sysconf(_SC_PAGESIZE) - 1);

    if (on_my_stack(p)) {
        heap = 0;
    } else if (dladdr(p, &info) && info.dli_fbase) {
        heap = 0;
    } else if (msync((void *)page, 1, MS_ASYNC) != 0 && errno == ENOMEM) {
        heap = 0;
    }
    errno = saved_errno;
    return heap;
}

EXPORT void rhemd_free(void *p) {
    if (!p) return;
    void *caller = __builtin_return_address(0);
    int belongs_to_libc = 0;
    memgrind_block_t b;
    LOCK();
    int known = find_block_unlocked(p, &b) && b.start == p;
    if (known && !b.freed) {
        /* quarantined, not passed to glibc */
        report_at(track_free_unlocked(p), caller);
    } else if (known && b.freed) {
        report_detail(MEMGRIND_DOUBLE_FREE_DETECT, caller, "this block was already freed");
    } else if (find_block_unlocked(p, &b)) {
        /* an interior pointer: swallowed, so glibc does not abort */
        if (b.alloc_line > 0) {
            report_detail(MEMGRIND_INVALID_FREE_DETECT, caller, "%p is %zu bytes into a %d-byte block allocated at line %d",
                          p, offset_in(&b, p), b.size, b.alloc_line);
        } else {
            report_detail(MEMGRIND_INVALID_FREE_DETECT, caller, "%p is %zu bytes into a %d-byte block",
                          p, offset_in(&b, p), b.size);
        }
    } else if (could_be_heap(p)) {
        /* libc's own allocation: freed after unlocking */
        belongs_to_libc = 1;
    } else {
        /* stack, global or fake chunk: it never reaches glibc's free list */
        report_detail(MEMGRIND_INVALID_FREE_DETECT, caller, "%p is not heap memory", p);
    }
    UNLOCK();
    if (belongs_to_libc) free(p);
}

/* payload dump, when a tracked block is made executable */

#define PAYLOAD_DUMP_MAX 256
#define PAYLOAD_FILE "memgrind-payload.log"

/* the same layout as Frida's hexdump(..., { header: true, ansi: false }) */
static void hexdump(FILE *out, const unsigned char *bytes, size_t len) {
    fprintf(out, "          ");
    for (int i = 0; i < 16; i++) fprintf(out, " %X ", i);
    fprintf(out, " 0123456789ABCDEF");
    for (size_t row = 0; row < len; row += 16) {
        fprintf(out, "\n%08zx  ", row);
        for (size_t i = row; i < row + 16; i++) {
            if (i < len) fprintf(out, "%02x ", bytes[i]);
            else fprintf(out, "   ");
        }
        fprintf(out, " ");
        for (size_t i = row; i < row + 16 && i < len; i++) {
            fprintf(out, "%c", (bytes[i] >= 0x20 && bytes[i] < 0x7f) ? bytes[i] : '.');
        }
    }
}

static void print_payload(FILE *out, void *addr, int size, int line) {
    static const char bar[] = "=========================================================";
    size_t len = (size < PAYLOAD_DUMP_MAX) ? (size_t)size : PAYLOAD_DUMP_MAX;
    fprintf(out, "%s\n[*] PAYLOAD EXTRACTION (MPROTECT) %p, %d bytes, Line No %d\n%s\n",
            bar, addr, size, line, bar);
    hexdump(out, addr, len);
    fprintf(out, "\n%s\n", bar);
}

/*
 * Writes to stderr and to PAYLOAD_FILE, in case the process dies right
 * after mprotect(). The file is emptied by the first dump of a run.
 */
static void dump_payload(void *addr, int size, int line) {
    static int file_started;
    fprintf(stderr, "\n");
    print_payload(stderr, addr, size, line);
    fprintf(stderr, "\n");
    FILE *f = fopen(PAYLOAD_FILE, file_started ? "a" : "w");
    file_started = 1;
    if (f) {
        print_payload(f, addr, size, line);
        fprintf(f, "\n");
        fclose(f);
    }
}

EXPORT int rhemd_mprotect(void *addr, size_t len, int prot) {
    if (prot & PROT_EXEC) {
        void *caller = __builtin_return_address(0);
        LOCK();
        int size = live_block_size_unlocked(addr);
        if (size > 0) dump_payload(addr, size, line_of_unlocked(caller));
        UNLOCK();
    }
    return mprotect(addr, len, prot);
}

/* written once per process; case1_direct also calls it itself */
static int g_reported;

EXPORT void rhemd_generate_report(int exit_code) {
    LOCK();
    if (!g_reported) {
        g_reported = 1;
        memgrind_mem_debug_exit(exit_code);
    }
    UNLOCK();
}

static void report_at_exit(int exit_code, void *unused) {
    (void)unused;
    rhemd_generate_report(exit_code);
}
