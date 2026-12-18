/***************************************************************************
 * RHEMD - Runtime Heap Memory Error Detection
 *
 * memgrind.c - keeps one record per heap block the program allocated,
 * answers questions about them (how big is it, is it freed, is this access
 * out of bounds) and writes the report.
 *
 * The records live in a hash table: an array of lists, one per bucket. A
 * block's bucket comes from its address (bucket_of), so finding a block
 * means walking one short list (find_link).
 ***************************************************************************/

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "memgrind.h"

#define MEMGRIND_INFO 0x03
#define MEMGRIND_DEBUG 0x04
#define MEMGRIND_OUTPUT 0x02
#define MEMGRIND_SNAPSHOT 0x01
#define MEMGRIND_LOG_FILE "memgrind-debug.log"
#define MEMGRIND_OUT_FILE "memgrind.log"
#define MEMGRIND_SNAPSHOT_FILE "memgrind-snap.log"

/*
 * The most detailed level written to memgrind-debug.log. MEMGRIND_OUTPUT
 * writes no debug file at all; raise it to MEMGRIND_INFO or MEMGRIND_DEBUG
 * for memgrind's internal traces. The report always goes to memgrind.log.
 */
static int g_log_level = MEMGRIND_OUTPUT;

/*
 * The open log files. Each one is opened, and emptied, the first time a run
 * writes to it, and then kept open.
 */
static FILE *g_out_file, *g_debug_file, *g_snapshot_file;

/*
 * log_file() returns the open file for verbose_level, opening it if needed.
 * Returns NULL if this level is not written (debug traces above
 * g_log_level) or the file cannot be opened.
 */
static FILE *log_file(int verbose_level)
{
    FILE      **file;
    const char *name;

    if (verbose_level == MEMGRIND_OUTPUT) {
        file = &g_out_file;      name = MEMGRIND_OUT_FILE;
    } else if (verbose_level == MEMGRIND_SNAPSHOT) {
        file = &g_snapshot_file; name = MEMGRIND_SNAPSHOT_FILE;
    } else if (verbose_level <= g_log_level) {
        file = &g_debug_file;    name = MEMGRIND_LOG_FILE;
    } else {
        return NULL;
    }
    if (*file == NULL) {
        static int warned;
        *file = fopen(name, "w");
        if (*file == NULL) {
            if (!warned) {
                fprintf(stderr, "memgrind: can't write %s: %s\n", name, strerror(errno));
                warned = 1;
            }
            return NULL;
        }
        /* line buffered, so the report survives a crash right after */
        setvbuf(*file, NULL, _IOLBF, 0);
    }
    return *file;
}

/*
 * memgrind_log() is printf for memgrind's logs. MEMGRIND_OUTPUT goes to
 * memgrind.log, MEMGRIND_SNAPSHOT to memgrind-snap.log, and MEMGRIND_INFO
 * and MEMGRIND_DEBUG to memgrind-debug.log when g_log_level allows it.
 */
static void memgrind_log(int verbose_level, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

static void memgrind_log(int verbose_level, const char *format, ...)
{
    va_list args;
    FILE   *fp = log_file(verbose_level);

    if (fp == NULL) {
        return;
    }
    if (verbose_level == MEMGRIND_INFO) {
        fprintf(fp, "[INFO] ");
    } else if (verbose_level == MEMGRIND_DEBUG) {
        fprintf(fp, "[DEBUG] ");
    }
    va_start(args, format);
    vfprintf(fp, format, args);
    va_end(args);
}

#define DEFAULT_ALIAS_COUNT 5     /* alias names a record remembers */

/*
 * One record per block, or per pointer made by pointer arithmetic (see
 * memgrind_update_sym_table).
 */
typedef struct symbol_desc {
    /* 1 = made by MEMGRIND_ALLOC_MEM (or malloc at run time),
       2 = made by MEMGRIND_REALLOC_MEM (or realloc),
       0 = made by pointer arithmetic (MEMGRIND_UPDATE_SYM_TABLE) */
    unsigned char created_via_malloc;
    unsigned char at_runtime;               /* 1 = registered by src/shim.c */
    /* 1 = the program freed this block but the record stays (the
       quarantine), so later accesses and frees through it are caught */
    unsigned char freed;
    /* the macros' names, NULL for blocks registered at run time */
    char         *variable_name;
    char         *variable_type;
    unsigned long base_address;             /* where the block starts */
    unsigned int  symbol_hit_cnt;           /* accesses checked through it */
    unsigned int  no_of_allocated_elms;     /* elements up to the end */
    int           no_of_elms_following_me;  /* elements before base_address */
    unsigned int  size_of_each_elm;         /* bytes per element */
    unsigned int  no_of_aliases;            /* other names for the block */
    char         *alias_names[DEFAULT_ALIAS_COUNT];
    int           alloc_line;               /* allocating line, 0 if unknown */
    int           redzone;                  /* hidden slack after the block */
    struct symbol_desc *next;               /* next record in the bucket */
} symbol_desc_t;

/*
 * The hash table: one list of records per bucket. Freed blocks keep their
 * record for the whole run, so there are many buckets to keep lists short.
 */
#define NUM_BUCKETS 65536
static symbol_desc_t *g_buckets[NUM_BUCKETS];

/*
 * malloc() returns addresses that are multiples of 16, so the lowest 4 bits
 * are shifted away before picking a bucket.
 */
static unsigned int bucket_of(const void *ptr)
{
    return (unsigned int)(((uintptr_t)ptr >> 4) % NUM_BUCKETS);
}

/*
 * find_link() returns the link that points at the first record for ptr, or
 * at the NULL ending its bucket's list. Returning the link rather than the
 * record lets the caller unlink it: *link = record->next.
 */
static symbol_desc_t **find_link(const void *ptr)
{
    symbol_desc_t **link = &g_buckets[bucket_of(ptr)];
    while (*link != NULL && (*link)->base_address != (unsigned long)ptr) {
        link = &(*link)->next;
    }
    return link;
}

/* the first record for ptr, or NULL */
static symbol_desc_t *find_record(const void *ptr)
{
    return *find_link(ptr);
}

/* a name to compare or print: "" for a block without one */
static const char *name_of(const char *name)
{
    return (name != NULL) ? name : "";
}

/* statistics for the report */
typedef struct mem_debug_stat {
    int64_t       max_heap_mem_consumed;   /* bytes of records held now */
    unsigned int  no_of_symbols_seen;      /* blocks allocated */
    unsigned int  no_of_symbols_live;      /* blocks not freed yet */
    unsigned int  avg_symbol_hit_ratio;    /* checked accesses, all blocks */
    unsigned int  avg_no_of_aliases;       /* alias names, all blocks */
} mem_debug_stat_t;

static mem_debug_stat_t g_mem_debug_info;

/*
 * new_record() adds a record for ptr at the end of its bucket's list.
 * Returns NULL if memgrind itself runs out of memory.
 */
static symbol_desc_t *new_record(void *ptr, char *sym_name, char *sym_type,
                                 unsigned int no_of_elms, unsigned int sizeof_each_elm,
                                 unsigned char created_via_malloc)
{
    symbol_desc_t *rec = calloc(1, sizeof(*rec));
    if (rec == NULL) {
        return NULL;
    }
    rec->created_via_malloc = created_via_malloc;
    rec->base_address = (unsigned long)ptr;
    rec->variable_name = (sym_name != NULL) ? strdup(sym_name) : NULL;
    rec->variable_type = (sym_type != NULL) ? strdup(sym_type) : NULL;
    rec->no_of_allocated_elms = no_of_elms;
    rec->size_of_each_elm = sizeof_each_elm;

    /* at the end, so an older record for the same address is found first */
    symbol_desc_t **link = &g_buckets[bucket_of(ptr)];
    while (*link != NULL) {
        link = &(*link)->next;
    }
    *link = rec;
    g_mem_debug_info.max_heap_mem_consumed += sizeof(*rec);
    return rec;
}

/* frees a record, which must no longer be in a list, and its strings */
static void free_record(symbol_desc_t *rec)
{
    unsigned int i;
    free(rec->variable_name);
    free(rec->variable_type);
    for (i = 0; i < DEFAULT_ALIAS_COUNT; i++) {
        free(rec->alias_names[i]);
    }
    free(rec);
    g_mem_debug_info.max_heap_mem_consumed -= sizeof(*rec);
}

static void sorted_remove(symbol_desc_t *rec);

/* takes rec out of its bucket's list and frees it */
static void remove_record(symbol_desc_t *rec)
{
    symbol_desc_t **link = &g_buckets[bucket_of((void *)rec->base_address)];
    while (*link != rec) {
        link = &(*link)->next;
    }
    *link = rec->next;
    if (rec->at_runtime) {
        sorted_remove(rec);
    }
    free_record(rec);
}

/*
 * The hash table finds a block by its start address. To find the block an
 * address *inside* a block belongs to (a struct field, or buf + i), the
 * blocks registered at run time are also kept in this array, sorted by
 * start address and searched with a binary search.
 *
 * Inserting in the middle moves the entries after it, but malloc() mostly
 * returns increasing addresses, so new blocks usually go at the end.
 */
static symbol_desc_t **g_sorted;
static size_t          g_sorted_count;
static size_t          g_sorted_capacity;

/*
 * count_up_to() returns how many entries start at or before addr. The block
 * containing addr, if any, is the last of them.
 */
static size_t count_up_to(unsigned long addr)
{
    size_t lo = 0, hi = g_sorted_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_sorted[mid]->base_address <= addr) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static void sorted_insert(symbol_desc_t *rec)
{
    if (g_sorted_count == g_sorted_capacity) {
        size_t new_capacity = g_sorted_capacity ? g_sorted_capacity * 2 : 1024;
        symbol_desc_t **grown = realloc(g_sorted, new_capacity * sizeof(*grown));
        if (grown == NULL) {
            return;   /* out of memory: found by its start only */
        }
        g_sorted = grown;
        g_sorted_capacity = new_capacity;
    }
    size_t pos = count_up_to(rec->base_address);
    memmove(&g_sorted[pos + 1], &g_sorted[pos], (g_sorted_count - pos) * sizeof(*g_sorted));
    g_sorted[pos] = rec;
    g_sorted_count++;
}

static void sorted_remove(symbol_desc_t *rec)
{
    size_t pos = count_up_to(rec->base_address);
    while (pos > 0 && g_sorted[pos - 1] != rec) {
        pos--;   /* several entries can share an address */
    }
    if (pos == 0) {
        return;   /* not in the array: sorted_insert() ran out of memory */
    }
    pos--;
    memmove(&g_sorted[pos], &g_sorted[pos + 1], (g_sorted_count - pos - 1) * sizeof(*g_sorted));
    g_sorted_count--;
}

/* the run-time block whose bytes or redzone contain ptr, or NULL */
static symbol_desc_t *find_containing(const void *ptr)
{
    unsigned long addr = (unsigned long)ptr;
    size_t pos = count_up_to(addr);
    if (pos == 0) {
        return NULL;
    }
    symbol_desc_t *rec = g_sorted[pos - 1];
    unsigned long end = rec->base_address
                      + (unsigned long)rec->no_of_allocated_elms * rec->size_of_each_elm
                      + (unsigned long)rec->redzone;
    return (addr < end) ? rec : NULL;
}

/*
 * "Memory Consumed by Program": bytes the program has allocated and not yet
 * freed, and the most there has ever been at one time.
 */
static int64_t      g_live_bytes = 0;
static int64_t      g_max_memory_consumed = 0;

#define MEMGRIND_MEMORY_LIMIT           943718400 /* 900 MiB */

/* when MEMGRIND_DUMP_MEMORY_STATUS last wrote a snapshot, and now, in ms */
unsigned long g_start;
unsigned long g_end;

/*
 * memgrind_check_for_oom() returns 1 if allocating size more bytes would go
 * over MEMGRIND_MEMORY_LIMIT. It only asks: the peak is updated when the
 * bytes are recorded.
 */
unsigned char memgrind_check_for_oom(int64_t size)
{
    memgrind_log(MEMGRIND_DEBUG, "Memory required %3" PRId64 ",  Already Allocated %3" PRId64 ",  Max Consumed %3" PRId64 "\n", size, g_live_bytes, g_max_memory_consumed);
    return (g_live_bytes + size > MEMGRIND_MEMORY_LIMIT) ? 1 : 0;
}

void memgrind_mem_debug_init(void)
{
    struct timeval tv;
    memgrind_log(MEMGRIND_OUTPUT, "************* MEMGRIND APPLICATION TESTING ***************\n");

    gettimeofday(&tv, NULL);
    g_start = tv.tv_sec *1000 + tv.tv_usec / 1000;
}

void memgrind_mem_debug_exit(int exit_code)
{
    int i;

    memgrind_generate_report(MEMGRIND_LEAK_DETECT, 0);
    memgrind_generate_report(MEMGRIND_OWN_REPORT, 0);

    /* start over, for a program that calls init and exit more than once */
    free(g_sorted);
    g_sorted = NULL;
    g_sorted_count = g_sorted_capacity = 0;
    for (i = 0; i < NUM_BUCKETS; i++) {
        while (g_buckets[i] != NULL) {
            symbol_desc_t *rec = g_buckets[i];
            g_buckets[i] = rec->next;
            free_record(rec);
        }
    }
    memset(&g_mem_debug_info, 0, sizeof(g_mem_debug_info));
    g_live_bytes = 0;
    g_max_memory_consumed = 0;

    memgrind_log(MEMGRIND_OUTPUT, "************* Exit from  MEMGRIND UNIT Testing with code %d ***************\n", exit_code);
}

/*
 * add_block() records a new block for memgrind_allocate_memory() and
 * memgrind_track_block(). Returns the record, or NULL if memgrind itself is
 * out of memory.
 */
static symbol_desc_t *add_block(void *obj_ptr, char *sym_name, char *sym_type,
                                unsigned int no_of_elms, unsigned int sizeof_each_elm,
                                unsigned char realloc_flag)
{
    symbol_desc_t *rec;
    int64_t memory_required = (int64_t)no_of_elms * sizeof_each_elm;

    /* malloc can return the address of a freed block: the old record is
       done with */
    while ((rec = find_record(obj_ptr)) != NULL && rec->freed) {
        remove_record(rec);
    }

    rec = new_record(obj_ptr, sym_name, sym_type, no_of_elms, sizeof_each_elm,
                     realloc_flag ? 2 : 1);
    if (rec == NULL) {
        return NULL;
    }
    if (!realloc_flag) {
        g_mem_debug_info.no_of_symbols_seen++;
    }
    g_mem_debug_info.no_of_symbols_live++;

    g_live_bytes += memory_required;
    if (g_max_memory_consumed < g_live_bytes) {
        g_max_memory_consumed = g_live_bytes;
    }
    return rec;
}

int memgrind_allocate_memory(char *sym_name, char *sym_type, void *obj_ptr,
                             unsigned int no_of_elms, unsigned int sizeof_each_elm, unsigned char realloc_flag)
{
    /* a failed malloc: nothing to record */
    if (obj_ptr == NULL) {
        return 0;
    }
    memgrind_log(MEMGRIND_DEBUG, "[memgrind_allocate_memory] bucket %u, obj_ptr = 0x%lx, sym_name %s\n", bucket_of(obj_ptr), (unsigned long)obj_ptr, sym_name);
    return add_block(obj_ptr, sym_name, sym_type, no_of_elms, sizeof_each_elm, realloc_flag) != NULL;
}

int memgrind_reallocate_memory(char *sym_name, char *sym_type, void *obj_ptr, void*obj_ptr_new,
                            unsigned int no_of_elms, unsigned int sizeof_each_elm)
{
    memgrind_free_memory (sym_name, obj_ptr);

    if (!memgrind_allocate_memory (sym_name, sym_type, obj_ptr_new, no_of_elms, sizeof_each_elm, 1)) {
        /* out of memory */
        return 0;
    }

    return 1;
}

int memgrind_free_memory (char *sym_name, void *obj_ptr)
{
    (void)sym_name;   /* part of the macro API; blocks are found by address */
    symbol_desc_t *rec;
    int64_t        sizeof_freed_bytes;
    /* 1 if the record was made by MEMGRIND_ALLOC_MEM or MEMGRIND_REALLOC_MEM.
       0 if it was made by pointer arithmetic: that record goes too, but
       freeing it is reported as a double free. */
    int            was_allocation;

    /* free(NULL) does nothing, so it is not a double free */
    if (obj_ptr == NULL) {
        return 1;
    }

    rec = find_record(obj_ptr);
    memgrind_log(MEMGRIND_DEBUG, "[memgrind_free_memory] obj_ptr 0x%lx, bucket %u, found %d\n", (unsigned long) obj_ptr, bucket_of(obj_ptr), rec != NULL);
    if (rec == NULL || rec->freed) {
        /* no record, or a freed one: a double free */
        return 0;
    }
    was_allocation = (rec->created_via_malloc != 0);
    sizeof_freed_bytes = (int64_t)rec->no_of_allocated_elms * rec->size_of_each_elm;
    remove_record(rec);

    if (!was_allocation) {
        return 0;
    }
    g_live_bytes -= sizeof_freed_bytes;
    g_mem_debug_info.no_of_symbols_live--;
    return 1;
}

/* true if sym_name is this record's name or one of its aliases */
static int is_same_variable(symbol_desc_t *rec, char *sym_name)
{
    unsigned int i;

    if (strcmp(name_of(rec->variable_name), sym_name) == 0) {
        return 1;
    }
    for (i = 0; i < rec->no_of_aliases && i < DEFAULT_ALIAS_COUNT; i++) {
        if (strcmp(name_of(rec->alias_names[i]), sym_name) == 0) {
            return 1;
        }
    }
    return 0;
}

int memgrind_check_memory_overrun_underrun(char *sym_name, char *sym_type, void *obj_ptr, int index)
{
    symbol_desc_t *rec;

    (void)sym_type;   /* part of the macro API, not needed here */

    /* no block lives at NULL: an illegal access */
    if (obj_ptr == NULL) {
        return 0;
    }

    rec = find_record(obj_ptr);
    if (rec == NULL || rec->freed || !is_same_variable(rec, sym_name)) {
        /* a freed block, or a name the block does not have */
        return 0;
    }
    memgrind_log(MEMGRIND_DEBUG, "index %d, no_of_allocated_elms %d, no_of_elms_following_me %d, var %s\n",
          index, rec->no_of_allocated_elms, rec->no_of_elms_following_me, name_of(rec->variable_name));
    if (index) {
        if ((rec->no_of_elms_following_me + index) < 0) {
            /* underrun */
            return -1;
        }
        if ((int)rec->no_of_allocated_elms <= index) {
            /* overrun */
            return -2;
        }
    }
    /* TODO: index 0 is never checked, so overruns and underruns made by
       pointer arithmetic alone are not caught */
    return 1;
}

/*
 * memgrind_update_sym_table() with index 0 makes sym_name another name (an
 * alias) for the block at obj_ptr.
 *
 * With any other index, obj_ptr_new is obj_ptr + index. It gets a record of
 * its own that knows how many elements of the block lie before and after
 * it, so later checks through obj_ptr_new can tell overruns from underruns.
 */
int memgrind_update_sym_table(char *sym_name, char *sym_type, void *obj_ptr, void *obj_ptr_new, int index)
{
    symbol_desc_t *rec;
    symbol_desc_t *derived;

    if (obj_ptr == NULL || obj_ptr_new == NULL) {
        return 0;
    }

    rec = find_record(obj_ptr);
    if (rec == NULL || rec->freed) {
        /* an alias of a freed block: any use of it is an illegal access */
        return 0;
    }
    memgrind_log(MEMGRIND_DEBUG, "[update] sym_name %s, created_via_malloc %d, %lx, index %d, obj_ptr_new 0x%lx\n", sym_name, (int)rec->created_via_malloc, (unsigned long)obj_ptr, index, (unsigned long)obj_ptr_new);

    rec->symbol_hit_cnt++;
    g_mem_debug_info.avg_symbol_hit_ratio++;

    if (index == 0) {
        /* the first DEFAULT_ALIAS_COUNT names are kept, all counted */
        if (rec->no_of_aliases < DEFAULT_ALIAS_COUNT) {
            rec->alias_names[rec->no_of_aliases] = strdup(sym_name);
        }
        rec->no_of_aliases++;
        g_mem_debug_info.avg_no_of_aliases++;
        return 1;
    }

    derived = new_record(obj_ptr_new, sym_name, sym_type,
                         rec->no_of_allocated_elms - index, rec->size_of_each_elm, 0);
    if (derived == NULL) {
        return 0;
    }
    derived->no_of_elms_following_me = rec->no_of_elms_following_me + index;

    /* a pointer derived from a derived pointer replaces it; a block's own
       record always stays */
    if (rec->created_via_malloc == 0) {
        remove_record(rec);
    }
    return 1;
}

int memgrind_track_block(void *obj_ptr, unsigned int size, int redzone, int alloc_line)
{
    symbol_desc_t *rec;
    if (obj_ptr == NULL) {
        return 0;
    }
    rec = add_block(obj_ptr, NULL, NULL, size, 1, 0);
    if (rec == NULL) {
        return 0;
    }
    rec->at_runtime = 1;
    rec->redzone = redzone;
    rec->alloc_line = alloc_line;
    sorted_insert(rec);
    return 1;
}

int memgrind_mark_freed(void *obj_ptr)
{
    symbol_desc_t *rec = (obj_ptr != NULL) ? find_record(obj_ptr) : NULL;
    if (rec == NULL || rec->freed || rec->created_via_malloc == 0) {
        return 0;   /* not a live block: a double free */
    }
    rec->freed = 1;
    g_live_bytes -= (int64_t)rec->no_of_allocated_elms * rec->size_of_each_elm;
    g_mem_debug_info.no_of_symbols_live--;
    return 1;
}

int memgrind_forget_block(void *obj_ptr)
{
    symbol_desc_t *rec = (obj_ptr != NULL) ? find_record(obj_ptr) : NULL;
    if (rec == NULL || rec->created_via_malloc == 0) {
        return 0;
    }
    if (!rec->freed) {
        g_live_bytes -= (int64_t)rec->no_of_allocated_elms * rec->size_of_each_elm;
        g_mem_debug_info.no_of_symbols_live--;
    }
    remove_record(rec);
    return 1;
}

/* fills in *block from a record */
static void describe(const symbol_desc_t *rec, memgrind_block_t *block)
{
    block->start      = (void *)rec->base_address;
    block->size       = (int)(rec->no_of_allocated_elms * rec->size_of_each_elm);
    block->redzone    = rec->redzone;
    block->freed      = rec->freed;
    block->alloc_line = rec->alloc_line;
}

int memgrind_find_block(void *ptr, memgrind_block_t *block)
{
    symbol_desc_t *rec;

    if (ptr == NULL) {
        return 0;
    }
    rec = find_record(ptr);              /* a block starting at ptr */
    if (rec == NULL || rec->created_via_malloc == 0) {
        rec = find_containing(ptr);      /* or one ptr points into */
    }
    if (rec == NULL) {
        return 0;
    }
    describe(rec, block);
    return 1;
}

/*
 * message_of() returns the start of an error's report line. The line number
 * and, at run time, a detail follow it:
 * "Memory Overrun Detected           - Line No 26: ..."
 *
 * Returns NULL for errors that do not have a one-line report.
 */
static const char *message_of(enum memgrind_error_detect_t error)
{
    switch (error) {
        case MEMGRIND_OOM_DETECT:                return "Memory Limit Exceeded             ";
        case MEMGRIND_DOUBLE_FREE_DETECT:        return "Double Free Detected              ";
        case MEMGRIND_OVERRUN_DETECT:            return "Memory Overrun Detected           ";
        case MEMGRIND_UNDERRUN_DETECT:           return "Memory Underrrun Detected         ";
        case MEMGRIND_UNINITIALIZED_READ_DETECT: return "Uninitialized Read Detected       ";
        case MEMGRIND_ILLEGAL_ACCESS_DETECT:     return "Illegal Access of Memory Detected ";
        case MEMGRIND_INVALID_FREE_DETECT:       return "Invalid Free Detected             ";
        default:                                 return NULL;
    }
}

void memgrind_report_detail(enum memgrind_error_detect_t error, int line, const char *format, ...)
{
    const char *message = message_of(error);
    FILE       *out = log_file(MEMGRIND_OUTPUT);
    va_list     args;

    if (message == NULL || out == NULL) {
        return;
    }
    fprintf(out, "%s- Line No %2d: ", message, line);
    va_start(args, format);
    vfprintf(out, format, args);
    va_end(args);
    fprintf(out, "\n");
}

/*
 * Leaks are sorted by allocation line, then size, then name, so the list is
 * the same in every run even though addresses change.
 */
static int leak_order(const void *a, const void *b)
{
    const symbol_desc_t *x = *(symbol_desc_t * const *)a;
    const symbol_desc_t *y = *(symbol_desc_t * const *)b;
    unsigned int x_bytes = x->size_of_each_elm * x->no_of_allocated_elms;
    unsigned int y_bytes = y->size_of_each_elm * y->no_of_allocated_elms;

    if (x->alloc_line != y->alloc_line) return (x->alloc_line < y->alloc_line) ? -1 : 1;
    if (x_bytes != y_bytes)             return (x_bytes < y_bytes) ? -1 : 1;
    return strcmp(name_of(x->variable_name), name_of(y->variable_name));
}

/* writes one line per block still allocated */
static void report_leaks(void)
{
    symbol_desc_t **leaks;
    symbol_desc_t  *rec;
    size_t          count = 0, i;

    leaks = malloc(g_mem_debug_info.no_of_symbols_live * sizeof(*leaks) + 1);
    if (leaks == NULL) {
        return;
    }
    for (i = 0; i < NUM_BUCKETS; i++) {
        for (rec = g_buckets[i]; rec != NULL; rec = rec->next) {
            if (rec->created_via_malloc && !rec->freed && count < g_mem_debug_info.no_of_symbols_live) {
                leaks[count++] = rec;
            }
        }
    }
    qsort(leaks, count, sizeof(*leaks), leak_order);

    for (i = 0; i < count; i++) {
        rec = leaks[i];
        unsigned int bytes = rec->size_of_each_elm * rec->no_of_allocated_elms;
        if (!rec->at_runtime) {
            memgrind_log(MEMGRIND_OUTPUT, "LEAK: Variable %5s  [Bytes Lost %2u]\n", name_of(rec->variable_name), bytes);
        } else if (rec->alloc_line > 0) {
            memgrind_log(MEMGRIND_OUTPUT, "LEAK: %u byte%s allocated at line %d\n", bytes, (bytes == 1) ? "" : "s", rec->alloc_line);
        } else {
            memgrind_log(MEMGRIND_OUTPUT, "LEAK: %u byte%s (allocation line unknown)\n", bytes, (bytes == 1) ? "" : "s");
        }
    }
    free(leaks);
}

/*
 * Writes the statistics to memgrind.log (dest MEMGRIND_OUTPUT) or to
 * memgrind-snap.log (MEMGRIND_SNAPSHOT).
 */
static void dump_report(int dest)
{
    int i;
    symbol_desc_t *rec;

    memgrind_log(dest, "Bookkeeping in use               - %" PRId64 " Bytes\n", g_mem_debug_info.max_heap_mem_consumed);
    memgrind_log(dest, "Memory Consumed by Program       - %" PRId64 " Bytes\n", g_max_memory_consumed);
    memgrind_log(dest, "Total Heap variables Allocated   - %u\n", g_mem_debug_info.no_of_symbols_seen);
    memgrind_log(dest, "No. of Heap variables still Live - %u\n", g_mem_debug_info.no_of_symbols_live);

    /* what only the MEMGRIND_* macros record */
    if (g_mem_debug_info.avg_symbol_hit_ratio || g_mem_debug_info.avg_no_of_aliases) {
        memgrind_log(dest, "Avg Symbol Hit                   - %f\n", (g_mem_debug_info.no_of_symbols_seen ? (float)g_mem_debug_info.avg_symbol_hit_ratio/g_mem_debug_info.no_of_symbols_seen : 0.0f));
        memgrind_log(dest, "Avg No. of Aliases               - %f\n", (g_mem_debug_info.no_of_symbols_seen ? (float)g_mem_debug_info.avg_no_of_aliases/g_mem_debug_info.no_of_symbols_seen : 0.0f));
    }
    for (i = 0; i < NUM_BUCKETS; i++) {
        for (rec = g_buckets[i]; rec != NULL; rec = rec->next) {
            if (rec->created_via_malloc && !rec->freed && !rec->at_runtime) {
                memgrind_log(dest, "Variable %5s  Type %5s  Size of Each Element %2u,  No. of Elements %2u,  Symbol Hit %2u\n",
                             name_of(rec->variable_name), name_of(rec->variable_type), rec->size_of_each_elm,
                             rec->no_of_allocated_elms, rec->symbol_hit_cnt);
                if (rec->created_via_malloc == 2) {
                    memgrind_log(dest, "Additional Info - Variable is Realloced\n");
                }
            }
        }
    }
}

void memgrind_generate_report(enum memgrind_error_detect_t error, int line)
{
    switch(error) {
        case MEMGRIND_LEAK_DETECT:
            report_leaks();
            break;
        case MEMGRIND_OWN_REPORT:
            if (line == 1) {
                /* a snapshot: g_end is in ms, strftime() wants seconds */
                time_t snapshot_time = (time_t)(g_end / 1000);
                char   when[32];
                strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", localtime(&snapshot_time));
                memgrind_log(MEMGRIND_SNAPSHOT, "\n++++++++++++++++++ MEMGRIND STATS ++++++++++++++++++\n");
                memgrind_log(MEMGRIND_SNAPSHOT, "Snapshot taken                   - %s\n", when);
                dump_report(MEMGRIND_SNAPSHOT);
            }
            else {
                memgrind_log(MEMGRIND_OUTPUT, "\n++++++++++++++++++ MEMGRIND STATS ++++++++++++++++++\n");
                dump_report(MEMGRIND_OUTPUT);
            }
            break;
        default:
            if (message_of(error) != NULL) {
                memgrind_log(MEMGRIND_OUTPUT, "%s- Line No %2d\n", message_of(error), line);
            }
            break;
    }
}
