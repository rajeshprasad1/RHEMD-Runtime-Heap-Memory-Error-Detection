/***************************************************************************
 * RHEMD - Runtime Heap Memory Error Detection
 *
 * memgrind.h - the interface of memgrind, the block bookkeeping and report
 * writer.
 *
 * memgrind can be used in two ways:
 *
 * - Source instrumentation: call the MEMGRIND_* macros at the end of this
 *   file next to the program's own malloc, free and array accesses.
 *
 * - At run time, without changing the program: src/shim.c calls the
 *   functions below for every hooked malloc, free, memcpy and so on.
 ***************************************************************************/
#ifndef MEMGRIND_H
#define MEMGRIND_H

#include <time.h>
#include <stdint.h>
#include <sys/time.h>

#define MEM_DEBUG 1

enum memgrind_error_detect_t {
    MEMGRIND_NO_ERROR = -1,             /* -1 - nothing to report */
    MEMGRIND_OOM_DETECT,                /* 0 */
    MEMGRIND_LEAK_DETECT,               /* 1 */
    MEMGRIND_DOUBLE_FREE_DETECT,        /* 2 */
    MEMGRIND_OVERRUN_DETECT,            /* 3 */
    MEMGRIND_UNDERRUN_DETECT,           /* 4 */
    MEMGRIND_UNINITIALIZED_READ_DETECT, /* 5 */
    MEMGRIND_ILLEGAL_ACCESS_DETECT,     /* 6 */
    MEMGRIND_INVALID_FREE_DETECT,       /* 7 - free() of non-heap memory */
    MEMGRIND_OWN_REPORT,                /* 8 */
    MEMGRIND_MAX_DETECT,                /* 9 */
};

/*
 * Return values, which the macros below rely on:
 *
 * memgrind_allocate_memory(), memgrind_reallocate_memory() and
 * memgrind_update_sym_table() return 1 when done, 0 on failure.
 *
 * memgrind_free_memory() returns 1 when freed, 0 for no such block (a double
 * free).
 *
 * memgrind_check_memory_overrun_underrun() returns 1 when the access is
 * fine, 0 for an illegal access (an unknown or freed block, or the wrong
 * name), -1 for an underrun and -2 for an overrun.
 *
 * memgrind_check_for_oom() returns 1 when over memgrind's memory limit,
 * 0 otherwise.
 */

void memgrind_mem_debug_init(void);

void memgrind_mem_debug_exit(int exit_code);

unsigned char memgrind_check_for_oom(int64_t size);

int memgrind_allocate_memory(char *sym_name, char *sym_type, void *obj_ptr,
                         unsigned int no_of_elms, unsigned int sizeof_each_elm, unsigned char realloc_flag);

int memgrind_reallocate_memory(char *sym_name, char *sym_type, void *obj_ptr, void *obj_ptr_new,
                         unsigned int no_of_elms, unsigned int sizeof_each_elm);

int memgrind_free_memory(char *sym_name, void *obj_ptr);

int memgrind_check_memory_overrun_underrun(char *sym_name, char *sym_type, void *obj_ptr, int index);

int memgrind_update_sym_table(char *sym_name, char *sym_type, void *obj_ptr, void *obj_ptr_new, int index);

void memgrind_generate_report(enum memgrind_error_detect_t error, int line);

/* run-time interface, used by src/shim.c */

/* what memgrind knows about one block, see memgrind_find_block() */
typedef struct memgrind_block {
    void *start;        /* where the block starts */
    int   size;         /* bytes the program asked for */
    int   redzone;      /* hidden slack after it, 0 for blocks libc made */
    int   freed;        /* 1 when the program has freed it */
    int   alloc_line;   /* source line that allocated it, 0 if unknown */
} memgrind_block_t;

/*
 * Finds the block ptr belongs to: its start, or anywhere in it or its
 * redzone. Fills in *block and returns 1, or returns 0 when ptr is in no
 * block memgrind knows (the stack, globals or memory libc allocated).
 */
int  memgrind_find_block(void *ptr, memgrind_block_t *block);
/*
 * Records a new block of size bytes with redzone bytes of slack after it,
 * allocated at alloc_line (0 if unknown). Returns 1 when done.
 */
int  memgrind_track_block(void *obj_ptr, unsigned int size, int redzone, int alloc_line);
/*
 * The program freed the block: keep the record, marked freed (the
 * quarantine). Returns 0 when no live block starts there: a double free.
 */
int  memgrind_mark_freed(void *obj_ptr);
/*
 * Forgets a block without quarantining it, for memory libc freed itself
 * (getline() growing its buffer). Returns 0 when no block starts there.
 */
int  memgrind_forget_block(void *obj_ptr);

/*
 * Writes an error's report line with a printf-style detail after it:
 * "Memory Overrun Detected           - Line No 26: <detail>"
 */
void memgrind_report_detail(enum memgrind_error_detect_t error, int line, const char *format, ...)
    __attribute__((format(printf, 3, 4)));

/* when MEMGRIND_DUMP_MEMORY_STATUS last wrote a snapshot, and now, in ms */
extern unsigned long g_start;
extern unsigned long g_end;

/*
 * Source instrumentation macros. Each one calls the function of the same
 * name and writes a report line for the given source line if it fails.
 */

#define MEMGRIND_ALLOC_MEM(sym_name, sym_type, obj_ptr, no_of_elms, sizeof_each_elm, line)               \
{                                                                                                      \
   int mem_dbg_ret = memgrind_allocate_memory(sym_name, sym_type, obj_ptr, no_of_elms, sizeof_each_elm, 0); \
   if (!mem_dbg_ret) {                                                        \
       enum memgrind_error_detect_t err = MEMGRIND_MAX_DETECT;                \
       memgrind_generate_report(err, line);                                     \
   }                                                                          \
}

#define MEMGRIND_CHECK_FOR_OOM(mem_required, line)                       \
{                                                                      \
    unsigned char mem_dbg_ret = memgrind_check_for_oom(mem_required);    \
    if (mem_dbg_ret) {                                                 \
        enum  memgrind_error_detect_t err = MEMGRIND_OOM_DETECT;       \
        memgrind_generate_report(err, line);                             \
    }                                                                  \
}

#define MEMGRIND_CHECK_MEMORY_OVERRUN_UNDERRUN(sym_name, sym_type, obj_ptr, index, line)          \
{                                                                                               \
    int mem_dbg_ret = memgrind_check_memory_overrun_underrun(sym_name, sym_type, obj_ptr, index); \
    if (mem_dbg_ret != 1) {                                                                     \
        enum memgrind_error_detect_t err = MEMGRIND_MAX_DETECT;                                 \
        if (mem_dbg_ret == 0) {                                                                 \
            err = MEMGRIND_ILLEGAL_ACCESS_DETECT;                                               \
        }                                                                                       \
        else if(mem_dbg_ret == -1) {                                                            \
            err = MEMGRIND_UNDERRUN_DETECT;                                                     \
        }                                                                                       \
        else if(mem_dbg_ret == -2) {                                                            \
            err = MEMGRIND_OVERRUN_DETECT;                                                      \
        }                                                                                       \
        memgrind_generate_report(err, line);                                                      \
    }                                                                                           \
}

#define MEMGRIND_UPDATE_SYM_TABLE(sym_name, sym_type, obj_ptr, obj_ptr_new, index, line)          \
{                                                                                               \
    int mem_dbg_ret = memgrind_update_sym_table(sym_name, sym_type, obj_ptr, obj_ptr_new, index); \
    if (!mem_dbg_ret) {                                                                         \
       enum memgrind_error_detect_t err = MEMGRIND_MAX_DETECT;                                  \
       memgrind_generate_report(err, line);                                                       \
    }                                                                                           \
}

#define MEMGRIND_REALLOC_MEM(sym_name, sym_type, obj_ptr, obj_ptr_new, no_of_elms, sizeof_each_elm, line)               \
{                                                                                                                     \
    int mem_dbg_ret = memgrind_reallocate_memory(sym_name, sym_type, obj_ptr, obj_ptr_new, no_of_elms, sizeof_each_elm);\
    if (!mem_dbg_ret) {                                                                                               \
       enum memgrind_error_detect_t err = MEMGRIND_MAX_DETECT;                                                        \
       memgrind_generate_report(err, line);                                                                             \
    }                                                                                                                 \
}

#define MEMGRIND_FREE_MEM(sym_name, obj_ptr, line)                       \
{                                                                      \
    int mem_dbg_ret = memgrind_free_memory(sym_name, obj_ptr);           \
    if (!mem_dbg_ret) {                                                \
       enum memgrind_error_detect_t err = MEMGRIND_DOUBLE_FREE_DETECT; \
       memgrind_generate_report(err, line);                              \
    }                                                                  \
}

#define MEMGRIND_DUMP_MEMORY_STATUS(value)                               \
{                                                                      \
    enum memgrind_error_detect_t err = MEMGRIND_OWN_REPORT;            \
    struct timeval tv;                                                 \
    gettimeofday(&tv, NULL);                                           \
    g_end = tv.tv_sec *1000 + tv.tv_usec / 1000;                       \
    if ((g_end - g_start) >= value*1000) {         \
        memgrind_generate_report(err, 1);                                \
        g_start = g_end;                                               \
    }                                                                  \
}

#endif /* MEMGRIND_H */
