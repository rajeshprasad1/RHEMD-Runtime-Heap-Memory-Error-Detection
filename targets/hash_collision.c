/*
 * Test of memgrind's hash table when blocks share a bucket.
 *
 * memgrind keeps its records in 65536 lists ("buckets") and picks a
 * block's list from bits 4 to 19 of its address, (address / 16) % 65536.
 * Blocks a multiple of 1 MiB apart therefore share a list.
 *
 * This program allocates 32-byte blocks, with a filler block of changing size
 * between them, until two land in the same bucket, then uses the second one.
 *
 * Expected memgrind.log:
 *   - one "Memory Overrun Detected" at the memset marked OVERRUN below
 *   - one LEAK of 32 bytes (the second block, never freed)
 *   - no "Double Free", no "Illegal Access", no crash
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BLOCK_SIZE 32
#define NUM_BUCKETS 65536
#define MAX_BLOCKS 20000

static unsigned int bucket_of(void *p) {
    return (unsigned int)(((uintptr_t)p >> 4) % NUM_BUCKETS);
}

int main(void) {
    static char *blocks[MAX_BLOCKS], *fillers[MAX_BLOCKS];
    static int first_in_bucket[NUM_BUCKETS];   /* block + 1, 0 = none */
    int first = -1, second = -1;

    for (int i = 0; i < MAX_BLOCKS && second < 0; i++) {
        fillers[i] = malloc(16 * (1 + i % 7));
        blocks[i] = malloc(BLOCK_SIZE);
        unsigned int b = bucket_of(blocks[i]);
        if (first_in_bucket[b] != 0) {
            first = first_in_bucket[b] - 1;
            second = i;
        } else {
            first_in_bucket[b] = i + 1;
        }
    }
    if (second < 0) {
        printf("WARNING: no two blocks shared a bucket, this run does not test it\n");
        return 1;
    }
    printf("blocks %d and %d share bucket %u\n", first, second, bucket_of(blocks[first]));

    memset(blocks[first], 'A', BLOCK_SIZE);       /* in bounds: no report */
    memset(blocks[second], 'B', BLOCK_SIZE + 1);  /* OVERRUN by one */

    /* free all but the second block, reported as a LEAK */
    for (int i = 0; i <= second; i++) {
        free(fillers[i]);
        if (i != second) {
            free(blocks[i]);
        }
    }
    return 0;
}
