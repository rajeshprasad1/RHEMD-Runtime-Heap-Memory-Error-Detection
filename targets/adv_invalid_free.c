#include <stdio.h>
#include <stdlib.h>

int main() {
    printf("--- Invalid Free (House of Spirit) Simulator ---\n");

    /* A fake heap chunk header on the stack */
    unsigned long long fake_chunk[4];
    fake_chunk[1] = 0x20; /* Fake chunk size field */

    void *ptr = &fake_chunk[2];

    printf("[*] Attempting to free an unallocated stack pointer: %p\n", ptr);

    /* INVALID FREE: not heap memory */
    free(ptr);

    return 0;
}
