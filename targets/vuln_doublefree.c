#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main() {
    printf("Double Free Simulator. PID: %d\n", getpid());

    void *chunk = malloc(64);
    printf("[DoubleFree] Allocated chunk at %p\n", chunk);

    printf("[DoubleFree] First free...\n");
    free(chunk);

    /* DOUBLE FREE */
    printf("[DoubleFree] Second free (Vulnerability)...\n");
    free(chunk);

    /* Without RHEMD, glibc would abort here */
    printf("[DoubleFree] Attempting to allocate new memory...\n");
    void *new_chunk = malloc(64);

    return 0;
}
