#include <stdio.h>
#include <stdlib.h>

#define ALLOC_COUNT 10000

int main() {
    printf("--- Extreme Heap Fragmentation & Leak Maze ---\n");

    char *maze[ALLOC_COUNT];

    for(int i = 0; i < ALLOC_COUNT; i++) {
        maze[i] = (char *)malloc(16 + (i % 32));
    }

    for(int i = 0; i < ALLOC_COUNT; i++) {
        if (i % 3 == 0 || i % 5 == 0) {
            free(maze[i]);
            maze[i] = NULL;
        }
    }

    for(int i = 0; i < ALLOC_COUNT; i++) {
        if (maze[i] == NULL && i % 2 == 0) {
            maze[i] = (char *)malloc(64);
        }
    }

    /* LEAK: 7,666 blocks are never freed */
    printf("[*] Maze generated. Exiting without cleanup to trigger mass leak report...\n");
    return 0;
}
