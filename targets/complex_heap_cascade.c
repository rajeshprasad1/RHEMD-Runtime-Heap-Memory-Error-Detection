#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main() {
    printf("--- Complex Heap Cascade Simulator Started ---\n");

    int *buffer_a = (int *)malloc(10 * sizeof(int));
    for(int i = 0; i < 10; i++) buffer_a[i] = i * 10;

    buffer_a = (int *)realloc(buffer_a, 25 * sizeof(int));
    for(int i = 10; i < 25; i++) buffer_a[i] = i * 5;

    char *buffer_b = (char *)malloc(32);
    strcpy(buffer_b, "Initial payload string data.");

    free(buffer_a);

    int *buffer_c = (int *)malloc(15 * sizeof(int));
    for(int i = 0; i < 15; i++) buffer_c[i] = 99;

    free(buffer_b);

    /* DOUBLE FREE */
    free(buffer_b);

    free(buffer_c);
    printf("--- Heap Cascade Completed ---\n");
    return 0;
}
