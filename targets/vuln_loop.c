#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main() {
    printf("Inline Loop Overflow Simulator. PID: %d\n", getpid());

    char *buffer = (char *)malloc(16);
    char exploit_data[] = "AAAAAAAAAAAAAAAAAAAA";

    printf("[Loop] Manually copying data into 16-byte buffer...\n");

    /* Not checked: a plain loop calls no hooked function */
    for (int i = 0; i < 20; i++) {
        buffer[i] = exploit_data[i];
    }

    printf("[Loop] Memory corrupted successfully without calling libc!\n");
    free(buffer);
    return 0;
}
