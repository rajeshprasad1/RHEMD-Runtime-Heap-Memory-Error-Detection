#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main() {
    printf("Target program started. PID: %d\n", getpid());

    /* Runs forever, so Frida can attach to it */
    while (1) {
        void *ptr = malloc(50);
        printf("Normal execution: Allocated memory at %p\n", ptr);

        free(ptr);
        sleep(2);
    }
    return 0;
}
