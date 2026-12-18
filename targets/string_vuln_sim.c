#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void process_username(const char *input) {
    char *user_buf = (char *)malloc(16);
    printf("[StringSim] Allocated 16 bytes for username at %p\n", user_buf);

    /* VULNERABILITY: strcpy does not check bounds */
    strcpy(user_buf, input);

    printf("[StringSim] Welcome, %s!\n", user_buf);
    free(user_buf);
}

int main() {
    printf("String Vulnerability Simulator Started. PID: %d\n", getpid());

    printf("\n--- Safe Login ---\n");
    process_username("Admin");

    printf("\n--- Malicious Login (strcpy overflow) ---\n");
    /* OVERRUN: 33 bytes into 16 */
    process_username("AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDD");

    return 0;
}
