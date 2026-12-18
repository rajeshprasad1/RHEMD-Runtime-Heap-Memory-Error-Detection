#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void trigger_uaf(char *stale_ptr) {
    printf("    [+] Depth Maximum Reached. Triggering UAF...\n");
    /* ILLEGAL ACCESS: write into a freed block */
    strcpy(stale_ptr, "FATAL_OVERWRITE");
}

void recursive_parser(char *ptr, int depth) {
    if (depth == 0) {
        trigger_uaf(ptr);
        return;
    }
    int local_var = depth * 42;
    recursive_parser(ptr, depth - 1);
}

int main() {
    printf("--- Deep-Stack UAF Simulator ---\n");

    char *auth_session = (char *)malloc(32);
    strcpy(auth_session, "VALID_SESSION_USER");

    printf("[*] Freeing session...\n");
    free(auth_session);

    printf("[*] Entering deep recursive parser with stale pointer...\n");
    recursive_parser(auth_session, 15);

    return 0;
}
