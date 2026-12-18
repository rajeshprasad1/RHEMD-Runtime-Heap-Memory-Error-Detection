#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main() {
    printf("Use-After-Free Simulator. PID: %d\n", getpid());

    char *auth_token = (char *)malloc(32);
    strcpy(auth_token, "GuestUser");
    printf("[UAF] Auth Token allocated at %p: %s\n", auth_token, auth_token);

    free(auth_token);
    printf("[UAF] Auth Token freed. (But pointer is not set to NULL!)\n");

    char *system_command = (char *)malloc(32);
    strcpy(system_command, "echo 'Hello World'");
    printf("[UAF] System Cmd allocated at %p: %s\n", system_command, system_command);

    /* ILLEGAL ACCESS: write through the stale pointer. Without RHEMD's
       quarantine, it would overwrite system_command. */
    printf("\n[UAF] Attacker manipulates stale Auth Token pointer...\n");
    strcpy(auth_token, "/bin/sh");

    printf("[UAF] Executing system command...\n");
    system(system_command);

    free(system_command);
    return 0;
}
