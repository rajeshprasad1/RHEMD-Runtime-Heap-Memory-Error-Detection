#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main() {
    printf("OOB Read Simulator (Info Leak). PID: %d\n", getpid());

    char *public_data = (char *)malloc(16);
    strcpy(public_data, "PublicMessage");

    char *secret_key = (char *)malloc(32);
    strcpy(secret_key, "SUPER_SECRET_ADMIN_PASSWORD_123");

    printf("[OOB Read] Sending public data to user...\n");

    char network_packet[128];
    memset(network_packet, 0, 128);

    /* OVERRUN: 64-byte read from a 16-byte block */
    memcpy(network_packet, public_data, 64);

    printf("[OOB Read] Data transmitted to attacker:\n%s\n", network_packet);

    free(public_data);
    free(secret_key);
    return 0;
}
