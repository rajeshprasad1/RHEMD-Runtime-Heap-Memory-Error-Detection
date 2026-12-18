#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main() {
    printf("Overflow Simulator Started. PID: %d\n", getpid());

    char *buffer = (char*)malloc(20);
    printf("[Sim] Allocated 20 bytes at %p\n", buffer);

    strcpy(buffer, "SafeData");
    printf("[Sim] Safe write completed.\n");

    printf("[Sim] Attempting malicious buffer overflow via memcpy...\n");
    char *malicious_payload = "AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPQQRRSSTTUUVV";

    /* OVERRUN: 40 bytes into a 20-byte block */
    memcpy(buffer, malicious_payload, 40);

    printf("[Sim] Overflow write finished.\n");

    free(buffer);
    return 0;
}
