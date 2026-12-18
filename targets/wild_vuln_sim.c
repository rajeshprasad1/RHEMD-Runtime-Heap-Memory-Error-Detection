#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void process_packet(unsigned int declared_size, char *payload, unsigned int actual_len) {
    printf("[Sim] Packet Processor: Allocating %u bytes for payload...\n", declared_size);

    char *packet_buf = (char *)malloc(declared_size);

    if (!packet_buf) {
        perror("Allocation failed");
        return;
    }

    printf("[Sim] Buffer allocated at %p. Copying incoming data (%u bytes)...\n", packet_buf, actual_len);

    /* VULNERABILITY: actual_len is never checked against declared_size */
    memcpy(packet_buf, payload, actual_len);

    printf("[Sim] Packet processed successfully.\n");
    free(packet_buf);
}

int main() {
    printf("Wild Vulnerability Simulator Started. PID: %d\n", getpid());

    process_packet(32, "Normal_Packet_Data_12345", 24);

    /* OVERRUN: 64 bytes into 32 */
    printf("\n[Sim] Receiving malicious oversized packet...\n");
    char *malicious_payload = "AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPQQRRSSTTUUVVWWXXYYZZ1122334455667788";
    process_packet(32, malicious_payload, 64);

    return 0;
}
