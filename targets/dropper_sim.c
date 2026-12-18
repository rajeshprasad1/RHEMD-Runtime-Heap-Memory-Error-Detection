#include <stdio.h>
#include <sys/mman.h>
#include <string.h>

/* Harmless payload: NOPs and a RET */
unsigned char payload[] = "\x90\x90\x90\x90\x90\x90\x90\x90\xc3";

int main() {
    printf("[*] Malware Dropper Started.\n");

    /* Not checked: mmap'd memory is not heap memory RHEMD tracks */
    void *mem = mmap(NULL, sizeof(payload), PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    printf("[*] Allocated memory at %p\n", mem);

    memcpy(mem, payload, sizeof(payload));
    printf("[*] Wrote malicious payload to memory.\n");

    printf("[*] Calling mprotect to make memory executable...\n");
    mprotect(mem, sizeof(payload), PROT_READ | PROT_WRITE | PROT_EXEC);

    printf("[*] Jumping to payload...\n");
    int (*execute_payload)() = (int(*)())mem;
    execute_payload();

    printf("[*] Payload executed successfully. Exiting.\n");
    return 0;
}
