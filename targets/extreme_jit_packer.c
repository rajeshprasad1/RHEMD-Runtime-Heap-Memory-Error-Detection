#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <malloc.h>

int main() {
    printf("--- Multi-Stage JIT Packer Simulator ---\n");

    char *key_buffer = (char *)malloc(16);
    char *secret_adjacent = (char *)malloc(32);
    strcpy(key_buffer, "KEY_1234");
    strcpy(secret_adjacent, "TOP_SECRET_JIT_SEED_DATA");

    unsigned char *jit_page = (unsigned char *)valloc(4096);

    /* Harmless payload: NOPs and a RET */
    unsigned char mock_shellcode[] = { 0x90, 0x90, 0x90, 0x90, 0x90, 0xC3 };

    printf("[*] Triggering Out-of-Bounds Read to 'decrypt' payload...\n");
    char temp_leak[64];
    /* OVERRUN: 48-byte read from a 16-byte block */
    memcpy(temp_leak, key_buffer, 48);

    printf("[*] Copying payload to JIT page...\n");
    memcpy(jit_page, mock_shellcode, sizeof(mock_shellcode));

    printf("[*] Shifting JIT page to PROT_EXEC...\n");
    /* Dumped to memgrind-payload.log */
    mprotect(jit_page, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);

    printf("[*] Executing JIT payload...\n");
    void (*exec)() = (void (*)())jit_page;
    exec();

    free(key_buffer);
    free(secret_adjacent);
    free(jit_page);
    return 0;
}
