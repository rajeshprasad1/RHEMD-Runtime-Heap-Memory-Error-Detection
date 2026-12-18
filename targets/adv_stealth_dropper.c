#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <malloc.h>

int main() {
    printf("--- Stealth Dropper Simulator ---\n");

    /* valloc is hooked, so this block is tracked */
    unsigned char *shellcode = (unsigned char *)valloc(4096);

    unsigned char payload[] = { 0x90, 0x90, 0x90, 0x90, 0xC3 }; /* NOPs, RET */

    printf("[*] Manually writing payload byte-by-byte to evade memcpy hooks...\n");
    /* Not checked: a plain loop calls no hooked function */
    for(int i = 0; i < sizeof(payload); i++) {
        shellcode[i] = payload[i];
    }

    printf("[*] Shifting memory permissions to PROT_EXEC...\n");
    mprotect(shellcode, 4096, PROT_READ | PROT_WRITE | PROT_EXEC);

    printf("[*] Jumping to payload...\n");
    void (*exec)() = (void (*)())shellcode;
    exec();

    free(shellcode);
    return 0;
}
