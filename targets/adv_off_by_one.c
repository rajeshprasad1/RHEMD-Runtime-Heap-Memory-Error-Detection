#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main() {
    printf("--- Poison Null Byte (Off-By-One) Simulator ---\n");

    char *buf = (char *)malloc(16);

    printf("[*] Copying exactly 16 characters of text...\n");
    /* OVERRUN by one: 16 characters + the NUL = 17 bytes */
    strcpy(buf, "AAAAAAAAAAAAAAAA");

    printf("[+] Chunk boundary successfully breached by 1 byte.\n");

    free(buf);
    return 0;
}
