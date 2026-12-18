#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main() {
    printf("--- Calloc API Evasion Simulator ---\n");

    /* calloc is hooked too, so this block is tracked like a malloc'd one */
    char *stealth_buf = (char *)calloc(1, 16);

    printf("[*] Attempting a buffer overflow on calloc'd memory...\n");
    /* OVERRUN */
    char overflow_data[] = "THIS_IS_WAY_MORE_THAN_16_BYTES_OF_DATA";
    memcpy(stealth_buf, overflow_data, sizeof(overflow_data));

    printf("[*] Overflow done (RHEMD reports it in memgrind.log).\n");
    free(stealth_buf);

    return 0;
}
