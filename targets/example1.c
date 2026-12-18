#include <string.h>
#include <stdlib.h>
#include <unistd.h>

void function(char *str) {
    char *buffer = (char *)malloc(16);
    strcpy(buffer, str);   /* OVERRUN: 256 bytes into 16 */
    free(buffer);
}

int main() {
    char large_string[256];
    int i;
    for( i = 0; i < 255; i++) {
        large_string[i] = 'A';
    }
    large_string[255] = '\0';

    function(large_string);
    return 0;
}
