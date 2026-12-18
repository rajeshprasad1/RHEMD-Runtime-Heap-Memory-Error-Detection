#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>

void process_image(uint32_t width, uint32_t height, const char* image_data, uint32_t actual_data_len) {
    printf("[ImageSim] Parsing image header: Width=%u, Height=%u\n", width, height);

    /* VULNERABILITY: width * height * 4 can wrap around to a small number */
    uint32_t buffer_size = width * height * 4;

    printf("[ImageSim] Calculated buffer size for RGBA pixels: %u bytes\n", buffer_size);

    char *pixel_buffer = (char *)malloc(buffer_size);
    if (!pixel_buffer) {
        printf("[ImageSim] Allocation failed.\n");
        return;
    }

    printf("[ImageSim] Allocated %u bytes at %p. Loading pixel data...\n", buffer_size, pixel_buffer);

    /* OVERRUN when the size wrapped */
    memcpy(pixel_buffer, image_data, actual_data_len);

    printf("[ImageSim] Image processed successfully.\n");
    free(pixel_buffer);
}

int main() {
    printf("Image Parser Simulator Started. PID: %d\n", getpid());

    char safe_pixels[32];
    memset(safe_pixels, 'A', sizeof(safe_pixels));

    char exploit_pixels[128];
    memset(exploit_pixels, 'X', sizeof(exploit_pixels));

    printf("\n--- Processing Safe Image ---\n");
    process_image(2, 2, safe_pixels, 16);

    /* 1073741828 * 4 wraps to 16: 16 bytes allocated, 64 copied */
    printf("\n--- Processing Malicious Image (Integer Overflow) ---\n");
    process_image(1073741828, 1, exploit_pixels, 64);

    return 0;
}
