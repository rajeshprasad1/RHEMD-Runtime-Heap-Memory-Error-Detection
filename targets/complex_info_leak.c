#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char username[16];
    int privileges;
} UserProfile;

typedef struct {
    char secret_api_key[32];
    int is_active;
} SecretToken;

int main() {
    printf("--- Complex Info Leak Simulator Started ---\n");

    UserProfile *profile = (UserProfile *)malloc(sizeof(UserProfile));
    SecretToken *token = (SecretToken *)malloc(sizeof(SecretToken));

    strcpy(profile->username, "Alice_Admin");
    profile->privileges = 1;

    strcpy(token->secret_api_key, "SK_LIVE_99887766554433221100");
    token->is_active = 1;

    char leak_buffer[64];
    memset(leak_buffer, 0, sizeof(leak_buffer));

    /* OVERRUN: 48-byte read from a 20-byte block */
    memcpy(leak_buffer, profile, 48);

    printf("[InfoLeak] Leaked data stream acquired.\n");

    free(token);
    free(profile);
    return 0;
}
