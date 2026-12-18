#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void safe_function() { printf("[FuncPtr] Executing safe normal operations.\n"); }
void malicious_payload() { printf("[FuncPtr] CRITICAL: Execution hijacked! Payload running!\n"); }

struct ExecutionContext {
    char name[16];
    void (*action)();
};

int main() {
    printf("Heap Function Pointer Overwrite Sim. PID: %d\n", getpid());

    struct ExecutionContext *ctx = (struct ExecutionContext *)malloc(sizeof(struct ExecutionContext));
    ctx->action = safe_function;

    printf("[FuncPtr] Context allocated at %p\n", ctx);

    strcpy(ctx->name, "Admin");
    ctx->action();

    printf("\n[FuncPtr] Simulating attacker input...\n");

    /* 16 bytes of filler + the address of malicious_payload */
    char exploit[32];
    memset(exploit, 'A', 16);
    void *ptr = malicious_payload;
    memcpy(exploit + 16, &ptr, sizeof(void*));
    exploit[24] = '\0';

    /* Not checked: overflows 'name' into 'action' inside one block */
    strcpy(ctx->name, exploit);

    ctx->action();

    free(ctx);
    return 0;
}
