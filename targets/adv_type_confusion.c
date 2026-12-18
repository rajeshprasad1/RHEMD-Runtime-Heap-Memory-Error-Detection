#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char name[32];
} User;

typedef struct {
    void (*action)();
    char padding[24];
} AdminPrivs;

void safe_action() { printf("[+] Safe action executed.\n"); }
void pwned() { printf("[!] SYSTEM COMPROMISED - Shell Code Executed!\n"); }

int main() {
    printf("--- UAF Type Confusion Simulator ---\n");

    User *u = (User *)malloc(sizeof(User));
    free(u);

    /* without RHEMD's quarantine, this would reuse u's chunk */
    AdminPrivs *admin = (AdminPrivs *)malloc(sizeof(AdminPrivs));
    admin->action = safe_action;

    printf("[*] Attacker overwriting dangling pointer...\n");

    /* ILLEGAL ACCESS: write through the dangling pointer */
    void *pwned_addr = pwned;
    memcpy(u->name, &pwned_addr, sizeof(void*));

    admin->action();

    free(admin);
    return 0;
}
