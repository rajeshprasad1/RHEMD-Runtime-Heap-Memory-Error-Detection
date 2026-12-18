#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#define THREADS 4
#define ITERATIONS 500

void* stress_worker(void* arg) {
    int id = *((int*)arg);
    for(int i = 0; i < ITERATIONS; i++) {
        char *ptr = (char *)malloc(32);
        memcpy(ptr, "Thread_Safe_Test", 16);

        /* every 100th iteration over-reads: 5 reports per thread */
        if (i % 100 == 0) {
            char leak[64];
            memcpy(leak, ptr, 48);
        }

        free(ptr);
    }
    return NULL;
}

int main() {
    printf("--- Multi-Threaded Concurrency Simulator ---\n");

    pthread_t threads[THREADS];
    int thread_ids[THREADS];

    printf("[*] Spawning %d threads doing rapid allocations...\n", THREADS);
    for(int i = 0; i < THREADS; i++) {
        thread_ids[i] = i;
        pthread_create(&threads[i], NULL, stress_worker, &thread_ids[i]);
    }

    for(int i = 0; i < THREADS; i++) {
        pthread_join(threads[i], NULL);
    }

    printf("[*] Multi-threaded chaos completed.\n");
    return 0;
}
