#include <stdio.h>
#include <stdlib.h>

typedef struct node_t {
    int x;
    int y;
    char z;
} node;

struct another_node {
    struct node_t aa;
    int t;
};

typedef struct another_node *ANOTHER_NODE;

int main() {
    int x = 10;
    int tt = 4;
    int i = 0;

    int *y = (int *)malloc(x * sizeof(int));

    x++;

    y = (int *)realloc(y, x * sizeof(int));

    int *z = y;
    int *t = z + 11;
    int *p = z + 5;

    while (i < 6) {
        p--;
        i++;
    }

    i = 0;

    int *q = z + 4;

    while (i < 7) {
        q++;
        i++;
    }

    free(y);

    int *leak = (int *)malloc((x + 1) * sizeof(int));

    double *dd = NULL;

    dd = (double *)malloc(10 * sizeof(double));

    int *pp = (int *)malloc((tt + 1) * 4);

    int *qq = (int *)malloc(60);

    int *deb = (int *)malloc((x) * sizeof(int));

    free(z);

    printf("val = %d\n", z[2]);

    node *node_ptr = (node *)malloc(2 * sizeof(node));

    free(node_ptr);

    ANOTHER_NODE ptr1 =
        (ANOTHER_NODE)malloc(
            (x + i) * sizeof(struct another_node)
        );

    return 1;
}
