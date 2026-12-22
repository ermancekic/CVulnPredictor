#include <errno.h>
#include <stddef.h>

int with_else(int *p, int a, int b) {
    if (NULL == p) {
        a = b;
    } else {
        b = a;
    }
    return a + b;
}

int else_if_chain(int a) {
    if (errno == 1) {
        a = 1;
    } else if (errno == 2) {
        a = 2;
    } else if (errno == 3) {
        a = 3;
    }
    return a;
}

int loop(int a, int b) {
    while (errno) {
        a = b;
    }
    return a;
}

int hidden_condition(int a, int b) {
    if (errno) {
        a = b;
    } else {
        b = a;
    }
    return a + b;
}
