#include <limits.h>
#include <stdlib.h>
#include <string.h>

struct Point { int x, y; };
struct Buffer {
    Buffer();
    int &operator[](int);
};
void *xrealloc(void *, size_t);
void png_free(void *);
Point origin();

int array_accesses(int *p, int (*grid)[4], int i) {
    Buffer b;
    return p[0] + grid[1][i] + b[2];  // 1, 2 and 1
}

void memory_calls(char *dst, const char *src, size_t n) {
    char *copy = (char *)malloc(n);
    memcpy(copy, src, n);
    dst = (char *)xrealloc(dst, strlen(src));  // strlen neither allocates nor writes
    png_free(copy);
    int *numbers = new int[3];
    delete[] numbers;
}

void local_variables(int n) {
    int a, b = 1, c;                // a and c
    char buffer[16], *cursor;       // both
    char text[] = "text", zero[4] = {0};
    static int counter;             // zero-initialized and not on the stack
    static char table[8];
    int limit = INT_MAX;            // the initializer is a system macro
    Point p, q = {1, 2}, r = origin();  // p
    Buffer constructed;
    for (int i; n > 0; n--) i = n;  // i
}

double casts(int n, void *p) {
    (void)p;
    unsigned char low = (unsigned char)n;
    size_t size = static_cast<size_t>(n);
    return low + double(size) + *reinterpret_cast<int *>(p);
}

int integer_arithmetic(int a, int *p, double d) {
    a += a * 2 - 1;      // 3
    a = a << 3 | a % 4;  // 2, | cannot overflow
    p = p + 1;           // pointers
    d = d * 2.0 + a;     // floating point
    return a / 2;        // 1
}
