// Each operator is attributed to the node that performs it, not to every node whose tokens contain it.
typedef int *IntPtr;
struct Inner { int v; };
struct Outer { struct Inner in; };

void derefPostIncrement(int *p) {
    int x = *p++;           // dereference + increment = 2
    (void)x;
}

void derefPreIncrement(int *p) {
    int x = *++p;           // dereference + increment = 2
    (void)x;
}

void arrowThenDot(struct Outer *o) {
    int x = o->in.v;        // one '->'; '.v' is not an access through a pointer
    (void)x;
}

void typedefPointer(IntPtr p) {
    p++;                    // IntPtr is a pointer type = 1
}

void logicalAndWithMinus(int *p, int n) {
    if (p && n - 1) {}      // no pointer arithmetic
}

void unparenthesizedDifference(int *p, int *q) {
    long d = p + 1 - q;     // p + 1, then pointer - pointer = 2
    (void)d;
}

void subscriptWithMinus(int **pp, int i) {
    int *p;
    p = pp[i - 1];          // indexing with an integer subtraction, no pointer arithmetic
    (void)p;
}
