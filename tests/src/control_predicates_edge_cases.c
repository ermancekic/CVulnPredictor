// libclang omits empty for-clauses, so the condition is not always the second child of a for statement.
void forWithoutInit(int i, int n) {
    for (; i < n; i++) {}
}

void forWithoutIncrement(int i, int n, int step) {
    int total = 0;
    for (; i < n;) {
        total += i * step;
        i++;
    }
}

void forWithoutCondition(int n) {
    for (int i = 0;; i++) {
        if (i > n) break;
    }
}
