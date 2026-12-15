struct Node { int value; };
Node *find(int);
int next(int);

int declaration(int a) {
    if (Node *n = find(a)) {
        a = n->value;
    }
    return a;
}

int declaration_with_else(int a) {
    if (Node *n = find(a)) {
        a = n->value;
    } else {
        if (a) {
            a = 0;
        }
    }
    return a;
}

int init_statement(int a) {
    if (int n = next(a); n > 0) {
        a = n;
    }
    return a;
}

int init_statement_chain(int a) {
    if (int n = next(a); n > 0) {
        a = n;
    } else if (int m = next(n); m > a) {
        a = m;
    } else {
        a = 0;
    }
    return a;
}
