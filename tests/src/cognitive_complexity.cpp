int other(int);

int sum_of_primes(int max) {  // the example of the Cognitive Complexity paper, 7
    int total = 0;
    for (int i = 1; i <= max; ++i) {     // +1
        for (int j = 2; j < i; ++j) {    // +2
            if (i % j == 0) {            // +3
                goto next;               // +1
            }
        }
        total += i;
    next:;
    }
    return total;
}

const char *get_words(int number) {  // the other example, 1
    switch (number) {                // +1
        case 1: return "one";
        case 2: return "a couple";
        case 3: return "a few";
        default: return "lots";
    }
}

int else_if_chain(int a) {
    if (a == 1) {            // +1
        return 1;
    } else if (a == 2) {     // +1
        return a > 0 ? 2 : 3;  // +2
    } else {                 // +1
        if (a) return 4;     // +2
    }
    return 0;
}

bool logical(bool a, bool b, bool c, bool d) {
    bool same = a && b && (c && d);    // +1
    bool mixed = a && b || c && d;     // +3
    bool negated = a && !(b && c);     // +2
    return same || mixed || negated;   // +1
}

int factorial(int n) {
    return n <= 1 ? 1 : n * factorial(n - 1);  // +1, +1 for the recursion
}

int nested_in_lambda_and_catch(int n) {
    auto f = [&](int k) {
        if (k) n++;          // +2
    };
    try {
        f(n);
    } catch (int e) {        // +1
        while (n) n--;       // +2
    }
    return other(n) + other(n + 1);
}
