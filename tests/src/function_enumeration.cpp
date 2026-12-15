// Function definitions inside extern "C" blocks, conversion operators, partial specializations and equally
// named members of different classes must all be found and kept apart.
extern "C" {
int c_api(int x) { return x; }
}

struct Celsius {
    double value;
    operator double() const { return value; }
};

namespace a {
struct Parser { int parse(int x); };
int Parser::parse(int x) { return x; }
}

namespace b {
struct Parser { int parse(int x); };
int Parser::parse(int x) { return x + 1; }
}

template <typename T> struct Box { T get() { return T(); } };
template <typename T> struct Box<T *> { T *get() { return nullptr; } };
