import itertools
import os
import subprocess
import sys

import numpy as np
import pytest

from modules import read_json
from modules.calculate_metrics import PRODUCT_METRICS, _is_cxx, function_name, iter_functions, parse_file, run
from modules.metrics import leopard_metrics
from modules.metrics.project_metrics import PROCESS_METRICS, repository_history

# fixture in tests/src, metric, expected value for each function in source order
CASES = [
    ("cyclomatic_complexity.c", "cyclomatic complexity", [2, 2, 3, 4, 3, 4, 4, 4, 8]),
    # noControl, doWhileOnce, doWhileNested, conditionalSimple, conditionalNested, switchFallthrough,
    # ifComplexCond (&& and || add nothing), elseIfChain3, mixAll
    ("cyclomatic_complexity_more.c", "cyclomatic complexity", [1, 2, 3, 2, 3, 3, 2, 4, 8]),
    # one catch, two catches, catch + if, range-based for (was 1 before range-for counted as a loop)
    ("cyclomatic_complexity_cpp.cpp", "cyclomatic complexity", [2, 3, 3, 2]),
    ("number_of_loops.cpp", "number of loops", [0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3]),
    # empty, simple, with_macro, empty_block_lines, comments_and_blanks, with_multiline_macro, only_semicolons
    ("lines_of_code.c", "lines of code", [1, 6, 5, 3, 4, 5, 7]),
    # loop nests: a triple-nested loop is one nest
    ("number_of_nested_loops.c", "number of nested loops", [0, 0, 1, 1, 1, 1, 1, 3, 2]),
    ("max_loop_nesting_level.c", "max nesting loop depth", [0, 1, 2, 3, 3, 2, 2, 3, 13]),
    ("number_of_parameter_variables.c", "number of parameter variables", [0, 1, 2, 3, 4]),
    (
        "number_of_variables_as_callee_parameters.c",
        "number of callee parameter variables",
        [0, 1, 2, 0, 0, 1, 2, 1, 4, 2, 5, 1],
    ),
    (
        "number_of_pointer_arithmetic_operations.c",
        "number of pointer arithmetic",
        [3, 2, 2, 2, 2, 0, 1, 1, 2, 2, 0, 0, 0, 1, 0, 0, 2, 0],
    ),
    (
        "number_of_variables_involved_in_pointer_arithmetic.c",
        "number of variables involved in pointer arithmetic",
        [1, 2, 3, 1, 2, 3, 2, 1, 1, 1, 3, 0, 0, 0, 1, 0, 0, 1, 0],
    ),
    (
        "max_pointer_arithmetic_variable_is_involved.c",
        "max pointer arithmetic variable is involved in",
        [1, 2, 1, 1, 2, 1, 2, 2, 2],
    ),
    # *p++, *++p, o->in.v, typedef'd pointer, p && n - 1, p + 1 - q, p = pp[i - 1]
    # (before operators were attributed exactly: [3, 3, 2, 0, 1, 1, 1], [1, 1, 1, 0, 1, 1, 3], [3, 3, 2, 0, 1, 1, 1])
    ("pointer_arithmetic_edge_cases.c", "number of pointer arithmetic", [2, 2, 1, 1, 0, 2, 0]),
    ("pointer_arithmetic_edge_cases.c", "number of variables involved in pointer arithmetic", [1, 1, 1, 1, 0, 2, 0]),
    ("pointer_arithmetic_edge_cases.c", "max pointer arithmetic variable is involved in", [2, 2, 1, 1, 0, 2, 0]),
    ("controll_structures.c", "number of nested control structures", [0, 0, 0, 0, 0, 0, 1, 1, 2]),
    (
        "control_dependent_control_structures.c",
        "maximum of control dependent control structures",
        [0, 1, 2, 4, 5, 9, 3, 1, 2, 2],
    ),
    ("control_dependent_control_structures.cpp", "maximum of control dependent control structures", [1, 2]),
    ("data_dependent_control_structures.c", "maximum of data dependent control structures", [0, 1, 3, 6]),
    ("if_structures_without_else.c", "number of if structures without else", [1, 1, 0, 2, 2, 4]),
    (
        "number_of_variables_involved_in_control_predicates.c",
        "number of variables involved in control predicates",
        [1, 2, 3, 4, 3, 4, 2, 4],
    ),
    # for loops with empty clauses (before, the second child was taken as condition: [1, 3, 2] and [1, 1, 2])
    ("control_predicates_edge_cases.c", "number of variables involved in control predicates", [2, 2, 2]),
    ("control_predicates_edge_cases.c", "maximum of data dependent control structures", [1, 1, 1]),
    # no_control, one_if, nested_if, if_in_loop, switch_with_if, else_if_chain (one level), loop_switch_if_nested,
    # triple_nested_loops_with_if, nested_else_if
    (
        "maximum_nesting_level_of_control_structures.c",
        "maximum nesting level of control structures",
        [0, 1, 2, 3, 2, 1, 3, 4, 3],
    ),
    # NULL == p is code of the project; errno alone is hidden, without the body taking the place of the condition
    ("system_macro_conditions.c", "number of if structures without else", [0, 1, 0, 0]),
    ("system_macro_conditions.c", "maximum nesting level of control structures", [1, 1, 1, 1]),
    ("system_macro_conditions.c", "number of variables involved in control predicates", [1, 0, 0, 0]),
    # if (T *p = f()) and if (init; condition) (before, the declaration shifted then and else)
    ("condition_declarations.cpp", "number of if structures without else", [1, 1, 1, 0]),
    ("condition_declarations.cpp", "maximum nesting level of control structures", [1, 2, 1, 1]),
    ("condition_declarations.cpp", "number of variables involved in control predicates", [1, 1, 1, 3]),
    # array_accesses, memory_calls, local_variables, casts, integer_arithmetic
    ("memory_metrics.cpp", "number of array accesses", [4, 0, 0, 0, 0]),
    ("memory_metrics.cpp", "number of memory function calls", [0, 6, 0, 0, 0]),
    ("memory_metrics.cpp", "number of local arrays", [0, 0, 3, 0, 0]),
    ("memory_metrics.cpp", "number of uninitialized variables", [0, 0, 6, 0, 0]),
    ("memory_metrics.cpp", "number of casts", [0, 2, 0, 4, 0]),
    ("memory_metrics.cpp", "number of integer arithmetic", [2, 0, 0, 0, 6]),
    ("memory_metrics.cpp", "number of called functions", [1, 5, 1, 0, 0]),
    ("cognitive_complexity.cpp", "cognitive complexity", [7, 1, 7, 7, 2, 5]),
    ("cognitive_complexity.cpp", "number of called functions", [0, 0, 0, 0, 1, 2]),
    # j, total and i have values; the variable of catch (int e) is set by the exception
    ("cognitive_complexity.cpp", "number of uninitialized variables", [0, 0, 0, 0, 0, 0]),
    # 4 * log2(4) for "void name ( {", 12 * log2(10) for the second function, ...
    ("number_of_parameter_variables.c", "halstead volume", [8, 40, 59, 79, 100]),
]


@pytest.mark.parametrize(("fixture", "metric", "expected"), CASES, ids=[f"{f}:{m}" for f, m, _ in CASES])
def test_product_metric(functions, fixture, metric, expected):
    assert [PRODUCT_METRICS[metric](f) for f in functions(fixture)] == expected


# Code that real projects contain and the fixtures above do not: suffix, source, expected values of its last function
SNIPPETS = {
    "macro from another file before the function": (
        ".c",
        '#include "defs.h"\nLOCAL int f(int a) { return a + 1; }',
        {"lines of code": 1, "halstead volume": 40},
    ),
    "macro from the same file before the function": (
        ".c",
        "#define PRIVATE static\nint other(int a) { return a * 2 + a; }\nPRIVATE int f(int a) { return a + 1; }",
        {"lines of code": 1, "halstead volume": 40},
    ),
    "macro from another file before a pointer operation": (
        ".c",
        '#include "defs.h"\nint f(void) { GLOBAL(p)++; return GLOBAL(p)->n + *GLOBAL(q); }',
        {"number of pointer arithmetic": 3},
    ),
    "pointer operation inside a macro": (
        ".c",
        "#define NEXT(p) (*(p)++)\nint f(int *p) { return NEXT(p); }",
        {"number of pointer arithmetic": 2},
    ),
    "malloc converted to another pointer type": (
        ".c",
        "#include <stdlib.h>\nchar *f(size_t n) { char *p = malloc(n); return p; }",
        {"number of memory function calls": 1, "number of called functions": 1},
    ),
    "argument of a converted system call": (
        ".c",
        "#include <string.h>\nint f(const char **s, int i) { int n = strlen(s[i]); return n; }",
        {"number of array accesses": 1, "number of called functions": 1},
    ),
    "member of a system type": (
        ".c",
        "#include <sys/uio.h>\nint f(struct iovec *v, int i) { v[i].iov_len = 0; return v->iov_len + i; }",
        {"number of array accesses": 1, "number of integer arithmetic": 1, "number of pointer arithmetic": 0},
    ),
    "variable of the system": (
        ".c",
        "#include <unistd.h>\nvoid g(char *);\nvoid f(int n) { g(optarg); g(optarg + n); }",
        {
            "number of callee parameter variables": 1,
            "number of pointer arithmetic": 1,
            "number of variables involved in pointer arithmetic": 0,
        },
    ),
    "values hidden in the type or in P()": (
        ".cpp",
        "struct P { int x, y; };\ntemplate <int N> struct Vec { int v[N]; };\n"
        "void f() { P p = P(); auto q = P(); Vec<4> v; char(*r)[10]; int a = 0; decltype(a) b; __typeof__(a) c; }",
        {"number of uninitialized variables": 4},  # v, r, b and c
    ),
    "loop variable in a template": (
        ".cpp",
        "template <class T> int f(const T &v) { int s = 0; for (int x : v) s += x; return s; }",
        {"number of uninitialized variables": 0},
    ),
    "thread-local variables": (
        ".cpp",
        "void f() { thread_local int x; thread_local char b[4]; }",
        {"number of uninitialized variables": 0, "number of local arrays": 0},
    ),
    "pointer plus a system constant": (
        ".c",
        "#include <stdio.h>\nchar *f(char *buf) { buf += BUFSIZ; return buf + BUFSIZ; }",
        {"number of integer arithmetic": 0, "number of pointer arithmetic": 2},
    ),
    "calls through function pointers": (
        ".c",
        "#include <stdlib.h>\nstruct z { void *(*zalloc)(void *, int); void (*zfree)(void *, void *); void *o; };\n"
        "void f(struct z *s) { void *p = (*s->zalloc)(s->o, 1); (*s->zfree)(s->o, p); (free)(p); }",
        {"number of memory function calls": 3, "number of called functions": 3},
    ),
    "calls that depend on a template type": (
        ".cpp",
        "#include <stdlib.h>\n#include <string.h>\ntemplate <class T> void helper(T *);\n"
        "template <class T> void f(T *q, T *p, int n) { memcpy(q, p, n * sizeof(T)); helper(p); free(q); T t = T(n); }",
        {"number of memory function calls": 2, "number of called functions": 3},
    ),
    "a ?: b": (
        ".c",
        "int f(int *p, int i, int b) { return p[i + 1] ?: b; }",
        {
            "number of array accesses": 1,
            "number of integer arithmetic": 1,
            "cognitive complexity": 1,
            "cyclomatic complexity": 2,
        },
    ),
    "recursion of a template": (
        ".cpp",
        "template <class T> T f(T n) { return n <= 1 ? 1 : n * f(n - 1); }",
        {"cognitive complexity": 2},
    ),
    "declaration that begins with a system macro": (
        ".c",
        "#include <stdbool.h>\nint g(int *);\nint f(int *p) { bool ok = g(p) && *p > 3; return ok; }",
        {"number of called functions": 1, "number of pointer arithmetic": 1, "cognitive complexity": 1},
    ),
    "loop that begins with a system macro": (
        ".c",
        "#include <sys/queue.h>\nstruct node { int n; TAILQ_ENTRY(node) next; }; TAILQ_HEAD(list, node);\n"
        "int f(struct list *l, int s) { struct node *p; TAILQ_FOREACH(p, l, next) { if (p->n) s += p->n; } return s; }",
        {"number of loops": 1, "number of if structures without else": 1, "number of pointer arithmetic": 2},
    ),
    "system macro that the project defines anew": (
        ".c",
        "#include <assert.h>\nvoid fail(void);\n#undef assert\n#define assert(x) do { if (!(x)) fail(); } while (0)\n"
        "void f(int x) { assert(x); }",
        {"number of if structures without else": 1, "number of called functions": 1},
    ),
    "else with a system macro only": (
        ".c",
        "#include <assert.h>\nvoid g(int);\nvoid f(int x) { if (x) g(1); else assert(x); }",
        {"cognitive complexity": 2, "number of if structures without else": 0},
    ),
    "names of memory functions": (
        ".c",
        "void bzero(void *, unsigned long), *uprv_malloc_68(int), *g_malloc0(int), vorbis_free(void *);\n"
        "int bitmap_is_free(int);\n"
        "void f(void *p) { bzero(p, 8); uprv_malloc_68(8); g_malloc0(8); vorbis_free(p); bitmap_is_free(1); }",
        {"number of memory function calls": 4},
    ),
    "objects created with one argument": (
        ".cpp",
        "struct S { S(int); S(int, int); };\nint f(int c) { S s = S(c); S t = S(1, 2); return int(c); }",
        {"number of casts": 1},
    ),
}
_DEFS = "#define LOCAL static\nstruct globals { struct node { int n; } *p; int *q; } g;\n#define GLOBAL(v) (g.v)\n"


@pytest.mark.parametrize("name", SNIPPETS)
def test_unusual_code(functions, tmp_path, name):
    suffix, source, expected = SNIPPETS[name]
    (tmp_path / "defs.h").write_text(_DEFS)
    (tmp_path / f"code{suffix}").write_text(source + "\n")
    function = functions(tmp_path / f"code{suffix}")[-1]
    assert {metric: PRODUCT_METRICS[metric](function) for metric in expected} == expected


# assert() expands to a branch in every C library; with the filter it must not count.
SYSTEM_MACRO_CASE = {
    "number of if structures without else": 2,
    "cyclomatic complexity": 3,
    "number of loops": 0,
    "number of pointer arithmetic": 0,
    "maximum nesting level of control structures": 1,
    "maximum of control dependent control structures": 1,
    "maximum of data dependent control structures": 0,
    "number of variables involved in control predicates": 0,
    "cognitive complexity": 2,
    "number of called functions": 0,
    "number of casts": 0,
}


def test_system_macros_are_filtered(functions):
    (function,) = functions("system_header_test.c")
    assert {metric: PRODUCT_METRICS[metric](function) for metric in SYSTEM_MACRO_CASE} == SYSTEM_MACRO_CASE


def test_system_macros_count_without_filter(functions):
    (function,) = functions("system_header_test.c", filter_system_macros=False)
    assert PRODUCT_METRICS["cyclomatic complexity"](function) > SYSTEM_MACRO_CASE["cyclomatic complexity"]
    casts = PRODUCT_METRICS["number of casts"]
    assert casts(functions("system_macro_conditions.c")[0]) == 0
    assert casts(functions("system_macro_conditions.c", filter_system_macros=False)[0]) == 1  # NULL is ((void *)0)


def test_logical_operators_count_when_their_operands_are_hidden(clang_args, tmp_path):
    (tmp_path / "system").mkdir()
    (tmp_path / "system" / "text.h").write_text("struct Text { bool operator==(const Text &) const; };\n")
    source = tmp_path / "same.cpp"  # the filter hides a == b, because it refers to a system header
    source.write_text(
        "#include <text.h>\nbool same(Text a, Text b, bool c) { return a == b && b == a && c || a == b; }\n"
    )
    args = [*clang_args, "-isystem", str(tmp_path / "system")]
    (same,) = iter_functions(parse_file(str(source), args, filter_system_macros=True), str(source))
    assert PRODUCT_METRICS["cognitive complexity"](same) == 2


def test_sources_need_not_be_utf_8(functions, tmp_path):
    source = 'int f(char *s) { for (int i = 0; s[i] != "\xe4"[0]; i++) s->x; return 0; /* \xfc */ }\n'
    (tmp_path / "latin1.c").write_bytes(source.encode("latin-1"))
    (function,) = functions(tmp_path / "latin1.c")
    values = {metric: calculate(function) for metric, calculate in PRODUCT_METRICS.items()}
    assert (values["lines of code"], values["number of loops"]) == (1, 1)
    assert values["halstead volume"] > 100


def test_functions_are_found_and_named_apart(functions):
    assert [function_name(f) for f in functions("function_enumeration.cpp")] == [
        "c_api(int)",
        "Celsius::operator double()",
        "a::Parser::parse(int)",
        "b::Parser::parse(int)",
        "Box<T>::get()",
        "Box<T *>::get()",
        "operator-(const Point &, const Point &)",
        "BigEndian<T>::operator type-parameter-0-0()",  # see _is_vulnerable
    ]


@pytest.mark.parametrize(
    ("code", "cxx"),
    [
        ('/* Written using the class std::string.\n   namespace x */ int f(void); char *s = "std::string";\n', False),
        ('void f(int x) { __asm__("nop" ::"r"(x)); }\nstruct s { int class; };\n', False),
        ("/*" + " license" * 1000 + " */\nclass C {\n};\n", True),  # was not found behind a long comment
        ("template <typename T> T f(T x) { return x; }\n", True),
        ("inline int f() { return ns::g(); }\n", True),
    ],
)
def test_language_of_a_header(tmp_path, code, cxx):
    (tmp_path / "x.h").write_text(code)
    assert _is_cxx(str(tmp_path / "x.h")) == cxx


def test_deep_expressions_stay_below_the_recursion_limit(functions, tmp_path):
    depth = 400
    source = tmp_path / "deep.c"
    source.write_text(f"int *deep(int *p) {{\n    return p{' + 1' * depth};\n}}\n")  # (((p + 1) + 1) + ...)
    (deep,) = functions(source)
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(150)  # far below the depth of the AST
    try:
        values = {metric: calculate(deep) for metric, calculate in PRODUCT_METRICS.items()}
    finally:
        sys.setrecursionlimit(limit)
    assert values["number of pointer arithmetic"] == depth
    assert values["max pointer arithmetic variable is involved in"] == depth
    assert values["cyclomatic complexity"] == 1


def test_a_long_else_if_chain_is_walked_only_once(functions, monkeypatch, tmp_path):
    (tmp_path / "chain.c").write_text("int f(int a) { " + " else ".join(["if (a) a--;"] * 100) + " return a; }\n")
    (chain,) = functions(tmp_path / "chain.c")
    walk, visited = leopard_metrics.walk, []
    nodes = sum(1 for _ in walk(chain))
    monkeypatch.setattr(leopard_metrics, "walk", lambda cursor: (visited.append(node) or node for node in walk(cursor)))

    assert PRODUCT_METRICS["maximum of control dependent control structures"](chain) == 100
    assert len(visited) <= nodes  # was 50 times as many, which took minutes for a chain of 800


def _git_repo(path):
    path.mkdir()
    # --follow tracks one file name in commit-date order, so commits need distinct, increasing dates
    dates = (f"2025-01-01T00:00:{second:02d}" for second in itertools.count())

    def git(*args, email="alice@example.com", date=None):
        date = date or next(dates)
        env = os.environ | {
            "GIT_AUTHOR_NAME": "dev",
            "GIT_AUTHOR_EMAIL": email,
            "GIT_AUTHOR_DATE": date,
            "GIT_COMMITTER_NAME": "dev",
            "GIT_COMMITTER_EMAIL": email,
            "GIT_COMMITTER_DATE": date,
        }
        command = ["git", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args]
        subprocess.run(command, cwd=path, env=env, check=True, capture_output=True)

    git("init", "-q")
    return git


def _hash_object(repo, path):
    command = ["git", "hash-object", "-t", "commit", "-w", str(path)]
    return subprocess.run(command, cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def _shin(history):
    return {metric: history[metric] for metric in ("NumChanges", "LinesChanged", "LinesNew", "NumDevs")}


def test_repository_history_follows_renames_skips_merges_and_starts_copies_fresh(tmp_path):
    repo = tmp_path / "repo"
    git = _git_repo(repo)
    (repo / "old.c").write_text("a\nb\nc\n")
    git("add", "old.c")
    git("commit", "-qm", "add")  # +3
    (repo / "old.c").write_text("a\nB\nc\nd\n")
    git("commit", "-qam", "edit", email="bob@example.com")  # +2 -1
    git("mv", "old.c", "new.c")
    git("commit", "-qm", "rename")  # 0 lines, still a change of the file
    git("checkout", "-qb", "side")
    (repo / "new.c").write_text("a\nB\nc\nd\ne\n")
    git("commit", "-qam", "side")  # +1
    git("checkout", "-q", "main")
    git("merge", "-q", "--no-ff", "-m", "merge", "side")  # merge commits are not counted
    (repo / "copy.c").write_text((repo / "new.c").read_text())
    git("add", "copy.c")
    git("commit", "-qm", "copy")  # a copy starts its own history

    history = repository_history(str(repo))

    assert _shin(history["new.c"]) == {"NumChanges": 4, "LinesChanged": 7, "LinesNew": 6, "NumDevs": 2}
    assert _shin(history["copy.c"]) == {"NumChanges": 1, "LinesChanged": 5, "LinesNew": 5, "NumDevs": 1}
    assert "old.c" not in history


def test_renamed_file_does_not_inherit_the_history_of_a_deleted_file(tmp_path):
    repo = tmp_path / "repo"
    git = _git_repo(repo)
    (repo / "b.c").write_text("first\nfile\n")
    git("add", "b.c")
    git("commit", "-qm", "add b")
    (repo / "a.c").write_text("1\n2\n3\n")
    git("add", "a.c")
    git("commit", "-qm", "add a")
    git("rm", "-q", "b.c")
    git("commit", "-qm", "drop b")
    git("mv", "a.c", "b.c")
    git("commit", "-qm", "a becomes b")

    history = repository_history(str(repo))

    assert list(history) == ["b.c"]
    assert _shin(history["b.c"]) == {"NumChanges": 2, "LinesChanged": 3, "LinesNew": 3, "NumDevs": 1}  # add a, rename


def test_fixes_recent_changes_and_minor_developers(tmp_path):
    repo = tmp_path / "repo"
    git = _git_repo(repo)
    subjects = {
        0: "Fix heap-buffer-overflow in the parser",
        1: "ossfuzz 1234: avoid a use-after-free",
        2: "CVE-2024-1: check the length",
        3: "Add a test fixture and a prefix",  # neither "fixture" nor "prefix" is a fix
        4: "control \x01 characters \x1f in a subject",
        5: "Use fixed-point arithmetic and a fixed size buffer",  # not a fix either
        6: "Avoid segfault in x",
        7: "Handle double free and leaked memory",
        8: "use of uninitialized value",
    }
    for i in range(22):
        (repo / "a.c").write_text(f"{i}\n")
        git("add", "a.c")
        git(
            *("commit", "-qm", subjects.get(i, "work")),
            email="bob@example.com" if i == 5 else "alice@example.com",  # 1 of 22 commits, less than 5%
            date=f"202{3 if i < 10 else 5}-01-01T00:01:{i:02d}",
        )

    history = repository_history(str(repo))["a.c"]

    assert history["NumFixes"] == 6
    assert history["NumRecentChanges"] == 12
    assert (history["NumDevs"], history["NumMinorDevs"]) == (2, 1)


@pytest.mark.parametrize("way", ["signature", "missing object"])
def test_the_git_settings_of_an_image_start_no_program_here(tmp_path, way):
    repo = tmp_path / "repo"
    git = _git_repo(repo)
    (repo / "a.c").write_text("int a;\n")
    git("add", "a.c")
    git("commit", "-qm", "add")
    program = tmp_path / "program"
    program.write_text(f'#!/bin/sh\ntouch "{tmp_path / "started"}"\n')
    program.chmod(0o755)
    if way == "signature":
        commit = subprocess.run(["git", "cat-file", "commit", "HEAD"], cwd=repo, capture_output=True, text=True).stdout
        signature = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----\n\n"
        (tmp_path / "signed").write_text(commit.replace("\n\n", "\n" + signature, 1))
        git("config", "log.showSignature", "true")
        git("config", "gpg.program", str(program))
        git("update-ref", "HEAD", _hash_object(repo, tmp_path / "signed"))
    else:
        for name, value in {
            "core.repositoryformatversion": "1",
            "extensions.partialClone": "origin",
            "remote.origin.promisor": "true",
            "remote.origin.url": f"ext::{program}",
            "protocol.ext.allow": "always",
        }.items():
            git("config", name, value)
        blob = subprocess.run(["git", "rev-parse", "HEAD:a.c"], cwd=repo, capture_output=True, text=True).stdout.strip()
        (repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()

    repository_history(str(repo))

    assert not (tmp_path / "started").exists()


def test_headers_are_found_like_in_the_build_of_the_image(llvm_dir, tmp_path):
    case = tmp_path / "demo_1"
    files = {
        "include/time.h": "#ifndef __STRICT_ANSI__\ntypedef long time_t;\n#endif\n",  # as glibc does for POSIX names
        "include/linux/time.h": "",  # must not replace <time.h>, although linux/ also holds a types.h
        "include/linux/types.h": "",
        "include/stdlib.h": "typedef long word;\n",
        "include/c++/9/stdlib.h": "#error the C header is meant\n",
        "include/c++/9/string": "#include <bits/config.h>\n#include_next <stdlib.h>\n"
        "namespace std { struct string { config_size size; }; }\n",
        "include/x86_64-linux-gnu/c++/9/bits/config.h": "typedef unsigned long config_size;\n",
        "demo/types.h": "typedef unsigned char u8;\n",
        "demo/stamp.c": '#include "types.h"\n#include <time.h>\nvoid stamp(time_t t, u8 *p) { *p = t; }\n',
        "demo/api/demo/box.hh": "struct Box { int fill(std::string &s, word n); };\n",
        "demo/src/box.cc": "#include <string>\n#include <demo/box.hh>\nint Box::fill(std::string &s, word n) {}\n",
    }
    for name, text in files.items():
        (case / name).parent.mkdir(parents=True, exist_ok=True)
        (case / name).write_text(text)

    run(case, llvm_dir, tmp_path / "data")

    functions = read_json(tmp_path / "data" / "metrics" / "demo_1.json.gz")
    assert "stamp(time_t, u8 *)" in functions[str(case / "demo" / "stamp.c")]
    assert "Box::fill(std::string &, word)" in functions[str(case / "demo" / "src" / "box.cc")]
    assert not (tmp_path / "data" / "logs" / "missing_includes" / "demo_1.json").exists()


def test_headers_of_the_project_do_not_replace_those_of_the_system(llvm_dir, tmp_path):
    case = tmp_path / "demo_1"
    files = {
        "include/time.h": "typedef long time_t;\n",
        "include/thread": "",  # a header of C++; the project has a directory of the same name
        "demo/util/time.h": "typedef int ticks;\n",
        "demo/util/clock.h": "#include <time.h>\n",
        "demo/util/config.h": "typedef int word;\n",
        "demo/api/thread/check.h": "#define CHECK(x) if (!(x)) return\n",
        "demo/src/quoted.c": '#include "clock.h"\nvoid stamp(time_t *t) { *t = 0; }\n',
        "demo/src/angled.c": "#include <config.h>\n#include <time.h>\nvoid stamp(time_t *t, word w) { *t = w; }\n",
        "demo/src/macro.c": "#include <thread/check.h>\nvoid guarded(int x) { CHECK(x); }\n",
    }
    for name, text in files.items():
        (case / name).parent.mkdir(parents=True, exist_ok=True)
        (case / name).write_text(text)

    run(case, llvm_dir, tmp_path / "data")

    functions = read_json(tmp_path / "data" / "metrics" / "demo_1.json.gz")
    assert "stamp(time_t *)" in functions[str(case / "demo" / "src" / "quoted.c")]
    assert "stamp(time_t *, word)" in functions[str(case / "demo" / "src" / "angled.c")]
    guarded = functions[str(case / "demo" / "src" / "macro.c")]["guarded(int)"]
    assert guarded["number of if structures without else"] == 1  # a macro of the project, so the filter keeps it


def test_the_cxx_library_is_the_one_of_the_build(llvm_dir, tmp_path):
    case = tmp_path / "demo_1"
    files = {
        "include/c++/9/string": "#error OSS-Fuzz does not build with the library of GCC\n",
        "include/c++/v1/string": "#include <__config_site>\nnamespace std { struct string { size n; }; }\n",
        "include/x86_64-unknown-linux-gnu/c++/v1/__config_site": "typedef unsigned long size;\n",
        "demo/a.cc": "#include <string>\nvoid f(std::string s, size n) {}\n",
    }
    for name, text in files.items():
        (case / name).parent.mkdir(parents=True, exist_ok=True)
        (case / name).write_text(text)

    run(case, llvm_dir, tmp_path / "data")

    functions = read_json(tmp_path / "data" / "metrics" / "demo_1.json.gz")[str(case / "demo" / "a.cc")]
    assert "f(std::string, size)" in functions


def test_headers_of_this_computer_are_not_used(llvm_dir, tmp_path):
    case = tmp_path / "demo_1"
    (case / "demo").mkdir(parents=True)
    source = case / "demo" / "a.c"
    source.write_text("#include <stdio.h>\nvoid f(FILE *file) {}\n")

    run(case, llvm_dir, tmp_path / "data")

    functions = read_json(tmp_path / "data" / "metrics" / "demo_1.json.gz")[str(source)]
    assert "f(FILE *)" not in functions  # the image of this case has no stdio.h, whatever is installed here


@pytest.mark.parametrize(
    "directory", ["demo", "work/build", None]
)  # in the sources, built outside of them, no autotools
def test_config_h_is_used_like_in_the_build(llvm_dir, tmp_path, directory):
    case = tmp_path / "demo_1"
    (case / "demo").mkdir(parents=True)
    (case / "demo" / "a.c").write_text(
        "#ifdef HAVE_CONFIG_H\n#include <config.h>\n#endif\n#ifdef HAVE_FEATURE\nvoid feature(u16 n) {}\n#endif\n"
        "void always(void) {}\n"
    )
    if directory:
        (case / directory).mkdir(parents=True, exist_ok=True)
        (case / directory / "config.h").write_text("#define HAVE_FEATURE 1\ntypedef unsigned short u16;\n")

    run(case, llvm_dir, tmp_path / "data")

    functions = read_json(tmp_path / "data" / "metrics" / "demo_1.json.gz")[str(case / "demo" / "a.c")]
    assert set(functions) - {"__project_metrics__"} == {"always()", *(["feature(u16)"] if directory else [])}


def test_run_writes_metrics_timings_and_missing_includes(llvm_dir, tmp_path):
    case = tmp_path / "repositories" / "demo_1"  # <project>_<localID>
    (case / "demo" / "src").mkdir(parents=True)
    (case / "demo" / "include").mkdir()
    (case / "include").mkdir()  # the image's /usr/include
    (case / "demo" / "include" / "api.h").write_text("typedef int *handle;\n")
    # main.c only includes the private header, which needs the public one from another directory
    (case / "demo" / "src" / "private.h").write_text("#include <api.h>\n")
    (case / "include" / "sysonly.h").write_text("#define CHECK(x) if (!(x)) return\n")
    source = case / "demo" / "src" / "main.c"
    source.write_text(
        '#include "private.h"\n#include <sysonly.h>\n#include "nowhere.h"\n'
        "void walk(handle h) { h++; }\n"
        "void guarded(int x) { CHECK(x); }\n"
    )
    data = tmp_path / "data"

    run(case, llvm_dir, data)

    files = read_json(data / "metrics" / "demo_1.json.gz")
    functions = files[str(source)]
    assert functions["__project_metrics__"] == dict.fromkeys(PROCESS_METRICS, 0)
    assert set(functions["walk(handle)"]) == set(PRODUCT_METRICS)
    assert functions["walk(handle)"]["number of pointer arithmetic"] == 1  # api.h was found through private.h
    assert functions["guarded(int)"]["number of if structures without else"] == 0  # sysonly.h is a system header
    assert read_json(data / "logs" / "missing_includes" / "demo_1.json") == {str(source): ["nowhere.h"]}
    with np.load(data / "times" / "demo_1.npz") as times:
        assert set(times.files) == set(PRODUCT_METRICS) | set(PROCESS_METRICS) | {"syntax tree"}
        assert len(times["lines of code"]) == 2
