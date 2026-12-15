import itertools
import os
import subprocess
import sys

import numpy as np
import pytest

from modules import read_json
from modules.calculate_metrics import PRODUCT_METRICS, function_name, iter_functions, parse_file, run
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
    # conditions that begin with a system macro are hidden (before, the body took their place: [1, 3, 0], [1, 3, 1]
    # and [2, 1, 2])
    ("system_macro_conditions.c", "number of if structures without else", [0, 1, 0]),
    ("system_macro_conditions.c", "maximum nesting level of control structures", [1, 1, 1]),
    ("system_macro_conditions.c", "number of variables involved in control predicates", [0, 0, 0]),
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


def test_functions_are_found_and_named_apart(functions):
    assert [function_name(f) for f in functions("function_enumeration.cpp")] == [
        "c_api(int)",
        "Celsius::operator double()",
        "a::Parser::parse(int)",
        "b::Parser::parse(int)",
        "Box<T>::get()",
        "Box<T *>::get()",
    ]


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

    assert history["NumFixes"] == 3
    assert history["NumRecentChanges"] == 12
    assert (history["NumDevs"], history["NumMinorDevs"]) == (2, 1)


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
        assert set(times.files) == set(PRODUCT_METRICS) | set(PROCESS_METRICS)
        assert len(times["lines of code"]) == 2
