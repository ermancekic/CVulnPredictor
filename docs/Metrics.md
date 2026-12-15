# Metrics

Product metrics are computed per function on the libclang AST (`src/modules/metrics/leopard_metrics.py`,
`improving_fuzzing_metrics.py`), process metrics per file from git (`project_metrics.py`). Control statements are
`if`, `for`, `while`, `do`, C++ range-based `for` and `switch`; loops are all of them except `if` and `switch`.

## Size and complexity

- **Lines of code**: distinct non-blank, non-comment lines of the function in its own file.
- **Cyclomatic complexity**: 1 + decision points (`if`, loops, `case` labels, `?:`, C++ `catch`). `&&` and `||`
  do not count.

## Loop structures (LEOPARD C)

- **Number of loops**: all loops of the function.
- **Number of nested loops**: loop nests, i.e. outermost loops that contain at least one further loop. A
  triple-nested loop counts once.
- **Max nesting loop depth**: deepest nesting of loops.

## Dependency (LEOPARD V)

- **Number of parameter variables**: declared parameters.
- **Number of callee parameter variables**: distinct variables (locals, parameters, fields) referenced in the
  arguments of calls.

## Pointers (LEOPARD V)

A pointer operation is pointer ± integer, pointer − pointer, pointer `+=`/`-=` integer, `++`/`--` on a pointer,
dereferencing (`*p`) and member access through a pointer (`p->m`). Typedef'd pointer types count as pointers.

- **Number of pointer arithmetic**: pointer operations in the function.
- **Number of variables involved in pointer arithmetic**: distinct variables (locals, parameters) referenced in the
  pointer operands of these operations.
- **Max pointer arithmetic a variable is involved in**: the highest number of such references to one variable.

## Control structures (LEOPARD V)

The predicate of a control statement is the condition of `if`, `while`, `switch` and `do`, the condition clause of
`for` and the range of a range-based `for`.

- **Number of nested control structures**: outermost control statements that contain at least one further control
  statement.
- **Max nesting level of control structures**: deepest nesting of control statements; an `else if` stays on the
  level of its chain.
- **Max control-dependent control structures**: the largest number of control statements in the subtree of one
  control statement (itself included).
- **Max data-dependent control structures**: the largest number of predicates that reference one and the same
  variable.
- **Number of if without else**: `if` statements without `else` (an `else if` is an `else`).
- **Number of variables in control predicates**: distinct variables (locals, parameters, fields) referenced in
  predicates.

## Process metrics (file level, from git)

- **NumChanges**: commits that changed the file.
- **LinesChanged**: lines added plus deleted by these commits (binary diffs count 0).
- **LinesNew**: lines added by these commits.
- **NumDevs**: distinct author e-mail addresses of these commits.

Merge commits are skipped and renames are followed, so a file's history includes the commits made under its earlier
names; a file created as a copy of another one starts its history when it was created, and a file renamed to the name
of a deleted one does not inherit the deleted file's history. All four come from one `git log --numstat` pass per
repository, whose duration is shared out over the repository's files and recorded as the computation time of each of
the four.

## System-macro filter

By default, nodes located in system headers (the image's `/usr/include`, the compiler's builtin headers) and nodes
produced by expanding macros defined there are invisible to all product metrics, so e.g. the branch inside
`assert()` does not raise the cyclomatic complexity. `main.py --with-system-macros` turns the filter off, which is
faster and is how the main results of the thesis (`result_data/with_system_makros`) were computed.
