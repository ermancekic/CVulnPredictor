# Metrics

Product metrics are computed per function on the libclang AST (`src/modules/metrics/leopard_metrics.py`,
`improving_fuzzing_metrics.py`, `memory_metrics.py`, `complexity_metrics.py`), process metrics per file from git
(`project_metrics.py`). Control statements are
`if`, `for`, `while`, `do`, C++ range-based `for` and `switch`; loops are all of them except `if` and `switch`.
The syntax tree of a function is read once for all product metrics; the timings list this separately as `syntax tree`.

## Size and complexity

- **Lines of code**: distinct non-blank, non-comment lines of the function in its own file.
- **Cyclomatic complexity**: 1 + decision points (`if`, loops, `case` labels, `?:`, C++ `catch`). `&&` and `||`
  do not count.
- **Cognitive complexity** (Campbell, SonarSource 2018): how hard the control flow is to follow. `if`, `?:`, `switch`,
  loops and `catch` count 1 plus their nesting depth; `else`, `else if`, `goto`, each run of equal logical operators
  and direct recursion count 1.
- **Halstead volume**: N · log₂ n for the N operators and operands of the function, n of them distinct. A pair of
  brackets is one operator.

## Loop structures (LEOPARD C)

- **Number of loops**: all loops of the function.
- **Number of nested loops**: loop nests, i.e. outermost loops that contain at least one further loop. A
  triple-nested loop counts once.
- **Max nesting loop depth**: deepest nesting of loops.

## Dependency (LEOPARD V)

- **Number of parameter variables**: declared parameters.
- **Number of callee parameter variables**: distinct variables (locals, parameters, fields) referenced in the
  arguments of calls.
- **Number of called functions**: distinct names of the functions called (fan-out), without constructors. Not part of
  LEOPARD.

## Pointers (LEOPARD V)

A pointer operation is pointer ± integer, pointer − pointer, pointer `+=`/`-=` integer, `++`/`--` on a pointer,
dereferencing (`*p`) and member access through a pointer (`p->m`). Typedef'd pointer types count as pointers.

- **Number of pointer arithmetic**: pointer operations in the function.
- **Number of variables involved in pointer arithmetic**: distinct variables (locals, parameters) referenced in the
  pointer operands of these operations.
- **Max pointer arithmetic a variable is involved in**: the highest number of such references to one variable.

## Memory safety

Constructs behind the crash types of ARVO: about half of its crashes are buffer overflows, a fifth are uses of
uninitialized values and a tenth are use-after-free or invalid frees.

- **Number of array accesses**: `a[i]`, including `operator[]` of C++ containers.
- **Number of memory function calls**: calls that allocate, free, copy or fill memory, recognised by the end of their
  name (`malloc`, `free`, `memcpy`, `strcpy`, `snprintf`, ... and wrappers such as `png_free`), `new` and `delete`.
- **Number of local arrays**: arrays on the stack.
- **Number of uninitialized variables**: local variables declared without a value.
- **Number of casts**: explicit casts, except to `void` and `Class(x)`, which creates an object.
- **Number of integer arithmetic**: `+ - * / % << >>` and their assignments on integers.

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
- **NumFixes**: those of these commits whose subject speaks of a fix, bug, crash, overflow, leak, CVE, fuzzer or the
  like.
- **NumRecentChanges**: those of these commits made in the year before the newest non-merge commit of the
  repository. Recent changes are what regression fuzzing targets (Zhu and Böhme, CCS 2021).
- **NumMinorDevs**: authors of less than 5% of these commits (Bird et al., ESEC/FSE 2011).

Merge commits are skipped and renames are followed, so a file's history includes the commits made under its earlier
names; a file created as a copy of another one starts its history when it was created, and a file renamed to the name
of a deleted one does not inherit the deleted file's history. All of them come from one `git log --numstat` pass per
repository, whose duration is shared out over the repository's files and recorded as the computation time of each.

## Budget ranking

The main comparison gives every metric the same budget: a share of the functions of a case, or of its lines of code,
spent from the highest value down. It needs no threshold, so none is fitted to the data it is judged on.

- Functions with the same value are taken in random order, and those without a value last. A metric without
  information thus equals random choice, which finds x% of the vulnerabilities in x% of the functions.
- The cases of a project are averaged first, then the projects, so that each project counts the same.
- The 95% intervals come from 2,000 bootstrap samples of the projects. The difference to lines of code is calculated
  within each sample. With 31 metrics compared, about one is marked as different by chance at any budget.
- With lines of code as the budget, a long function costs more than a short one.

A vulnerability is the function in which the fuzzer crashed, which is not always the one with the mistake.

## Scores

A metric flags every function whose value reaches a threshold. Lift is the share of vulnerabilities found divided by
the share of functions flagged; 1 is random choice. F_β combines precision and recall and weighs one missed
vulnerability like β² false alarms:

| Score | One missed vulnerability weighs like | Found at the best threshold | Functions flagged |
|---|---|---|---|
| F1, F2, F3 | 1, 4, 9 false alarms | 0.5 to 2.4% | 0.01 to 0.2% |
| F5 | 25 false alarms | 5% | 0.3 to 0.5% |
| F10 | 100 false alarms | 8 to 10% | about 1% |
| F20 | 400 false alarms | 19% | about 3% |
| F50 | 2,500 false alarms | about half | about 20% |

The last two columns are the medians over the product metrics in `result_data/`. Its thresholds are coarse: for F50,
up to 5 of 16 metrics can only flag everything, so new runs, which also try small thresholds, will differ. With one
vulnerability among some 20,000 functions, the usual F1 to F3 hardly value finding more. From about F100 on, flagging
every function wins for most metrics. Thresholds run from 0 in fixed steps per metric; below the first step, 1, 2, 5,
10, 20, ... are tried as well, because that is where the best thresholds for F20 and F50 often lie.

## System-macro filter

By default, nodes located in system headers (the image's `/usr/include` and libc++, the compiler's builtin headers), nodes
produced by expanding macros defined there and references to what they declare are invisible to all product metrics, so
e.g. the branch inside `assert()` does not raise the cyclomatic complexity. Code of the project that only begins with
such a macro stays visible, e.g. `bool ok = f(p)`, `NULL == p` or the body of a `TAILQ_FOREACH` loop. Calls of system
functions stay visible, unless they are macros, such as glibc's `alloca`. Lines of code and Halstead volume count the code as written. Without
the filter, each `NULL` is a cast. `main.py --with-system-macros` turns the filter off, which is faster and is how the
main results of the thesis (`result_data/with_system_makros`) were computed.
