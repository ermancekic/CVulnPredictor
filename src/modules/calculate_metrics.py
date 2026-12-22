"""Metric calculation for one extracted ARVO case (repositories/<project>_<localID>/).

Every C/C++ file of the project sources is parsed with libclang. The output data/metrics/<case>.json.gz maps each
file to its process metrics ("__project_metrics__") and to the product metrics of every function defined in it. The
time spent on each metric, and on reading the syntax tree for all of them, is stored in data/times/<case>.npz (one array
of seconds each).
"""

import ctypes
import functools
import logging
import os
import posixpath
import re
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np

from clang import cindex
from clang.cindex import CursorKind, TranslationUnit

from . import write_json
from .metrics import complexity_metrics as complexity
from .metrics import leopard_metrics as leopard
from .metrics import memory_metrics as memory
from .metrics import project_metrics
from .metrics.improving_fuzzing_metrics import calculate_loc
from .prepare_projects import LLVM_VERSION

METRICS_VERSION = 2  # raise it when a change gives other values, so that main.py never mixes them with older ones

PRODUCT_METRICS = {
    "lines of code": calculate_loc,
    "cyclomatic complexity": leopard.calculate_cyclomatic_complexity,
    "number of loops": leopard.calculate_number_of_loops,
    "number of nested loops": leopard.calculate_number_of_nested_loops,
    "max nesting loop depth": leopard.calculate_max_nesting_loop_depth,
    "number of parameter variables": leopard.calculate_number_of_parameter_variables,
    "number of callee parameter variables": leopard.calculate_number_of_callee_parameter_variables,
    "number of pointer arithmetic": leopard.calculate_number_of_pointer_arithmetic,
    "number of variables involved in pointer arithmetic": (
        leopard.calculate_number_of_variables_involved_in_pointer_arithmetic
    ),
    "max pointer arithmetic variable is involved in": leopard.calculate_max_pointer_arithmetic_variable_is_involved_in,
    "number of nested control structures": leopard.calculate_number_of_nested_control_structures,
    "maximum nesting level of control structures": leopard.calculate_maximum_nesting_level_of_control_structures,
    "maximum of control dependent control structures": (
        leopard.calculate_maximum_of_control_dependent_control_structures
    ),
    "maximum of data dependent control structures": leopard.calculate_maximum_of_data_dependent_control_structures,
    "number of if structures without else": leopard.calculate_number_of_if_structures_without_else,
    "number of variables involved in control predicates": (
        leopard.calculate_number_of_variables_involved_in_control_predicates
    ),
    "number of array accesses": memory.calculate_number_of_array_accesses,
    "number of memory function calls": memory.calculate_number_of_memory_function_calls,
    "number of local arrays": memory.calculate_number_of_local_arrays,
    "number of uninitialized variables": memory.calculate_number_of_uninitialized_variables,
    "number of casts": memory.calculate_number_of_casts,
    "number of integer arithmetic": memory.calculate_number_of_integer_arithmetic,
    "cognitive complexity": complexity.calculate_cognitive_complexity,
    "halstead volume": complexity.calculate_halstead_volume,
    "number of called functions": complexity.calculate_number_of_called_functions,
}

# OSS-Fuzz builds the ARVO cases for x86-64 Linux; a fixed target keeps #ifdef'd code independent of the host.
TARGET = "x86_64-unknown-linux-gnu"
SOURCE_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh", ".hxx")
_CXX_SUFFIXES = (".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx")
_HEADER_SUFFIXES = (".h", ".hh", ".hpp", ".hxx", ".h++")
_TEXT_RE = re.compile(r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*.*?(?:\*/|\Z)', re.DOTALL)  # strings and comments
_CXX_RE = re.compile(
    r"\w::\w|\btemplate\s*<|^\s*(?:(?:enum\s+)?class\s+\w|(?:inline\s+)?namespace\b|using\s+\w)"
    r"|#\s*include\s*<(?:vector|string|array|cstdint)>",
    re.MULTILINE,
)
_INCLUDE_RE = re.compile(r'#\s*include\s*([<"])([^">]+)[">]')
_FUNCTION_KINDS = {
    CursorKind.FUNCTION_DECL,
    CursorKind.CXX_METHOD,
    CursorKind.CONSTRUCTOR,
    CursorKind.DESTRUCTOR,
    CursorKind.CONVERSION_FUNCTION,
    CursorKind.FUNCTION_TEMPLATE,
}
_CONTAINER_KINDS = {
    CursorKind.NAMESPACE,
    CursorKind.LINKAGE_SPEC,  # extern "C" { ... }
    CursorKind.STRUCT_DECL,
    CursorKind.CLASS_DECL,
    CursorKind.UNION_DECL,
    CursorKind.CLASS_TEMPLATE,
    CursorKind.CLASS_TEMPLATE_PARTIAL_SPECIALIZATION,
    CursorKind.FRIEND_DECL,  # friend bool operator==(...) { ... }
}


# --- libclang ------------------------------------------------------------------------------------------------------


def _decode(string) -> str | None:
    value = super(ctypes.c_char_p, string).value
    return None if value is None else value.decode("utf-8", errors="replace")


def load_libclang(llvm_dir: Path) -> None:
    """Point the bindings at the libclang installed by prepare_projects (effective once per process)."""
    # Sources are not always UTF-8; the bindings would raise, and a Latin-1 string would cost its function all metrics.
    cindex.c_interop_string.value = property(_decode)
    if not cindex.Config.loaded:
        cindex.Config.set_library_file(
            llvm_dir / "lib" / ("libclang.dylib" if sys.platform == "darwin" else "libclang.so")
        )


def resource_dir(llvm_dir: Path) -> Path:
    """Clang's builtin headers (stddef.h, stdarg.h, ...); libclang would look for them relative to the CWD."""
    return llvm_dir / "lib" / "clang" / LLVM_VERSION.split(".")[0]


@functools.cache
def _index() -> cindex.Index:
    return cindex.Index.create()


def _is_cxx(path: str) -> bool:
    if path.endswith(_CXX_SUFFIXES):
        return True
    if path.endswith(".h"):  # .h is shared by C and C++; look for C++ constructs, but not for "using the" in a comment
        with open(path, encoding="utf-8", errors="ignore") as f:
            return _CXX_RE.search(_TEXT_RE.sub("", f.read())) is not None
    return False


def parse_file(path: str, args: list[str], *, filter_system_macros: bool) -> TranslationUnit | None:
    """Parse one file leniently (errors do not stop the parse); None if libclang cannot parse it at all."""
    # gnu11 like the compilers' default: strict c11 hides POSIX names such as sigset_t from the system headers
    flags = ["-std=c++17", "-x", "c++"] if _is_cxx(path) else ["-std=gnu11", "-x", "c"]
    flags += [*args, "-ferror-limit=0", "-Wno-unknown-attributes", "-Wno-pragma-once-outside-header"]
    if filter_system_macros:
        flags += ["-Xclang", "-detailed-preprocessing-record"]  # exposes the macro expansions to the filter
    try:
        tu = _index().parse(path, args=flags, options=TranslationUnit.PARSE_INCOMPLETE)
    except cindex.TranslationUnitLoadError as e:
        logging.error("Failed to parse %s: %s", path, e)
        return None
    if filter_system_macros:
        leopard.attach_system_macro_filter(tu)
    return tu


def iter_functions(tu: TranslationUnit, path: str):
    """Yield the function definitions of `path` in source order, without entering included headers."""
    path = os.path.abspath(path)
    stack = list(reversed(list(tu.cursor.get_children())))
    while stack:
        node = stack.pop()
        location = node.location
        if location.file is None or os.path.abspath(location.file.name) != path:
            continue
        if node.kind in _FUNCTION_KINDS:
            if node.is_definition():
                yield node
        elif node.kind in _CONTAINER_KINDS:
            stack.extend(reversed(list(node.get_children())))


def function_name(cursor) -> str:
    """Display name qualified by the enclosing namespaces and classes ('ns::Parser::parse(int)').

    The qualification keeps equally named members of different classes in one file apart; C functions keep their
    plain display name.
    """
    parts, parent = [cursor.displayname], cursor.semantic_parent
    while parent is not None and parent.kind != CursorKind.TRANSLATION_UNIT:
        if parent.displayname:  # anonymous namespaces and extern "C" blocks have none
            parts.append(parent.displayname)
        parent = parent.semantic_parent
    return "::".join(reversed(parts))


# --- Include resolution --------------------------------------------------------------------------------------------


def _includes(path: str) -> set[tuple[bool, str]]:
    """(angled, name) of every #include of a file."""
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return {(m[1] == "<", m[2].replace("\\", "/")) for m in _INCLUDE_RE.finditer(f.read())}
    except OSError:
        return set()


def include_resolver(instance_dir: Path, system_dirs: list[str], builtin_dir: str):
    """Return resolve(path) -> (include flags, includes found nowhere in the case) for the files of one case.

    Include roots are derived for the file's own includes and, transitively, for those of the headers they lead to.
    Without the transitive part, a private header that includes a public one from another directory is not found,
    and clang drops every function whose signature uses one of its types.

    No root may replace a system header: many directories hold a "time.h" or "string.h" of their own. Arrow's gave
    thousands of errors per file or made libclang crash, which costs the whole case. A root found for an #include "..."
    therefore only serves such includes (-iquote). One found for an #include <...> is searched last (-idirafter) if it
    holds a header with the name of a system header; clang takes the headers it only finds there for system headers.
    Roots inside the image's /usr/include, such as sys/ or linux/, always come last: they also match a project's own
    "types.h".
    """
    system_root = os.path.join(instance_dir, "include", "")
    headers = defaultdict(list)  # basename -> paths of all headers of the case
    for root, _dirs, files in os.walk(instance_dir):
        for name in files:
            if name.endswith(_HEADER_SUFFIXES):
                headers[name].append(os.path.join(root, name))
    includes_of = functools.cache(_includes)

    @functools.cache
    def in_system_dir(name: str) -> bool:
        return any(os.path.isfile(os.path.join(d, name)) for d in (*system_dirs, builtin_dir))

    @functools.cache
    def option(root: str, angled: bool) -> str:
        if root.startswith(system_root):
            return "-idirafter"
        if angled:
            return "-idirafter" if any(f.is_file() and in_system_dir(f.name) for f in os.scandir(root)) else "-I"
        return "-iquote"

    def resolve(path: str) -> tuple[list[str], list[str]]:
        roots = {"-iquote": set(), "-I": set(), "-idirafter": set()}
        missing, seen, queue = set(), {path}, [path]
        while queue:
            for angled, name in includes_of(queue.pop()):
                if angled and in_system_dir(name):
                    continue  # resolved by a system directory, like in the real build
                candidates = headers.get(posixpath.basename(name), [])
                if found := [h for h in candidates if h.endswith("/" + name)]:
                    directories = {h[: -len(name) - 1] for h in found}  # directory/name == the header
                else:
                    found = candidates
                    directories = {os.path.dirname(h) for h in found}  # e.g. "../inc/x.h" resolves against inc/
                if not found:
                    missing.add(name)
                for root in directories.difference(system_dirs):
                    roots[option(root, angled)].add(root)
                queue.extend(h for h in found if h not in seen)
                seen.update(found)
        flags = [arg for flag, directories in roots.items() for root in sorted(directories) for arg in (flag, root)]
        return flags, sorted(missing)

    return resolve


def source_files(root: Path) -> list[str]:
    """Absolute paths of all C/C++ files below `root` (dangling symlinks skipped)."""
    return sorted(
        os.path.join(directory, name)
        for directory, _dirs, names in os.walk(os.path.abspath(root))
        for name in names
        if name.endswith(SOURCE_SUFFIXES) and os.path.isfile(os.path.join(directory, name))
    )


# --- Driver --------------------------------------------------------------------------------------------------------


def _measure(cursor, timings: dict[str, list[float]]) -> dict[str, int]:
    leopard.children.cache_clear()
    started = time.perf_counter()
    for _ in leopard.walk(cursor):  # reads the syntax tree once for all metrics
        pass
    timings["syntax tree"].append(time.perf_counter() - started)
    values = {}
    for metric, calculate in PRODUCT_METRICS.items():
        started = time.perf_counter()
        values[metric] = calculate(cursor)
        timings[metric].append(time.perf_counter() - started)
    return values


def metrics_path(data_dir: Path, case: str) -> Path:
    return data_dir / "metrics" / f"{case}.json.gz"


def _git_root(path: str, stop: Path) -> str | None:
    """The nearest directory above `path`, up to `stop`, that holds a git repository."""
    for parent in Path(path).parents:
        if (parent / ".git").exists():
            return str(parent)
        if parent == stop:
            return None
    return None


def _process_metrics(files: list[str], stop: Path) -> tuple[dict[str, dict], dict[str, float]]:
    """Process metrics and the git time spent per file: one history pass per repository, shared by its files."""
    roots = {path: _git_root(path, stop) for path in files}
    histories, seconds = {}, {}
    for root in set(roots.values()) - {None}:
        started = time.perf_counter()
        history = project_metrics.repository_history(root)
        repository_files = [path for path, r in roots.items() if r == root]
        for path in repository_files:
            histories[path] = history.get(os.path.relpath(path, root).replace(os.sep, "/"))
            seconds[path] = (time.perf_counter() - started) / len(repository_files)
    zero = dict.fromkeys(project_metrics.PROCESS_METRICS, 0)
    return {path: histories.get(path) or zero for path in files}, seconds


def run(instance_dir: Path, llvm_dir: Path, data_dir: Path, *, filter_system_macros: bool = True) -> None:
    """Compute all metrics of one case unless data/metrics/<case>.json.gz already exists."""
    case = instance_dir.name
    out = metrics_path(data_dir, case)
    if out.exists():
        return
    load_libclang(llvm_dir)
    missing_log = data_dir / "logs" / "missing_includes" / f"{case}.json"
    missing_log.unlink(missing_ok=True)

    include_dir = instance_dir / "include"  # /usr/include of the image
    system_dirs = [str(d) for d in (*sorted(include_dir.glob("*-linux-gnu")), include_dir) if d.is_dir()]
    libraries = [d for pattern in ("c++/*", "*-linux-gnu/c++/*") for d in sorted(include_dir.glob(pattern))]
    # libc++ (v1) if it is there, as OSS-Fuzz builds with it; some images also hold the C++ library of GCC
    cxx_dirs = [str(d) for d in [d for d in libraries if d.name == "v1"] or libraries]
    builtin_dir = resource_dir(llvm_dir)
    resolve_includes = include_resolver(instance_dir, [*cxx_dirs, *system_dirs], str(builtin_dir / "include"))
    base_args = [
        f"--target={TARGET}",
        "-resource-dir",
        str(builtin_dir),
        "-nostdlibinc",  # no headers of the computer this runs on, only those of the image
        *(arg for d in system_dirs for arg in ("-isystem", d)),
    ]
    cxx_args = [arg for d in cxx_dirs for arg in ("-isystem", d)]  # go first: <cstdlib> has #include_next <stdlib.h>

    project = case.rpartition("_")[0]
    if any(next((instance_dir / directory).rglob("config.h"), None) for directory in (project, "work")):
        # as the build does; without it, autotools projects lack types and functions
        base_args.append("-DHAVE_CONFIG_H")

    files = source_files(instance_dir / project)
    histories, git_seconds = _process_metrics(files, Path(os.path.abspath(instance_dir)))
    result, timings, missing = {}, defaultdict(list), {}
    for path in files:
        try:
            include_args, missing[path] = resolve_includes(path)
            args = include_args + (cxx_args if _is_cxx(path) else []) + base_args
            tu = parse_file(path, args, filter_system_macros=filter_system_macros)
        except OSError as e:
            logging.error("Cannot read %s: %s", path, e)
            continue
        if tu is None:
            continue
        for metric in project_metrics.PROCESS_METRICS:  # one pass yields all of them, so each is charged its share
            timings[metric].append(git_seconds.get(path, 0.0))
        functions = result[path] = {"__project_metrics__": histories[path]}
        for cursor in iter_functions(tu, path):
            name = function_name(cursor)
            try:
                functions[name] = _measure(cursor, timings)
            except Exception:
                logging.exception("Metrics failed for %s in %s", name, path)

    times = data_dir / "times" / f"{case}.npz"
    times.parent.mkdir(parents=True, exist_ok=True)
    with open(times.with_name(times.name + ".tmp"), "wb") as f:  # float32 keeps ~7 digits, plenty for timings
        np.savez_compressed(f, **{metric: np.asarray(seconds, dtype=np.float32) for metric, seconds in timings.items()})
    times.with_name(times.name + ".tmp").replace(times)
    if missing := {path: names for path, names in missing.items() if names}:
        write_json(missing_log, missing)
    write_json(out, result, indent=None)  # written last: its existence marks the case as done
