"""LEOPARD product metrics (Du et al., ICSE 2019), each computed on the AST of one function cursor.

All traversals are iterative, so deeply nested code cannot exceed Python's recursion limit. If the translation unit
was prepared with attach_system_macro_filter, nodes from system headers and from expansions of macros defined in
system headers are invisible to every metric.
"""

import functools
from bisect import bisect_left, bisect_right
from collections import Counter
from ctypes import c_int

from clang.cindex import BinaryOperator, Cursor, CursorKind, SourceLocation, SourceRange, TokenKind, TypeKind, conf

LOOP_KINDS = frozenset({CursorKind.FOR_STMT, CursorKind.WHILE_STMT, CursorKind.DO_STMT, CursorKind.CXX_FOR_RANGE_STMT})
CONTROL_KINDS = LOOP_KINDS | {CursorKind.IF_STMT, CursorKind.SWITCH_STMT}
DECISION_KINDS = LOOP_KINDS | {
    CursorKind.IF_STMT,
    CursorKind.CASE_STMT,
    CursorKind.CONDITIONAL_OPERATOR,
    CursorKind.CXX_CATCH_STMT,
}
_POINTER_UNARY_OPERATORS = frozenset({1, 2, 3, 4, 6})  # CXUnaryOperatorKind: p++, p--, ++p, --p and *p
# Position of the predicate among a control statement's children.
_CONDITION_INDEX = {
    CursorKind.IF_STMT: 0,
    CursorKind.WHILE_STMT: 0,
    CursorKind.SWITCH_STMT: 0,
    CursorKind.FOR_STMT: 1,
    CursorKind.DO_STMT: 1,
    CursorKind.CXX_FOR_RANGE_STMT: 1,
}
_REFERENCES = frozenset({CursorKind.DECL_REF_EXPR, CursorKind.MEMBER_REF_EXPR})
_VARIABLES = frozenset({CursorKind.VAR_DECL, CursorKind.PARM_DECL, CursorKind.FIELD_DECL})
_NAMES = _REFERENCES | {CursorKind.OVERLOADED_DECL_REF}
_NAME_WRAPPERS = frozenset(
    {CursorKind.PAREN_EXPR, CursorKind.UNEXPOSED_EXPR, CursorKind.UNARY_OPERATOR, CursorKind.DECL_REF_EXPR}
)
# Pointer metrics only follow plain variable references (no fields).
_POINTER_REFERENCES = frozenset({CursorKind.DECL_REF_EXPR})
_POINTER_VARIABLES = frozenset({CursorKind.VAR_DECL, CursorKind.PARM_DECL})
_POINTER_OPERATION_KINDS = frozenset(
    {
        CursorKind.MEMBER_REF_EXPR,
        CursorKind.UNARY_OPERATOR,
        CursorKind.BINARY_OPERATOR,
        CursorKind.COMPOUND_ASSIGNMENT_OPERATOR,
    }
)
_UNKNOWN_TYPES = frozenset({TypeKind.DEPENDENT, TypeKind.UNEXPOSED, TypeKind.INVALID})


# --- System-macro filter -------------------------------------------------------------------------------------------


def attach_system_macro_filter(tu) -> None:
    """Index the expansions of system-header macros of `tu` (needs -detailed-preprocessing-record)."""
    spans_by_file: dict[str, list[tuple[int, int, int, int]]] = {}
    for cursor in tu.cursor.get_children():  # macro cursors only ever appear directly below the TU
        if cursor.kind != CursorKind.MACRO_INSTANTIATION:
            continue
        definition = cursor.referenced  # the one in force here; None for built-in macros such as __LINE__
        if definition is not None and definition.location.is_in_system_header:
            start, end = cursor.extent.start, cursor.extent.end
            if start.file and end.file:
                spans_by_file.setdefault(start.file.name, []).append((start.line, start.column, end.line, end.column))

    index = {}
    for file_name, spans in spans_by_file.items():
        spans.sort(key=lambda span: span[:2])
        max_end_line, ends = -1, []
        for span in spans:
            max_end_line = max(max_end_line, span[2])
            ends.append(max_end_line)
        index[file_name] = (spans, [span[0] for span in spans], ends)
    tu.system_macro_filter = index


def _in_system_macro(extent, index) -> bool:
    """Whether a single system macro produced all of `extent`.

    Code of the project may begin with such a macro: `bool` in `bool ok = f(p);`, `TAILQ_FOREACH(...)` before the body
    of a loop, `NULL` in `NULL == p`.
    """
    start, end = extent.start, extent.end
    if start.file is None or (entry := index.get(start.file.name)) is None:
        return False
    spans, start_lines, max_end_lines = entry
    last = bisect_right(start_lines, start.line)  # spans starting after the line cannot contain it ...
    first = bisect_left(max_end_lines, start.line, 0, last)  # ... and neither can spans ending before it
    begin, stop = (start.line, start.column), (end.line, end.column)
    return any(span[:2] <= begin and stop <= span[2:] for span in spans[first:last])


def _ignored(cursor, index) -> bool:
    if cursor.location.is_in_system_header:
        return True
    # Calls into system headers (e.g. printf) stay, so that their arguments are still analysed, and so do the implicit
    # conversions around them, as in `char *p = malloc(n)`.
    if cursor.kind not in (CursorKind.CALL_EXPR, CursorKind.UNEXPOSED_EXPR) and (ref := cursor.referenced) is not None:
        if ref.location.is_in_system_header:
            return True
    return _in_system_macro(cursor.extent, index)


def _visible(cursor) -> list:
    """[cursor], or [] if the filter hides it; of a hidden member of a system type (v[i].iov_len), the object v[i]."""
    index = getattr(cursor.translation_unit, "system_macro_filter", None)
    if index is None or not _ignored(cursor, index):
        return [cursor]
    if cursor.kind == CursorKind.MEMBER_REF_EXPR:
        return [node for child in cursor.get_children() for node in _visible(child)]
    return []


# --- libclang ------------------------------------------------------------------------------------------------------


@functools.cache
def libclang_function(name: str, result_type):
    """A libclang function of one cursor that the Python bindings do not declare."""
    function = getattr(conf.lib, name)
    function.argtypes, function.restype = [Cursor], result_type
    return function


def written_tokens(cursor):
    """The tokens from the start to the end of `cursor` in its file.

    cursor.get_tokens() starts where a macro is defined if the code begins with one: it returns nothing for a macro
    from another file, and everything since the #define for one from the same file.
    """
    tu, start, end = cursor.translation_unit, cursor.extent.start, cursor.extent.end
    first, last = (SourceLocation.from_offset(tu, position.file, position.offset) for position in (start, end))
    return tu.get_tokens(extent=SourceRange.from_locations(first, last))


# --- Traversal helpers ---------------------------------------------------------------------------------------------


def is_short_conditional(cursor) -> bool:
    """Whether `cursor` is GNU's `a ?: b`, for which libclang has no kind and lists `a` three times."""
    if cursor.kind != CursorKind.UNEXPOSED_EXPR:
        return False
    nodes = list(cursor.get_children())
    return len(nodes) == 4 and nodes[0] == nodes[1] == nodes[2]


@functools.cache
def children(cursor) -> list:
    """The child cursors as the metrics see them (without filtered system code).

    Every metric walks the same tree, so it is remembered; calculate_metrics empties the cache for each function.
    """
    nodes = list(cursor.get_children())
    if len(nodes) == 4 and is_short_conditional(cursor):
        nodes = [nodes[0], nodes[3]]
    return [visible for node in nodes for visible in _visible(node)]


def walk(cursor):
    """Yield `cursor` and all of its descendants."""
    stack = [cursor]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(children(node))


def _referenced_variables(cursor, references=_REFERENCES, variables=_VARIABLES) -> list[str]:
    """Names of all variable references in the subtree, one entry per occurrence."""
    return [
        node.spelling
        for node in walk(cursor)
        if node.kind in references and (ref := node.referenced) is not None and ref.kind in variables
    ]


def parts(cursor) -> list:
    """The children of a control statement by position, None where the system-macro filter hides one.

    The init statement of a C++17 `if (init; condition)` is left out.
    """
    nodes = list(cursor.get_children())
    if cursor.kind == CursorKind.IF_STMT and nodes and nodes[0].kind == CursorKind.DECL_STMT:
        del nodes[0]
    return [next(iter(_visible(node)), None) for node in nodes]


def branches(cursor) -> list:
    """[then] or [then, else] of an if statement, None where the system-macro filter hides one."""
    nodes = parts(cursor)
    declares = nodes and nodes[0] is not None and nodes[0].kind == CursorKind.VAR_DECL
    return nodes[2:] if declares else nodes[1:]  # `if (T *p = f())` has the declaration and its test as children


def called_function(call):
    """The cursor that names the function of a call; None if the function is computed, as in `table[i](x)`.

    libclang names the call itself, except for `(*s->free)(p)`, `(free)(p)` and calls that depend on a template type.
    """
    node = call
    while node is not None:
        if node.spelling and (node is call or node.kind in _NAMES):
            return node
        if node is not call and node.kind not in _NAME_WRAPPERS:
            return None
        node = next(iter(node.get_children()), None)
    return None


def _condition(cursor):
    nodes = parts(cursor)
    if cursor.kind == CursorKind.FOR_STMT and (semicolons := _for_header_semicolons(cursor)):
        # libclang omits empty for-clauses, so the condition is not always the second child
        first, second = semicolons
        return next((node for node in nodes if node and first < node.extent.start.offset < second), None)
    index = _CONDITION_INDEX[cursor.kind]
    return nodes[index] if len(nodes) > index else None


def _for_header_semicolons(cursor) -> tuple[int, int] | None:
    """File offsets of the two semicolons in `for (init; condition; increment)`; None if hidden in a macro."""
    tokens = list(written_tokens(cursor))
    if not tokens or tokens[0].spelling != "for":
        return None
    depth, semicolons = 0, []
    for token in tokens[1:]:
        if token.spelling in ("(", "[", "{"):
            depth += 1
        elif token.spelling in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                break
        elif token.spelling == ";" and depth == 1:
            semicolons.append(token.location.offset)
    return (semicolons[0], semicolons[1]) if len(semicolons) == 2 else None


def _outermost(cursor, kinds):
    """Yield the `kinds` statements that are not inside another one."""
    stack = [cursor]
    while stack:
        node = stack.pop()
        if node.kind in kinds:
            yield node
        else:
            stack.extend(children(node))


def _count_outermost_containing(cursor, kinds) -> int:
    """Number of outermost `kinds` statements that contain at least one further `kinds` statement."""
    return sum(
        any(n.kind in kinds for child in children(node) for n in walk(child)) for node in _outermost(cursor, kinds)
    )


# --- Function metrics ----------------------------------------------------------------------------------------------


def calculate_cyclomatic_complexity(cursor) -> int:
    """1 + number of decision points (if, loops, case, ?:, catch); && and || do not count."""
    return 1 + sum(node.kind in DECISION_KINDS or is_short_conditional(node) for node in walk(cursor))


# --- Loop structures -----------------------------------------------------------------------------------------------


def calculate_number_of_loops(cursor) -> int:
    return sum(node.kind in LOOP_KINDS for node in walk(cursor))


def calculate_number_of_nested_loops(cursor) -> int:
    """Number of loop nests: outermost loops that contain another loop."""
    return _count_outermost_containing(cursor, LOOP_KINDS)


def calculate_max_nesting_loop_depth(cursor) -> int:
    deepest, stack = 0, [(cursor, 0)]
    while stack:
        node, depth = stack.pop()
        if node.kind in LOOP_KINDS:
            depth += 1
            deepest = max(deepest, depth)
        stack.extend((child, depth) for child in children(node))
    return deepest


# --- Dependency ----------------------------------------------------------------------------------------------------


def calculate_number_of_parameter_variables(cursor) -> int:
    return sum(1 for _ in cursor.get_arguments())


def calculate_number_of_callee_parameter_variables(cursor) -> int:
    """Distinct variables passed as arguments to calls."""
    names = set()
    for node in walk(cursor):
        if node.kind == CursorKind.CALL_EXPR:
            for argument in node.get_arguments():
                for visible in _visible(argument):
                    names.update(_referenced_variables(visible))
    return len(names)


# --- Pointers ------------------------------------------------------------------------------------------------------


def _is_pointer(cursor) -> bool:
    return cursor.type.get_canonical().kind == TypeKind.POINTER  # canonical: typedef'd pointers count too


def _is_arrow_access(cursor, accessed) -> bool:
    """Whether the member access `cursor` to the object or pointer `accessed` uses '->' itself (p->a.b is a '.')."""
    if accessed.type.get_canonical().kind not in _UNKNOWN_TYPES:
        return _is_pointer(accessed)
    accessors = [  # depends on a template type or one that clang did not find: the last '.' or '->' decides
        token.spelling
        for token in cursor.get_tokens()
        if token.kind == TokenKind.PUNCTUATION and token.spelling in (".", "->")
    ]
    return bool(accessors) and accessors[-1] == "->"


def pointer_operations(cursor) -> list[tuple]:
    """The pointer operations `cursor` performs itself, each given as the tuple of its pointer operands.

    Counted are pointer +/- integer, pointer - pointer, pointer +=/-= integer, ++/-- on a pointer,
    dereferencing (*p) and member access through a pointer (p->m).
    """
    kind = cursor.kind
    if kind not in _POINTER_OPERATION_KINDS:
        return []
    # unfiltered: buf + BUFSIZ is pointer arithmetic although the filter hides BUFSIZ
    operands = [node for node in cursor.get_children() if node.kind.is_expression()]
    if kind == CursorKind.MEMBER_REF_EXPR:
        return [(operands[0],)] if operands and _is_arrow_access(cursor, operands[0]) else []
    if kind == CursorKind.UNARY_OPERATOR:
        if len(operands) == 1 and _is_pointer(operands[0]):
            operator = libclang_function("clang_getCursorUnaryOperatorKind", c_int)(cursor)
            return [(operands[0],)] if operator in _POINTER_UNARY_OPERATORS else []
        return []

    if len(operands) != 2:
        return []
    lhs, rhs = operands
    lhs_pointer, rhs_pointer = _is_pointer(lhs), _is_pointer(rhs)
    operator = cursor.binary_operator
    if operator in (BinaryOperator.AddAssign, BinaryOperator.SubAssign):
        return [(lhs,)] if lhs_pointer else []
    if operator in (BinaryOperator.Add, BinaryOperator.Sub) and lhs_pointer != rhs_pointer:
        return [(lhs if lhs_pointer else rhs,)]
    if operator == BinaryOperator.Sub and lhs_pointer and rhs_pointer:
        return [(lhs, rhs)]
    return []


def _pointer_variable_uses(cursor) -> list[str]:
    """One name per (pointer operation, variable occurrence in one of its operands)."""
    return [
        name
        for node in walk(cursor)
        for operands in pointer_operations(node)
        for operand in operands
        for visible in _visible(operand)
        for name in _referenced_variables(visible, _POINTER_REFERENCES, _POINTER_VARIABLES)
    ]


def calculate_number_of_pointer_arithmetic(cursor) -> int:
    return sum(len(pointer_operations(node)) for node in walk(cursor))


def calculate_number_of_variables_involved_in_pointer_arithmetic(cursor) -> int:
    return len(set(_pointer_variable_uses(cursor)))


def calculate_max_pointer_arithmetic_variable_is_involved_in(cursor) -> int:
    return max(Counter(_pointer_variable_uses(cursor)).values(), default=0)


# --- Control structures --------------------------------------------------------------------------------------------


def calculate_number_of_nested_control_structures(cursor) -> int:
    """Number of outermost control structures that contain another control structure."""
    return _count_outermost_containing(cursor, CONTROL_KINDS)


def calculate_maximum_nesting_level_of_control_structures(cursor) -> int:
    """Deepest nesting of control structures; an else-if continues its chain on the same level."""
    deepest, stack = 0, [(cursor, 0)]
    while stack:
        node, depth = stack.pop()
        if node.kind in CONTROL_KINDS:
            depth += 1
            deepest = max(deepest, depth)
        otherwise = branches(node)[1:] if node.kind == CursorKind.IF_STMT else []
        stack.extend(
            (child, depth - (child.kind == CursorKind.IF_STMT and child in otherwise)) for child in children(node)
        )
    return deepest


def calculate_maximum_of_control_dependent_control_structures(cursor) -> int:
    """Largest number of control structures within one control structure's subtree (itself included)."""
    return max(  # only of the outermost ones, as those inside them contain fewer
        (sum(n.kind in CONTROL_KINDS for n in walk(node)) for node in _outermost(cursor, CONTROL_KINDS)), default=0
    )


def calculate_maximum_of_data_dependent_control_structures(cursor) -> int:
    """Largest number of control-structure predicates that reference one and the same variable."""
    uses = Counter()
    for node in walk(cursor):
        if node.kind in CONTROL_KINDS and (condition := _condition(node)) is not None:
            uses.update(set(_referenced_variables(condition)))
    return max(uses.values(), default=0)


def calculate_number_of_if_structures_without_else(cursor) -> int:
    return sum(node.kind == CursorKind.IF_STMT and len(branches(node)) < 2 for node in walk(cursor))


def calculate_number_of_variables_involved_in_control_predicates(cursor) -> int:
    return len(
        {
            name
            for node in walk(cursor)
            if node.kind in CONTROL_KINDS and (condition := _condition(node)) is not None
            for name in _referenced_variables(condition)
        }
    )
