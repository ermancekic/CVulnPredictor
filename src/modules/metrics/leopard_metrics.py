"""LEOPARD product metrics (Du et al., ICSE 2019), each computed on the AST of one function cursor.

All traversals are iterative, so deeply nested code cannot exceed Python's recursion limit. If the translation unit
was prepared with attach_system_macro_filter, nodes from system headers and from expansions of macros defined in
system headers are invisible to every metric.
"""

from bisect import bisect_left, bisect_right
from collections import Counter

from clang.cindex import BinaryOperator, CursorKind, TokenKind, TypeKind

LOOP_KINDS = frozenset({CursorKind.FOR_STMT, CursorKind.WHILE_STMT, CursorKind.DO_STMT, CursorKind.CXX_FOR_RANGE_STMT})
CONTROL_KINDS = LOOP_KINDS | {CursorKind.IF_STMT, CursorKind.SWITCH_STMT}
DECISION_KINDS = LOOP_KINDS | {
    CursorKind.IF_STMT,
    CursorKind.CASE_STMT,
    CursorKind.CONDITIONAL_OPERATOR,
    CursorKind.CXX_CATCH_STMT,
}
_PREFIX_OPERATORS = frozenset({"++", "--", "*", "&", "+", "-", "!", "~"})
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
# Pointer metrics only follow plain variable references (no fields).
_POINTER_REFERENCES = frozenset({CursorKind.DECL_REF_EXPR})
_POINTER_VARIABLES = frozenset({CursorKind.VAR_DECL, CursorKind.PARM_DECL})


# --- System-macro filter -------------------------------------------------------------------------------------------


def attach_system_macro_filter(tu) -> None:
    """Index the expansions of system-header macros of `tu` (needs -detailed-preprocessing-record)."""
    top_level = list(tu.cursor.get_children())  # macro cursors only ever appear directly below the TU
    in_system_header: dict[str, bool] = {}
    for cursor in top_level:
        if cursor.kind == CursorKind.MACRO_DEFINITION and cursor.spelling:
            in_system_header.setdefault(cursor.spelling, cursor.location.is_in_system_header)  # first definition wins

    spans_by_file: dict[str, list[tuple[int, int, int, int]]] = {}
    for cursor in top_level:
        if cursor.kind == CursorKind.MACRO_INSTANTIATION and in_system_header.get(cursor.spelling):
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


def _in_system_macro(location, index) -> bool:
    if location.file is None or (entry := index.get(location.file.name)) is None:
        return False
    spans, start_lines, max_end_lines = entry
    line, column = location.line, location.column
    last = bisect_right(start_lines, line)  # spans starting after `line` cannot contain it ...
    first = bisect_left(max_end_lines, line, 0, last)  # ... and neither can spans ending before it
    for start_line, start_column, end_line, end_column in spans[first:last]:
        if start_line == end_line:
            if line == start_line and start_column <= column <= end_column:
                return True
        elif (line == start_line and column >= start_column) or (line == end_line and column <= end_column):
            return True
        elif start_line < line < end_line:
            return True
    return False


def _ignored(cursor, index) -> bool:
    if cursor.location.is_in_system_header:
        return True
    # Calls into system headers (e.g. printf) stay, so that their arguments are still analysed.
    if cursor.kind != CursorKind.CALL_EXPR and (ref := cursor.referenced) is not None:
        if ref.location.is_in_system_header:
            return True
    return _in_system_macro(cursor.location, index)


# --- Traversal helpers ---------------------------------------------------------------------------------------------


def children(cursor) -> list:
    """The child cursors as the metrics see them (without filtered system code)."""
    index = getattr(cursor.translation_unit, "system_macro_filter", None)
    if index is None:
        return list(cursor.get_children())
    return [child for child in cursor.get_children() if not _ignored(child, index)]


def _walk(cursor):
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
        for node in _walk(cursor)
        if node.kind in references and (ref := node.referenced) is not None and ref.kind in variables
    ]


def _parts(cursor) -> list:
    """The children of a control statement by position, None where the system-macro filter hides one.

    The init statement of a C++17 `if (init; condition)` is left out.
    """
    index = getattr(cursor.translation_unit, "system_macro_filter", None)
    nodes = list(cursor.get_children())
    if cursor.kind == CursorKind.IF_STMT and nodes and nodes[0].kind == CursorKind.DECL_STMT:
        del nodes[0]
    return [None if index is not None and _ignored(node, index) else node for node in nodes]


def _branches(cursor) -> list:
    """[then] or [then, else] of an if statement, None where the system-macro filter hides one."""
    parts = _parts(cursor)
    declares = parts and parts[0] is not None and parts[0].kind == CursorKind.VAR_DECL
    return parts[2:] if declares else parts[1:]  # `if (T *p = f())` has the declaration and its test as children


def _condition(cursor):
    nodes = _parts(cursor)
    if cursor.kind == CursorKind.FOR_STMT and (semicolons := _for_header_semicolons(cursor)):
        # libclang omits empty for-clauses, so the condition is not always the second child
        first, second = semicolons
        return next((node for node in nodes if node and first < node.extent.start.offset < second), None)
    index = _CONDITION_INDEX[cursor.kind]
    return nodes[index] if len(nodes) > index else None


def _for_header_semicolons(cursor) -> tuple[int, int] | None:
    """File offsets of the two semicolons in `for (init; condition; increment)`; None if hidden in a macro."""
    tokens = list(cursor.get_tokens())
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


def _count_outermost_containing(cursor, kinds) -> int:
    """Number of outermost `kinds` statements that contain at least one further `kinds` statement."""
    count, stack = 0, [cursor]
    while stack:
        node = stack.pop()
        if node.kind in kinds:
            count += any(n.kind in kinds for child in children(node) for n in _walk(child))
        else:
            stack.extend(children(node))
    return count


# --- Function metrics ----------------------------------------------------------------------------------------------


def calculate_cyclomatic_complexity(cursor) -> int:
    """1 + number of decision points (if, loops, case, ?:, catch); && and || do not count."""
    return 1 + sum(node.kind in DECISION_KINDS for node in _walk(cursor))


# --- Loop structures -----------------------------------------------------------------------------------------------


def calculate_number_of_loops(cursor) -> int:
    return sum(node.kind in LOOP_KINDS for node in _walk(cursor))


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
    for node in _walk(cursor):
        if node.kind == CursorKind.CALL_EXPR:
            for argument in node.get_arguments():
                names.update(_referenced_variables(argument))
    return len(names)


# --- Pointers ------------------------------------------------------------------------------------------------------


def _is_pointer(cursor) -> bool:
    return cursor.type.get_canonical().kind == TypeKind.POINTER  # canonical: typedef'd pointers count too


def _unary_operator(cursor) -> str | None:
    """The operator token of a unary expression: the first token if it is a prefix operator, else the last."""
    tokens = [token.spelling for token in cursor.get_tokens()]
    if not tokens:
        return None
    return tokens[0] if tokens[0] in _PREFIX_OPERATORS else tokens[-1]


def _is_arrow_access(cursor) -> bool:
    """Whether a member access uses '->' itself, i.e. its last '.'/'->' token is an arrow (p->a.b is a '.')."""
    accessors = [
        token.spelling
        for token in cursor.get_tokens()
        if token.kind == TokenKind.PUNCTUATION and token.spelling in (".", "->")
    ]
    return bool(accessors) and accessors[-1] == "->"


def _pointer_operations(cursor) -> list[tuple]:
    """The pointer operations `cursor` performs itself, each given as the tuple of its pointer operands.

    Counted are pointer +/- integer, pointer - pointer, pointer +=/-= integer, ++/-- on a pointer,
    dereferencing (*p) and member access through a pointer (p->m).
    """
    kind = cursor.kind
    if kind == CursorKind.MEMBER_REF_EXPR:
        return [tuple(children(cursor)[:1])] if _is_arrow_access(cursor) else []
    if kind not in (CursorKind.BINARY_OPERATOR, CursorKind.COMPOUND_ASSIGNMENT_OPERATOR, CursorKind.UNARY_OPERATOR):
        return []

    operands = children(cursor)
    if kind == CursorKind.UNARY_OPERATOR:
        if len(operands) == 1 and _is_pointer(operands[0]) and _unary_operator(cursor) in ("++", "--", "*"):
            return [(operands[0],)]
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
        for node in _walk(cursor)
        for operands in _pointer_operations(node)
        for operand in operands
        for name in _referenced_variables(operand, _POINTER_REFERENCES, _POINTER_VARIABLES)
    ]


def calculate_number_of_pointer_arithmetic(cursor) -> int:
    return sum(len(_pointer_operations(node)) for node in _walk(cursor))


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
        otherwise = _branches(node)[1:] if node.kind == CursorKind.IF_STMT else []
        stack.extend(
            (child, depth - (child.kind == CursorKind.IF_STMT and child in otherwise)) for child in children(node)
        )
    return deepest


def calculate_maximum_of_control_dependent_control_structures(cursor) -> int:
    """Largest number of control structures within one control structure's subtree (itself included)."""
    return max(
        (sum(n.kind in CONTROL_KINDS for n in _walk(node)) for node in _walk(cursor) if node.kind in CONTROL_KINDS),
        default=0,
    )


def calculate_maximum_of_data_dependent_control_structures(cursor) -> int:
    """Largest number of control-structure predicates that reference one and the same variable."""
    uses = Counter()
    for node in _walk(cursor):
        if node.kind in CONTROL_KINDS and (condition := _condition(node)) is not None:
            uses.update(set(_referenced_variables(condition)))
    return max(uses.values(), default=0)


def calculate_number_of_if_structures_without_else(cursor) -> int:
    return sum(node.kind == CursorKind.IF_STMT and len(_branches(node)) < 2 for node in _walk(cursor))


def calculate_number_of_variables_involved_in_control_predicates(cursor) -> int:
    return len(
        {
            name
            for node in _walk(cursor)
            if node.kind in CONTROL_KINDS and (condition := _condition(node)) is not None
            for name in _referenced_variables(condition)
        }
    )
