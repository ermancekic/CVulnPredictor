"""Complexity metrics beyond cyclomatic complexity: cognitive complexity, Halstead volume and fan-out."""

import math

from clang.cindex import BinaryOperator, Cursor, CursorKind, TokenKind, conf

from .leopard_metrics import (
    LOOP_KINDS,
    branches,
    called_function,
    children,
    is_short_conditional,
    parts,
    walk,
    written_tokens,
)

_NESTING_KINDS = LOOP_KINDS | {CursorKind.SWITCH_STMT, CursorKind.CONDITIONAL_OPERATOR, CursorKind.CXX_CATCH_STMT}
_LOGICAL = (BinaryOperator.LAnd, BinaryOperator.LOr)
_TRANSPARENT = (CursorKind.PAREN_EXPR, CursorKind.UNEXPOSED_EXPR)  # parentheses and implicit conversions


def _is_logical(cursor) -> bool:
    return cursor.kind == CursorKind.BINARY_OPERATOR and cursor.binary_operator in _LOGICAL


def _logical_sequences(cursor) -> tuple[int, list]:
    """Number of runs of equal operators in a chain of && and ||, and the operands: a && b && c || d has 2 and 4."""
    operators, operands, stack = [], [], [cursor]
    while stack:
        node = stack.pop()
        if isinstance(node, BinaryOperator):
            operators.append(node)
        elif _is_logical(node):
            sides = parts(node)  # None for a side that the system-macro filter hides
            stack.extend(item for item in (*sides[1:], node.binary_operator, *sides[:1]) if item is not None)
        elif node.kind in _TRANSPARENT and len(nodes := children(node)) == 1:
            stack.extend(nodes)
        else:
            operands.append(node)
    return 1 + sum(a != b for a, b in zip(operators, operators[1:], strict=False)), operands


def _is_recursive(call, function) -> bool:
    if (callee := call.referenced) is not None:
        return callee.canonical == function.canonical
    name = called_function(call)
    if name is None or name.kind != CursorKind.OVERLOADED_DECL_REF:
        return False
    return any(
        Cursor.from_cursor_result(conf.lib.clang_getOverloadedDecl(name, i), name).canonical == function.canonical
        for i in range(conf.lib.clang_getNumOverloadedDecls(name))
    )


def calculate_cognitive_complexity(cursor) -> int:
    """Cognitive complexity (Campbell, SonarSource 2018): how hard the control flow is to follow.

    if, ?:, switch, loops and catch count 1 plus their nesting depth; else, else if, goto, each run of equal logical
    operators and direct recursion count 1.
    """
    total, recursive, stack = 0, False, [(cursor, 0, False)]  # node, nesting depth, is it an else-if
    while stack:
        node, depth, else_if = stack.pop()
        if _is_logical(node):
            sequences, operands = _logical_sequences(node)
            total += sequences
            stack.extend((operand, depth, False) for operand in operands)
            continue
        if node.kind == CursorKind.IF_STMT:
            total += 1 if else_if else 1 + depth
            then_else = branches(node)
            else_ifs = [node for node in then_else[1:] if node is not None and node.kind == CursorKind.IF_STMT]
            total += len(then_else) > 1 and not else_ifs  # a plain else
            for child in children(node):
                chained = child in else_ifs
                stack.append((child, depth + (child in then_else and not chained), chained))
            continue
        if node.kind in _NESTING_KINDS or is_short_conditional(node):
            total += 1 + depth
            depth += 1
        elif node.kind == CursorKind.LAMBDA_EXPR:
            depth += 1
        elif node.kind in (CursorKind.GOTO_STMT, CursorKind.INDIRECT_GOTO_STMT):
            total += 1
        elif node.kind == CursorKind.CALL_EXPR:
            recursive = recursive or _is_recursive(node, cursor)
        stack.extend((child, depth, False) for child in children(node))
    return total + recursive


def calculate_halstead_volume(cursor) -> int:
    """Halstead volume: N * log2(n) for N operators and operands, n of them distinct; a bracket pair is one operator.

    Like the lines of code, it is taken from the tokens as written, so the system-macro filter does not change it.
    """
    tokens = [
        token.spelling
        for token in written_tokens(cursor)
        if token.kind != TokenKind.COMMENT and token.spelling not in (")", "]", "}")
    ]
    return round(len(tokens) * math.log2(len(set(tokens)))) if tokens else 0


def calculate_number_of_called_functions(cursor) -> int:
    """Fan-out: distinct names of the functions called; constructors do not count."""
    return len(
        {
            name.spelling
            for node in walk(cursor)
            if node.kind == CursorKind.CALL_EXPR
            and (name := called_function(node)) is not None
            and ((callee := node.referenced) is None or callee.kind != CursorKind.CONSTRUCTOR)
        }
    )
