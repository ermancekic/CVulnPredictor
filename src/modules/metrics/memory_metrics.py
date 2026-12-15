"""Memory-safety metrics: how often a function uses the constructs behind the crash types of ARVO.

About half of the ARVO crashes are buffer overflows, a fifth are uses of uninitialized values and a tenth are
use-after-free or invalid frees. Like the LEOPARD metrics, these respect the system-macro filter.
"""

import re

from clang.cindex import BinaryOperator, CursorKind, StorageClass, TypeKind

from .leopard_metrics import children, pointer_operations, walk

# By the end of the name, so that wrappers such as av_mallocz, png_free or _TIFFmemcpy count as well.
_MEMORY_FUNCTION_RE = re.compile(
    r"(?:alloca?|allocz|allocp|allocarray|memalign|freep?|mem(?:p?cpy|move|set|dup)|st[rp]n?cpy|strn?cat|strl(?:cpy|cat)"
    r"|strn?dup|sprintf|snprintf)$",
    re.IGNORECASE,
)
_CASTS = frozenset(
    {
        CursorKind.CSTYLE_CAST_EXPR,
        CursorKind.CXX_STATIC_CAST_EXPR,
        CursorKind.CXX_DYNAMIC_CAST_EXPR,
        CursorKind.CXX_REINTERPRET_CAST_EXPR,
        CursorKind.CXX_CONST_CAST_EXPR,
        CursorKind.CXX_FUNCTIONAL_CAST_EXPR,
    }
)
_ARITHMETIC = frozenset(
    {
        *(BinaryOperator.Mul, BinaryOperator.Div, BinaryOperator.Rem, BinaryOperator.Add, BinaryOperator.Sub),
        *(BinaryOperator.Shl, BinaryOperator.Shr),
        *(BinaryOperator.MulAssign, BinaryOperator.DivAssign, BinaryOperator.RemAssign, BinaryOperator.AddAssign),
        *(BinaryOperator.SubAssign, BinaryOperator.ShlAssign, BinaryOperator.ShrAssign),
    }
)
_FLOATS = frozenset({TypeKind.HALF, TypeKind.FLOAT, TypeKind.DOUBLE, TypeKind.LONGDOUBLE, TypeKind.FLOAT128})
_ARRAYS = frozenset({TypeKind.CONSTANTARRAY, TypeKind.VARIABLEARRAY, TypeKind.DEPENDENTSIZEDARRAY})


def _type_kind(cursor) -> TypeKind:
    return cursor.type.get_canonical().kind


def _is_stack_variable(cursor) -> bool:
    return cursor.kind == CursorKind.VAR_DECL and cursor.storage_class not in (StorageClass.STATIC, StorageClass.EXTERN)


def _is_uninitialized(variable) -> bool:
    """Whether a declaration without constructor leaves the variable undefined."""
    if not variable.type.is_pod():
        return False
    nodes = list(variable.get_children())  # unfiltered: the initializer may be a system macro such as INT_MAX
    if _type_kind(variable) in _ARRAYS:  # the array sizes are children, too
        return not any(node.kind in (CursorKind.INIT_LIST_EXPR, CursorKind.STRING_LITERAL) for node in nodes)
    values = [node for node in nodes if node.kind.is_expression()]
    if (
        len(values) == 1 and values[0].kind == CursorKind.CALL_EXPR
    ):  # C++: `Struct s;` calls a constructor without effect
        callee = values[0].referenced
        return callee is not None and callee.kind == CursorKind.CONSTRUCTOR and not list(values[0].get_arguments())
    return not values


def calculate_number_of_array_accesses(cursor) -> int:
    """a[i], including operator[] of C++ containers."""
    return sum(
        node.kind == CursorKind.ARRAY_SUBSCRIPT_EXPR
        or (node.kind == CursorKind.CALL_EXPR and node.spelling == "operator[]")
        for node in walk(cursor)
    )


def calculate_number_of_memory_function_calls(cursor) -> int:
    """Calls that allocate, free, copy or fill memory (malloc, free, memcpy, strcpy, ... and wrappers), new, delete."""
    return sum(
        node.kind in (CursorKind.CXX_NEW_EXPR, CursorKind.CXX_DELETE_EXPR)
        or (node.kind == CursorKind.CALL_EXPR and _MEMORY_FUNCTION_RE.search(node.spelling) is not None)
        for node in walk(cursor)
    )


def calculate_number_of_local_arrays(cursor) -> int:
    """Arrays on the stack."""
    return sum(_is_stack_variable(node) and _type_kind(node) in _ARRAYS for node in walk(cursor))


def calculate_number_of_uninitialized_variables(cursor) -> int:
    """Local variables declared without a value."""
    count = 0
    for node in walk(cursor):
        if node.kind == CursorKind.CXX_CATCH_STMT:  # the exception is the value of `catch (int e)`
            count -= sum(_is_stack_variable(child) and _is_uninitialized(child) for child in children(node))
        elif _is_stack_variable(node):
            count += _is_uninitialized(node)
    return count


def calculate_number_of_casts(cursor) -> int:
    """Explicit casts; (void)x, which only silences a warning, does not count."""
    return sum(node.kind in _CASTS and _type_kind(node) != TypeKind.VOID for node in walk(cursor))


def calculate_number_of_integer_arithmetic(cursor) -> int:
    """+ - * / % << >> and their assignments on integers, i.e. neither on pointers nor on floating-point numbers."""
    return sum(
        node.kind in (CursorKind.BINARY_OPERATOR, CursorKind.COMPOUND_ASSIGNMENT_OPERATOR)
        and node.binary_operator in _ARITHMETIC
        and _type_kind(node) not in _FLOATS
        and not pointer_operations(node)
        for node in walk(cursor)
    )
