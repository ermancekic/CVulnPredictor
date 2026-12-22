"""Memory-safety metrics: how often a function uses the constructs behind the crash types of ARVO.

About half of the ARVO crashes are buffer overflows, a fifth are uses of uninitialized values and a tenth are
use-after-free or invalid frees. Like the LEOPARD metrics, these respect the system-macro filter.
"""

import re
from ctypes import c_int

from clang.cindex import BinaryOperator, Cursor, CursorKind, TypeKind

from .leopard_metrics import called_function, children, libclang_function, pointer_operations, walk

# By the end of the name, so that wrappers such as av_mallocz, png_free, _TIFFmemcpy, g_malloc0 or uprv_malloc_68
# count as well.
_MEMORY_FUNCTION_RE = re.compile(
    r"(?:alloca?|allocz|allocp|allocarray|memalign|freep?|mem(?:p?cpy|move|set|dup)|bzero|bcopy|st[rp]n?cpy|strn?cat"
    r"|strl(?:cpy|cat)|strn?dup|sprintf|snprintf)(?:_?\d+)?$",
    re.IGNORECASE,
)
_QUESTION_RE = re.compile(r"(?:(?:^|_)is_?|Is)[Ff]ree(?:_?\d+)?$")  # bitmap_is_free() frees nothing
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
    if cursor.kind != CursorKind.VAR_DECL:
        return False
    return libclang_function("clang_Cursor_hasVarDeclGlobalStorage", c_int)(cursor) != 1  # static, extern, thread_local


def _is_uninitialized(variable) -> bool:
    """Whether a declaration leaves the variable undefined: no initializer, and in C++ no constructor with an effect."""
    if not variable.type.is_pod():
        return False
    value = Cursor.from_cursor_result(
        libclang_function("clang_Cursor_getVarDeclInitializer", Cursor)(variable), variable
    )
    if value is None:
        return True
    return value.kind == CursorKind.CALL_EXPR and not list(value.get_children())  # `Struct s;` calls a constructor


def _is_memory_function(callee) -> bool:
    return (
        callee is not None
        and _MEMORY_FUNCTION_RE.search(callee.spelling) is not None
        and _QUESTION_RE.search(callee.spelling) is None
    )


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
        or (node.kind == CursorKind.CALL_EXPR and _is_memory_function(called_function(node)))
        for node in walk(cursor)
    )


def calculate_number_of_local_arrays(cursor) -> int:
    """Arrays on the stack."""
    return sum(_is_stack_variable(node) and _type_kind(node) in _ARRAYS for node in walk(cursor))


def calculate_number_of_uninitialized_variables(cursor) -> int:
    """Local variables declared without a value."""
    count = 0
    for node in walk(cursor):
        if node.kind in (CursorKind.CXX_CATCH_STMT, CursorKind.CXX_FOR_RANGE_STMT):  # set the variables they declare
            count -= sum(_is_stack_variable(child) and _is_uninitialized(child) for child in children(node))
        elif _is_stack_variable(node):
            count += _is_uninitialized(node)
    return count


def calculate_number_of_casts(cursor) -> int:
    """Explicit casts; (void)x, which only silences a warning, and Class(x), which creates an object, do not count."""
    return sum(
        node.kind in _CASTS
        and (kind := _type_kind(node)) != TypeKind.VOID
        and not (kind == TypeKind.RECORD and node.kind == CursorKind.CXX_FUNCTIONAL_CAST_EXPR)
        for node in walk(cursor)
    )


def calculate_number_of_integer_arithmetic(cursor) -> int:
    """+ - * / % << >> and their assignments on integers, i.e. neither on pointers nor on floating-point numbers."""
    return sum(
        node.kind in (CursorKind.BINARY_OPERATOR, CursorKind.COMPOUND_ASSIGNMENT_OPERATOR)
        and node.binary_operator in _ARITHMETIC
        and _type_kind(node) not in _FLOATS
        and not pointer_operations(node)
        for node in walk(cursor)
    )
