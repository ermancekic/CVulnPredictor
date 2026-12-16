"""Size metric from "Improving fuzzing assessment methods" (Rebro et al., SAC 2023), adapted to functions."""

from clang.cindex import TokenKind

from .leopard_metrics import written_tokens


def calculate_loc(cursor) -> int:
    """Distinct non-blank, non-comment lines of the function."""
    return len({token.location.line for token in written_tokens(cursor) if token.kind != TokenKind.COMMENT})
