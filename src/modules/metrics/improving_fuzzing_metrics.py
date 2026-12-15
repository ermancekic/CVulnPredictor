"""Size metric from "Improving fuzzing assessment methods" (Rebro et al., SAC 2023), adapted to functions."""

from clang.cindex import TokenKind


def calculate_loc(cursor) -> int:
    """Distinct non-blank, non-comment lines of the function.

    Only tokens spelled in the function's own file and line range count, so macro definitions elsewhere (e.g. in
    amalgamated sources) do not inflate the size of the functions that expand them.
    """
    start, end = cursor.extent.start, cursor.extent.end
    lines = set()
    for token in cursor.translation_unit.get_tokens(extent=cursor.extent):
        location = token.location
        if (
            token.kind != TokenKind.COMMENT
            and token.spelling.strip()
            and location.file == start.file
            and start.line <= location.line <= end.line
        ):
            lines.add(location.line)
    return len(lines)
