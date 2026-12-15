"""Print the libclang cursor tree of every function in a C/C++ file, exactly as the metrics traverse it.

    uv run helpers/print_ast.py FILE [--with-system-macros] [-- CLANG_ARGS ...]

e.g. on macOS: uv run helpers/print_ast.py tests/src/system_header_test.c -- -isysroot "$(xcrun --show-sdk-path)"
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))  # helpers run as plain scripts

from modules import ROOT, calculate_metrics, prepare_projects
from modules.metrics.leopard_metrics import children


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("file", type=Path)
    parser.add_argument("--with-system-macros", action="store_true", help="show what the system-macro filter hides")
    parser.add_argument("clang_args", nargs="*", help="extra clang arguments after --, e.g. -I include")
    args = parser.parse_args()

    llvm_dir = prepare_projects.get_clang_dependencies(ROOT / "toolchain")
    calculate_metrics.load_libclang(llvm_dir)
    path = str(args.file.resolve())
    tu = calculate_metrics.parse_file(
        path,
        ["-resource-dir", str(calculate_metrics.resource_dir(llvm_dir)), *args.clang_args],
        filter_system_macros=not args.with_system_macros,
    )
    for function in calculate_metrics.iter_functions(tu, path):
        stack = [(function, 0)]
        while stack:
            node, depth = stack.pop()
            type_name = f" : {node.type.spelling}" if node.type.spelling else ""
            print(f"{'  ' * depth}{node.kind.name} {node.spelling}{type_name}  [line {node.location.line}]")
            stack.extend((child, depth + 1) for child in reversed(children(node)))
        print()


if __name__ == "__main__":
    main()
