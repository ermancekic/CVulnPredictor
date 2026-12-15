import subprocess
import sys
from pathlib import Path

import pytest

from modules import ROOT, calculate_metrics, prepare_projects

FIXTURES = Path(__file__).parent / "src"


@pytest.fixture(scope="session")
def llvm_dir() -> Path:
    llvm = prepare_projects.get_clang_dependencies(ROOT / "toolchain")  # downloads libclang on first use
    calculate_metrics.load_libclang(llvm)
    return llvm


@pytest.fixture(scope="session")
def clang_args(llvm_dir) -> list[str]:
    args = ["-resource-dir", str(calculate_metrics.resource_dir(llvm_dir))]
    if sys.platform == "darwin":  # the C library headers live in the SDK
        sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True, check=True).stdout.strip()
        args += ["-isysroot", sdk]
    return args


@pytest.fixture(scope="session")
def functions(clang_args):
    """Parse a C/C++ file (by default from tests/src) like the pipeline; return its functions in source order."""

    def parse(name, *, filter_system_macros=True):
        path = str(FIXTURES / name)
        tu = calculate_metrics.parse_file(path, clang_args, filter_system_macros=filter_system_macros)
        return list(calculate_metrics.iter_functions(tu, path))

    return parse
