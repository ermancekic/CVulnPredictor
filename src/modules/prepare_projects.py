"""Project preparation: fetch the ARVO database and the libclang toolchain, each only when it is missing."""

import logging
import platform
import re
import subprocess
import tarfile
from pathlib import Path

# Always the newest ARVO-Meta release (the thesis used v2.0.0); delete arvo.db to pick up a newer one.
ARVO_DB_URL = "https://github.com/n132/ARVO-Meta/releases/latest/download/arvo.db"

# Newest LLVM release with official Linux and macOS builds. The libclang Python bindings in src/clang/
# are vendored from the same tag and must be replaced together with this version.
LLVM_VERSION = "22.1.8"
_LLVM_PLATFORMS = {
    ("Linux", "x86_64"): "Linux-X64",
    ("Linux", "aarch64"): "Linux-ARM64",
    ("Darwin", "arm64"): "macOS-ARM64",
}


def _download(url: str, target: Path) -> None:
    part = target.with_name(target.name + ".part")
    subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(part), url], check=True)
    part.replace(target)


def get_arvo_table(db_path: Path) -> None:
    """Download the newest arvo.db (ARVO-Meta) to `db_path` unless it already exists."""
    if db_path.is_file() and db_path.stat().st_size > 0:
        logging.info("%s already exists, skipping download", db_path)
        return
    headers = subprocess.run(["curl", "-fsSI", ARVO_DB_URL], capture_output=True, text=True).stdout
    release = re.search(r"/releases/download/([^/]+)/", headers)
    logging.info("Downloading arvo.db %s", release[1] if release else "(newest release)")
    _download(ARVO_DB_URL, db_path)


def get_clang_dependencies(toolchain_dir: Path) -> Path:
    """Install libclang and its builtin headers from the official LLVM release; return the install directory.

    Only lib/libclang.* and lib/clang/<major>/include are kept (~160 MB of a 1.5-2 GB archive), extracted
    straight from the download stream without storing the archive.
    """
    llvm_dir = toolchain_dir / f"llvm-{LLVM_VERSION}"
    done = llvm_dir / ".complete"
    if done.exists():
        return llvm_dir

    platform_name = _LLVM_PLATFORMS.get((platform.system(), platform.machine()))
    if platform_name is None:
        raise RuntimeError(f"LLVM {LLVM_VERSION} has no official build for {platform.system()} {platform.machine()}")
    url = (
        f"https://github.com/llvm/llvm-project/releases/download/llvmorg-{LLVM_VERSION}/"
        f"LLVM-{LLVM_VERSION}-{platform_name}.tar.xz"
    )
    keep = ("lib/libclang.so", "lib/libclang.dylib", f"lib/clang/{LLVM_VERSION.split('.')[0]}/include/")
    logging.info("Downloading libclang from %s", url)
    with subprocess.Popen(["curl", "-fsSL", "--retry", "3", url], stdout=subprocess.PIPE) as curl:
        with tarfile.open(fileobj=curl.stdout, mode="r|xz") as archive:
            for member in archive:
                member.name = member.name.partition("/")[2]  # drop the top-level LLVM-<version>-<platform>/ folder
                if member.name.startswith(keep):
                    archive.extract(member, llvm_dir, filter="data")
        curl.stdout.read()  # drain the tail so curl can exit
    if curl.returncode:
        raise subprocess.CalledProcessError(curl.returncode, curl.args)
    done.touch()
    return llvm_dir
