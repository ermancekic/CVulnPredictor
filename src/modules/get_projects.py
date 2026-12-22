"""OSS project extraction: build an ARVO case in its Docker image and copy what the metrics need.

The image n132/arvo:<localID>-vul runs `arvo compile`; afterwards /src/<project>, /usr/include, the C++ library of its
clang and /work are copied from the stopped container to repositories/<project>_<localID>/, without binaries such as
build output or seed corpora (the git history stays complete). A finished case carries a .extracted.json marker and is
skipped later; a folder without the marker is the leftover of an interrupted run and is extracted again.
"""

import functools
import logging
import os
import shutil
import subprocess
import tarfile
import threading
import zlib
from pathlib import Path

from . import read_json, write_json

IMAGE = "n132/arvo:{local_id}-vul"  # Docker Hub, as referenced by arvo.db
MARKER = ".extracted.json"
COMPILE_TIMEOUT = 3 * 3600  # seconds; a build that hangs must not hold up a worker for the rest of the run
# Leading bytes of files the metrics never read: ELF executables and objects, static libraries, zip archives.
_BINARY_MAGIC = (b"\x7fELF", b"!<ar", b"PK\x03\x04")


def _docker(*args: str, check: bool = True, timeout: float | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True, timeout=timeout)


def _is_docker_up() -> bool:
    try:
        return _docker("version", check=False).returncode == 0
    except FileNotFoundError:  # Docker Desktop removes the command while it updates itself
        return False


@functools.cache
def docker_dir() -> str:
    """The directory where Docker keeps its images, on servers often a disk of its own. "/" if that is unknown or, as on
    macOS, in a virtual machine, whose disk is a file on the system disk."""
    try:
        directory = _docker("info", "-f", "{{.DockerRootDir}}", check=False, timeout=60).stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        directory = ""
    return directory if os.path.isdir(directory) else "/"


def _pull(image: str, stopped: threading.Event) -> None:
    """Pull the image. Waits while Docker is down or its pull limit is reached, so that an outage does not let all the
    remaining cases fail within seconds; other errors, e.g. of the network, are tried three times. `stopped` ends the
    waiting: Ctrl+C also interrupts the docker command, which must not count as an error of the network."""
    attempts = 0
    while True:
        try:
            pull = _docker("pull", "-q", image, check=False)
        except FileNotFoundError:
            pull = None
        if pull and pull.returncode == 0:
            return
        pause = 60
        if pull and "toomanyrequests" in pull.stderr:
            logging.warning("Docker Hub pull limit reached, trying %s again in 10 minutes", image)
            pause = 600
        elif not _is_docker_up():
            logging.warning("Docker is not running, trying %s again in a minute", image)
        elif pull:
            attempts += 1
            if attempts == 3 or "not found" in pull.stderr or "manifest unknown" in pull.stderr:
                raise subprocess.CalledProcessError(pull.returncode, pull.args, pull.stdout, pull.stderr)
        if stopped.wait(pause):
            raise KeyboardInterrupt


def _copy(container: str, source: str, dest: Path) -> bool:
    """Copy `source` out of the container into `dest`, skipping binaries outside of .git; False if it is missing.

    A copy that breaks off raises, so that an incomplete case is never taken for a finished one.
    """
    received = False
    with subprocess.Popen(
        ["docker", "cp", f"{container}:{source}", "-"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as cp:
        try:
            with tarfile.open(fileobj=cp.stdout, mode="r|") as archive:
                for member in archive:
                    received = True
                    try:
                        member = tarfile.data_filter(member, str(dest))  # no absolute paths or links out of dest
                    except tarfile.FilterError:
                        continue
                    if not member.isfile():
                        try:
                            archive.extract(member, dest, filter="data")
                        except tarfile.TarError:
                            pass  # e.g. a hard link to a skipped binary
                        continue
                    data = archive.extractfile(member)
                    head = data.read(4)
                    if head in _BINARY_MAGIC and "/.git/" not in f"/{member.name}":
                        continue
                    target = dest / member.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with open(target, "wb") as out:
                        out.write(head)
                        shutil.copyfileobj(data, out)
        except tarfile.ReadError:  # an empty stream is explained by docker's error message
            if received:
                raise
        cp.stdout.read()  # drain the tail so docker can exit
        error = cp.stderr.read().decode(errors="replace")
    if cp.returncode and "Could not find the file" not in error:
        raise subprocess.CalledProcessError(cp.returncode, cp.args, stderr=error)
    return cp.returncode == 0


def extract(
    project: str,
    local_id: int,
    repositories_dir: Path,
    on_stage=lambda stage: None,
    stopped: threading.Event | None = None,
) -> Path:
    """Extract one case unless it is already done; return its directory (repositories/<project>_<localID>).

    `on_stage` is called with "pull", "build" and "copy" when these begin; once `stopped` is set, no pull is repeated.
    """
    dest = repositories_dir / f"{project}_{local_id}"
    targets = {
        f"/src/{project}": dest,
        "/usr/include": dest,
        "/usr/local/include/c++": dest / "include",  # libc++; many images hold no other C++ library
        "/usr/local/include/x86_64-unknown-linux-gnu": dest / "include",  # and its configuration, since clang 18
        "/work": dest,
    }
    marker = dest / MARKER
    if marker.exists() and read_json(marker)["copied"].keys() == targets.keys():  # an older version copied less
        return dest
    shutil.rmtree(dest, ignore_errors=True)
    image = IMAGE.format(local_id=local_id)
    container = None
    try:
        on_stage("pull")
        _pull(image, stopped or threading.Event())
        on_stage("build")
        # A killed run cannot remove its containers, which hold several GB each. The name leads back to them; it differs
        # between checkouts, as two of them may measure the same case at the same time.
        name = f"{dest.name}-{zlib.crc32(str(repositories_dir).encode()):08x}"
        _docker("rm", "-f", "-v", name, check=False)
        container = _docker("create", "--name", name, image, "bash", "-lc", "arvo compile").stdout.strip()
        _docker("start", container)
        # not `start -a`: on Ctrl+C that reports success while the container is still compiling; `wait` fails
        try:
            compiled = _docker("wait", container, timeout=COMPILE_TIMEOUT).stdout.strip() == "0"
        except subprocess.TimeoutExpired:
            _docker("kill", container, check=False)
            compiled = False
        if not compiled:
            logging.warning("%s: 'arvo compile' failed, copying the sources anyway", image)
        on_stage("copy")
        dest.mkdir(parents=True)
        copied = {source: _copy(container, source, target) for source, target in targets.items()}
        if not copied[f"/src/{project}"]:
            logging.warning("%s has no /src/%s", image, project)
        write_json(dest / MARKER, {"image": image, "compiled": compiled, "copied": copied})
    except subprocess.CalledProcessError as e:
        logging.error("%s: %s failed: %s", image, " ".join(e.cmd), (e.stderr or "").strip())
    finally:
        if container:
            _docker("rm", "-f", "-v", container, check=False)  # -v: also its anonymous volumes
        _docker("rmi", "-f", image, check=False)  # images are several GB each
    return dest
