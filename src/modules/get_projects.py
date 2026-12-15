"""OSS project extraction: build an ARVO case in its Docker image and copy what the metrics need.

The image n132/arvo:<localID>-vul runs `arvo compile`; afterwards /src/<project>, /usr/include and /work are copied
from the stopped container to repositories/<project>_<localID>/, without binaries such as build output or seed
corpora (the git history stays complete). A finished case carries a .extracted.json marker and is skipped later;
a folder without the marker is the leftover of an interrupted run and is extracted again.
"""

import logging
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

from . import write_json

IMAGE = "n132/arvo:{local_id}-vul"  # Docker Hub, as referenced by arvo.db
MARKER = ".extracted.json"
# Leading bytes of files the metrics never read: ELF executables and objects, static libraries, zip archives.
_BINARY_MAGIC = (b"\x7fELF", b"!<ar", b"PK\x03\x04")


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True)


def _pull(image: str) -> None:
    """Pull the image; when Docker Hub's pull limit is reached, wait and try again."""
    while (pull := _docker("pull", "-q", image, check=False)).returncode:
        if "toomanyrequests" not in pull.stderr:
            raise subprocess.CalledProcessError(pull.returncode, pull.args, pull.stdout, pull.stderr)
        logging.warning("Docker Hub pull limit reached, trying %s again in 10 minutes", image)
        time.sleep(600)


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


def extract(project: str, local_id: int, repositories_dir: Path) -> Path:
    """Extract one case unless it is already done; return its directory (repositories/<project>_<localID>)."""
    dest = repositories_dir / f"{project}_{local_id}"
    if (dest / MARKER).exists():
        return dest
    shutil.rmtree(dest, ignore_errors=True)
    image = IMAGE.format(local_id=local_id)
    container = None
    try:
        _pull(image)
        container = _docker("create", image, "bash", "-lc", "arvo compile").stdout.strip()
        _docker("start", container)
        # not `start -a`: on Ctrl+C that reports success while the container is still compiling; `wait` fails
        compiled = _docker("wait", container).stdout.strip() == "0"
        if not compiled:
            logging.warning("%s: 'arvo compile' failed, copying the sources anyway", image)
        dest.mkdir(parents=True)
        copied = {source: _copy(container, source, dest) for source in (f"/src/{project}", "/usr/include", "/work")}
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
