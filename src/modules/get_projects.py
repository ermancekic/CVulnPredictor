"""OSS project extraction: build every ARVO case in its Docker image and copy what the metrics need.

For each (project, localID) of data/arvo-projects/<project>.json, the image cr.cispa.de/d/n132/arvo:<localID>-vul
runs `arvo compile`; afterwards /src/<project>, /usr/include and /work are copied from the stopped container to
repositories/<project>_<localID>/. A finished case carries a .extracted.json marker and is skipped on later runs;
a folder without the marker is the leftover of an interrupted run and is extracted again.
"""

import logging
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import read_json, write_json

IMAGE = "cr.cispa.de/d/n132/arvo:{local_id}-vul"
MARKER = ".extracted.json"
DEFAULT_WORKERS = 10  # extraction is bound by registry bandwidth and disk, not CPU


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True)


def _extract(project: str, local_id: int, repositories_dir: Path) -> None:
    dest = repositories_dir / f"{project}_{local_id}"
    if (dest / MARKER).exists():
        return
    shutil.rmtree(dest, ignore_errors=True)
    image = IMAGE.format(local_id=local_id)
    container = None
    try:
        _docker("pull", "-q", image)
        container = _docker("create", image, "bash", "-lc", "arvo compile").stdout.strip()
        compiled = _docker("start", "-a", container, check=False).returncode == 0
        if not compiled:
            logging.warning("%s: 'arvo compile' failed, copying the sources anyway", image)
        dest.mkdir(parents=True)
        copied = {
            src: _docker("cp", f"{container}:{src}", str(dest), check=False).returncode == 0
            for src in (f"/src/{project}", "/usr/include", "/work")
        }
        write_json(dest / MARKER, {"image": image, "compiled": compiled, "copied": copied})
    except subprocess.CalledProcessError as e:
        logging.error("%s: %s failed: %s", image, " ".join(e.cmd), (e.stderr or "").strip())
    finally:
        if container:
            _docker("rm", "-f", container, check=False)
        _docker("rmi", "-f", image, check=False)  # images are several GB each


def process_arvo_projects(arvo_dir: Path, repositories_dir: Path, workers: int = DEFAULT_WORKERS) -> int:
    """Extract all cases listed in arvo_dir in parallel; return how many have their project sources on disk."""
    cases = [
        (path.stem, int(crash["localID"])) for path in sorted(arvo_dir.glob("*.json")) for crash in read_json(path)
    ]
    logging.info("Extracting %d ARVO cases with %d workers", len(cases), workers)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(lambda case: _extract(*case, repositories_dir), cases))
    extracted = sum((repositories_dir / f"{project}_{local_id}" / project).is_dir() for project, local_id in cases)
    logging.info("%d of %d cases have their project sources in %s", extracted, len(cases), repositories_dir)
    return extracted
