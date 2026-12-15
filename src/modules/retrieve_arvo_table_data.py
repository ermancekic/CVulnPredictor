"""ARVO data extraction: one JSON per project with its crashes, each enriched with the most likely code location."""

import logging
import posixpath
import re
import shutil
import sqlite3
from pathlib import Path

from . import write_json

# A sanitizer stack frame: "#0 0x55f149 in sbrGetChannelElement(...) /src/aac/libSBRdec/src/env_extr.cpp:763:38"
_FRAME_RE = re.compile(
    r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>.+?)\s+(?P<file>/[^:\s]+):(?P<line>\d+)(?::(?P<col>\d+))?"
)

# Frames from toolchains, fuzzing engines and system libraries are never the vulnerable project code.
_EXCLUDE_SUBSTRINGS = (
    "/llvm-project/",
    "/aflpp/",
    "/aflplusplus/",
    "/lib/x86_64-linux-gnu/",
    "/lib32/",
    "/lib64/",
    "/usr/",
    "sanitizer_common",
    "/compiler-rt/",
)


def _is_project_frame(path: str) -> bool:
    return not any(x in path for x in _EXCLUDE_SUBSTRINGS) and any(x in path for x in ("/src/", "/home/", "/work/"))


def parse_location(crash_output: str) -> dict | None:
    """Return {file, line, column, function} of the first project frame (else the first frame), or None."""
    frames = [m for m in map(_FRAME_RE.search, crash_output.splitlines()) if m]
    if not frames:
        return None
    frame = next((m for m in frames if _is_project_frame(m["file"].strip())), frames[0])
    path = posixpath.normpath(frame["file"].strip())  # e.g. /work/build/../../src/dav1d/x.c -> /src/dav1d/x.c
    return {
        # /src/<project>/... in the image becomes /<project>/..., matching the layout of repositories/
        "file": path.removeprefix("/src") if path.startswith("/src/") else path,
        "line": int(frame["line"]),
        "column": int(frame["col"]) if frame["col"] else None,
        "function": frame["func"].strip(),
    }


def export_per_project_crashes(db_path: Path, out_dir: Path) -> None:
    """Write out_dir/<project>.json for every project in arvo.db; crashes without a stack frame are dropped."""
    with sqlite3.connect(db_path) as db:
        rows = db.execute("SELECT localId, project, crash_type, crash_output, severity FROM arvo ORDER BY localId")
        projects: dict[str, list[dict]] = {}
        for local_id, project, crash_type, crash_output, severity in rows:
            location = parse_location(crash_output or "")
            if location is None or not (project or "").strip():
                continue
            projects.setdefault(project, []).append(
                {
                    "localID": local_id,
                    "crash_type": crash_type,
                    "crash_output": crash_output,
                    "severity": severity,
                    "location": location,
                }
            )

    shutil.rmtree(out_dir, ignore_errors=True)  # regenerated as a whole, so a changed database leaves no stale files
    for project, crashes in projects.items():
        write_json(out_dir / f"{re.sub(r'[^A-Za-z0-9._-]+', '_', project)}.json", crashes)
    logging.info("Exported %d crashes of %d projects to %s", sum(map(len, projects.values())), len(projects), out_dir)
