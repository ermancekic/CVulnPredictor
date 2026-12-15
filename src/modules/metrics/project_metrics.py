"""Process metrics (Shin et al., TSE 2011) of one file, from its git history.

All four come from a single `git log --follow --no-merges --numstat` run:
- NumChanges:   commits that touched the file
- LinesChanged: added plus deleted lines over these commits (binary diffs count 0)
- LinesNew:     added lines over these commits
- NumDevs:      distinct author e-mails
"""

import logging
import os
import subprocess

PROCESS_METRICS = ("NumChanges", "LinesChanged", "LinesNew", "NumDevs")


def file_history(path: str) -> dict[str, int]:
    """Process metrics of `path`; all 0 when the file is not tracked by git."""
    log = subprocess.run(
        [
            "git",
            "log",
            "--follow",
            "--no-merges",
            "--numstat",
            "--format=%x00%H%x00%ae%x00",
            "--",
            os.path.basename(path),
        ],
        cwd=os.path.dirname(path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
    )
    if log.returncode != 0:
        if "not a git repository" not in log.stderr:
            logging.warning("git log failed for %s: %s", path, log.stderr.strip())
        return dict.fromkeys(PROCESS_METRICS, 0)

    commits = added = deleted = 0
    authors = set()
    for line in log.stdout.splitlines():
        if line.startswith("\x00"):  # commit header: \0<hash>\0<author email>\0
            commits += 1
            fields = line[1:].split("\x00")
            if len(fields) >= 2 and fields[1].strip():
                authors.add(fields[1].strip().lower())
        elif len(stat := line.split("\t")) >= 3:  # numstat: <added>\t<deleted>\t<path>, "-" for binary files
            added += int(stat[0]) if stat[0].strip().isdigit() else 0
            deleted += int(stat[1]) if stat[1].strip().isdigit() else 0
    return {"NumChanges": commits, "LinesChanged": added + deleted, "LinesNew": added, "NumDevs": len(authors)}
