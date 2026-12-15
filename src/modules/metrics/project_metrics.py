"""Process metrics (Shin et al., TSE 2011) of every file of a git repository, from one pass over its history.

- NumChanges:   commits that changed the file
- LinesChanged: lines added plus deleted by these commits (binary diffs count 0)
- LinesNew:     lines added by these commits
- NumDevs:      distinct author e-mails of these commits

Merge commits are skipped and renames are followed, so a file's history includes the commits made under its earlier
names. A file created as a copy of another one starts its history when it was created (unlike `git log --follow`,
which attaches the history of the copied file).
"""

import logging
import subprocess

PROCESS_METRICS = ("NumChanges", "LinesChanged", "LinesNew", "NumDevs")


def repository_history(root: str) -> dict[str, dict[str, int]]:
    """Process metrics of every file in the history of the repository at `root`, keyed by its path today."""
    log = subprocess.run(
        ["git", "log", "--no-merges", "--numstat", "-M", "-z", "--format=%x01%ae"],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
    )
    if log.returncode != 0:
        logging.warning("git log failed in %s: %s", root, log.stderr.strip())
        return {}

    stats: dict[str, list] = {}  # path today -> [commits, added, deleted, authors]
    renamed: dict[str, str] = {}  # earlier path -> path today
    for commit in log.stdout.split("\x01")[1:]:  # newest first, so renames are known before older commits
        email, _, numstat = commit.partition("\x00")
        fields = numstat.split("\x00")  # "added\tdeleted\tpath", or "added\tdeleted\t", old path, new path
        i = 0
        while i < len(fields):
            columns = fields[i].lstrip("\n").split("\t")
            i += 1
            if len(columns) != 3:
                continue
            added, deleted, path = columns
            old = path
            if not path:
                old, path = fields[i], fields[i + 1]
                i += 2
            path = renamed.get(path, path)
            if old != path:
                renamed[old] = path
            entry = stats.setdefault(path, [0, 0, 0, set()])
            entry[0] += 1
            entry[1] += int(added) if added.isdigit() else 0
            entry[2] += int(deleted) if deleted.isdigit() else 0
            if email.strip():
                entry[3].add(email.strip().lower())
    return {
        path: {"NumChanges": commits, "LinesChanged": added + deleted, "LinesNew": added, "NumDevs": len(authors)}
        for path, (commits, added, deleted, authors) in stats.items()
    }
