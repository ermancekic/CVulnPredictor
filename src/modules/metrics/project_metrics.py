"""Process metrics (Shin et al., TSE 2011) of every file of a git repository, from one pass over its history.

- NumChanges:   commits that changed the file
- LinesChanged: lines added plus deleted by these commits (binary diffs count 0)
- LinesNew:     lines added by these commits
- NumDevs:      distinct author e-mails of these commits

Merge commits are skipped and renames are followed, so a file's history includes the commits made under its earlier
names. A file created as a copy of another one starts its history when it was created (unlike `git log --follow`,
which attaches the history of the copied file), and a file renamed to the name of a deleted one does not inherit the
history of the deleted file.
"""

import logging
import subprocess

PROCESS_METRICS = ("NumChanges", "LinesChanged", "LinesNew", "NumDevs")


def repository_history(root: str) -> dict[str, dict[str, int]]:
    """Process metrics of every file in the history of the repository at `root`, keyed by its path today."""
    log = subprocess.run(
        ["git", "log", "--no-merges", "--raw", "--numstat", "-M", "-z", "--format=%x01%ae"],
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
    renamed: dict[str, str | None] = {}  # earlier path -> path today, None for a deleted file of the same name
    targets = set()  # new names of all renames seen so far
    for commit in log.stdout.split("\x01")[1:]:  # newest first, so renames are known before older commits
        email, _, numstat = commit.partition("\x00")
        # first ":<modes> <hashes> <status>", path(s); then "added\tdeleted\tpath" or "added\tdeleted\t", old, new path
        fields = numstat.split("\x00")
        i = 0
        while i < len(fields):
            columns = fields[i].lstrip("\n").split("\t")
            i += 1
            if len(columns) != 3:
                if columns[0].startswith(":") and columns[0].endswith(" D") and fields[i] in targets:
                    renamed[fields[i]] = None  # older commits belong to the file that had this name before
                continue
            added, deleted, path = columns
            if path:
                path = renamed.get(path, path)
            else:
                old, new = fields[i], fields[i + 1]
                i += 2
                path = renamed[old] = renamed.get(new, new)
                targets.add(new)
            if path is None:
                continue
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
