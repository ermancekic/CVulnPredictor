"""Process metrics of every file of a git repository, from one pass over its history.

Shin et al. (TSE 2011):
- NumChanges:       commits that changed the file
- LinesChanged:     lines added plus deleted by these commits (binary diffs count 0)
- LinesNew:         lines added by these commits
- NumDevs:          distinct author e-mails of these commits

Further signals from the literature on defects and fuzzing:
- NumFixes:         those of these commits whose subject speaks of a fix, bug, crash, overflow, leak, CVE, fuzzer, ...
- NumRecentChanges: those of these commits made in the year before the newest non-merge commit; recently
                    changed code is what regression fuzzing targets (Zhu and Böhme, CCS 2021)
- NumMinorDevs:     authors of less than 5% of these commits (Bird et al., "Don't Touch My Code!", FSE 2011)

Merge commits are skipped and renames are followed, so a file's history includes the commits made under its earlier
names. A file created as a copy of another one starts its history when it was created (unlike `git log --follow`,
which attaches the history of the copied file), and a file renamed to the name of a deleted one does not inherit the
history of the deleted file.
"""

import logging
import os
import re
import subprocess
from collections import Counter

PROCESS_METRICS = (
    *("NumChanges", "LinesChanged", "LinesNew", "NumDevs"),
    *("NumFixes", "NumRecentChanges", "NumMinorDevs"),
)
_FIX_RE = re.compile(
    r"\b(?:(?:bug|hot)?fix(?:es|ing|ed(?![- ](?:point|sized?|length|width)))?|bugs?|crash(?:e[sd]|ing)?|segfaults?"
    r"|(?:over|under)flows?|overruns?|out[- ]of[- ]bounds|oob|leak(?:s|ed|ing)?|use[- ]after[- ]free|uaf|double[- ]free"
    r"|uninitiali[sz]ed|cve|vulnerabilit(?:y|ies)|security|(?:oss-?)?fuzz(?:ers?|ing)?|(?:a|m|ub)san)\b",
    re.IGNORECASE,
)
_YEAR = 365 * 24 * 3600


def repository_history(root: str) -> dict[str, dict[str, int]]:
    """Process metrics of every file in the history of the repository at `root`, keyed by its path today."""
    log = subprocess.run(
        # The repository comes out of an image, and its .git/config may name programs: to check signatures and to fetch
        # missing objects. Neither may start on this computer, so signatures are ignored and no transport is allowed.
        ["git", "-c", "log.showSignature=false", "log", "--no-merges", "--raw", "--numstat", "-M", "-z"]
        + ["--format=%x01%x1f%ae%x1f%ct%x1f%s"],
        cwd=root,
        env=os.environ | {"GIT_ALLOW_PROTOCOL": ""},
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
    )
    if log.returncode != 0:
        logging.warning("git log failed in %s: %s", root, log.stderr.strip())
        return {}

    stats: dict[str, tuple[Counter, Counter]] = {}  # path today -> (sums, commits per author)
    renamed: dict[str, str | None] = {}  # earlier path -> path today, None for a deleted file of the same name
    targets = set()  # new names of all renames seen so far
    newest = None
    for commit in log.stdout.split("\x01\x1f")[1:]:  # newest first, so renames are known before older commits
        header, _, numstat = commit.partition("\x00")
        email, date, subject = header.split("\x1f", 2)
        newest = newest or int(date)
        is_fix, is_recent = _FIX_RE.search(subject) is not None, int(date) > newest - _YEAR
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
            sums, authors = stats.setdefault(path, (Counter(), Counter()))
            sums["commits"] += 1
            sums["added"] += int(added) if added.isdigit() else 0
            sums["deleted"] += int(deleted) if deleted.isdigit() else 0
            sums["fixes"] += is_fix
            sums["recent"] += is_recent
            if email.strip():
                authors[email.strip().lower()] += 1
    return {
        path: {
            "NumChanges": sums["commits"],
            "LinesChanged": sums["added"] + sums["deleted"],
            "LinesNew": sums["added"],
            "NumDevs": len(authors),
            "NumFixes": sums["fixes"],
            "NumRecentChanges": sums["recent"],
            "NumMinorDevs": sum(commits < 0.05 * sums["commits"] for commits in authors.values()),
        }
        for path, (sums, authors) in stats.items()
    }
