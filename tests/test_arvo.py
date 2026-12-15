import os
import sqlite3

import pytest

from modules import get_projects, read_json, write_json
from modules.retrieve_arvo_table_data import export_per_project_crashes, parse_location

# abbreviated crash output of aac, localID 42477730 (thesis, listing "Abbreviated crash output")
CRASH = """INFO: Seed: 3652380847
/out/aacDecoder_DecodeFrame: Running 1 inputs 1 time(s) each.
aac/libSBRdec/src/env_extr.cpp:763:5: runtime error: index 5 out of bounds for type 'INVF_MODE [5]'
    #0 0x55f149 in sbrGetChannelElement(SBR_HEADER_DATA*, unsigned int, int) /src/aac/libSBRdec/src/env_extr.cpp:763:38
    #1 0x610496 in sbrDecoder_Parse /src/aac/libSBRdec/src/sbrdecoder.cpp:1436:18
"""


def test_location_is_the_first_project_frame():
    assert parse_location(CRASH) == {
        "file": "/aac/libSBRdec/src/env_extr.cpp",
        "line": 763,
        "column": 38,
        "function": "sbrGetChannelElement(SBR_HEADER_DATA*, unsigned int, int)",
    }


def test_library_frames_are_skipped():
    crash = (
        "#0 0x1 in __memcpy /usr/include/x86_64-linux-gnu/bits/string_fortified.h:29:10\n"
        "#1 0x2 in parse /src/proj/parse.c:10\n"
    )
    assert parse_location(crash) == {"file": "/proj/parse.c", "line": 10, "column": None, "function": "parse"}


@pytest.mark.parametrize(
    ("frame_file", "location_file"),
    [
        ("/src/proj/a.c", "/proj/a.c"),
        ("/work/build/../../src/dav1d/src/lr.c", "/dav1d/src/lr.c"),  # '..' is resolved before /src is dropped
        ("/work/brotli/src/dec/decode.c", "/work/brotli/src/dec/decode.c"),  # an inner /src is part of the path
    ],
)
def test_location_paths(frame_file, location_file):
    assert parse_location(f"#0 0x1 in f {frame_file}:1:1\n")["file"] == location_file


def test_crash_without_frames_has_no_location():
    assert parse_location("AddressSanitizer: SEGV on unknown address 0x000000000000") is None


def test_export_writes_one_file_per_project(tmp_path):
    db = tmp_path / "arvo.db"
    with sqlite3.connect(db) as connection:
        connection.execute(
            "CREATE TABLE arvo (localId INTEGER PRIMARY KEY, project TEXT NOT NULL, crash_type TEXT, "
            "crash_output TEXT, severity TEXT)"
        )
        connection.executemany(
            "INSERT INTO arvo VALUES (?, ?, ?, ?, ?)",
            [
                (42477730, "aac", "Index-out-of-bounds", CRASH, "Medium"),
                (1, "qt/qtqa", "Heap-use-after-free", "#0 0x1 in f /src/qtqa/a.cpp:1:1", "High"),
                (2, "aac", "Segv", "no stack trace", "Low"),  # dropped: no code location
            ],
        )
    out = tmp_path / "arvo-projects"
    write_json(out / "stale.json", [])

    export_per_project_crashes(db, out)

    assert sorted(path.name for path in out.iterdir()) == ["aac.json", "qt_qtqa.json"]
    (crash,) = read_json(out / "aac.json")
    assert crash == {
        "localID": 42477730,
        "crash_type": "Index-out-of-bounds",
        "crash_output": CRASH,
        "severity": "Medium",
        "location": parse_location(CRASH),
    }


def test_extraction_compiles_copies_without_binaries_and_skips_finished_cases(monkeypatch, tmp_path):
    image = tmp_path / "image"  # file system of a fake ARVO image
    (image / "src" / "aac" / ".git").mkdir(parents=True)
    (image / "src" / "aac" / "a.c").write_text("int a;\n")
    (image / "src" / "aac" / ".git" / "pack").write_bytes(b"\x7fELF git objects stay")
    (image / "src" / "aac" / "fuzzer").write_bytes(b"\x7fELF" + bytes(64))  # build output is skipped
    (image / "src" / "aac" / "libaac.a").write_bytes(b"!<arch>\n")
    (image / "usr" / "include").mkdir(parents=True)
    (image / "usr" / "include" / "stdio.h").write_text("int printf(const char *, ...);\n")
    (image / "work").mkdir()
    (image / "work" / "config.h").write_text("#define HAVE_X 1\n")
    log, limited = tmp_path / "docker.log", tmp_path / "rate-limited"
    docker = tmp_path / "bin" / "docker"
    docker.parent.mkdir()
    docker.write_text(
        f"""#!/bin/sh
echo "$@" >> "{log}"
case "$1" in
  pull) [ -e "{limited}" ] || {{ touch "{limited}"; echo "toomanyrequests: pull rate limit" >&2; exit 1; }} ;;
  create) echo c0ffee ;;
  cp) path="${{2#*:}}"; COPYFILE_DISABLE=1 tar -C "{image}$(dirname "$path")" -cf - "$(basename "$path")" ;;
esac
"""
    )
    docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{docker.parent}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(get_projects.time, "sleep", lambda seconds: None)
    repositories = tmp_path / "repositories"
    (repositories / "aac_7" / "partial").mkdir(parents=True)  # leftover of an interrupted run

    case = get_projects.extract("aac", 7, repositories)

    assert log.read_text().splitlines() == [
        "pull -q n132/arvo:7-vul",  # rate limited, so it is pulled again
        "pull -q n132/arvo:7-vul",
        "create n132/arvo:7-vul bash -lc arvo compile",
        "start -a c0ffee",
        "cp c0ffee:/src/aac -",
        "cp c0ffee:/usr/include -",
        "cp c0ffee:/work -",
        "rm -f -v c0ffee",
        "rmi -f n132/arvo:7-vul",
    ]
    assert sorted(str(path.relative_to(case)) for path in case.rglob("*") if path.is_file()) == [
        ".extracted.json",
        "aac/.git/pack",
        "aac/a.c",
        "include/stdio.h",
        "work/config.h",
    ]
    assert read_json(case / get_projects.MARKER)["compiled"] is True

    log.write_text("")
    get_projects.extract("aac", 7, repositories)
    assert log.read_text() == ""  # finished cases are not touched again
