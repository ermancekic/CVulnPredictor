import contextlib
import os
import sqlite3
import subprocess
import tarfile
import threading
import zlib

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


class NoPause(threading.Event):
    """Stands in for the event that Ctrl+C sets: notes the pauses between two pulls instead of waiting."""

    def __init__(self):
        super().__init__()
        self.pauses = []

    def wait(self, timeout=None):
        self.pauses.append(timeout)
        return self.is_set()


@pytest.fixture
def fake_docker(monkeypatch, tmp_path):
    """Install a shell script as `docker` whose case statement starts with `cases`."""

    def install(cases):
        docker = tmp_path / "bin" / "docker"
        docker.parent.mkdir()
        docker.write_text(f'#!/bin/sh\necho "$@" >> "{tmp_path / "docker.log"}"\ncase "$1" in\n{cases}\nesac\n')
        docker.chmod(0o755)
        monkeypatch.setenv("PATH", f"{docker.parent}{os.pathsep}{os.environ['PATH']}")
        return tmp_path / "docker.log"

    return install


def test_extraction_compiles_copies_without_binaries_and_skips_finished_cases(fake_docker, tmp_path):
    image = tmp_path / "image"  # file system of a fake ARVO image
    (image / "src" / "aac" / ".git").mkdir(parents=True)
    (image / "src" / "aac" / "a.c").write_text("int a;\n")
    (image / "src" / "aac" / ".git" / "pack").write_bytes(b"\x7fELF git objects stay")
    (image / "src" / "aac" / "fuzzer").write_bytes(b"\x7fELF" + bytes(64))  # build output is skipped
    (image / "src" / "aac" / "libaac.a").write_bytes(b"!<arch>\n")
    (image / "usr" / "include").mkdir(parents=True)
    (image / "usr" / "include" / "stdio.h").write_text("int printf(const char *, ...);\n")
    (image / "usr" / "local" / "include" / "c++" / "v1").mkdir(parents=True)
    (image / "usr" / "local" / "include" / "c++" / "v1" / "string").write_text("namespace std {}\n")
    (image / "work").mkdir()
    (image / "work" / "config.h").write_text("#define HAVE_X 1\n")
    limited = tmp_path / "rate-limited"
    log = fake_docker(f"""
  pull) [ -e "{limited}" ] || {{ touch "{limited}"; echo "toomanyrequests: pull rate limit" >&2; exit 1; }} ;;
  create) echo c0ffee ;;
  wait) echo 0 ;;
  cp) path="${{2#*:}}"; [ -e "{image}$path" ] || {{ echo "Could not find the file $path in c0ffee" >&2; exit 1; }}
    COPYFILE_DISABLE=1 tar -C "{image}$(dirname "$path")" -cf - "$(basename "$path")" ;;""")
    repositories = tmp_path / "repositories"
    (repositories / "aac_7" / "partial").mkdir(parents=True)  # leftover of an interrupted run

    case = get_projects.extract("aac", 7, repositories, stopped=NoPause())

    name = f"aac_7-{zlib.crc32(str(repositories).encode()):08x}"  # another checkout has another name for this case
    assert log.read_text().splitlines() == [
        "pull -q n132/arvo:7-vul",  # rate limited, so it is pulled again
        "pull -q n132/arvo:7-vul",
        f"rm -f -v {name}",  # what a killed run left behind
        f"create --name {name} n132/arvo:7-vul bash -lc arvo compile",
        "start c0ffee",
        "wait c0ffee",
        "cp c0ffee:/src/aac -",
        "cp c0ffee:/usr/include -",
        "cp c0ffee:/usr/local/include/c++ -",
        "cp c0ffee:/usr/local/include/x86_64-unknown-linux-gnu -",
        "cp c0ffee:/work -",
        "rm -f -v c0ffee",
        "rmi -f n132/arvo:7-vul",
    ]
    assert sorted(str(path.relative_to(case)) for path in case.rglob("*") if path.is_file()) == [
        ".extracted.json",
        "aac/.git/pack",
        "aac/a.c",
        "include/c++/v1/string",
        "include/stdio.h",
        "work/config.h",
    ]
    assert read_json(case / get_projects.MARKER)["compiled"] is True

    log.write_text("")
    get_projects.extract("aac", 7, repositories)
    assert log.read_text() == ""  # finished cases are not touched again

    write_json(case / get_projects.MARKER, {"copied": {"/src/aac": True, "/usr/include": True, "/work": True}})
    get_projects.extract("aac", 7, repositories)
    assert "create" in log.read_text()  # an older version left out the C++ library


def test_missing_folder_is_no_error(fake_docker, tmp_path):
    fake_docker("""
  create) echo c0ffee ;;
  wait) echo 1 ;;
  cp) echo "Error response from daemon: Could not find the file $2 in container c0ffee" >&2; exit 1 ;;""")
    case = get_projects.extract("aac", 7, tmp_path)
    marker = read_json(case / get_projects.MARKER)
    assert marker["compiled"] is False
    assert not any(marker["copied"].values())


@pytest.mark.parametrize(
    "broken",
    [
        'wait) exit 130 ;; cp) tar -C "{0}" -cf - a.c ;;',  # Ctrl+C while the case is compiled
        'wait) echo 0 ;; cp) tar -C "{0}" -cf - a.c; echo "unexpected EOF" >&2; exit 1 ;;',  # breaks off between files
        'wait) echo 0 ;; cp) tar -C "{0}" -cf - a.c | head -c 3000 ;;',  # breaks off within a file
        'wait) echo 0 ;; cp) echo "Cannot connect to the Docker daemon" >&2; exit 1 ;;',
    ],
)
def test_interrupted_extraction_is_not_marked_as_finished(fake_docker, tmp_path, broken):
    (tmp_path / "a.c").write_text("int a;\n" * 1000)
    log = fake_docker("create) echo c0ffee ;; " + broken.format(tmp_path))
    with contextlib.suppress(tarfile.ReadError):  # main.py logs it and goes on with the next case
        get_projects.extract("aac", 7, tmp_path)
    assert not (tmp_path / "aac_7" / get_projects.MARKER).exists()
    assert log.read_text().splitlines()[-2:] == ["rm -f -v c0ffee", "rmi -f n132/arvo:7-vul"]


def test_a_hanging_build_is_stopped_and_its_sources_are_still_used(monkeypatch, fake_docker, tmp_path):
    monkeypatch.setattr(get_projects, "COMPILE_TIMEOUT", 0.2)
    (tmp_path / "image" / "demo").mkdir(parents=True)
    log = fake_docker(f"""
create) echo c0ffee ;;
wait) exec sleep 30 ;;
cp) tar -cf - -C "{tmp_path / "image"}" demo ;;""")

    dest = get_projects.extract("demo", 1, tmp_path / "repositories")

    marker = read_json(dest / get_projects.MARKER)
    assert (marker["compiled"], marker["copied"]["/src/demo"]) == (False, True)
    commands = [line.split()[0] for line in log.read_text().splitlines()]
    assert commands.index("kill") < commands.index("cp")


@pytest.mark.parametrize(
    ("version", "error", "pulls"),
    [
        ("exit 1", "Cannot connect to the Docker daemon", 5),  # down for four attempts, then back
        ("exit 0", "unexpected EOF", 3),  # Docker is up, so the network is tried three times
        ("exit 0", "manifest unknown", 1),  # no such image
    ],
)
def test_pull_waits_for_docker_and_retries_the_network(fake_docker, tmp_path, version, error, pulls):
    count = tmp_path / "count"
    log = fake_docker(f"""
pull) echo x >> "{count}"; [ $(wc -l < "{count}") -ge 5 ] && exit 0; echo "{error}" >&2; exit 1 ;;
version) {version} ;;""")

    if pulls == 5:
        get_projects._pull("image", NoPause())
    else:
        with pytest.raises(subprocess.CalledProcessError, match="pull"):
            get_projects._pull("image", NoPause())

    assert sum(line.startswith("pull") for line in log.read_text().splitlines()) == pulls


def test_pull_waits_while_the_docker_command_is_missing(monkeypatch, fake_docker, tmp_path):
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))  # still empty

    class DockerReturns(NoPause):
        def wait(self, timeout=None):
            if len(self.pauses) == 1:
                fake_docker("pull) exit 0 ;;")
            return super().wait(timeout)

    stopped = DockerReturns()
    get_projects._pull("image", stopped)
    assert stopped.pauses == [60, 60]


@pytest.mark.parametrize("answer", ["echo {0}/images", "echo {0}/only-in-the-vm", "exit 1"])
def test_free_space_is_measured_where_docker_keeps_its_images(fake_docker, tmp_path, answer):
    (tmp_path / "images").mkdir()
    fake_docker(f"info) {answer.format(tmp_path)} ;;")
    expected = str(tmp_path / "images") if "images" in answer else "/"
    assert get_projects.docker_dir.__wrapped__() == expected  # without the cache


def test_an_interrupted_pull_is_not_repeated(fake_docker):
    log = fake_docker('pull) echo "context canceled" >&2; exit 130 ;;')  # Ctrl+C also reaches the docker command
    stopped = threading.Event()
    stopped.set()
    with pytest.raises(KeyboardInterrupt):
        get_projects._pull("image", stopped)
    assert log.read_text().splitlines() == ["pull -q image", "version"]
