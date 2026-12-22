import os
import shutil
import signal
import sys
import threading
import time
from pathlib import Path

import pytest

import main
from modules import calculate_metrics, get_projects, read_json, write_json

CRASHING = "demo_2"


def _no_logging():
    """Stands in for main.setup_logging, which would write to logs/."""


def _measure(case_dir, llvm_dir, data_dir, *, filter_system_macros):
    """Stands in for calculate_metrics.run; runs in a worker process."""
    if case_dir.name == CRASHING:
        os.kill(os.getpid(), signal.SIGKILL)  # like a crash of libclang or the kernel's out-of-memory killer
    write_json(calculate_metrics.metrics_path(data_dir, case_dir.name), {})


@pytest.fixture
def pipeline(monkeypatch, tmp_path):
    """main.py on tmp_path with fake stages; returns the cases extracted and the number in progress at each start."""
    extracted, running, lock = [], [], threading.Lock()

    def extract(project, local_id, repositories, on_stage, stopped):
        on_stage("build")
        case = repositories / f"{project}_{local_id}"
        with lock:
            extracted.append(case.name)
            running.append(sum(1 for _ in repositories.iterdir()) + 1)
            case.mkdir()
        time.sleep(0.2)
        write_json(case / get_projects.MARKER, {})

    monkeypatch.setattr(main, "REPOSITORIES_DIR", tmp_path / "repositories")
    monkeypatch.setattr(main, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(main, "setup_logging", _no_logging)
    monkeypatch.setattr(get_projects, "extract", extract)
    monkeypatch.setattr(calculate_metrics, "run", _measure)
    return extracted, running


def process(tmp_path, workers):
    cases = [("demo", i) for i in range(1, 5)]
    main.process_cases(cases, tmp_path, workers, filter_system_macros=True, keep=False)
    return sorted(path.name.removesuffix(".json.gz") for path in (tmp_path / "data" / "metrics").iterdir())


def test_a_crashing_case_does_not_stop_the_others(pipeline, monkeypatch, tmp_path):
    extracted, _ = pipeline
    monkeypatch.setattr(main, "free_disk", lambda: 100 * main.DISK_RESERVE)

    assert process(tmp_path, workers=2) == ["demo_1", "demo_3", "demo_4"]
    assert not any((tmp_path / "repositories").iterdir())  # extracted files are gone, also those of the crashed case

    extracted.clear()
    process(tmp_path, workers=2)
    assert extracted == [CRASHING]  # only the case without metrics is tried again


def test_free_disk_space_limits_the_cases_in_progress(pipeline, monkeypatch, tmp_path):
    _, running = pipeline
    monkeypatch.setattr(main, "free_disk", lambda: 2.5 * main.DISK_RESERVE)  # enough for two cases
    process(tmp_path, workers=4)
    assert max(running) == 2


def test_ctrl_c_reaches_the_cases_in_progress(pipeline, monkeypatch, tmp_path):
    def extract(project, local_id, repositories, on_stage, stopped):
        signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)
        assert stopped.wait(10)
        raise KeyboardInterrupt

    monkeypatch.setattr(get_projects, "extract", extract)
    with pytest.raises(KeyboardInterrupt):
        process(tmp_path, workers=1)


def test_cases_measured_in_different_ways_do_not_mix(pipeline, tmp_path):
    metrics = tmp_path / "data" / "metrics"
    main.check_settings(with_system_macros=True)  # nothing measured yet, so the next run may choose anew
    main.check_settings(with_system_macros=False)
    write_json(metrics / "demo_1.json.gz", {})
    main.check_settings(with_system_macros=False)  # a restart

    with pytest.raises(SystemExit, match="--with-system-macros"):
        main.check_settings(with_system_macros=True)
    (metrics / "settings.json").unlink()  # as measured before there was a version
    with pytest.raises(SystemExit, match="older version"):
        main.check_settings(with_system_macros=False)


def test_only_crashes_in_the_sources_of_the_project_are_processed(tmp_path):
    def crash(local_id, file):
        return {"localID": local_id, "location": {"file": file}}

    write_json(tmp_path / "curl.json", [crash(1, "/curl/lib/url.c"), crash(2, "/nghttp2/lib/a.c")])
    write_json(tmp_path / "aac.json", [crash(3, "/aac/a.cpp"), crash(4, "/aac-old/a.cpp"), crash(5, "/work/aac/a.cpp")])
    assert main.load_cases(tmp_path) == [("aac", 3), ("curl", 1)]


def test_results_only_evaluates_what_is_there_without_measuring(pipeline, monkeypatch, tmp_path):
    extracted, _ = pipeline
    analysis = Path(__file__).parent / "data" / "analysis"
    shutil.copytree(analysis / "arvo-projects", tmp_path / "data" / "arvo-projects")
    for path in (analysis / "metrics").glob("*.json"):  # as in test_results.py
        write_json(tmp_path / "data" / "metrics" / f"{path.stem}.json.gz", read_json(path), indent=None)
    monkeypatch.setattr(sys, "argv", ["main.py", "--results-only", "--workers", "1"])

    main.main()

    assert (tmp_path / "data" / "general" / "report.html").exists()
    assert extracted == []
