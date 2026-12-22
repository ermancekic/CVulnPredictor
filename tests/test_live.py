import functools
import json
import logging
import multiprocessing
import queue
import shutil
import signal
import time
import types
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from modules import live, read_json, write_json

ANALYSIS = Path(__file__).parent / "data" / "analysis"


def get(port: int, path: str):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
        return response.read()


def test_status_follows_the_cases(tmp_path):
    view = live.Live(["a_1", "a_2", "b_3", "b_4"], {"a_2", "b_3", "b_4"}, tmp_path)
    assert view.status()["hours_left"] is None  # nothing finished in this run yet

    view.stage("a_2", "pull")
    view.stage("a_2", "build")
    view.stage("b_3", "pull")
    view.end("b_3", measured=False)

    status = view.status()
    assert status["states"] == "drfw"
    assert [(case["case"], case["stage"]) for case in status["running"]] == [("a_2", "build")]
    assert status["hours_left"] > 0 and status["results"] is None
    assert view.progress().startswith("2 of 4 cases, about ")


def _log_to(path: Path) -> None:
    """Stands in for main.setup_logging; runs in the process that collects the results."""
    logging.basicConfig(filename=path, force=True)


def test_errors_of_the_interim_results_reach_the_log(tmp_path):
    (tmp_path / "metrics").mkdir()
    (tmp_path / "metrics" / "a_1.json.gz").write_bytes(b"broken")
    log = tmp_path / "errors.log"
    view = live.Live(["a_1"], set(), tmp_path)
    view.start(0, functools.partial(_log_to, log))
    for _ in range(150):
        if log.exists() and "Interim results failed at a_1" in log.read_text():
            break
        time.sleep(0.2)
    view.stop_results()
    assert "Interim results failed at a_1" in log.read_text()


def test_collecting_the_results_ends_with_a_killed_run(monkeypatch, tmp_path):
    monkeypatch.setattr(signal, "signal", lambda *args: None)
    monkeypatch.setattr(multiprocessing, "parent_process", lambda: types.SimpleNamespace(is_alive=lambda: False))
    live.collect_results(queue.Queue(), tmp_path)  # went on forever


def test_page_serves_the_progress_and_interim_results(monkeypatch, tmp_path, caplog):
    shutil.copytree(ANALYSIS / "arvo-projects", tmp_path / "arvo-projects")
    cases = []
    for path in sorted((ANALYSIS / "metrics").glob("*.json")):  # as in test_results.py
        write_json(tmp_path / "metrics" / f"{path.stem}.json.gz", read_json(path), indent=None)
        cases.append(path.stem)
    view = live.Live(cases, {cases[-1]}, tmp_path)  # all but one measured by an earlier run
    with caplog.at_level("INFO"):
        view.start(0)  # any free port
    port = int(caplog.text.rpartition(":")[2])

    assert b"<title>CVulnPredictor live</title>" in get(port, "/")
    assert json.loads(get(port, "/cases.json")) == cases
    assert json.loads(get(port, "/status.json"))["states"] == "d" * (len(cases) - 1) + "w"
    for path in ("/main.py", "/../main.py"):  # nothing but the known pages
        with pytest.raises(urllib.error.HTTPError, match="404"):
            get(port, path)

    for _ in range(150):
        if json.loads(get(port, "/status.json"))["results"]:
            break
        time.sleep(0.2)
    assert json.loads(get(port, "/results.json"))["projects"]
    view.stop_results()
    assert not (tmp_path / "general" / "plots").exists()  # only the final analysis draws them
