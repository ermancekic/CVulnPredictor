import json
import shutil
import time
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
