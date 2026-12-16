import json
import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

from modules import ROOT, budget_report, read_json, write_json
from modules.calculate_metrics import PRODUCT_METRICS
from modules.calculate_results import SCORES, calculate_results
from modules.metrics.project_metrics import PROCESS_METRICS
from modules.report import DEFINITION, _greedy, write_report

ANALYSIS = Path(__file__).parent / "data" / "analysis"
THESIS = ROOT / "result_data"


def build(source: Path, tmp_path: Path) -> str:
    """Report of a copy of the JSON files in `source`, so that the committed report.html stays untouched."""
    for path in source.glob("*.json"):
        shutil.copy(path, tmp_path)
    return write_report(tmp_path).read_text(encoding="utf-8")


def assert_self_contained(html: str) -> None:
    assert "http" not in html  # no CDN, font, script, image or link that would need the network
    assert not any(token in html for token in ("url(", "@import", "<link", " src="))
    for svg in re.findall(r"<svg.*?</svg>", html, re.S):
        ET.fromstring(svg)  # every chart is well-formed


def test_report_of_the_thesis_results(tmp_path):
    html = build(THESIS / "with_system_makros", tmp_path)

    assert_self_contained(html)
    for number in ("3,994", "78,798,206", "885"):  # vulnerabilities, functions, vulnerabilities left out
        assert number in html
    best = max(read_json(THESIS / "with_system_makros" / "highest_lift.json").items(), key=lambda i: i[1]["lift"])
    assert f"<b>{best[0]} ≥ {best[1]['threshold']}</b>" in html
    assert html.count('name="score"') == len(SCORES)
    assert "F10 weighs one missed vulnerability like 100 false alarms." in html
    assert html.count("These results hold no overlap for") == 4  # F5, F10, F20 and F50 are newer than these results
    assert all(f'id="{section}"' in html for section in ("ranking", "gains", "detail", "overlap", "cost"))
    assert "rests on few finds" in html  # the highest lift of "number of pointer arithmetic" rests on 8 of 3,994
    assert "budget-data" not in html  # needs budget_ranking.json, which is newer than these results
    assert 'class="combined"' not in html  # needs vulnerable_functions.json


def test_report_of_older_results_with_short_rows(tmp_path):
    html = build(THESIS / "without_system_makros", tmp_path)

    assert_self_contained(html)
    assert "927" in html and "12,326,343" in html
    assert html.count('name="score"') == len(SCORES) and 'id="detail"' in html  # the F-scores follow from the counts
    assert 'id="overlap"' not in html and 'id="cost"' not in html


def test_report_of_a_fresh_analysis(tmp_path):
    data = tmp_path / "data"
    shutil.copytree(ANALYSIS / "arvo-projects", data / "arvo-projects")
    for path in (ANALYSIS / "metrics").glob("*.json"):  # as in test_results.py
        write_json(data / "metrics" / f"{path.stem}.json.gz", read_json(path), indent=None)
    calculate_results(data)

    html = write_report(data / "general").read_text(encoding="utf-8")

    assert_self_contained(html)
    sections = ("summary", "race", "curves", "projects", "ranking", "detail", "overlap")
    assert all(f'id="{section}"' in html for section in sections)
    assert 'id="gains"' not in html  # replaced by the budget curves
    embedded = re.search(r'<script type="application/json" id="budget-data">(.*?)</script>', html, re.S)[1]
    budget = read_json(data / "general" / "budget_ranking.json")
    shown = json.loads(embedded)
    assert {name: shown[name] for name in budget} == budget
    assert set(shown["definitions"]) == set(budget["units"]["functions"])
    assert f'<option value="{budget_report.best_metric(budget)}" selected>' in html
    assert f"Together: <b>{len(read_json(data / 'general' / 'vulnerable_functions.json'))}</b> of" in html


def test_every_metric_is_defined():
    assert set(DEFINITION) == set(PRODUCT_METRICS) | set(PROCESS_METRICS)


def test_greedy_adds_the_metric_with_the_most_new_vulnerabilities():
    order = _greedy({"a": {1, 2, 3}, "b": {3, 4}, "c": {1, 2}, "d": {4}})
    assert order == [("a", 3, 3), ("b", 2, 4)]  # (metric, found alone, found together); c and d add nothing


def test_broken_inputs_cost_only_their_section(tmp_path):
    (tmp_path / "methods_total.json").write_text("{", encoding="utf-8")  # truncated
    write_json(tmp_path / "times_summary.json", {"lines_of_code": "not a summary"})

    html = write_report(tmp_path).read_text(encoding="utf-8")

    assert "No result files found" in html
    assert "The section cost could not be built" in html
