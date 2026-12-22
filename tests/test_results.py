import shutil
from collections import Counter
from pathlib import Path

import numpy as np
import pytest

from modules import ROOT, read_json, write_json
from modules.calculate_metrics import PRODUCT_METRICS
from modules.calculate_results import (
    F_BETAS,
    SCORES,
    THRESHOLD_STEPS,
    _is_vulnerable,
    base_function_name,
    best_thresholds,
    calculate_results,
    calculate_time_stats,
    found_by_metric,
    highest_scores,
    normalize_location,
    overlap_matrix,
    parameter_count,
    state_value,
    sweep,
    threshold_state,
)
from modules.metrics.project_metrics import PROCESS_METRICS

ANALYSIS = Path(__file__).parent / "data" / "analysis"
THESIS = ROOT / "result_data"


def test_every_metric_has_a_threshold_step():
    assert set(THRESHOLD_STEPS) == set(PRODUCT_METRICS) | set(PROCESS_METRICS)


@pytest.mark.parametrize(
    ("signature", "name", "parameters"),
    [
        ("pcpp::DnsLayer::parseResources()", "parseResources", 0),
        ("arrow::Status arrow::VisitArrayInline<arrow::Int8Type>(const ArrayData&, V*)", "VisitArrayInline", 2),
        ("Visit<arrow::Int8Type>", "Visit", None),
        ("Bar::~Bar()", "~Bar", 0),
        ("operator new[](unsigned long)", "operator new[]", 1),
        ("std::ostream& operator<<(std::ostream&, int)", "operator<<", 2),
        ("sbrDecoder_Parse", "sbrDecoder_Parse", None),  # C frames in stack traces have no parameter list
        ("handle_operator_token(int)", "handle_operator_token", 1),  # was cut to "operator_token"
        ("qsort_r(void*, unsigned long, int (*)(void const*, void const*), void*)", "qsort_r", 4),  # was "(*)"
        ("log(char const*, ...)", "log", 2),
        ("A<T>::sanitize(C *, Ts &&...)", "sanitize", None),  # a parameter pack takes any number of arguments
    ],
)
def test_signature_parsing(signature, name, parameters):
    assert base_function_name(signature) == name
    assert parameter_count(signature) == parameters


@pytest.mark.parametrize(
    ("path", "normalized"),
    [("/aac/libSBRdec/src/env_extr.cpp", "aac/libSBRdec/src/env_extr.cpp"), ("/a/../b/./c//d.h", "b/c/d.h")],
)
def test_location_normalization(path, normalized):
    assert normalize_location(path) == normalized


def test_vulnerable_file_must_match_whole_path_components():
    vulnerability = ("foo/bar.c", "parse", 1)
    assert _is_vulnerable("/repos/p_1/foo/bar.c", "parse(int)", vulnerability)
    assert not _is_vulnerable("/repos/p_1/libfoo/bar.c", "parse(int)", vulnerability)
    assert not _is_vulnerable("/repos/p_1/foo/bar.c", "parse(int, int)", vulnerability)


def test_vulnerable_functions_of_templates_are_recognised():
    def matches(signature, crash):  # the name that libclang gives the template, the one in the stack trace
        vulnerability = ("hb/be.hh", base_function_name(crash), parameter_count(crash))
        return _is_vulnerable("/repos/hb_1/hb/be.hh", signature, vulnerability)

    conversion = "BEInt<unsigned short, 2>::operator unsigned short() const"
    assert matches("BEInt<Type, 2>::operator type-parameter-0-0()", conversion)
    assert not matches("BEInt<Type, 2>::set(Type)", conversion)
    assert not matches("Flag::operator bool()", conversion)
    assert matches("A<T>::sanitize(C *, Ts &&...)", "bool A<int>::sanitize<>(C*) const")
    assert matches("A<T>::sanitize(C *, Ts &&...)", "bool A<int>::sanitize<int, int>(C*, int&&, int&&) const")
    assert not matches("A<T>::sanitize(C *, int)", "bool A<int>::sanitize<>(C*) const")


def test_sweep_stops_once_no_vulnerability_is_flagged():
    histogram = Counter({0: 5, 1: 3, 3: 2})  # metric value -> number of functions
    states = sweep(histogram, [1, 3], step=1, total_methods=10)
    assert {threshold: row[1:3] for threshold, row in states.items()} == {  # found, selected
        "0": [2, 10],
        "1": [2, 5],
        "2": [1, 2],
        "3": [1, 2],
    }


def test_thresholds_below_the_first_step_are_refined():
    thresholds = list(sweep(Counter({0: 5, 250: 1}), [250], step=100, total_methods=6))
    assert thresholds == ["0", "1", "2", "5", "10", "20", "50", "100", "200"]


def test_higher_beta_accepts_more_flagged_functions():
    states = {"m": {"0": [100, 100, 2_000_000], "1": [100, 50, 200_000], "9": [100, 5, 1_000]}}
    best = {score: best_thresholds(states, score)["m"] for score in F_BETAS}
    assert best == {"f1": "9", "f2": "9", "f3": "9", "f5": "9", "f10": "9", "f20": "1", "f50": "1"}
    # one missed vulnerability weighs like beta^2 false alarms: F10 = 101 TP / (101 TP + 100 FN + FP)
    assert state_value(states["m"]["9"], "f10") == pytest.approx(101 * 5 / (101 * 5 + 100 * 95 + 995))


def test_analysis_matches_the_reference(tmp_path):
    """tests/data/analysis/expected holds the output of the original implementation on the same data, except
    for threshold 0, where the original still counted the methods of the cases it leaves out (coverage 1.18).
    The thresholds below the first step are new and not part of it."""
    data = tmp_path / "data"
    shutil.copytree(ANALYSIS / "arvo-projects", data / "arvo-projects")
    for path in (ANALYSIS / "metrics").glob("*.json"):  # stored uncompressed to keep the fixture readable
        write_json(data / "metrics" / f"{path.stem}.json.gz", read_json(path), indent=None)

    states = calculate_results(data)

    general = data / "general"
    for name in ("methods_total.json", "deleted_vulns.json", "vulnerable_functions.json"):
        assert read_json(general / name) == read_json(ANALYSIS / "expected" / name), name
    expected = read_json(ANALYSIS / "expected" / "result_states.json")
    coarse = {m: {t: row for t, row in rows.items() if int(t) % THRESHOLD_STEPS[m] == 0} for m, rows in states.items()}
    assert coarse == expected
    assert all(rows["0"][3:5] == [1.0, 1.0] for rows in states.values())  # coverage and lift at threshold 0
    for score in SCORES:
        assert (general / f"overlap_matrix_{score}.json").exists()
        assert (general / "plots" / f"overlap_matrix_{score}.png").exists()
    assert (general / "plots" / "lines_of_code_prec_rec.png").exists()

    # the overlap at the thresholds hard-coded in the original main.py, as the original computed it
    head_thresholds = {
        "lines of code": 500, "cyclomatic complexity": 1800, "number of loops": 390, "number of nested loops": 8,
        "max nesting loop depth": 8, "number of parameter variables": 21, "number of callee parameter variables": 125,
        "number of pointer arithmetic": 2800, "number of variables involved in pointer arithmetic": 39,
        "max pointer arithmetic variable is involved in": 1500, "number of nested control structures": 6,
        "maximum nesting level of control structures": 14, "maximum of control dependent control structures": 210,
        "maximum of data dependent control structures": 400, "number of if structures without else": 270,
        "number of variables involved in control predicates": 74,
    }  # fmt: skip
    found = found_by_metric(read_json(general / "vulnerable_functions.json"), head_thresholds)
    assert overlap_matrix(found) == read_json(ANALYSIS / "expected" / "overlap_matrix_head.json")


@pytest.mark.parametrize("variant", ["with_system_makros", "without_system_makros"])
def test_threshold_state_reproduces_the_thesis_results(variant):
    states = read_json(THESIS / variant / "result_states.json")
    total_methods = read_json(THESIS / variant / "methods_total.json")["total_methods"]
    for metric, rows in states.items():
        for threshold, row in rows.items():  # the older variant stored only the first five fields
            assert threshold_state(*row[:3], total_methods)[: len(row)] == row, (metric, threshold)


def test_highest_scores_reproduce_the_thesis_tables():
    highest_lift, highest_f = highest_scores(read_json(THESIS / "with_system_makros" / "result_states.json"))
    assert highest_lift == read_json(THESIS / "with_system_makros" / "highest_lift.json")
    thesis = read_json(THESIS / "with_system_makros" / "highest_f_scores.json")
    assert {metric: {f: best[f] for f in ("f1", "f2", "f3")} for metric, best in highest_f.items()} == thesis


def test_thesis_overlap_diagonal_is_found_at_best_f3_threshold():
    states = read_json(THESIS / "with_system_makros" / "result_states.json")
    overlap = read_json(THESIS / "with_system_makros" / "overlap_matrix_f3.json")
    best = best_thresholds(states, "f3")
    diagonal = [overlap["matrix"][i][i] for i in range(len(overlap["metrics"]))]
    assert diagonal == [states[metric][best[metric]][1] for metric in overlap["metrics"]]


@pytest.mark.parametrize(
    "name", ["greedy_set_cover_for_f3_all_product_metrics.json", "greedy_set_cover_for_f3_top_6.json"]
)
def test_greedy_set_cover_reproduces_the_thesis_orders(name):
    from greedy_set_cover import greedy_order

    overlap = read_json(THESIS / "with_system_makros" / "overlap_matrix_f3.json")
    expected = read_json(THESIS / "with_system_makros" / name)
    keep = [overlap["metrics"].index(metric) for metric in expected["metrics"]]
    matrix = [[overlap["matrix"][i][j] for j in keep] for i in keep]
    assert greedy_order(expected["metrics"], matrix) == expected["order"]


def test_time_stats(tmp_path):
    np.savez(tmp_path / "a_1.npz", **{"lines of code": np.array([1.0, 3.0])})
    np.savez(tmp_path / "b_2.npz", **{"lines of code": np.array([2.0]), "NumDevs": np.array([0.5])})
    write_json(tmp_path / "main.json", [10.0, 20.0])

    summary = calculate_time_stats(tmp_path, tmp_path / "times_summary.json")

    assert summary["lines_of_code"] == {"average": 2.0, "median": 2.0, "total": 6.0, "top10": [3.0, 2.0, 1.0]}
    assert summary["NumDevs"]["total"] == 0.5
    assert summary["main"]["average"] == 15.0
    assert read_json(tmp_path / "times_summary.json") == summary
