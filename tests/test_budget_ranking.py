from collections import Counter

import numpy as np
import pytest

from modules.budget_ranking import BASELINE, BUDGETS, UNITS, evaluate, positions


def case(functions: list[dict], vulnerable: int) -> dict:
    """Input of evaluate() for functions given as {metric: value}; `vulnerable` is the index of the vulnerable one."""
    result = {}
    for unit in UNITS:
        sizes = [max(f.get(BASELINE, 1), 1) if unit == "lines" else 1 for f in functions]
        weights = {}
        for function, size in zip(functions, sizes, strict=True):
            for metric, value in function.items():
                weights.setdefault(metric, Counter())[value] += size
        result[unit] = (sum(sizes), positions(weights, sum(sizes), functions[vulnerable]))
    return result


def found(result: dict, metric: str, budget: float, unit: str = "functions", name: str = "found") -> float:
    return result["units"][unit][metric][name][BUDGETS.index(budget)]


def test_a_metric_without_information_is_exactly_random_choice():
    functions = [{BASELINE: i, "constant": 7} for i in range(50)]  # no function has a value for "missing"
    result = evaluate({"a_1": case(functions, 3), "b_1": case(functions[:7], 5)}, [BASELINE, "constant", "missing"])
    for metric in ("constant", "missing"):
        for unit in UNITS:
            assert result["units"][unit][metric]["found"] == pytest.approx(BUDGETS, abs=1e-5)


def test_ties_are_taken_in_random_order_and_small_budgets_count_in_part():
    values = [9, 9, 5, 5, 5, 5, 1, 1, 1, 1]
    result = evaluate({"a_1": case([{BASELINE: 1, "m": v} for v in values], 2)}, [BASELINE, "m"])
    assert found(result, "m", 0.2) == 0  # spent on the two functions above
    assert found(result, "m", 0.5) == pytest.approx(3 / 4)  # three of the four functions with a 5
    assert found(result, "m", 0.7) == 1
    assert result["units"]["functions"]["m"]["needed"] == [0.4]
    best = evaluate({"a_1": case([{BASELINE: 1, "m": v} for v in values], 0)}, [BASELINE, "m"])
    assert found(best, "m", 0.05) == pytest.approx(0.25)  # half a function out of the two best


def test_a_function_without_a_value_ranks_last():
    functions = [{BASELINE: 1, "git": 0}, {BASELINE: 1, "git": 3}, {BASELINE: 1}, {BASELINE: 1}]
    result = evaluate({"a_1": case(functions, 2)}, [BASELINE, "git"])
    assert found(result, "git", 0.5) == 0
    assert found(result, "git", 0.7) == pytest.approx(0.4)  # 2.8 functions: both with a value and 0.8 of the others


def test_a_budget_of_lines_is_used_up_by_large_functions():
    functions = [{BASELINE: 80, "m": 0}, {BASELINE: 10, "m": 5}, {BASELINE: 10, "m": 9}]
    result = evaluate({"a_1": case(functions, 1)}, [BASELINE, "m"])
    assert found(result, "m", 0.2, "lines") == 1  # 10 + 10 of 100 lines
    assert found(result, BASELINE, 0.7, "lines") == 0  # the function with 80 lines goes first
    assert found(result, BASELINE, 0.7) == pytest.approx(0.55)  # 2.1 functions: the first and 1.1 of the two others


def test_every_project_counts_the_same():
    functions = [{BASELINE: 1, "m": 1}, {BASELINE: 1, "m": 0}]
    cases = {f"many_{i}": case(functions, 0) for i in range(9)} | {"single_project_1": case(functions, 1)}
    result = evaluate(cases, [BASELINE, "m"])
    assert result["projects"] == {"many": 9, "single_project": 1}
    assert found(result, "m", 0.5) == 0.5  # not 0.9


def test_intervals_cover_the_mean_and_the_gain_is_paired():
    rng = np.random.default_rng(1)
    cases = {}
    for i in range(40):
        functions = [
            {BASELINE: int(v), "better": int(v), "noise": int(rng.integers(9))} for v in rng.integers(1, 99, 60)
        ]
        functions[0]["better"] = functions[0][BASELINE] + 15
        cases[f"p{i}_1"] = case(functions, 0)
    metrics = [BASELINE, "better", "noise"]
    result = evaluate(cases, metrics)
    for metric in metrics:
        for name in ("found", "gain"):
            low, mean, high = (found(result, metric, 0.2, name=name + end) for end in ("_low", "", "_high"))
            assert low <= mean <= high
    assert found(result, "better", 0.2, name="gain_low") > 0  # although the intervals of "found" overlap
    assert found(result, "better", 0.2, name="found_low") < found(result, BASELINE, 0.2, name="found_high")
    assert set(result["units"]["lines"][BASELINE]["gain_high"]) == {0}
    assert evaluate(cases, metrics) == result  # the same data give the same report
