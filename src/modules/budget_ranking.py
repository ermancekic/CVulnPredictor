"""Budget ranking: the vulnerabilities each metric finds when all metrics may flag the same amount of code.

The threshold sweep compares metrics at thresholds that flag different numbers of functions, and its sums over all
functions are ruled by large projects and by projects with many cases. Here, every case ranks its own functions by the
metric, highest value first, and a budget, a share of the case's functions or of its lines of code, is spent from the
top. No threshold has to be chosen, so none can be fitted to the data it is judged on.

- Functions with the same value are taken in random order: a budget that covers a third of them finds the vulnerable
  one with probability 1/3. A function without a value ranks last. A metric that says nothing is therefore exactly as
  good as random choice, which finds x% of the vulnerabilities in x% of the functions.
- The cases of a project are averaged first, then the projects, so each project counts the same.
- The 95% intervals come from drawing the projects anew (bootstrap). The gain over the lines of code is calculated
  within each draw, because two overlapping intervals do not tell whether one metric beats the other.
"""

from collections import Counter

import numpy as np

BASELINE = "lines of code"
UNITS = ("functions", "lines")
BUDGETS = (*(round(m * 10.0**d, 6) for d in range(-4, 0) for m in (1, 1.5, 2, 3, 5, 7)), 1.0)  # 0.01% to 100%
_DRAWS = 2000


def positions(weights: dict[str, Counter], total: int, vulnerable: dict[str, int]) -> dict[str, tuple[int, int]]:
    """Per metric, the functions (or their lines) above the vulnerable function, and those tied with it and itself.

    `weights` maps each metric to {value: functions or lines with this value}; `total` also counts those without one.
    """
    result = {}
    for metric, histogram in weights.items():
        if (value := vulnerable.get(metric)) is None:
            result[metric] = (histogram.total(), total - histogram.total())
        else:
            result[metric] = (sum(w for v, w in histogram.items() if v > value), histogram[value])
    return result


def evaluate(cases: dict[str, dict], metrics: list[str]) -> dict:
    """Contents of budget_ranking.json from {case: {unit: (total, positions)}}.

    Per unit and metric: the share of vulnerabilities found at each of the BUDGETS, the gain over BASELINE, both with
    their interval, and per project the budget at which its median vulnerability is found with probability 1/2.
    """
    case_projects = [case.rpartition("_")[0] for case in cases]
    projects = sorted(set(case_projects))
    members = [np.flatnonzero(np.array(case_projects) == project) for project in projects]
    draws = np.random.default_rng(0).multinomial(len(projects), [1 / len(projects)] * len(projects), _DRAWS)

    def with_interval(values: np.ndarray, name: str) -> dict[str, np.ndarray]:  # values: projects x metrics x budgets
        drawn = (draws @ values.reshape(len(projects), -1) / len(projects)).reshape(_DRAWS, *values.shape[1:])
        low, high = np.percentile(drawn, (2.5, 97.5), axis=0)
        return {name: values.mean(axis=0), f"{name}_low": low, f"{name}_high": high}

    units = {}
    for unit in UNITS:
        total = np.array([case[unit][0] for case in cases.values()], dtype=float)[:, None]
        position = np.array(
            [[case[unit][1].get(metric, (0, case[unit][0])) for metric in metrics] for case in cases.values()], float
        )
        above, tied = position[..., 0], position[..., 1]
        found = np.clip((np.array(BUDGETS) * total[..., None] - above[..., None]) / tied[..., None], 0, 1)
        found = np.stack([found[rows].mean(axis=0) for rows in members])
        needed = np.stack([np.median(((above + tied / 2) / total)[rows], axis=0) for rows in members])
        curves = with_interval(found, "found") | with_interval(found - found[:, [metrics.index(BASELINE)]], "gain")
        units[unit] = {
            metric: {name: np.round(values[m], 5).tolist() for name, values in curves.items()}
            | {"needed": np.round(needed[:, m], 6).tolist()}
            for m, metric in enumerate(metrics)
        }
    return {
        "budgets": BUDGETS,
        "baseline": BASELINE,
        "projects": {project: len(rows) for project, rows in zip(projects, members, strict=True)},
        "typical": {unit: float(np.median([case[unit][0] for case in cases.values()])) for unit in UNITS},
        "units": units,
    }
