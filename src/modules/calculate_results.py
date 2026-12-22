"""Result analysis: how well each metric singles out the vulnerable functions, threshold by threshold.

A metric flags every function whose value reaches the threshold. The vulnerable function of each ARVO case is looked
up in the metrics of that case by file path, function name and parameter count; cases whose vulnerable function is
not found at all are left out of the analysis. One pass over data/metrics collects, per metric, how many functions
have each value, plus the metric values of every vulnerable function. Sweeping the threshold from 0 in fixed steps
until no vulnerability is flagged any more then gives coverage, precision, recall, lift and F1-F3 per threshold.

F-beta weighs one missed vulnerability like beta^2 false alarms. With one vulnerability among some 20,000 functions,
F1-F3 therefore pick strict thresholds, as lift does, and find 0.5 to 2.4% of the vulnerabilities. F5, F10, F20 and F50
trade more flagged functions for more findings; from about F100 on, flagging everything wins for most metrics.
"""

import logging
import re
from bisect import bisect_left
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from itertools import accumulate
from pathlib import Path

import numpy as np
from matplotlib.figure import Figure

from . import budget_ranking, read_json, write_json
from .metrics.project_metrics import PROCESS_METRICS

# Threshold increment per metric for the sweep (below the first one, sweep_thresholds adds 1, 2, 5, 10, 20, ...).
THRESHOLD_STEPS = {
    "lines of code": 100,
    "cyclomatic complexity": 100,
    "number of loops": 10,
    "number of nested loops": 2,
    "max nesting loop depth": 1,
    "number of parameter variables": 1,
    "number of callee parameter variables": 5,
    "number of pointer arithmetic": 200,
    "number of variables involved in pointer arithmetic": 1,
    "max pointer arithmetic variable is involved in": 75,
    "number of nested control structures": 2,
    "maximum nesting level of control structures": 1,
    "maximum of control dependent control structures": 10,
    "maximum of data dependent control structures": 10,
    "number of if structures without else": 10,
    "number of variables involved in control predicates": 2,
    "number of array accesses": 10,
    "number of memory function calls": 5,
    "number of local arrays": 1,
    "number of uninitialized variables": 5,
    "number of casts": 10,
    "number of integer arithmetic": 20,
    "cognitive complexity": 50,
    "halstead volume": 5000,
    "number of called functions": 10,
    "NumChanges": 50,
    "LinesChanged": 10000,
    "LinesNew": 10000,
    "NumDevs": 5,
    "NumFixes": 20,
    "NumRecentChanges": 10,
    "NumMinorDevs": 5,
}

# One row of result_states.json: {metric: {threshold: [fields in this order]}}; state_value reads it
STATE_FIELDS = (
    "total_vulns",
    "found_vulns",
    "total_methods",
    "coverage",
    "lift",
    "precision",
    "recall",
    "f1",
    "TP",
    "FP",
    "TN",
    "FN",
    "f2",
    "f3",
)
F_BETAS = {"f1": 1, "f2": 2, "f3": 3, "f5": 5, "f10": 10, "f20": 20, "f50": 50}
SCORES = ("lift", *F_BETAS)

_OPERATOR_RE = re.compile(r"(?:^|::|\s)(operator)(?!\w)")  # the keyword, not e.g. handle_operator_token


# --- Matching vulnerabilities to functions -------------------------------------------------------------------------


def _strip_templates(name: str) -> str:
    """'Foo<Bar<Baz>, Qux>' -> 'Foo'."""
    out, depth = [], 0
    for ch in name:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(depth - 1, 0)
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def base_function_name(signature: str) -> str:
    """Bare function name without scope, return type, parameters and template arguments.

    'pcpp::DnsLayer::parseResources()' -> 'parseResources', 'Bar::~Bar()' -> '~Bar',
    'operator<<(std::ostream&, int)' -> 'operator<<', 'Visit<arrow::Int8Type>' -> 'Visit'
    """
    s = signature.strip()
    if operator := _OPERATOR_RE.search(s):  # keep operator symbols such as << or new[]
        return s[operator.start(1) :].split("(", 1)[0].strip().rsplit("::", 1)[-1] or "operator"
    if (parameters := _parameter_list(s)) is not None:
        s = s[: parameters[0]]
    s = " ".join(_strip_templates(s).split()).rsplit("::", 1)[-1].strip()
    return s.split(" ")[-1]


def _parameter_list(signature: str) -> tuple[int, int] | None:
    """Indices of the parentheses around the parameters: the '(' matching the last ')'."""
    close = signature.rfind(")")
    depth = 0
    for i in range(close, -1, -1):
        if signature[i] == ")":
            depth += 1
        elif signature[i] == "(":
            depth -= 1
            if depth == 0:
                return i, close
    return None


def _split_top_level(s: str) -> list[str]:
    """Split at commas outside <...> and (...)."""
    parts, buf, angle, paren = [], [], 0, 0
    for ch in s:
        if ch == "<":
            angle += 1
        elif ch == ">":
            angle = max(angle - 1, 0)
        elif ch == "(":
            paren += 1
        elif ch == ")":
            paren = max(paren - 1, 0)
        if ch == "," and angle == 0 and paren == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return parts


def parameter_count(signature: str) -> int | None:
    """Number of parameters, None if it is open: the signature has no parameter list (e.g. C frames in stack traces) or
    one with a parameter pack, as in 'log(Args &&...)'."""
    s = signature.strip()
    if (parameters := _parameter_list(s)) is None:
        return None
    inner = s[parameters[0] + 1 : parameters[1]].strip()
    if inner in ("", "..."):
        return 0
    types = _split_top_level(inner)
    return None if any(t.endswith("...") and t != "..." for t in types) else len(types)


def normalize_location(path: str) -> str:
    """Drop everything up to the last '..' and empty or '.' segments: '/a/../src/x.h' -> 'src/x.h'."""
    parts = [seg for seg in path.replace("\\", "/").split("/") if seg not in ("", ".")]
    if ".." in parts:
        parts = parts[len(parts) - parts[::-1].index("..") :]
    return "/".join(parts)


def load_vulnerabilities(arvo_dir: Path) -> dict[str, tuple[str, str, int | None]]:
    """Case name (<project>_<localID>) -> (file path, bare function name, parameter count) of its vulnerability."""
    vulnerabilities = {}
    for path in arvo_dir.glob("*.json"):
        for crash in read_json(path):
            location = crash.get("location") or {}
            file, function = normalize_location(location.get("file") or ""), location.get("function") or ""
            if crash.get("localID") and file and function:
                vulnerabilities[f"{path.stem}_{crash['localID']}"] = (
                    file,
                    base_function_name(function),
                    parameter_count(function),
                )
    return vulnerabilities


def _is_vulnerable(code_path: str, signature: str, vulnerability) -> bool:
    file, function, parameters = vulnerability
    code_path = code_path.replace("\\", "/")
    if not (code_path == file or code_path.endswith("/" + file)):
        return False
    name = base_function_name(signature)
    # libclang calls `operator T()` of a template 'operator type-parameter-0-0', the stack trace e.g. 'operator int'
    if name != function and not ("type-parameter-" in name and function.startswith("operator ")):
        return False
    return parameters is None or parameter_count(signature) in (None, parameters)


def iter_methods(metrics: dict):
    """(file, signature, metric values) of every function; the file's process metrics are merged in."""
    for code_path, functions in metrics.items():
        process = functions.get("__project_metrics__", {})
        for signature, values in functions.items():
            if signature != "__project_metrics__":
                yield code_path, signature, process | values


def metrics_files(data_dir: Path) -> dict[str, Path]:
    """Case name -> metrics file, for every case in data/metrics."""
    return {path.name.removesuffix(".json.gz"): path for path in sorted((data_dir / "metrics").glob("*.json.gz"))}


def scan_case(path: Path, vulnerability) -> tuple[int, dict[str, Counter], dict[str, int] | None, dict | None]:
    """Number of functions, per-metric value histograms and, if found, the vulnerable function's metric values and its
    place in the ranking by each metric (see budget_ranking.evaluate).

    When several functions match the vulnerability, each metric takes the highest value among them.
    """
    methods, lines, histograms, line_histograms, matches = 0, 0, defaultdict(Counter), defaultdict(Counter), []
    for code_path, signature, values in iter_methods(read_json(path)):
        size = max(values.get(budget_ranking.BASELINE, 1), 1)
        methods += 1
        lines += size
        for metric, value in values.items():
            histograms[metric][value] += 1
            line_histograms[metric][value] += size
        if vulnerability is not None and _is_vulnerable(code_path, signature, vulnerability):
            matches.append(values)
    if not matches:
        return methods, histograms, None, None
    vulnerable = {m: max(v[m] for v in matches if m in v) for m in set().union(*matches)}
    place = {
        "functions": (methods, budget_ranking.positions(histograms, methods, vulnerable)),
        "lines": (lines, budget_ranking.positions(line_histograms, lines, vulnerable)),
    }
    return methods, histograms, vulnerable, place


# --- Threshold sweep -----------------------------------------------------------------------------------------------


def _f_beta(beta: float, precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None:
        return None
    beta2 = beta * beta
    denominator = beta2 * precision + recall
    return (1.0 + beta2) * precision * recall / denominator if denominator > 0 else None


def threshold_state(total_vulns: int, found: int, selected: int, total_methods: int) -> list:
    """One result_states.json row (see STATE_FIELDS) for a metric at one threshold."""
    tp = found
    fn = max(0, total_vulns - tp)
    fp = max(0, selected - tp)
    tn = max(0, total_methods - selected - fn)
    coverage = selected / total_methods if total_methods > 0 else 0.0
    recall = tp / (tp + fn) if total_vulns > 0 else None
    precision = tp / (tp + fp) if tp + fp > 0 else None
    lift = recall / coverage if recall is not None and coverage > 0 else None
    f1 = (
        2.0 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and (precision + recall > 0)
        else None
    )
    f2, f3 = _f_beta(2.0, precision, recall), _f_beta(3.0, precision, recall)
    return [total_vulns, found, selected, coverage, lift, precision, recall, f1, tp, fp, tn, fn, f2, f3]


def state_value(row: list, name: str) -> float | None:
    """A field or score of a result_states.json row; None if it is undefined or missing in older, shorter rows.

    All F-scores follow from the counts, so each beta also works on results stored before it was added.
    """
    if name in F_BETAS:
        total, found, selected = row[:3]
        return _f_beta(F_BETAS[name], found / selected if selected else None, found / total if total else None)
    index = STATE_FIELDS.index(name)
    return row[index] if index < len(row) else None


def sweep_thresholds(step: int):
    """0, then 1, 2, 5, 10, 20, 50, ... below `step`, then step, 2*step, 3*step, ... without end.

    Most functions have small values, so the best thresholds of F20 and F50 often lie below the first step.
    """
    yield 0
    small = (digit * 10**power for power in range(len(str(step))) for digit in (1, 2, 5))
    yield from (threshold for threshold in small if threshold < step)
    threshold = step
    while True:
        yield threshold
        threshold += step


def sweep(histogram: Counter, vulnerable_values: list[int], step: int, total_methods: int) -> dict[str, list]:
    """States for the sweep_thresholds of `step` as long as at least one vulnerability is flagged."""
    values = sorted(histogram)
    selected_from = list(accumulate(reversed([histogram[v] for v in values])))[::-1] + [0]  # functions >= values[i]
    vulnerable_values = sorted(vulnerable_values)
    states = {}
    for threshold in sweep_thresholds(step):
        found = len(vulnerable_values) - bisect_left(vulnerable_values, threshold)
        if not found:
            break
        selected = selected_from[bisect_left(values, threshold)]
        states[str(threshold)] = threshold_state(len(vulnerable_values), found, selected, total_methods)
    return states


def best_thresholds(states: dict, score: str) -> dict[str, str]:
    """Per metric the (lowest) threshold with the highest `score`."""
    best = {}
    for metric, rows in states.items():
        scored = [(t, value) for t, row in rows.items() if (value := state_value(row, score)) is not None]
        if scored:
            best[metric] = max(scored, key=lambda item: item[1])[0]
    return best


def highest_scores(states: dict) -> tuple[dict, dict]:
    """Contents of highest_lift.json and highest_f_scores.json: per metric the best threshold of each score."""

    def best(score: str, name: str) -> dict[str, dict]:
        return {
            metric: {
                "threshold": threshold,
                name: state_value(states[metric][threshold], score),
                "methods": state_value(states[metric][threshold], "total_methods"),
                "found_vulns": state_value(states[metric][threshold], "found_vulns"),
            }
            for metric, threshold in sorted(best_thresholds(states, score).items())
        }

    f_scores = {score: best(score, "score") for score in F_BETAS}
    return best("lift", "lift"), {
        metric: {score: f_scores[score].get(metric) for score in f_scores} for metric in f_scores["f1"]
    }


# --- Overlap and uniqueness ----------------------------------------------------------------------------------------


def found_by_metric(vulnerable: dict[str, dict], thresholds: dict[str, str]) -> dict[str, set[str]]:
    """Cases whose vulnerable function each metric flags at its threshold."""
    return {
        metric: {case for case, values in vulnerable.items() if values.get(metric, -1) >= int(threshold)}
        for metric, threshold in thresholds.items()
    }


def overlap_matrix(found: dict[str, set[str]]) -> dict:
    """Pairwise number of vulnerabilities flagged by both metrics (diagonal: by the metric itself)."""
    metrics = sorted(found)
    return {"metrics": metrics, "matrix": [[len(found[a] & found[b]) for b in metrics] for a in metrics]}


# --- Plots ---------------------------------------------------------------------------------------------------------


def _save(fig: Figure, path: Path) -> None:
    fig.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path)


# file suffix, title suffix, y label, curves as (state field or score, legend label)
_PLOTS = (
    ("", "", "Lift", (("lift", None),)),
    ("_f1", " (F1)", "F1-Score", (("f1", None),)),
    ("_f2", " (F2)", "F2-Score", (("f2", None),)),
    ("_f3", " (F3)", "F3-Score", (("f3", None),)),
    ("_f_scores", " (F1/F2/F3)", "F-Score", (("f1", "F1"), ("f2", "F2"), ("f3", "F3"))),
    ("_f_scores_high", " (F5/F10/F20/F50)", "F-Score", tuple((f, f.upper()) for f in ("f5", "f10", "f20", "f50"))),
    ("_precision", " (Precision)", "Precision", (("precision", None),)),
    ("_recall", " (Recall)", "Recall", (("recall", None),)),
    ("_prec_rec", " (Precision/Recall)", "Score", (("precision", "Precision"), ("recall", "Recall"))),
)


def plot_graphs(states: dict, plots_dir: Path) -> int:
    """Lift, F-score, precision and recall over the threshold for every metric; returns the number of plots."""
    plotted = 0
    for metric, rows in states.items():
        slug = re.sub(r"[^0-9a-z]+", "_", metric.lower()).strip("_")
        for suffix, title, ylabel, curves in _PLOTS:
            lines = []
            for field, label in curves:
                values = ((float(t), state_value(row, field)) for t, row in rows.items())
                points = sorted((t, value) for t, value in values if value is not None)
                if field == "recall":  # near 1 below the first step, which would dwarf the curve
                    points = [point for point in points if point[0] >= THRESHOLD_STEPS.get(metric, 1)]
                if points:
                    lines.append((label, points))
            if not lines:
                continue
            fig = Figure()
            ax = fig.subplots()
            for label, points in lines:
                ax.plot(*zip(*points, strict=True), marker="o", label=label)
            ax.set_xlim(left=0)
            ax.set_ylim(bottom=0)
            ax.spines[["top", "right"]].set_visible(False)
            ax.set(title=metric + title, xlabel="Threshold", ylabel=ylabel)
            ax.grid(True, linestyle="--", linewidth=0.5, alpha=0.5)
            if len(curves) > 1:
                ax.legend()
            _save(fig, plots_dir / f"{slug}{suffix}.png")
            plotted += 1
    return plotted


def plot_overlap(overlap: dict, path: Path) -> None:
    metrics, matrix = overlap["metrics"], overlap["matrix"]
    size = max(5, len(metrics) * 0.6)
    fig = Figure(figsize=(max(6, size), size))
    ax = fig.subplots()
    image = ax.imshow(matrix, cmap="viridis")
    ax.set_xticks(range(len(metrics)), metrics, rotation=45, ha="right")
    ax.set_yticks(range(len(metrics)), metrics)
    ax.set(xlabel="Metric", ylabel="Metric", title="Vulnerability Overlap Between Metrics")
    for i, row in enumerate(matrix):
        for j, count in enumerate(row):
            ax.text(j, i, str(count), ha="center", va="center", color="white" if count > 0 else "black")
    fig.colorbar(image, ax=ax, fraction=0.046, pad=0.04, label="Overlap count")
    _save(fig, path)


# --- Pipeline entry points -----------------------------------------------------------------------------------------


class Analysis:
    """Results of the cases added so far. Adding one case at a time keeps the full dataset out of memory and lets the
    live view (see live.py) write interim results."""

    def __init__(self, vulnerabilities: dict[str, tuple], steps: dict[str, int] = THRESHOLD_STEPS):
        self.vulnerabilities, self.steps = vulnerabilities, steps
        self.total_methods, self.histograms = 0, defaultdict(Counter)
        self.vulnerable, self.places = {}, {}  # case -> metric values and ranking of its vulnerable function
        self.with_values = Counter()  # metric -> cases with a known vulnerability that have values for it

    def add(self, case: str, scan: tuple) -> None:
        """Add the result of scan_case for one case."""
        methods, histograms, values, place = scan
        if case in self.vulnerabilities:
            self.with_values.update(histograms.keys())
            if methods and values is None:
                return  # vulnerable function not found: the whole case leaves the analysis
        self.total_methods += methods
        for metric, histogram in histograms.items():
            self.histograms[metric].update(histogram)
        if values is not None:
            self.vulnerable[case], self.places[case] = values, place

    def write(self, general: Path, *, plots: bool = True) -> dict:
        """Write all result files to `general` and return the contents of result_states.json."""
        states = {}
        for metric, step in self.steps.items():
            values = [v[metric] for v in self.vulnerable.values() if metric in v]
            if rows := sweep(self.histograms[metric], values, step, self.total_methods):
                states[metric] = rows
        found = Counter(metric for values in self.vulnerable.values() for metric in values)
        deleted = {m: self.with_values[m] - found[m] for m in self.steps if m in self.with_values}

        write_json(general / "result_states.json", states)
        write_json(general / "methods_total.json", {"total_methods": self.total_methods})
        write_json(general / "deleted_vulns.json", deleted)
        write_json(general / "vulnerable_functions.json", self.vulnerable)
        if self.places:
            ranking = budget_ranking.evaluate(self.places, [metric for metric in self.steps if self.histograms[metric]])
            write_json(general / "budget_ranking.json", ranking, indent=None)
        highest_lift, highest_f = highest_scores(states)
        write_json(general / "highest_lift.json", highest_lift)
        write_json(general / "highest_f_scores.json", highest_f)
        for score in SCORES:
            product = {m: t for m, t in best_thresholds(states, score).items() if m not in PROCESS_METRICS}
            overlap = overlap_matrix(found_by_metric(self.vulnerable, product))
            write_json(general / f"overlap_matrix_{score}.json", overlap)
            if plots and overlap["metrics"]:
                plot_overlap(overlap, general / "plots" / f"overlap_matrix_{score}.png")
        if plots:
            logging.info("%d plots written to %s", plot_graphs(states, general / "plots"), general / "plots")
        return states


def calculate_results(data_dir: Path, workers: int | None = None) -> dict:
    """Analyse data/metrics against data/arvo-projects and write everything to data/general/.

    Each of the `workers` processes holds one decompressed metrics file at a time.
    """
    analysis = Analysis(load_vulnerabilities(data_dir / "arvo-projects"))
    files = metrics_files(data_dir)
    with ProcessPoolExecutor(workers) as pool:
        scans = pool.map(scan_case, files.values(), map(analysis.vulnerabilities.get, files), chunksize=4)
        for case, scan in zip(files, scans, strict=True):
            analysis.add(case, scan)
    found, methods = len(analysis.vulnerable), analysis.total_methods
    logging.info("%d vulnerable functions found in %d cases with %d functions", found, len(files), methods)
    return analysis.write(data_dir / "general")


def calculate_time_stats(times_dir: Path, out_path: Path) -> dict:
    """Average, median, total and the ten longest durations (seconds) per metric from data/times/."""

    def stats(seconds: np.ndarray) -> dict:
        return {
            "average": float(seconds.mean()),
            "median": float(np.median(seconds)),
            "total": float(seconds.sum()),
            "top10": [float(s) for s in np.sort(seconds)[::-1][:10]],
        }

    files = sorted(times_dir.glob("*.npz"))
    metrics = set()
    for f in files:
        with np.load(f) as times:
            metrics.update(times.files)
    summary = {}
    for metric in sorted(metrics):  # one metric at a time keeps memory bounded on the full dataset
        arrays = []
        for f in files:
            with np.load(f) as times:
                if metric in times.files:
                    arrays.append(times[metric])
        if (seconds := np.concatenate(arrays)).size:
            summary[re.sub(r"[^0-9A-Za-z_]+", "_", metric).strip("_")] = stats(seconds)
    if (main_times := times_dir / "main.json").exists():
        summary["main"] = stats(np.asarray(read_json(main_times), dtype=float))
    write_json(out_path, summary)
    return summary
