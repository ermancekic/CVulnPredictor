"""Result analysis: how well each metric singles out the vulnerable functions, threshold by threshold.

A metric flags every function whose value reaches the threshold. The vulnerable function of each ARVO case is looked
up in the metrics of that case by file path, function name and parameter count; cases whose vulnerable function is
not found at all are left out of the analysis. One pass over data/metrics collects, per metric, how many functions
have each value, plus the metric values of every vulnerable function. Sweeping the threshold from 0 in fixed steps
until no vulnerability is flagged any more then gives coverage, precision, recall, lift and F1-F3 per threshold.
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

from . import read_json, write_json
from .metrics.project_metrics import PROCESS_METRICS

# Threshold increment per metric for the sweep.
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
    "NumChanges": 50,
    "LinesChanged": 10000,
    "LinesNew": 10000,
    "NumDevs": 5,
}

# One row of result_states.json: {metric: {threshold: [fields in this order]}}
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
SCORES = ("lift", "f1", "f2", "f3")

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
    """Number of parameters, None if the signature has no parameter list (e.g. C frames in stack traces)."""
    s = signature.strip()
    if (parameters := _parameter_list(s)) is None:
        return None
    inner = s[parameters[0] + 1 : parameters[1]].strip()
    return 0 if inner in ("", "...") else len(_split_top_level(inner))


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
    if not (code_path == file or code_path.endswith("/" + file)) or base_function_name(signature) != function:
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


def _scan_case(path: Path, vulnerability) -> tuple[int, dict[str, Counter], dict[str, int] | None]:
    """Number of functions, per-metric value histograms and, if found, the vulnerable function's metric values.

    When several functions match the vulnerability, each metric takes the highest value among them.
    """
    methods, histograms, matches = 0, defaultdict(Counter), []
    for code_path, signature, values in iter_methods(read_json(path)):
        methods += 1
        for metric, value in values.items():
            histograms[metric][value] += 1
        if vulnerability is not None and _is_vulnerable(code_path, signature, vulnerability):
            matches.append(values)
    vulnerable = {m: max(v[m] for v in matches if m in v) for m in set().union(*matches)} if matches else None
    return methods, histograms, vulnerable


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


def sweep(histogram: Counter, vulnerable_values: list[int], step: int, total_methods: int) -> dict[str, list]:
    """States for thresholds 0, step, 2*step, ... as long as at least one vulnerability is flagged."""
    values = sorted(histogram)
    selected_from = list(accumulate(reversed([histogram[v] for v in values])))[::-1] + [0]  # functions >= values[i]
    vulnerable_values = sorted(vulnerable_values)
    states, threshold = {}, 0
    while (found := len(vulnerable_values) - bisect_left(vulnerable_values, threshold)) > 0:
        selected = selected_from[bisect_left(values, threshold)]
        states[str(threshold)] = threshold_state(len(vulnerable_values), found, selected, total_methods)
        threshold += step
    return states


def best_thresholds(states: dict, score: str) -> dict[str, str]:
    """Per metric the (lowest) threshold with the highest `score`."""
    field = STATE_FIELDS.index(score)
    best = {}
    for metric, rows in states.items():
        scored = [(threshold, row[field]) for threshold, row in rows.items() if row[field] is not None]
        if scored:
            best[metric] = max(scored, key=lambda item: item[1])[0]
    return best


def highest_scores(states: dict) -> tuple[dict, dict]:
    """Contents of highest_lift.json and highest_f_scores.json: per metric the best threshold of each score."""

    def best(score: str, name: str) -> dict[str, dict]:
        field = STATE_FIELDS.index(score)
        return {
            metric: {
                "threshold": threshold,
                name: states[metric][threshold][field],
                "methods": states[metric][threshold][STATE_FIELDS.index("total_methods")],
                "found_vulns": states[metric][threshold][STATE_FIELDS.index("found_vulns")],
            }
            for metric, threshold in sorted(best_thresholds(states, score).items())
        }

    f_scores = {score: best(score, "score") for score in ("f1", "f2", "f3")}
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


# file suffix, title suffix, y label, curves as (state field, legend label)
_PLOTS = (
    ("", "", "Lift", (("lift", None),)),
    ("_f1", " (F1)", "F1-Score", (("f1", None),)),
    ("_f2", " (F2)", "F2-Score", (("f2", None),)),
    ("_f3", " (F3)", "F3-Score", (("f3", None),)),
    ("_f_scores", " (F1/F2/F3)", "F-Score", (("f1", "F1"), ("f2", "F2"), ("f3", "F3"))),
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
                index = STATE_FIELDS.index(field)
                points = sorted((float(t), row[index]) for t, row in rows.items() if row[index] is not None)
                if field == "recall":
                    points = points[1:]  # recall is 1 at threshold 0 by construction and would dwarf the curve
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


def calculate_results(data_dir: Path, steps: dict[str, int] = THRESHOLD_STEPS, workers: int | None = None) -> dict:
    """Analyse data/metrics against data/arvo-projects and write everything to data/general/.

    Each of the `workers` processes holds one decompressed metrics file at a time.
    """
    general = data_dir / "general"
    vulnerabilities = load_vulnerabilities(data_dir / "arvo-projects")
    files = metrics_files(data_dir)
    with ProcessPoolExecutor(workers) as pool:
        scans = pool.map(_scan_case, files.values(), [vulnerabilities.get(case) for case in files], chunksize=4)
        scans = list(zip(files, scans, strict=True))

    total_methods, histograms, vulnerable, with_values = 0, defaultdict(Counter), {}, Counter()
    for case, (methods, case_histograms, values) in scans:
        if case in vulnerabilities:
            with_values.update(case_histograms.keys())
            if methods and values is None:
                continue  # vulnerable function not found: the whole case leaves the analysis
        total_methods += methods
        for metric, histogram in case_histograms.items():
            histograms[metric].update(histogram)
        if values is not None:
            vulnerable[case] = values

    states = {}
    for metric, step in steps.items():
        if rows := sweep(
            histograms[metric], [v[metric] for v in vulnerable.values() if metric in v], step, total_methods
        ):
            states[metric] = rows
    found = Counter(metric for values in vulnerable.values() for metric in values)
    logging.info("%d of %d vulnerabilities found in %d methods", len(vulnerable), len(vulnerabilities), total_methods)

    write_json(general / "result_states.json", states)
    write_json(general / "methods_total.json", {"total_methods": total_methods})
    write_json(general / "deleted_vulns.json", {m: with_values[m] - found[m] for m in steps if m in with_values})
    write_json(general / "vulnerable_functions.json", vulnerable)
    highest_lift, highest_f = highest_scores(states)
    write_json(general / "highest_lift.json", highest_lift)
    write_json(general / "highest_f_scores.json", highest_f)
    for score in SCORES:
        product = {m: t for m, t in best_thresholds(states, score).items() if m not in PROCESS_METRICS}
        overlap = overlap_matrix(found_by_metric(vulnerable, product))
        write_json(general / f"overlap_matrix_{score}.json", overlap)
        if overlap["metrics"]:
            plot_overlap(overlap, general / "plots" / f"overlap_matrix_{score}.png")
    plotted = plot_graphs(states, general / "plots")
    logging.info("Results and %d plots written to %s", plotted, general)
    return states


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
