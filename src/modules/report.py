"""HTML report of a results directory: one self-contained page for readers who did not run the pipeline.

write_report() turns the JSON files that calculate_results and calculate_time_stats wrote (data/general, or a copy
such as result_data/with_system_makros) into report.html: key numbers, the metrics ranked by their best threshold, a
gains chart, the threshold sweep of every metric, the overlap between metrics, computation times and definitions. A
section whose input files are missing is left out. Charts are inline SVG coloured through CSS variables, so the page
works offline in light and dark mode; a little JavaScript switches the score and the metric and shows tooltips.
"""

import html
import logging
import math
import re
from pathlib import Path

from . import budget_report, read_json
from .calculate_results import F_BETAS, SCORES, STATE_FIELDS, best_thresholds, found_by_metric, state_value

F = {name: i for i, name in enumerate(STATE_FIELDS)}
SCORE_NAMES = {"lift": "lift", **{score: score.upper() for score in F_BETAS}}
PROCESS = "Process (git)"
_FEW_FINDS = 10  # a best threshold that finds fewer vulnerabilities says little about the metric

# metric family -> {metric: one-line definition}, in the order of docs/Metrics.md
FAMILIES = {
    "Size & complexity": {
        "lines of code": "Non-blank, non-comment lines of the function.",
        "cyclomatic complexity": "1 + decision points (if, loops, case labels, ?:, catch).",
        "cognitive complexity": "Like cyclomatic complexity, but nested control flow weighs more.",
        "halstead volume": "Tokens of the function × log2 of its distinct tokens.",
    },
    "Loops": {
        "number of loops": "Loops (for, while, do, range-based for) in the function.",
        "number of nested loops": "Loop nests: outermost loops that contain another loop.",
        "max nesting loop depth": "Deepest nesting of loops.",
    },
    "Dependency": {
        "number of parameter variables": "Declared parameters.",
        "number of callee parameter variables": "Distinct variables passed as arguments to calls.",
        "number of called functions": "Distinct names of the functions called.",
    },
    "Pointers": {
        "number of pointer arithmetic": "Pointer operations: p ± n, p − q, p += n, ++/-- on a pointer, *p and p->m.",
        "number of variables involved in pointer arithmetic": "Distinct variables used in these pointer operations.",
        "max pointer arithmetic variable is involved in": "Most pointer operations that one variable takes part in.",
    },
    "Control structures": {
        "number of nested control structures": "Outermost control statements that contain another one.",
        "maximum nesting level of control structures": "Deepest nesting of control statements.",
        "maximum of control dependent control structures": "Most control statements inside one control statement.",
        "maximum of data dependent control structures": "Most control conditions that use one and the same variable.",
        "number of if structures without else": "if statements without an else branch.",
        "number of variables involved in control predicates": "Distinct variables used in control conditions.",
    },
    "Memory safety": {
        "number of array accesses": "a[i], including operator[] of C++ containers.",
        "number of memory function calls": "Calls that allocate, free, copy or fill memory, new and delete.",
        "number of local arrays": "Arrays on the stack.",
        "number of uninitialized variables": "Local variables declared without a value.",
        "number of casts": "Explicit casts, except to void and Class(x), which creates an object.",
        "number of integer arithmetic": "+ - * / % << >> and their assignments on integers.",
    },
    PROCESS: {
        "NumChanges": "Commits that changed the file of the function.",
        "LinesChanged": "Lines added plus deleted in the file by these commits.",
        "LinesNew": "Lines added to the file by these commits.",
        "NumDevs": "Distinct authors of these commits.",
        "NumFixes": "Commits to the file that speak of a fix, bug, crash, overflow, CVE, fuzzer, ...",
        "NumRecentChanges": "Commits to the file in the year before the newest non-merge commit.",
        "NumMinorDevs": "Authors of less than 5% of the commits to the file.",
    },
}
FAMILY = {metric: family for family, metrics in FAMILIES.items() for metric in metrics}
DEFINITION = {metric: text for metrics in FAMILIES.values() for metric, text in metrics.items()}
_ORDER = {metric: i for i, metric in enumerate(FAMILY)}

_THRESHOLD_LEDE = (
    "A metric flags the functions whose value reaches a threshold. Lift = share of vulnerabilities found ÷ share of "
    "functions flagged; 1× is random choice."
)
_BUDGET_LEDE = (
    "Each metric ranks the functions of a project. A fuzzer works down the list until its budget is used up: how many "
    "of the known vulnerabilities does it reach?"
)

_e = html.escape


def write_report(general_dir: Path) -> Path:
    """Write general_dir/report.html from the result files in general_dir and return its path."""
    path = general_dir / "report.html"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(_page(_Results(general_dir)), encoding="utf-8")
    tmp.replace(path)  # the live view may be reading it
    logging.info("Report written to %s", path)
    return path


# --- Inputs --------------------------------------------------------------------------------------------------------


def _read(path: Path):
    """Parsed JSON, or None when the file is missing or unreadable."""
    if not path.exists():
        return None
    try:
        return read_json(path)
    except (OSError, ValueError):
        logging.warning("Report: cannot read %s", path)
        return None


def _order(metric: str) -> tuple[int, str]:
    return _ORDER.get(metric, len(_ORDER)), metric


def _family(metric: str) -> str:
    return FAMILY.get(metric, "Other")


class _Results:
    def __init__(self, general: Path):
        self.name = general.resolve().name
        states = _read(general / "result_states.json") or {}
        self.states = {metric: states[metric] for metric in sorted(states, key=_order) if states[metric]}
        first = next((row for rows in self.states.values() for row in rows.values()), None)
        self.total_vulns = first[F["total_vulns"]] if first else None
        self.total_methods = (_read(general / "methods_total.json") or {}).get("total_methods")
        self.deleted = _read(general / "deleted_vulns.json") or {}
        self.best = {score: best for score in SCORES if (best := best_thresholds(self.states, score))}
        self.scores = list(self.best)
        self.ranking = {
            score: sorted(best, key=lambda m, s=score: -self.value(m, s)) for score, best in self.best.items()
        }
        self.selected = self.ranking[self.scores[0]][0] if self.scores else next(iter(self.states), None)
        self.table = {metric: f"t{i}" for i, metric in enumerate(self.states)}  # ids of the threshold tables
        self.budget = _read(general / "budget_ranking.json")
        if self.budget:
            self.selected = budget_report.best_metric(self.budget)
        self.vulnerable = _read(general / "vulnerable_functions.json")
        self.times = _read(general / "times_summary.json") or {}
        self.overlaps = {}
        for score in self.scores:
            names = [f"overlap_matrix_{score}.json", *(["overlap_matrix_1.json"] if score == "f1" else [])]
            if found := next((o for name in names if (o := _read(general / name))), None):
                self.overlaps[score] = found

    def row(self, metric: str, score: str) -> list:
        return self.states[metric][self.best[score][metric]]

    def value(self, metric: str, score: str) -> float:
        return state_value(self.row(metric, score), score)


# --- Formatting ----------------------------------------------------------------------------------------------------


def _sig(value: float, digits: int = 2) -> str:
    """Fixed point with `digits` significant digits: 0.0023, 3.2, 23, 131."""
    if not value:
        return "0"
    value = float(f"{value:.{digits}g}")  # round first, so that 99.98 becomes 100 and not 100.0
    return f"{value:,.{max(0, digits - 1 - math.floor(math.log10(abs(value))))}f}"


def _pct(share: float | None, digits: int = 2) -> str:
    return "–" if share is None else _sig(share * 100, digits) + "%"


def _int(n: int | None) -> str:
    return "–" if n is None else f"{n:,}"


def _compact(n: int) -> str:
    """78798206 -> '78.8M'; numbers below 10,000 stay in full."""
    for size, unit in ((1e9, "B"), (1e6, "M"), (1e3, "K")):
        if n >= max(size, 1e4):
            return _sig(n / size, 3) + unit
    return f"{n:,}"


def _score(score: str, value: float | None) -> str:
    if value is None:
        return "–"
    return _sig(value, 3) + ("×" if score == "lift" else "")


def _duration(seconds: float) -> str:
    for size, unit in ((3600, "h"), (60, "min"), (1, "s"), (1e-3, "ms")):
        if seconds >= size:
            return f"{_sig(seconds / size, 3)} {unit}"
    return f"{_sig(seconds * 1e6, 3)} µs"


def _on(active: bool) -> str:
    return " on" if active else ""


def _found(row: list) -> str:
    return f"{_int(row[F['found_vulns']])} ({_pct(row[F['found_vulns']] / row[F['total_vulns']])})"


# --- SVG helpers ---------------------------------------------------------------------------------------------------


def _svg(width: float, height: float, body: str, label: str, attrs: str = "") -> str:
    return f'<svg viewBox="0 0 {width:.0f} {height:.0f}" role="img" aria-label="{_e(label)}"{attrs}>{body}</svg>'


def _decades(lo: float, hi: float) -> list[float]:
    return [10.0**k for k in range(round(math.log10(lo)), round(math.log10(hi)) + 1)]


def _nice(value: float) -> float:
    """Smallest 1, 2, 2.5 or 5 times a power of ten at or above `value`."""
    if value <= 0:
        return 1.0
    base = 10 ** math.floor(math.log10(value))
    return next(m * base for m in (1, 2, 2.5, 5, 10) if m * base >= value * (1 - 1e-9))


def _segments(points: list[tuple[float, float | None]]) -> list[str]:
    """Polyline point lists, split where a value is missing."""
    runs = [[]]
    for x, y in points:
        if y is None:
            runs.append([])
        else:
            runs[-1].append(f"{x:.1f},{y:.1f}")
    return [" ".join(run) for run in runs if run]


# --- Sections ------------------------------------------------------------------------------------------------------


def _section(render, r: _Results) -> str:
    try:
        return render(r)
    except Exception:  # a malformed input must cost one section, not the report at the end of a long run
        logging.exception("Report section %s failed", render.__name__)
        return f'<p class="note">The section {render.__name__.strip("_")} could not be built from these files.</p>'


def _takeaway(r: _Results) -> str:
    """The one line at the top: the metric with the highest lift and what it rests on."""
    if "lift" not in r.best or r.budget:  # with a budget ranking, its summary is the first thing to read
        return ""
    metric = r.ranking["lift"][0]
    row = r.row(metric, "lift")
    return (
        f'<p class="lead"><b>{_e(metric)} ≥ {_e(r.best["lift"][metric])}</b> has the highest lift, '
        f"{_score('lift', row[F['lift']])}: it finds {_int(row[F['found_vulns']])} of {_int(r.total_vulns)} "
        f"vulnerabilities in {_pct(row[F['coverage']])} of the functions.</p>"
    )


def _facts(r: _Results) -> str:
    tiles = []
    if r.total_vulns is not None:
        tiles.append(("Vulnerabilities analysed", _int(r.total_vulns), ""))
    if r.total_methods:
        compact = _compact(r.total_methods)
        tiles.append(("Functions analysed", compact, _int(r.total_methods) * (compact != _int(r.total_methods))))
    if r.budget:
        tiles.append(("Projects", _int(len(r.budget["projects"])), ""))
    if r.deleted:
        left = sorted(set(r.deleted.values()))
        value = _int(left[0]) if len(left) == 1 else f"{_int(left[0])}–{_int(left[-1])}"
        share = f" ({_pct(left[-1] / (left[-1] + r.total_vulns))})" if r.total_vulns else ""
        tiles.append(("Vulnerabilities left out", value, f"function not found{share}"))
    if r.states:
        process = sum(_family(m) == PROCESS for m in r.states)
        tiles.append(("Metrics", str(len(r.states)), f"{len(r.states) - process} product, {process} process (git)"))
    if not tiles:
        return '<section><p class="note">No result files found in this directory.</p></section>'
    tiles = "".join(
        f'<div class="tile"><div class="label">{label}</div><div class="value">{value}</div>'
        f'<div class="sub">{sub}</div></div>'
        for label, value, sub in tiles
    )
    note = ""
    if (over := max((row[F["coverage"]] or 0 for rows in r.states.values() for row in rows.values()), default=0)) > 1:
        note = f'<p class="note">Threshold 0 here also counts the functions of left-out cases ({_pct(over)}).</p>'
    return f'<section id="facts"><div class="tiles">{tiles}</div>{note}{_takeaway(r)}</section>'


def _weight(score: str) -> str:
    """What the beta of an F-score means in practice."""
    if score not in F_BETAS:
        return ""
    alarms = "one false alarm" if F_BETAS[score] == 1 else f"{F_BETAS[score] ** 2:,} false alarms"
    return f'<p class="lead">{SCORE_NAMES[score]} weighs one missed vulnerability like {alarms}.</p>'


def _ranking(r: _Results) -> str:
    if not r.scores:
        return ""
    variants = []
    for score in r.scores:
        ranked = r.ranking[score]
        top = r.value(ranked[0], score) or 1
        rows = []
        for rank, metric in enumerate(ranked, 1):
            row = r.row(metric, score)
            value = r.value(metric, score)
            hint = "never beats random" if score == "lift" and value <= 1 else ""
            hint = "flags everything" if score != "lift" and r.best[score][metric] == "0" else hint
            hint = "rests on few finds" if row[F["found_vulns"]] < _FEW_FINDS else hint
            note = f'<span class="fam">{hint}</span>' if hint else ""
            rows.append(
                f'<tr data-pick="{_e(metric)}" tabindex="0"><td>{rank}</td>'
                f'<td><span title="{_e(DEFINITION.get(metric, ""))}">{_e(metric)}</span>'
                f'<span class="fam">{_e(_family(metric))}</span></td>'
                f'<td><div class="barcell"><i style="width:{70 * max(value, 0) / top:.1f}%"></i>'
                f"<span>{_score(score, value)}</span></div>{note}</td><td>≥ {_e(r.best[score][metric])}</td>"
                f'<td>{_pct(row[F["coverage"]])}<span class="fam">{_int(row[F["total_methods"]])}</span></td>'
                f'<td>{_int(row[F["found_vulns"]])}<span class="fam">'
                f"{_pct(row[F['found_vulns']] / row[F['total_vulns']])}</span></td></tr>"
            )
        variants.append(
            f'<div class="show{_on(score == r.scores[0])}" data-score="{score}">{_weight(score)}'
            '<div class="scroll"><table class="ranking"><thead><tr><th>#</th><th>Metric</th>'
            f"<th>Best {SCORE_NAMES[score]}</th><th>Threshold</th><th>Functions flagged</th>"
            f"<th>Vulnerabilities found</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></div>"
        )
    return f'<section id="ranking"><h2>The best threshold of each metric</h2>{"".join(variants)}</section>'


def _gains(r: _Results) -> str:
    if not r.states or not r.total_vulns or r.budget:  # the budget curves show the same without fixed thresholds
        return ""
    curves = {
        metric: [
            (i, min(row[F["coverage"]], 1.0), row[F["found_vulns"]] / row[F["total_vulns"]], threshold, row)
            for i, (threshold, row) in enumerate(rows.items())
            if row[F["found_vulns"]] and row[F["coverage"]]
        ]
        for metric, rows in r.states.items()
    }
    curves = {m: c for m, c in curves.items() if c}
    if not curves:
        return ""
    width, height, left, right, top, bottom = 880, 500, 76, 24, 16, 56
    x_lo = min(10 ** math.floor(math.log10(min(p[1] for c in curves.values() for p in c))), 0.1)
    y_lo = min(10 ** math.floor(math.log10(min(p[2] for c in curves.values() for p in c))), 0.1)
    plot_w, plot_h = width - left - right, height - top - bottom

    def sx(v: float) -> float:
        return left + (1 - math.log10(v) / math.log10(x_lo)) * plot_w

    def sy(v: float) -> float:
        return top + math.log10(max(v, y_lo)) / math.log10(y_lo) * plot_h

    parts = []
    for v in _decades(x_lo, 1):
        parts.append(
            f'<line class="grid" x1="{sx(v):.1f}" x2="{sx(v):.1f}" y1="{top}" y2="{top + plot_h}"/>'
            f'<text x="{sx(v):.1f}" y="{top + plot_h + 18}" text-anchor="middle">{_pct(v, 1)}</text>'
        )
    for v in _decades(y_lo, 1):
        parts.append(
            f'<line class="grid" x1="{left}" x2="{left + plot_w}" y1="{sy(v):.1f}" y2="{sy(v):.1f}"/>'
            f'<text x="{left - 8}" y="{sy(v) + 4:.1f}" text-anchor="end">{_pct(v, 1)}</text>'
        )
    parts.append(
        f'<text x="{left + plot_w / 2:.0f}" y="{height - 10}" text-anchor="middle">Share of functions flagged '
        f'(log scale)</text><text transform="translate(16 {top + plot_h / 2:.0f}) rotate(-90)" text-anchor="middle">'
        "Share of vulnerabilities found (log scale)</text>"
    )
    max_lift = max((p[4][F["lift"]] or 0 for c in curves.values() for p in c), default=0)
    for lift in [1, *(10**k for k in range(1, math.floor(math.log10(max_lift)) + 1))] if max_lift >= 10 else [1]:
        x0, x1 = max(x_lo, y_lo / lift), 1 / lift  # random choice and its multiples: y = lift * x
        if x1 <= x0:
            continue
        a, b = (sx(x0 * (x1 / x0) ** 0.05), sy(lift * x0 * (x1 / x0) ** 0.05)), (sx(x1), sy(1))
        angle = math.degrees(math.atan2(b[1] - a[1], b[0] - a[0]))
        parts.append(
            f'<line class="ref" x1="{sx(x0):.1f}" y1="{sy(lift * x0):.1f}" x2="{b[0]:.1f}" y2="{b[1]:.1f}"/>'
            f'<text class="reflabel" transform="translate({a[0]:.1f} {a[1] - 6:.1f}) rotate({angle:.1f})">'
            f"{'random choice (1×)' if lift == 1 else f'{lift:,}× random'}</text>"
        )
    context, hits, highlights = [], [], []
    for metric, points in curves.items():
        line = " ".join(f"{sx(x):.1f},{sy(y):.1f}" for _, x, y, *_ in points)
        context.append(f'<polyline class="ctx" points="{line}"/>')
        hits.append(f'<polyline class="hit" points="{line}" data-pick="{_e(metric)}" data-tip="{_e(metric)}"/>')
        dots = "".join(
            f'<circle class="pt" cx="{sx(x):.1f}" cy="{sy(y):.1f}" r="4" data-row="{i}"/>' for i, x, y, *_ in points
        )
        marks = []
        for score in r.scores:
            if metric in r.best[score]:
                row = r.row(metric, score)
                x, y = sx(min(row[F["coverage"]], 1.0)), sy(row[F["found_vulns"]] / row[F["total_vulns"]])
                anchor, dx = ("end", -12) if x > left + 0.7 * plot_w else ("start", 12)
                marks.append(
                    f'<g class="show{_on(score == r.scores[0])}" data-score="{score}"><circle class="best" '
                    f'cx="{x:.1f}" cy="{y:.1f}" r="7"/><text class="bestlabel" x="{x + dx:.1f}" y="{y - 10:.1f}" '
                    f'text-anchor="{anchor}">best {SCORE_NAMES[score]}: ≥ {_e(r.best[score][metric])}</text></g>'
                )
        highlights.append(
            f'<g class="show{_on(metric == r.selected)}" data-metric="{_e(metric)}" data-table="{r.table[metric]}">'
            f'<text class="hlname" x="{left + 12}" y="{top + 20}">{_e(metric)}</text>'
            f'<polyline class="sel" points="{line}"/>{dots}{"".join(marks)}</g>'
        )
    body = "".join(parts) + "".join(context) + "".join(hits) + "".join(highlights)
    label = "Share of vulnerabilities found against share of functions flagged, one line per metric"
    chart = _svg(width, height, body, label, ' data-near="1"')
    return (
        '<section id="gains"><h2>How much code must be flagged?</h2><p class="lead">Lines above the dashed diagonal '
        f"beat random choice; the gap above it is the lift.</p><figure>{chart}</figure></section>"
    )


def _detail(r: _Results) -> str:
    if not r.states or not r.total_vulns:
        return ""
    return (
        '<section id="detail"><h2>How does the threshold matter?</h2>'
        f"{''.join(_metric_pane(r, metric) for metric in r.states)}</section>"
    )


def _metric_pane(r: _Results, metric: str) -> str:
    rows = list(r.states[metric].items())
    values = {
        "lift": [state_value(row, "lift") for _, row in rows],
        "recall": [row[F["found_vulns"]] / row[F["total_vulns"]] for _, row in rows],
        **{s: [state_value(row, s) for _, row in rows] for s in F_BETAS},
    }
    titles = {"lift": f"{_e(metric)}: lift", "recall": "Vulnerabilities found", **{s: SCORE_NAMES[s] for s in F_BETAS}}
    panels = [key for key in titles if any(v is not None for v in values[key])]
    width, left, right, top, panel_h, gap, bottom = 880, 76, 24, 8, 64, 34, 44
    height = top + len(panels) * (gap + panel_h) + bottom
    xs = [float(t) for t, _ in rows]
    x_hi = max(xs) or 1.0
    plot_w, y_end = width - left - right, height - bottom

    def sx(v: float) -> float:
        return left + v / x_hi * plot_w

    step = _nice(x_hi / 6)
    parts = [f'<text x="{left + plot_w / 2:.0f}" y="{height - 6}" text-anchor="middle">Threshold</text>']
    for k in range(math.floor(x_hi / step + 1e-9) + 1):
        t = k * step
        parts.append(
            f'<line class="grid" x1="{sx(t):.1f}" x2="{sx(t):.1f}" y1="{top + gap}" y2="{y_end}"/>'
            f'<text x="{sx(t):.1f}" y="{y_end + 18}" text-anchor="middle">{t:,.{0 if t == int(t) else 1}f}</text>'
        )
    for i, key in enumerate(panels):
        y0 = top + i * (gap + panel_h) + gap
        hi = _nice(max(v for v in values[key] if v is not None))

        def sy(v: float, y0: float = y0, hi: float = hi) -> float:
            return y0 + (1 - v / hi) * panel_h

        def label(v: float, key: str = key) -> str:
            return _pct(v) if key == "recall" else _score(key, v) if key == "lift" else _sig(v)

        def tick(v: float, key: str = key) -> str:  # ticks are round numbers: 0.005, not 0.0050
            return f"{v * 100:g}%" if key == "recall" else f"{v:g}" + "×" * (key == "lift")

        parts.append(f'<text class="ptitle" x="{left}" y="{y0 - 10}">{titles[key]}</text>')
        for v in (0, hi / 2, hi):
            parts.append(
                f'<line class="{"axis" if v == 0 else "grid"}" x1="{left}" x2="{left + plot_w}" y1="{sy(v):.1f}" '
                f'y2="{sy(v):.1f}"/><text x="{left - 8}" y="{sy(v) + 4:.1f}" text-anchor="end">{tick(v)}</text>'
            )
        if key == "lift" and hi >= 1:
            parts.append(
                f'<line class="ref" x1="{left}" x2="{left + plot_w}" y1="{sy(1):.1f}" y2="{sy(1):.1f}"/>'
                f'<text class="reflabel" x="{left + plot_w - 4}" y="{sy(1) - 5:.1f}" text-anchor="end">random</text>'
            )
        for run in _segments([(sx(x), None if v is None else sy(v)) for x, v in zip(xs, values[key], strict=True)]):
            parts.append(f'<polyline class="sel" points="{run}"/>')
        if key in r.best and metric in r.best[key]:
            threshold = r.best[key][metric]
            value = r.value(metric, key)
            x, y = sx(float(threshold)), sy(value)
            anchor, dx = ("end", -10) if x > left + 0.7 * plot_w else ("start", 10)
            parts.append(
                f'<circle class="best" cx="{x:.1f}" cy="{y:.1f}" r="5"/><text class="bestlabel" x="{x + dx:.1f}" '
                f'y="{max(y, y0 + 10):.1f}" text-anchor="{anchor}">best: ≥ {_e(threshold)}, {label(value)}</text>'
            )
    parts.append(f'<line class="xh" y1="{top + gap}" y2="{y_end}"/>')
    xs_attr = f' data-xs="{",".join(f"{sx(x):.1f}" for x in xs)}" data-table="{r.table[metric]}"'
    chart = _svg(width, height, "".join(parts), f"{metric}: scores over the threshold", xs_attr)
    return (
        f'<div class="show{_on(metric == r.selected)}" data-metric="{_e(metric)}"><figure>{chart}</figure>'
        f"<details><summary>Table</summary>{_threshold_table(r, metric)}</details></div>"
    )


def _threshold_table(r: _Results, metric: str) -> str:
    rows = r.states[metric].values()
    columns = [c for c in ("lift", "precision", *F_BETAS) if any(state_value(row, c) is not None for row in rows)]
    best = {s: r.best[s].get(metric) for s in r.scores}
    body = []
    for threshold, row in r.states[metric].items():
        cells = "".join(
            f"<td>{'<b>' * (best.get(c) == threshold)}{_score(c, value)}{'</b>' * (best.get(c) == threshold)}</td>"
            for c, value in ((c, state_value(row, c)) for c in columns)
        )
        body.append(
            f"<tr><td>≥ {_e(threshold)}</td><td>{_int(row[F['total_methods']])} ({_pct(row[F['coverage']])})</td>"
            f"<td>{_found(row)}</td>{cells}</tr>"
        )
    head = "".join(f"<th>{SCORE_NAMES.get(c, c).capitalize()}</th>" for c in columns)
    return (
        f'<div class="scroll"><table class="nums" id="{r.table[metric]}"><thead><tr><th>Threshold</th>'
        f"<th>Functions flagged</th><th>Vulnerabilities found</th>{head}</tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table></div>"
    )


def _overlap(r: _Results) -> str:
    if not r.overlaps:
        return ""
    variants = []
    for score in r.scores:
        overlap = r.overlaps.get(score)
        content = (
            _heatmap(overlap, score) + (_combined(r, overlap, score) if r.vulnerable else "")
            if overlap and overlap.get("metrics")
            else f'<p class="note">These results hold no overlap for {SCORE_NAMES[score]}.</p>'
        )
        variants.append(f'<div class="show{_on(score == r.scores[0])}" data-score="{score}">{content}</div>')
    return (
        '<section id="overlap"><h2>Do metrics find the same vulnerabilities?</h2><p class="lead">Share of the row '
        "metric's vulnerabilities that the column metric also finds, each product metric at its best threshold.</p>"
        f"{''.join(variants)}</section>"
    )


def _heatmap(overlap: dict, score: str) -> str:
    names = sorted(overlap["metrics"], key=_order)
    index = {m: i for i, m in enumerate(overlap["metrics"])}

    def count(a: str, b: str) -> int:
        return overlap["matrix"][index[a]][index[b]]

    label_w, cell, pitch, head, found_w = 384, 24, 26, 26, 70
    offsets, offset = [], 0
    for i, metric in enumerate(names):
        if i and _family(metric) != _family(names[i - 1]):
            offset += 8  # a gap between metric families
        offsets.append(offset)
        offset += pitch
    width, height = label_w + offset + found_w, head + offset
    parts = [f'<text x="{width - 4}" y="{head - 9}" text-anchor="end">found</text>']
    for i, a in enumerate(names):
        y = head + offsets[i]
        parts.append(
            f'<text x="{label_w + offsets[i] + cell / 2:.0f}" y="{head - 9}" text-anchor="middle">{i + 1}</text>'
            f'<text x="22" y="{y + 16}" text-anchor="end">{i + 1}</text><text class="ink" x="30" y="{y + 16}">'
            f'{_e(a)}</text><text class="ink" x="{width - 4}" y="{y + 16}" text-anchor="end">{_int(count(a, a))}</text>'
        )
        for j, b in enumerate(names):
            both, alone = count(a, b), count(a, a)
            if a == b:
                cls, tip = "diag", f"{a} finds {alone:,} vulnerabilities"
            else:
                share = both / alone if alone else None
                cls = "q-none" if not share else f"q{min(12, int(share * 13))}"
                tip = f"{a} finds {alone:,}; {b} also finds {both:,} of them ({_pct(share)})"
            parts.append(
                f'<rect class="{cls}" x="{label_w + offsets[j]}" y="{y}" width="{cell}" height="{cell}" rx="2" '
                f'data-tip="{_e(tip)}"/>'
            )
    legend = "".join(f'<i class="q{k}"></i>' for k in range(13))
    table_head = "".join(f"<th>{i + 1}</th>" for i in range(len(names)))
    table_rows = "".join(
        f"<tr><td>{i + 1} {_e(a)}</td>" + "".join(f"<td>{count(a, b):,}</td>" for b in names) + "</tr>"
        for i, a in enumerate(names)
    )
    chart = _svg(width, height, "".join(parts), f"Overlap of the vulnerabilities found at the best {score} thresholds")
    return (
        f'<figure class="heat">{chart}<figcaption class="caption"><span class="scale">none<i class="q-none"></i>'
        f"0%{legend}100%</span></figcaption></figure>"
        '<details><summary>Table</summary><div class="scroll">'
        f'<table class="nums"><thead><tr><th>Metric</th>{table_head}</tr></thead><tbody>{table_rows}</tbody></table>'
        "</div></details>"
    )


def _greedy(found: dict[str, set]) -> list[tuple[str, int, int]]:
    """Metrics in the order in which each adds the most not yet found vulnerabilities, as (metric, found alone,
    found together so far), up to the first that adds none."""
    covered, order, left = set(), [], dict(found)
    while left:
        metric = max(left, key=lambda m: (len(left[m] - covered), len(left[m])))
        if not left[metric] - covered:
            break
        covered |= left.pop(metric)
        order.append((metric, len(found[metric]), len(covered)))
    return order


def _combined(r: _Results, overlap: dict, score: str) -> str:
    thresholds = {m: r.best[score][m] for m in overlap["metrics"] if m in r.best[score]}
    order = _greedy(found_by_metric(r.vulnerable, thresholds))
    if not order:
        return ""
    union, rows, before = order[-1][2], [], 0
    for step, (metric, alone, together) in enumerate(order, 1):
        rows.append(
            f"<tr><td>{step}</td><td>{_e(metric)}</td><td>≥ {_e(thresholds[metric])}</td><td>{_int(alone)}</td>"
            f'<td>+{_int(together - before)}</td><td><div class="barcell">'
            f'<i class="old" style="width:{70 * before / union:.1f}%"></i>'
            f'<i style="width:{70 * (together - before) / union:.1f}%"></i><span>{_int(together)} '
            f'<span class="muted">({_pct(together / r.total_vulns)})</span></span></div></td></tr>'
        )
        before = together
    metrics = "metric" if len(order) == 1 else "metrics"
    return (
        f'<h3 class="combined">Together: <b>{_int(union)}</b> of {_int(r.total_vulns)} vulnerabilities '
        f"({_pct(union / r.total_vulns)}), reached by {len(order)} {metrics}</h3>"
        '<div class="scroll"><table class="greedy"><thead><tr><th>#</th><th>Metric added</th><th>Threshold</th>'
        "<th>Finds alone</th><th>New</th><th>Found together</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def _cost(r: _Results) -> str:
    known = {re.sub(r"[^0-9A-Za-z_]+", "_", m).strip("_"): m for m in [*FAMILY, *r.states]}
    rows = sorted(
        (
            (
                known.get(slug, slug.replace("_", " ")),
                stats["median"],
                stats["total"],
                round(stats["total"] / stats["average"]),
            )
            for slug, stats in r.times.items()
            if slug != "main" and min(stats.get("total", 0), stats.get("median", 0), stats.get("average", 0)) > 0
        ),
        key=lambda row: -row[1],
    )  # (metric, median, recorded total, number of timed functions or files)
    if not rows:
        return ""
    label_w, panel_w, pitch, top, bottom = 330, 526, 22, 30, 40
    width, y_end = label_w + panel_w + 24, top + len(rows) * pitch
    values = [row[1] * 1e3 for row in rows]
    lo, hi = 10 ** math.floor(math.log10(min(values))), 10 ** math.ceil(math.log10(max(values)))
    hi = hi * 10 if hi == lo else hi

    def sx(v: float) -> float:
        return label_w + math.log10(v / lo) / math.log10(hi / lo) * panel_w

    parts = [f'<text class="ptitle" x="{label_w}" y="{top - 14}">Median time per function, ms (log scale)</text>']
    for v in _decades(lo, hi):
        parts.append(
            f'<line class="grid" x1="{sx(v):.1f}" x2="{sx(v):.1f}" y1="{top}" y2="{y_end}"/>'
            f'<text x="{sx(v):.1f}" y="{y_end + 18}" text-anchor="middle">{_sig(v, 1)}</text>'
        )
    for i, ((name, median, total, timed), v) in enumerate(zip(rows, values, strict=True)):
        git = _family(name) == PROCESS
        unit = "file" if git else "function"
        tip = f"{name}\nmedian {_duration(median)} per {unit}\n{_duration(total)} recorded over {timed:,} {unit}s"
        y = top + (i + 0.5) * pitch
        parts.append(
            f'<text class="ink" x="0" y="{y + 4:.1f}">{_e(name)}{" †" * git}</text>'
            f'<circle class="pt" cx="{sx(v):.1f}" cy="{y:.1f}" r="5" data-tip="{_e(tip)}"/>'
        )
    git_total = max((row[2] for row in rows if _family(row[0]) == PROCESS), default=0)  # one git pass for all of them
    total = git_total + sum(row[2] for row in rows if _family(row[0]) != PROCESS)
    git = f", {_duration(git_total)} of it for the git history" if git_total else ""
    table = "".join(
        f"<tr><td>{_e(name)}</td><td>{_duration(median)}</td><td>{_duration(total)}</td><td>{timed:,}</td></tr>"
        for name, median, total, timed in rows
    )
    chart = _svg(width, y_end + bottom, "".join(parts), "Median computation time per metric", ' data-near="1"')
    return (
        f'<section id="cost"><h2>What does each metric cost?</h2><p class="lead">The recorded timings add up to '
        f"{_duration(total)} of CPU time{git}. † per file</p><figure>{chart}</figure>"
        '<details><summary>Table</summary><div class="scroll"><table class="nums"><thead><tr><th>Metric</th>'
        f"<th>Median</th><th>Recorded total</th><th>Timed functions or files</th></tr></thead><tbody>{table}"
        "</tbody></table></div></details></section>"
    )


# --- Page ----------------------------------------------------------------------------------------------------------


def _metric_select(r: _Results) -> str:
    groups = "".join(
        f'<optgroup label="{_e(family)}">'
        + "".join(
            f'<option value="{_e(m)}"{" selected" * (m == r.selected)}>{_e(m)}</option>'
            for m in r.states
            if _family(m) == family
        )
        + "</optgroup>"
        for family in dict.fromkeys(map(_family, r.states))
    )
    return f'<label><span class="muted">Metric</span> <select class="metric">{groups}</select></label>'


def _controls(r: _Results) -> str:
    if not r.states:
        return ""
    radios = "".join(
        f'<label><input type="radio" name="score" value="{s}"{" checked" * (s == r.scores[0])}>'
        f"<span>{SCORE_NAMES[s].capitalize()}</span></label>"
        for s in r.scores
    )
    score = (
        f'<span class="muted" id="by">Best threshold by</span>'
        f'<div class="seg" role="radiogroup" aria-labelledby="by">{radios}</div>'
        if len(r.scores) > 1
        else ""
    )
    return f'<nav class="controls">{score}{_metric_select(r)}</nav>'


def _budget(r: _Results) -> str:
    """The comparison at equal budgets; results from before it existed have none."""
    if not r.budget:
        return ""
    return (
        f'<div><h2 class="chapter">The same budget for every metric</h2>{budget_report.controls(_metric_select(r))}'
        f"{budget_report.sections(r.budget, FAMILY, DEFINITION)}</div>"
        f'<h2 class="chapter">One threshold for all projects</h2><p class="lede">{_THRESHOLD_LEDE}</p>'
    )


def _page(r: _Results) -> str:
    facts, budget = _section(_facts, r), _section(_budget, r)
    sections = "".join(_section(render, r) for render in (_ranking, _gains, _detail, _overlap, _cost))
    interactive = 'id="budget-data"' in budget
    css, js = CSS + budget_report.BUDGET_CSS * interactive, JS + budget_report.BUDGET_JS * interactive
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="color-scheme" content="light dark">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>CVulnPredictor results: {_e(r.name)}</title><style>{css}</style></head><body>"
        f'<header><p class="kicker">CVulnPredictor · {_e(r.name)}</p>'
        "<h1>Which metrics point a directed fuzzer to vulnerable code?</h1>"
        f'<p class="lede">{_BUDGET_LEDE if interactive else _THRESHOLD_LEDE}</p></header>'
        f"<main>{facts}{budget}<div>{_controls(r)}{sections}</div></main>"
        f'<div id="tip" role="tooltip" hidden></div><script>{js}</script></body></html>'
    )


CSS = """
:root {
  color-scheme: light;
  --page: #f9f9f9; --surface: #ffffff; --ink: #191919; --muted: #666666; --grid: #e7e7e7; --axis: #c2c2c2;
  --border: rgba(11, 11, 11, 0.1); --accent: #257de0;
  --loc: #f47230; --quiet: #b6d5f8; --win: #1b64be; --lose: #b34a12;
  --q0: #cce3fd; --q1: #b6d5f8; --q2: #9dc8f7; --q3: #84b9f3; --q4: #6aabf1; --q5: #519ced; --q6: #338ced;
  --q7: #257de0; --q8: #2370cd; --q9: #1b64be; --q10: #1757ac; --q11: #0f4a96; --q12: #0e3d7e;
}
@media (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --page: #0b0b0b; --surface: #191919; --ink: #efefef; --muted: #9c9c9c; --grid: #303030; --axis: #474747;
    --border: rgba(255, 255, 255, 0.1); --accent: #338ced;
    --loc: #e76624; --quiet: #0f4a96; --win: #84b9f3; --lose: #f0925f;
    --q0: #0e3d7e; --q1: #0f4a96; --q2: #1757ac; --q3: #1b64be; --q4: #2370cd; --q5: #257de0; --q6: #338ced;
    --q7: #519ced; --q8: #6aabf1; --q9: #84b9f3; --q10: #9dc8f7; --q11: #b6d5f8; --q12: #cce3fd;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 15px/1.5 system-ui, -apple-system, sans-serif; }
header, main { max-width: 1080px; margin: 0 auto; padding: 0 20px; }
header { padding-top: 32px; }
h1 { font-size: 28px; line-height: 1.2; margin: 4px 0 12px; }
h2 { font-size: 21px; margin: 0 0 12px; }
h3 { font-size: 16px; margin: 20px 0 8px; }
.kicker, .muted, .caption, .note, .fam { color: var(--muted); }
.kicker { margin: 0; font-size: 13px; }
.lede { max-width: 760px; margin: 0 0 16px; }
section { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 24px;
  margin: 0 0 20px; }
.controls { position: sticky; top: 0; z-index: 5; display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: center;
  margin: 0 0 12px; padding: 10px 0; background: var(--page); }
.seg { display: inline-flex; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
.seg label { position: relative; }
.seg input { position: absolute; opacity: 0; }
.seg span { display: block; padding: 4px 14px; cursor: pointer; }
.seg input:checked + span { background: var(--ink); color: var(--surface); }
.seg input:focus-visible + span, tr:focus-visible { outline: 2px solid var(--accent); }
select { font: inherit; padding: 4px 8px; max-width: 100%; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
.tile { border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
.tile .label, .tile .sub { color: var(--muted); font-size: 13px; }
.tile .value { font-size: 30px; font-weight: 600; line-height: 1.3; }
.lead { margin: 0 0 12px; }
#facts .lead, #facts .note { margin: 14px 0 0; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 14px; font-variant-numeric: tabular-nums; }
th { text-align: left; font-weight: 600; color: var(--muted); font-size: 13px; border-bottom: 1px solid var(--axis); }
th, td { padding: 5px 8px; vertical-align: top; }
td { border-bottom: 1px solid var(--grid); }
.fam { display: block; font-size: 12px; }
.nums th, .nums td, .ranking td:nth-child(n+4), .ranking th:nth-child(n+4), .ranking td:first-child,
.greedy td:not(:nth-child(2)):not(:last-child), .greedy th:not(:nth-child(2)):not(:last-child) {
  text-align: right; white-space: nowrap; }
.nums td:first-child, .nums th:first-child { text-align: left; }
.ranking td:nth-child(3) { width: 30%; }
.ranking tr[data-pick] { cursor: pointer; }
.ranking tr[data-pick]:hover { background: var(--page); }
.barcell { display: flex; align-items: center; gap: 2px; min-width: 150px; }
.barcell > i { flex: none; height: 14px; min-width: 2px; background: var(--accent); border-radius: 0 4px 4px 0; }
.barcell > i.old { background: var(--axis); border-radius: 0; min-width: 0; }
.barcell > span { margin-left: 6px; white-space: nowrap; }
figure { margin: 0; }
svg { display: block; width: 100%; height: auto; font-size: 12px; }
svg text { fill: var(--muted); }
svg text.ink, svg text.ptitle, svg text.hlname { fill: var(--ink); }
svg text.ptitle, svg text.hlname { font-weight: 600; font-size: 13px; }
.grid { stroke: var(--grid); stroke-width: 1; }
.axis { stroke: var(--axis); stroke-width: 1; }
.ref { stroke: var(--muted); stroke-width: 1.5; stroke-dasharray: 6 4; fill: none; }
.ctx { stroke: var(--axis); stroke-width: 1.25; fill: none; }
.hit { stroke: transparent; stroke-width: 10; fill: none; pointer-events: stroke; cursor: pointer; }
.sel { stroke: var(--accent); stroke-width: 2; fill: none; stroke-linejoin: round; stroke-linecap: round; }
.pt { fill: var(--accent); stroke: var(--surface); stroke-width: 2; }
.pt.hot { stroke: var(--ink); }
.xh { stroke: var(--muted); stroke-width: 1; visibility: hidden; }
.xh.hot { visibility: visible; }
.best { fill: none; stroke: var(--ink); stroke-width: 2; }
.bestlabel { fill: var(--ink); font-weight: 600; paint-order: stroke; stroke: var(--surface); stroke-width: 4px; }
.reflabel { paint-order: stroke; stroke: var(--surface); stroke-width: 4px; }
.show:not(.on) { display: none; }
.diag { fill: none; stroke: var(--grid); }
rect.q-none, i.q-none { fill: var(--grid); background: var(--grid); }
.scale { display: inline-flex; align-items: center; gap: 0; }
.scale i { display: inline-block; width: 12px; height: 12px; }
.scale i.q-none { margin: 0 10px 0 6px; }
.scale i.q0 { margin-left: 6px; }
.scale i.q12 { margin-right: 6px; }
.heat svg { max-width: 820px; }
details { margin-top: 12px; }
summary { cursor: pointer; color: var(--muted); }
#tip { position: fixed; z-index: 10; max-width: 360px; padding: 8px 10px; background: var(--surface);
  color: var(--ink); border: 1px solid var(--border); border-radius: 8px; box-shadow: 0 4px 16px rgba(0, 0, 0, 0.15);
  font-size: 13px; white-space: pre-line; pointer-events: none; }
.controls > * { max-width: 100%; }
@media (max-width: 760px) {
  section { padding: 16px; }
  .seg { flex-wrap: wrap; }
  figure { overflow-x: auto; }
  figure > svg { min-width: 640px; }
}
"""

CSS += "".join(f".q{k} {{ fill: var(--q{k}); background: var(--q{k}); }}\n" for k in range(13))  # heatmap steps

JS = """
const tip = document.getElementById("tip");
const select = (kind, value) => {
  for (const el of document.querySelectorAll(`[data-${kind}]`)) el.classList.toggle("on", el.dataset[kind] === value);
};
const pick = (metric) => {
  for (const el of document.querySelectorAll(".metric")) el.value = metric;
  select("metric", metric);
  document.dispatchEvent(new CustomEvent("pick", { detail: metric }));
};
addEventListener("change", (e) => {
  if (e.target.name === "score") select("score", e.target.value);
  if (e.target.matches(".metric")) pick(e.target.value);
});
addEventListener("click", (e) => {
  if (e.target.closest("[data-pick]")) pick(e.target.closest("[data-pick]").dataset.pick);
});
addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.dataset?.pick) pick(e.target.dataset.pick);
});
// a tooltip that reads a row of a threshold table, so that the numbers live in one place
const rowText = (id, i) => {
  const table = document.getElementById(id);
  const head = [...table.tHead.rows[0].cells].map((c) => c.textContent);
  return [...table.tBodies[0].rows[i].cells].map((c, k) => `${head[k]}: ${c.textContent}`).join("\\n");
};
let hot = null;
const mark = (el) => {
  if (hot !== el) hot?.classList.remove("hot");
  (hot = el)?.classList.add("hot");
};
addEventListener("pointermove", (e) => {
  const svg = e.target.closest?.("svg");
  const p = svg && new DOMPoint(e.clientX, e.clientY).matrixTransform(svg.getScreenCTM().inverse());
  let text = null;
  if (svg?.tipAt) {  // charts of the budget ranking
    mark(null);
    text = svg.tipAt(p);
  } else if (svg?.dataset.xs) {  // threshold charts: the threshold nearest to the pointer
    const xs = svg.dataset.xs.split(",").map(Number);
    const i = xs.reduce((best, x, k) => (Math.abs(x - p.x) < Math.abs(xs[best] - p.x) ? k : best), 0);
    const line = svg.querySelector(".xh");
    line.setAttribute("x1", xs[i]);
    line.setAttribute("x2", xs[i]);
    mark(line);
    text = rowText(svg.dataset.table, i);
  } else {
    let el = null;
    let best = 400;  // the visible point within 20 units of the pointer, so that nobody has to hit a dot exactly
    for (const c of svg && "near" in svg.dataset ? svg.querySelectorAll(".pt") : []) {
      const d = (c.cx.baseVal.value - p.x) ** 2 + (c.cy.baseVal.value - p.y) ** 2;
      if (d < best && !c.closest(".show:not(.on)")) [best, el] = [d, c];
    }
    el = el || e.target.closest?.("[data-tip]");
    mark(el);
    text = el && (el.dataset.tip ?? rowText(el.closest("[data-table]").dataset.table, +el.dataset.row));
  }
  tip.hidden = !text;
  if (!text) return;
  tip.textContent = text;
  const x = Math.min(e.clientX + 16, innerWidth - tip.offsetWidth - 8);
  const y = e.clientY + 16 + tip.offsetHeight > innerHeight ? e.clientY - tip.offsetHeight - 12 : e.clientY + 16;
  tip.style.left = `${Math.max(8, x)}px`;
  tip.style.top = `${y}px`;
});
"""
