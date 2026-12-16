"""The interactive part of report.html: all metrics compared at the same fuzzing budget.

Draws budget_ranking.json (see budget_ranking.py). One slider sets the budget; the summary, the ranking with its gain
over the lines of code, the curves and the projects follow it. The numbers are embedded as JSON and drawn by
budget_report.js; the table below the curves holds the main ones without JavaScript.
"""

import html
import json
from pathlib import Path

_e = html.escape

BUDGET_CSS = Path(__file__).with_suffix(".css").read_text(encoding="utf-8")
BUDGET_JS = Path(__file__).with_suffix(".js").read_text(encoding="utf-8")

START = 0.01  # budget the page opens with
TABLE_BUDGETS = (0.001, 0.01, 0.05, 0.1)
UNIT_NAMES = {"functions": "functions", "lines": "lines of code"}
_FEW_PROJECTS = 20  # below, the bootstrap intervals are too narrow


def best_metric(budget: dict) -> str:
    """The metric that finds the most vulnerabilities in START of the functions."""
    start, curves = budget["budgets"].index(START), budget["units"]["functions"]
    return max(curves, key=lambda metric: curves[metric]["found"][start])


def controls(metric_select: str) -> str:
    units = "".join(
        f'<label><input type="radio" name="unit" value="{unit}"{" checked" * (unit == "functions")}>'
        f"<span>{name.capitalize()}</span></label>"
        for unit, name in UNIT_NAMES.items()
    )
    return (
        '<nav class="controls budgetbar"><label class="slider"><span class="muted">Fuzzing budget</span>'
        '<input type="range" id="budget" min="0" step="1"><output id="budget-value" for="budget"></output></label>'
        f'<div class="seg" role="radiogroup" aria-label="Unit of the budget">{units}</div>{metric_select}</nav>'
    )


def sections(budget: dict, families: dict[str, str], definitions: dict[str, str]) -> str:
    metrics = list(budget["units"]["functions"])
    data = budget | {
        "start": START,
        "families": {metric: families.get(metric, "Other") for metric in metrics},
        "definitions": {metric: definitions.get(metric, "") for metric in metrics},
    }
    embedded = json.dumps(data, separators=(",", ":"), ensure_ascii=False).replace("</", "<\\/")
    count, cases = len(budget["projects"]), sum(budget["projects"].values())
    few = (
        f'<p class="note">Only {count} project{"s" * (count != 1)}: the intervals are narrower than they should be.</p>'
        if count < _FEW_PROJECTS
        else ""
    )
    return f"""
<section id="summary" aria-live="polite">
  <div class="waffles">
    <figure><div class="waffle many" id="spent"></div><figcaption id="spent-label"></figcaption></figure>
    <span class="arrow" aria-hidden="true">→</span>
    <figure><div class="waffle" id="reached"></div><figcaption id="reached-label"></figcaption></figure>
  </div>
  <div class="answer"><div class="hero" id="hero"></div><p id="sentence"></p><div class="chips" id="chips"></div></div>
</section>
<section id="race">
  <h2>Which metric finds the most?</h2>
  <p class="lead">Every project spends the same budget, starting with the functions that have the highest values. Each
  project counts the same, whether it has one case or a hundred. Thin lines are 95% intervals.</p>{few}
  <div class="racehead"><span></span><span></span><div class="plot" id="race-axis"></div><span></span>
  <div class="plot" id="gain-axis"></div><span></span></div>
  <div class="rows" id="rows"></div>
  <p class="legend"><span><i class="key accent"></i>selected metric</span>
  <span><i class="key loc"></i>lines of code</span><span><i class="key random"></i>random choice</span>
  <span>Right: <b class="win">better</b> or <b class="lose">worse</b> than lines of code; gray if the difference may be
  chance</span></p>
</section>
<section id="curves">
  <h2>How does it change with the budget?</h2>
  <p class="lead">Drag in the chart to set the budget.</p>
  <figure><svg id="curve" viewBox="0 0 880 440" role="img" aria-label="Vulnerabilities found over the budget"></svg>
  </figure>
  <p class="legend"><span><i class="key accent"></i><span data-name=""></span></span>
  <span data-baseline=""><i class="key loc"></i>lines of code</span><span><i class="key random"></i>random choice</span>
  <span><i class="key ctx"></i>other metrics</span></p>
  <details><summary>Table</summary>{_table(budget)}</details>
</section>
<section id="projects">
  <h2>Does it work in every project?</h2>
  <p class="lead">Each dot is one of the {count:,} projects, its size the number of cases ({cases:,} in total). It sits
  at the budget that finds the median vulnerability of the project: the further left, the better.</p>
  <figure><svg id="swarm" viewBox="0 0 880 470" role="img" aria-label="Budget each project needs"></svg></figure>
  <details><summary>Table</summary><div class="scroll" id="project-table"></div></details>
</section>
<script type="application/json" id="budget-data">{embedded}</script>"""


def _table(budget: dict) -> str:
    columns = [budget["budgets"].index(b) for b in TABLE_BUDGETS]
    start = budget["budgets"].index(START)

    def cells(c: dict[str, list[float]], i: int) -> str:
        found, low, high = (c[name][i] for name in ("found", "found_low", "found_high"))
        gain, worst, best = (100 * c[name][i] for name in ("gain", "gain_low", "gain_high"))
        return (
            f'<td>{found:.1%}<span class="fam">{low:.1%} to {high:.1%}</span></td>'
            f'<td>{gain:+.1f}<span class="fam">{worst:+.1f} to {best:+.1f}</span></td>'
        )

    tables = []
    head = "".join(f"<th>{100 * b:g}%</th><th>vs. LOC</th>" for b in TABLE_BUDGETS)
    for unit, name in UNIT_NAMES.items():
        curves = budget["units"][unit]
        rows = "".join(
            f"<tr><td>{_e(metric)}</td>{''.join(cells(curves[metric], i) for i in columns)}</tr>"
            for metric in sorted(curves, key=lambda m, c=curves: -c[m]["found"][start])
        )
        tables.append(
            f'<div class="show{" on" * (unit == "functions")}" data-unit="{unit}"><p class="caption">Vulnerabilities '
            f"found within a share of the {name}, and the difference to lines of code in percentage points, each with "
            'its 95% interval.</p><div class="scroll"><table class="nums"><thead><tr><th>Metric</th>'
            f"{head}</tr></thead><tbody>{rows}</tbody></table></div></div>"
        )
    return "".join(tables)
