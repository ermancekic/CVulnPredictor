"""Greedy ordering of metrics by how many new vulnerabilities each adds, estimated from an overlap matrix.

The first metric is the one that finds the most vulnerabilities (largest diagonal value). Each next one is the
metric with the most estimated new vulnerabilities, new(i) = found(i) - sum of overlap(i, j) over the metrics j
chosen so far (at least 0); ties go to the larger diagonal. Being pairwise, the estimate undercounts vulnerabilities
that three or more metrics share.

    uv run helpers/greedy_set_cover.py [data/general/overlap_matrix_f3.json] [--metrics NAME ...] [--out FILE]
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))  # helpers run as plain scripts

from modules import DATA_DIR, read_json, write_json


def greedy_order(metrics: list[str], matrix: list[list[int]]) -> list[dict]:
    found = [matrix[i][i] for i in range(len(metrics))]
    remaining, chosen, order, covered = list(range(len(metrics))), [], [], 0
    while remaining:
        new = {i: max(0, found[i] - sum(matrix[i][j] for j in chosen)) for i in remaining}
        best = max(remaining, key=lambda i: (new[i], found[i]))
        remaining.remove(best)
        chosen.append(best)
        covered += new[best]
        order.append(
            {
                "metric": metrics[best],
                "index": len(order),
                "diag": found[best],
                "estimated_new": new[best],
                "estimated_total_covered": covered,
            }
        )
    return order


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("matrix", nargs="?", type=Path, default=DATA_DIR / "general" / "overlap_matrix_f3.json")
    parser.add_argument("--metrics", nargs="+", help="only these metrics (default: all in the matrix)")
    parser.add_argument("--out", type=Path, default=DATA_DIR / "general" / "greedy_set_cover.json")
    args = parser.parse_args()

    overlap = read_json(args.matrix)
    keep = [i for i, metric in enumerate(overlap["metrics"]) if args.metrics is None or metric in args.metrics]
    metrics = [overlap["metrics"][i] for i in keep]
    order = greedy_order(metrics, [[overlap["matrix"][i][j] for j in keep] for i in keep])

    print("Idx\tMetric\tFound\tEstNew\tEstTotalCovered")
    for item in order:
        print(
            f"{item['index']}\t{item['metric']}\t{item['diag']}\t{item['estimated_new']}\t"
            f"{item['estimated_total_covered']}"
        )
    write_json(args.out, {"metrics": metrics, "order": order})


if __name__ == "__main__":
    main()
