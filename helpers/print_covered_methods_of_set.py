"""How many methods the metrics of a greedy order flag, alone and together (each at its best threshold for a score).

    uv run helpers/print_covered_methods_of_set.py [data/general/greedy_set_cover.json] [--score f3]

Writes data/general/<greedy file name>_method_counts.json. Cases left out of the analysis (vulnerable function not
found) are left out here as well.
"""

import argparse
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))  # helpers run as plain scripts

from modules import DATA_DIR, ROOT, read_json, write_json
from modules.calculate_results import SCORES, best_thresholds, iter_methods, load_vulnerabilities, metrics_files


def _count(path: Path, order: list[str], thresholds: dict[str, int]) -> tuple[Counter, Counter]:
    """Methods flagged per metric, and methods per greedy position that first flags them."""
    flagged, first = Counter(), Counter()
    for _file, _signature, values in iter_methods(read_json(path)):
        hits = [i for i, metric in enumerate(order) if values.get(metric, -1) >= thresholds[metric]]
        flagged.update(order[i] for i in hits)
        if hits:
            first[hits[0]] += 1
    return flagged, first


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("greedy", nargs="?", type=Path, default=DATA_DIR / "general" / "greedy_set_cover.json")
    parser.add_argument("--score", choices=SCORES, default="f3")
    args = parser.parse_args()

    general = DATA_DIR / "general"
    best = best_thresholds(read_json(general / "result_states.json"), args.score)
    order = [item["metric"] for item in read_json(args.greedy)["order"] if item["metric"] in best]
    thresholds = {metric: int(best[metric]) for metric in order}
    excluded = set(load_vulnerabilities(DATA_DIR / "arvo-projects")) - set(
        read_json(general / "vulnerable_functions.json")
    )
    paths = [path for case, path in metrics_files(DATA_DIR).items() if case not in excluded]

    flagged, first = Counter(), Counter()
    with ProcessPoolExecutor() as pool:
        for case_flagged, case_first in pool.map(_count, paths, [order] * len(paths), [thresholds] * len(paths)):
            flagged.update(case_flagged)
            first.update(case_first)

    rows, cumulative = [], 0
    print("Idx\tMetric\tThreshold\tMethods\tNewUnique\tCumulative")
    for index, metric in enumerate(order):
        cumulative += first[index]
        rows.append(
            {
                "metric": metric,
                "index": index,
                "threshold": thresholds[metric],
                "methods": flagged[metric],
                "new_unique": first[index],
                "cumulative_unique": cumulative,
            }
        )
        print(f"{index}\t{metric}\t{thresholds[metric]}\t{flagged[metric]}\t{first[index]}\t{cumulative}")
    write_json(
        general / f"{args.greedy.stem}_method_counts.json",
        {
            "greedy_source": str(args.greedy.resolve().relative_to(ROOT, walk_up=True)),
            "thresholds": thresholds,
            "metrics": rows,
            "total_unique_methods": cumulative,
        },
    )


if __name__ == "__main__":
    main()
