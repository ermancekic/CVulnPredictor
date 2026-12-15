"""Vulnerabilities found by exactly one metric, with every metric at its best threshold for a score.

    uv run helpers/print_unique_vulns.py [--score {lift,f1,f2,f3}] [--metrics NAME ...]

Reads data/general/result_states.json and vulnerable_functions.json, writes data/general/unique_<score>_vulns.json.
"""

import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))  # helpers run as plain scripts

from modules import DATA_DIR, read_json, write_json
from modules.calculate_results import SCORES, best_thresholds, found_by_metric


def unique_vulnerabilities(vulnerable: dict, thresholds: dict[str, str]) -> dict[str, dict]:
    found = found_by_metric(vulnerable, thresholds)
    finders = Counter(case for cases in found.values() for case in cases)
    result = {}
    for metric in sorted(found):
        unique = sorted(case for case in found[metric] if finders[case] == 1)
        result[metric] = {
            "threshold": thresholds[metric],
            "found_vulns": len(found[metric]),
            "unique_vulns": len(unique),
            "unique_ids": unique,
        }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--score", choices=SCORES, default="f3")
    parser.add_argument("--metrics", nargs="+", help="compare only these metrics (default: all)")
    args = parser.parse_args()

    general = DATA_DIR / "general"
    thresholds = best_thresholds(read_json(general / "result_states.json"), args.score)
    if args.metrics:
        thresholds = {metric: thresholds[metric] for metric in args.metrics}
    result = unique_vulnerabilities(read_json(general / "vulnerable_functions.json"), thresholds)

    print("Metric\tThreshold\tFound\tUnique")
    for metric, entry in result.items():
        print(f"{metric}\t{entry['threshold']}\t{entry['found_vulns']}\t{entry['unique_vulns']}")
    write_json(general / f"unique_{args.score}_vulns.json", result)


if __name__ == "__main__":
    main()
