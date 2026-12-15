"""Write report.html into a results directory: the results as one self-contained page with charts and definitions.

    uv run helpers/report.py [DIR]   (default: data/general)

Sections whose input files are missing are left out, so older result directories such as result_data/* work too.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))  # helpers run as plain scripts

from modules import DATA_DIR
from modules.report import write_report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dir", nargs="?", type=Path, default=DATA_DIR / "general", help="results directory")
    args = parser.parse_args()
    if not args.dir.is_dir():
        parser.error(f"{args.dir} is not a directory")
    print(write_report(args.dir))


if __name__ == "__main__":
    main()
