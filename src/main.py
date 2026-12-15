"""Run the CVulnPredictor pipeline end to end.

1. Project preparation: download arvo.db and libclang (only when missing).
2. ARVO data extraction: one JSON per project with its crashes and their code locations.
3. OSS project extraction: sources, system headers and build directory of every case from its ARVO image.
4. Metric calculation: product and process metrics of every function, one process per case.
5. Result analysis: timing statistics, threshold sweep, best thresholds, overlaps and plots.

Every step skips work that is already done, so an interrupted run can simply be restarted.
"""

import argparse
import logging
import os
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from modules import (
    DATA_DIR,
    ROOT,
    calculate_metrics,
    calculate_results,
    prepare_projects,
    read_json,
    retrieve_arvo_table_data,
    write_json,
)
from modules.get_projects import process_arvo_projects

REPOSITORIES_DIR = ROOT / "repositories"
LOG_DIR = ROOT / "logs"


def setup_logging() -> None:
    """Console, logs/app.log and logs/errors.log (errors only); also used to initialise worker processes."""
    LOG_DIR.mkdir(exist_ok=True)
    errors = logging.FileHandler(LOG_DIR / "errors.log", encoding="utf-8")
    errors.setLevel(logging.ERROR)
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="[%(processName)s] %(asctime)s %(levelname)s %(module)s:%(lineno)d: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=[logging.StreamHandler(), logging.FileHandler(LOG_DIR / "app.log", encoding="utf-8"), errors],
        force=True,
    )


def run_metrics(llvm_dir: Path, workers: int, filter_system_macros: bool) -> None:
    """Calculate the metrics of every extracted case (repositories/<project>_<localID>/<project>/)."""
    cases = sorted(p for p in REPOSITORIES_DIR.glob("*_*") if (p / p.name.rpartition("_")[0]).is_dir())
    logging.info("Calculating metrics for %d cases with %d workers", len(cases), workers)
    failed = 0
    with ProcessPoolExecutor(max_workers=workers, initializer=setup_logging) as pool:
        futures = {
            pool.submit(
                calculate_metrics.run, case, llvm_dir, DATA_DIR, filter_system_macros=filter_system_macros
            ): case
            for case in cases
        }
        for future in as_completed(futures):
            if (error := future.exception()) is not None:
                failed += 1
                logging.error("Metric calculation failed for %s", futures[future].name, exc_info=error)
    logging.info("Metric calculation finished: %d cases, %d failed", len(cases), failed)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--workers", type=int, default=os.cpu_count(), help="parallel metric processes (default: CPUs)")
    parser.add_argument(
        "--with-system-macros",
        action="store_true",
        help="also count nodes from system headers and system-macro expansions (as in result_data/with_system_makros)",
    )
    args = parser.parse_args()
    setup_logging()
    started = time.perf_counter()
    try:
        arvo_db = ROOT / "arvo.db"
        prepare_projects.get_arvo_table(arvo_db)
        llvm_dir = prepare_projects.get_clang_dependencies(ROOT / "toolchain")
        retrieve_arvo_table_data.export_per_project_crashes(arvo_db, DATA_DIR / "arvo-projects")
        process_arvo_projects(DATA_DIR / "arvo-projects", REPOSITORIES_DIR)
        run_metrics(llvm_dir, args.workers, filter_system_macros=not args.with_system_macros)
        calculate_results.calculate_time_stats(DATA_DIR / "times", DATA_DIR / "general" / "times_summary.json")
        calculate_results.calculate_results(DATA_DIR)
    finally:
        runtimes = DATA_DIR / "times" / "main.json"
        write_json(runtimes, [*(read_json(runtimes) if runtimes.exists() else []), time.perf_counter() - started])


if __name__ == "__main__":
    main()
