"""Run the CVulnPredictor pipeline end to end.

1. Project preparation: download the newest arvo.db and libclang (only when missing).
2. ARVO data extraction: one JSON per project with its crashes and their code locations.
3. Per case and in parallel: extract the case from its ARVO image, calculate its metrics and delete the extracted
   files again, so the disk only ever holds the cases in progress.
4. Result analysis: timing statistics, threshold sweep, best thresholds, overlaps, plots and report.html.

Every step skips work that is already done, so an interrupted run can simply be restarted.
"""

import argparse
import logging
import multiprocessing
import os
import shutil
import threading
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

from modules import (
    DATA_DIR,
    ROOT,
    calculate_metrics,
    calculate_results,
    get_projects,
    prepare_projects,
    read_json,
    report,
    retrieve_arvo_table_data,
    write_json,
)

REPOSITORIES_DIR = ROOT / "repositories"
LOG_DIR = ROOT / "logs"
DISK_RESERVE = 20 * 2**30  # free bytes per case in progress that a new extraction waits for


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


def free_disk() -> int:
    """Free bytes on the system disk, where Docker keeps its images, and on the disk of repositories/."""
    return min(shutil.disk_usage(path).free for path in ("/", REPOSITORIES_DIR))


def load_cases(projects_dir: Path) -> list[tuple[str, int]]:
    """(project, localID) of every crash located in /src/<project>.

    Only these sources are measured, so a crash elsewhere, e.g. in a library next to the project, has no function to
    be matched to.
    """
    crashes = [(path.stem, crash) for path in sorted(projects_dir.glob("*.json")) for crash in read_json(path)]
    cases = [(p, int(crash["localID"])) for p, crash in crashes if crash["location"]["file"].startswith(f"/{p}/")]
    logging.info("%d of %d crashes are located in the sources of their project", len(cases), len(crashes))
    return cases


def process_cases(cases, llvm_dir: Path, workers: int, *, filter_system_macros: bool, keep: bool) -> None:
    """Extract and measure every case without metrics; at most `workers` cases are in progress at once."""
    REPOSITORIES_DIR.mkdir(exist_ok=True)
    todo = [(p, i) for p, i in cases if not calculate_metrics.metrics_path(DATA_DIR, f"{p}_{i}").exists()]
    logging.info("%d of %d cases need metrics, using %d workers", len(todo), len(cases), workers)
    disk, active, stopped = threading.Condition(), 0, False
    spawn = multiprocessing.get_context("spawn")  # forking would copy the locks the other threads hold

    def handle(project: str, local_id: int) -> bool:
        nonlocal active
        with disk:  # a new extraction waits for free disk space, unless nothing else is running
            while active and not stopped and free_disk() < DISK_RESERVE * (active + 1):
                disk.wait(timeout=60)
            if stopped:
                return False
            active += 1
        case_dir = REPOSITORIES_DIR / f"{project}_{local_id}"
        try:
            get_projects.extract(project, local_id, REPOSITORIES_DIR)
            if (case_dir / get_projects.MARKER).exists():
                with ProcessPoolExecutor(1, spawn, setup_logging) as pool:  # a crash of libclang costs only this case
                    pool.submit(
                        calculate_metrics.run, case_dir, llvm_dir, DATA_DIR, filter_system_macros=filter_system_macros
                    ).result()
        except Exception:
            logging.exception("Case %s failed", case_dir.name)
        finally:
            if not keep:
                shutil.rmtree(case_dir, ignore_errors=True)
            with disk:
                active -= 1
                disk.notify_all()
        return calculate_metrics.metrics_path(DATA_DIR, case_dir.name).exists()

    with ThreadPoolExecutor(workers) as threads:
        try:
            done = sum(threads.map(lambda case: handle(*case), todo))
        except KeyboardInterrupt:
            with disk:  # cases still waiting for disk space must not start any more
                stopped = True
                disk.notify_all()
            raise
    logging.info("Metrics calculated for %d of %d cases", done, len(todo))


def analyse(workers: int) -> None:
    """Evaluate all cases in data/metrics and write the results and report.html to data/general."""
    calculate_results.calculate_time_stats(DATA_DIR / "times", DATA_DIR / "general" / "times_summary.json")
    calculate_results.calculate_results(DATA_DIR, workers=workers)
    report.write_report(DATA_DIR / "general")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--workers", type=int, default=4, help="cases processed in parallel, each waits for 20 GB of disk (default: 4)"
    )
    parser.add_argument(
        "--keep-repositories",
        action="store_true",
        help="keep the extracted sources, e.g. to recompute metrics later without Docker",
    )
    parser.add_argument(
        "--with-system-macros",
        action="store_true",
        help="also count nodes from system headers and system-macro expansions (as in result_data/with_system_makros)",
    )
    parser.add_argument(
        "--results-only",
        action="store_true",
        help="only analyse the cases measured so far and write report.html, also while another run is measuring",
    )
    args = parser.parse_args()
    setup_logging()
    if args.results_only:
        analyse(args.workers)
        return
    started = time.perf_counter()
    try:
        arvo_db = ROOT / "arvo.db"
        prepare_projects.get_arvo_table(arvo_db)
        llvm_dir = prepare_projects.get_clang_dependencies(ROOT / "toolchain")
        retrieve_arvo_table_data.export_per_project_crashes(arvo_db, DATA_DIR / "arvo-projects")
        process_cases(
            load_cases(DATA_DIR / "arvo-projects"),
            llvm_dir,
            args.workers,
            filter_system_macros=not args.with_system_macros,
            keep=args.keep_repositories,
        )
        analyse(args.workers)
    finally:
        runtimes = DATA_DIR / "times" / "main.json"
        write_json(runtimes, [*(read_json(runtimes) if runtimes.exists() else []), time.perf_counter() - started])


if __name__ == "__main__":
    main()
