"""Live view of a running pipeline at http://localhost:<port>: progress, the cases in work and the results so far.

Live keeps the state of every case and serves live.html, which asks for it every two seconds. A process of its own adds
each finished case to the interim results, so data/general/ and its report.html are at most a minute behind.
"""

import json
import logging
import multiprocessing
import queue
import signal
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .calculate_metrics import metrics_path
from .calculate_results import Analysis, load_vulnerabilities, scan_case
from .report import write_report

PAGE = Path(__file__).with_suffix(".html")
REFRESH = 60  # seconds between two updates of the interim results


class Live:
    """State of every case: waiting, running (in a stage such as "build"), done or failed (no metrics)."""

    def __init__(self, cases: list[str], waiting: set[str], data_dir: Path):
        self.data_dir = data_dir
        self._lock = threading.Lock()
        self._states = {case: "w" if case in waiting else "d" for case in cases}
        self._running: dict[str, tuple[str, float]] = {}  # case -> stage, when the case started
        self._started, self._finished = time.monotonic(), 0
        self._results = self._collector = None

    def stage(self, case: str, stage: str) -> None:
        with self._lock:
            self._states[case] = "r"
            self._running[case] = stage, self._running.get(case, (None, time.monotonic()))[1]

    def end(self, case: str, *, measured: bool) -> None:
        with self._lock:
            self._states[case] = "d" if measured else "f"
            self._running.pop(case, None)
            self._finished += 1
        if measured and self._results:
            self._results.put(case)

    def status(self) -> dict:
        ranking = self.data_dir / "general" / "budget_ranking.json"
        with self._lock:
            now, states = time.monotonic(), "".join(self._states.values())
            hours = (now - self._started) / 3600
            left = len(states) - states.count("d") - states.count("f")
            return {
                "states": states,
                "running": [
                    {"case": case, "stage": stage, "seconds": round(now - since)}
                    for case, (stage, since) in self._running.items()
                ],
                "per_hour": self._finished / hours if self._finished else None,
                "hours_left": hours / self._finished * left if self._finished else None,
                "results": ranking.stat().st_mtime if ranking.exists() else None,
            }

    def progress(self) -> str:
        status = self.status()
        ended = len(status["states"]) - status["states"].count("w") - status["states"].count("r")
        hours = f", about {status['hours_left']:.1f} h left" if status["hours_left"] is not None else ""
        return f"{ended} of {len(status['states'])} cases{hours}"

    def start(self, port: int, setup_logging=None) -> None:
        """Serve the page on this computer only and start to collect the results in a process with `setup_logging`."""
        context = multiprocessing.get_context("spawn")
        self._results = context.Queue()
        self._results.cancel_join_thread()  # entries that nobody reads any more must not keep the program from ending
        for case, state in self._states.items():
            if state == "d":  # measured by an earlier run
                self._results.put(case)
        self._collector = context.Process(
            target=collect_results, args=(self._results, self.data_dir, setup_logging), daemon=True
        )
        self._collector.start()
        try:
            server = ThreadingHTTPServer(("127.0.0.1", port), self._handler())
        except OSError:  # in use
            server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        logging.info("Live view: http://localhost:%d", server.server_port)

    def stop_results(self) -> None:
        """End the interim results, so that they do not get in the way of the final ones."""
        if self._collector:
            self._collector.terminate()
            self._collector.join()
            self._results = None

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        general = self.data_dir / "general"
        routes = {
            "/": ("text/html", PAGE.read_bytes),
            "/cases.json": ("application/json", lambda: json.dumps(list(self._states)).encode()),
            "/status.json": ("application/json", lambda: json.dumps(self.status()).encode()),
            "/results.json": ("application/json", (general / "budget_ranking.json").read_bytes),
            "/report.html": ("text/html", (general / "report.html").read_bytes),
        }

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                content_type, read = routes.get(self.path.partition("?")[0], (None, None))
                try:
                    body = read() if read else None
                except FileNotFoundError:  # no results yet
                    body = None
                if body is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", f"{content_type}; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:  # not every request into the log of the run
                pass

        return Handler


def collect_results(cases, data_dir: Path, setup_logging=None) -> None:
    """Add every case that arrives in the queue `cases` to the interim results; runs in a process of its own."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C is handled by the main process
    if setup_logging:
        setup_logging()
        logging.getLogger().setLevel(logging.WARNING)  # not every update into the log of the run
    analysis = Analysis(load_vulnerabilities(data_dir / "arvo-projects"))
    written, new = None, False
    while multiprocessing.parent_process().is_alive():  # a killed run cannot end this process
        try:
            case = cases.get(timeout=REFRESH)
        except queue.Empty:
            case = ""
        try:
            if case:
                analysis.add(case, scan_case(metrics_path(data_dir, case), analysis.vulnerabilities.get(case)))
                new = True
            due = cases.empty() if written is None else time.monotonic() - written >= REFRESH
            if due and new and analysis.vulnerable:
                analysis.write(data_dir / "general", plots=False)
                write_report(data_dir / "general")
                written, new = time.monotonic(), False
        except Exception:  # the interim results must never disturb the run
            logging.exception("Interim results failed at %s", case or "the update")
