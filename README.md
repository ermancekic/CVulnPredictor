<p align="center">
  <img src="Logo.png" alt="CVulnPredictor logo" width="200">
</p>

<h1 align="center">CVulnPredictor</h1>

<p align="center">
  Which software metrics lead a directed fuzzer to vulnerable code?<br>
  The pipeline of my Bachelor's thesis, evaluated on the reproducible OSS-Fuzz vulnerabilities of ARVO.
</p>

<p align="center">
  <a href="https://www.python.org"><img alt="Python 3.12 or newer" src="https://img.shields.io/badge/Python-3.12%2B-2f9a5c"></a>
  <a href="https://clang.llvm.org"><img alt="libclang 22.1.8" src="https://img.shields.io/badge/libclang-22.1.8-2a5ea8"></a>
  <a href="https://docs.astral.sh/uv/"><img alt="uv" src="https://img.shields.io/badge/uv-e0638d"></a>
</p>

<p align="center">
  <a href="https://github.com/n132/ARVO-Meta"><img alt="ARVO" src="https://img.shields.io/badge/ARVO-b0683f"></a>
  <a href="https://google.github.io/oss-fuzz/"><img alt="OSS-Fuzz" src="https://img.shields.io/badge/OSS--Fuzz-b0683f"></a>
  <a href="https://www.docker.com"><img alt="Docker" src="https://img.shields.io/badge/Docker-6e7199"></a>
  <a href="https://numpy.org"><img alt="NumPy" src="https://img.shields.io/badge/NumPy-6e7199"></a>
  <a href="https://matplotlib.org"><img alt="Matplotlib" src="https://img.shields.io/badge/Matplotlib-6e7199"></a>
</p>

## Pipeline

1. **Preparation**: downloads the newest `arvo.db` and libclang.
2. **ARVO data**: one JSON per project with its crashes and the code location of each.
3. **Cases**: for each case in parallel, runs `arvo compile` in its Docker image, copies the sources, the C and C++
   headers and `/work` without binaries, computes 25 product metrics per function and 7 git process metrics per file (see
   [docs/Metrics.md](docs/Metrics.md)) and deletes the copy and the image again. Cases that crash outside
   `/src/<project>`, e.g. in a library next to the project, are skipped.
4. **Results**: matches every vulnerability to its function and compares the metrics at the same fuzzing budget, project
   by project and against lines of code. Also reports precision, recall, lift and F1–F50 per threshold, the overlap
   between metrics, timings, plots and an interactive HTML report.

Every step skips work that is already done, so a stopped run can simply be restarted.

## Start

Requires [uv](https://docs.astral.sh/uv/), `git`, `curl` and `docker` on Linux (x86-64, ARM64) or macOS (ARM64).

```bash
uv run src/main.py                       # 4 cases at a time
uv run src/main.py --workers 16          # more cases at a time, each waits for 20 GB of free disk
uv run src/main.py --keep-repositories   # keep the extracted sources, e.g. to recompute metrics without Docker
uv run src/main.py --with-system-macros  # also count code from system headers and their macros
uv run src/main.py --results-only        # report on the cases measured so far, also during a run
```

While it runs, <http://localhost:8765> shows the progress, the time left and the results so far. On a server, reach it
with `ssh -L 8765:localhost:8765 <server>` and start the pipeline in `tmux`: closing the SSH connection would end it.

Only the cases in progress are on disk. A new case waits until 20 GB are free for it and for each running case, so a
small disk makes the run slower; only a few images are larger (LibreOffice: 26 GB compressed). Docker Hub allows 100 anonymous image pulls per hour, `docker login` raises the limit.
`arvo.db` is downloaded once; delete it to switch to a newer ARVO release.

Results land in `data/general/` (open `report.html` for the overview), logs in `logs/`. Finished cases are not
recomputed. A run therefore stops if those in `data/metrics/` were measured with another `--with-system-macros` setting
or an older version of the metrics: use a separate checkout or delete the folder.

## Further analyses

```bash
uv run helpers/greedy_set_cover.py               # metric order by newly found vulnerabilities
uv run helpers/print_covered_methods_of_set.py   # methods flagged along that order
uv run helpers/print_unique_vulns.py --score f3  # vulnerabilities only one metric finds
uv run helpers/print_ast.py FILE.c               # the AST as the metrics see it
uv run helpers/report.py result_data/with_system_makros  # report.html for another results directory
```

## Tests

```bash
uv run pytest
```

The tests of the metrics need the headers of the C library on Linux (`libc6-dev`) and Xcode's command line tools on macOS.

The results of the thesis are in `result_data/`, each with its `report.html`.

## License

[MIT](LICENSE), except for `src/clang/`: it holds the libclang Python bindings of LLVM 22.1.8 (Apache-2.0 WITH LLVM-exception).
