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

1. **Preparation**: downloads `arvo.db` and libclang.
2. **ARVO data**: one JSON per project with its crashes and the code location of each.
3. **Projects**: runs `arvo compile` in the Docker image of every case and copies the sources, `/usr/include` and
   `/work` to `repositories/`.
4. **Metrics**: 16 product metrics per function and 4 git process metrics per file, see
   [docs/Metrics.md](docs/Metrics.md).
5. **Results**: matches every vulnerability to its function and reports coverage, precision, recall, lift and
   F1–F3 per threshold, the best thresholds, the overlap between metrics, timings and plots.

Every step skips work that is already done, so a stopped run can simply be restarted.

## Start

Requires [uv](https://docs.astral.sh/uv/), `git`, `curl` and `docker` on Linux (x86-64, ARM64) or macOS (ARM64).

```bash
uv run src/main.py                       # metric step on all CPUs
uv run src/main.py --workers 16
uv run src/main.py --with-system-macros  # also count code from system headers and their macros
```

Results land in `data/general/`, logs in `logs/`. Finished cases are not recomputed, so use a separate checkout for
each `--with-system-macros` setting.

## Further analyses

```bash
uv run helpers/greedy_set_cover.py               # metric order by newly found vulnerabilities
uv run helpers/print_covered_methods_of_set.py   # methods flagged along that order
uv run helpers/print_unique_vulns.py --score f3  # vulnerabilities only one metric finds
uv run helpers/print_ast.py FILE.c               # the AST as the metrics see it
```

## Tests

```bash
uv run pytest
```

The results of the thesis are in `result_data/`. `src/clang/` holds the libclang Python bindings of LLVM 22.1.8
(Apache-2.0 WITH LLVM-exception).
