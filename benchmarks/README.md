# Benchmarks

How fast this package protects, opens, and searches fields with PostgreSQL, MySQL, and MariaDB, how much memory a worker uses, and whether that memory stays level. The same field, algorithms, and databases (over TLS) as the [Rust library's benchmarks](https://github.com/pqc-agility/pqc-agility-rust/tree/main/benchmarks), so the numbers compare.

```bash
benchmarks/run.sh                          # about 20 minutes; needs Docker (or RUNTIME=nerdctl) and Bash
MODE=threads benchmarks/run.sh             # threads sharing one Engine instead of processes
SOAK=30 WORKERS=8 RATE=60 DATABASES="PostgreSQL 19.0" benchmarks/run.sh   # 30 minutes, memory once a minute
benchmarks/memcheck.sh                     # the tests and the benchmark under Valgrind, about 15 minutes
```

`run.sh` uses the Rust repository in the `rust` submodule (or `RUST_DIR`) to build the library and start the databases. It uses only containers whose names start with `pqca-bench`.

## What is measured

- `bench.py`: the same five measurements as the Rust benchmark (shared key: protect, open, search; public-key envelope: protect, open), each for 3 seconds after 0.5 seconds of warm-up, 3 times.
- **Processes** (default, as with Gunicorn or uWSGI workers): one process per worker, each with its own `Engine` and one database connection. **Threads** (`MODE=threads`): one `Engine` shared by the threads, with one connection per thread.
- The columns of `results.csv`: database, language, keys, operation, workers, repetition, operations per second, median, 95% and 99% in microseconds, and the highest resident memory of a worker in KiB.

## The results

24 December 2026, version `0.1.0-beta.5` of the library (commit `fbafb04`), Python 3.14.11 and cffi 2.0.0, on an AMD Ryzen 7 250 (8 cores), Windows 11, with containers in Rancher Desktop sharing 8 virtual CPUs.

Compared with the Rust library on the same computer and databases (its `results-beta.5.csv`):

| Workers | Processes, compared with Rust | Threads in one process (PostgreSQL), compared with Rust |
| :--- | :--- | :--- |
| 1 to 4 | 4 to 15% fewer operations a second | 1 to 22% fewer |
| 16 to 64 | 4 to 36% fewer | 16 to 75% fewer |

- **Use processes to scale.** Python runs one thread at a time, so threads sharing an engine level off at about 6,000 to 9,000 operations a second, whatever their number. Up to about 4 threads they are as fast as processes.
- **Memory:** 26 to 32 MB per process, level from the first minute.
- With 16 or more workers the 8 CPUs are busy, and Python's own work per call (building the request, reading the answer) shows; with fewer, the time is mostly the database's.

## A long run: `soak.csv`

`SOAK=30 WORKERS=8 RATE=60`, PostgreSQL 19.0, at the same time as the PHP package's run against the same database: each of 8 processes did 60 rounds a second (protect, search, open, with both results checked), half with each set of algorithms.

- **856,214 correct rounds, no errors** in 30 minutes. Median of a round 2.80 ms; the 99% time between 3.4 and 6.2 ms in every minute.
- **Memory level:** 25.2 to 25.6 MB per process from minute 1 to minute 30; no growth after minute 5.

## Under Valgrind: `memcheck.sh`

The handle tests (use after close, closing while other threads call, forked children), the tests with PostgreSQL, and two seconds of the benchmark with 4 threads, under Valgrind memcheck, with `PYTHONMALLOC=malloc`. `valgrind_check.py` (Rust repository) fails on any invalid read or write, use of freed or uninitialised memory, or bad free in the library, and on memory it definitely loses in the main process.

24 December 2026: **no invalid access and no leak in the main processes.** The only reports in the library come from the fork tests' children, which end with `os._exit()` and so free nothing: aws-lc's random generator state of each thread (192 bytes), and what another thread of the parent was using at the moment of the fork. The parent processes lost 0 bytes.

## When something fails: `failures.csv`

`FAILURES=seconds` runs rounds (protect, open, checked) in one process at `RATE` a second (50) and prints once a second the correct and failed rounds and the failure reasons. Run it from the Rust repository, which breaks the database while it runs: `BINDING=python BINDING_DIR=../pqc-agility-python RUNTIME=nerdctl benchmarks/failures.sh` (PostgreSQL 19.0 behind Toxiproxy; the library's timeout 2 s).

24 December 2026: with the database frozen for 10 s, unreachable for 10 s, and holding connections without an answer for 10 s, every failure reached the application as `PqcaError` (its `reason`) with the reason `store_unavailable`, within 3.2 s; the rounds were correct again within 1 s after each fault; memory stayed at 25 to 26 MB. No wrong value. The same faults with the Rust library, and many more: the Rust repository's [benchmarks](https://github.com/pqc-agility/pqc-agility-rust/tree/main/benchmarks).
