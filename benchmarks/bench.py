"""Measures Engine operations through this package, as pqc-agility-rust/benchmarks/run.sh does for
the C library: the same field (20 bytes, "sensitive, searchable"), the same two sets of algorithms,
and the same output columns, plus the highest resident memory of a worker in KiB.

Use benchmarks/run.sh, which starts the database. Arguments: database name for the output, seconds
per measurement, repetition number, workers. MODE=processes (default: one process per worker, each
with its own engine, as with Gunicorn or uWSGI) or MODE=threads (one engine shared by threads).
Connection settings: PQCA_PROV_* and PQCA_DB_*, as for the library; PQCA_LIBRARY is the library.
SOAK=minutes instead runs one round (protect, search, open, checked) per worker at RATE rounds a
second for that long, and prints each worker's memory once a minute.
"""

import json
import multiprocessing as mp
import os
import sys
import threading
import time
import uuid

# This checkout's package (run with python -I, which ignores PYTHONPATH).
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from pqc_agility import Actor, Engine, PqcaError, Provisioning  # noqa: E402

PLAIN = b"jane.doe@example.com"
WARM_UP = 0.5
SETS = [("shared_key", None, "HMAC-SHA512"), ("public_key_envelope", "X25519MLKEM768", "ML-DSA-65")]
OPERATIONS = [
    ("shared_key", "protect"), ("shared_key", "open"), ("shared_key", "search"),
    ("public_key_envelope", "protect"), ("public_key_envelope", "open"),
]


def config(kind: str, prefix: str, **more) -> dict:
    return {"config_version": 1, "profile": "development", "io": "rust",
            "crypto": {"core_providers": ["aws-lc"]},
            "database": {"kind": kind, "env_prefix": prefix},
            "secrets": {"kind": "dev_database"}, **more}


def rss_kib() -> int:
    """Resident memory now, from /proc (Linux)."""
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0


def one_worker(cfg: dict, org: str, column: str, operation: str, worker: int, lasting: float,
               start_at: float, engine=None):
    """Runs one operation until the time is up; returns sorted microseconds and memory in KiB."""
    own = engine is None
    if own:
        engine = Engine(cfg)
    pk = [str(worker)]
    stored = engine.protect_field("customers", column, pk, PLAIN, org_id=org)
    if operation == "protect":
        run = lambda: engine.protect_field("customers", column, pk, PLAIN, org_id=org)
    elif operation == "open":
        def run():
            assert engine.open_field("customers", column, pk, stored) == PLAIN
    else:
        run = lambda: engine.blind_index_query("customers", column, "jane.doe@example.com", org_id=org)
    while time.time() < start_at:
        time.sleep(0.001)
    samples = []
    start = time.perf_counter()
    while (now := time.perf_counter()) - start < WARM_UP + lasting:
        run()
        took = time.perf_counter() - now
        if now - start >= WARM_UP:
            samples.append(took * 1e6)
    memory = rss_kib()
    if own:
        engine.close()
    return samples, memory


def process_worker(args, queue):
    queue.put(one_worker(*args))


def measure(cfg, org, column, operation, workers, lasting, mode):
    start_at = time.time() + (2.0 if mode == "processes" else 0.2)
    results = []
    if mode == "processes":
        ctx = mp.get_context("spawn")  # nothing inherited: each process opens its own engine
        queue = ctx.Queue()
        procs = [ctx.Process(target=process_worker,
                             args=((cfg, org, column, operation, w, lasting, start_at), queue))
                 for w in range(workers)]
        for p in procs:
            p.start()
        results = [queue.get() for _ in procs]
        for p in procs:
            p.join()
    else:
        engine = Engine(cfg)
        lock = threading.Lock()

        def thread_worker(w):
            r = one_worker(cfg, org, column, operation, w, lasting, start_at, engine)
            with lock:
                results.append(r)
        threads = [threading.Thread(target=thread_worker, args=(w,)) for w in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        engine.close()
    samples = sorted(s for r, _ in results for s in r)
    return len(samples) / lasting, samples, max(m for _, m in results)


def soak(cfg, org, workers, minutes, rate):
    """Each worker process: rounds at `rate` a second; one line a minute per worker."""
    ctx = mp.get_context("spawn")
    procs = [ctx.Process(target=soak_worker, args=(cfg, org, w, minutes, rate)) for w in range(workers)]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    return all(p.exitcode == 0 for p in procs)


def soak_worker(cfg, org, worker, minutes, rate):
    engine = Engine(cfg)
    column = SETS[worker % 2][0]
    pk = [f"soak-{worker}"]
    begin = time.monotonic()
    rounds = errors = 0
    for minute in range(1, minutes + 1):
        times = []
        while time.monotonic() - begin < minute * 60:
            t = time.perf_counter()
            try:
                stored = engine.protect_field("customers", column, pk, PLAIN, org_id=org)
                found = engine.blind_index_query("customers", column, "jane.doe@example.com", org_id=org)
                assert found, "search returned nothing"
                assert engine.open_field("customers", column, pk, stored) == PLAIN, "wrong value"
                rounds += 1
            except AssertionError:
                raise
            except Exception:  # noqa: BLE001 - counted, as in the Rust soak run
                errors += 1
            took = time.perf_counter() - t
            times.append(took * 1e3)
            time.sleep(max(0.0, 1 / rate - took))
        times.sort()
        print(f"soak,{worker},{column},{minute},{rounds},{errors},{times[len(times) // 2]:.2f},"
              f"{times[len(times) * 99 // 100]:.2f},{rss_kib()}", flush=True)
    engine.close()


def failures(cfg, org, seconds, rate):
    """FAILURES=seconds: rounds (protect, open, checked) in one process at RATE a second while
    pqc-agility-rust/benchmarks/failures.sh breaks the database; once a second: correct and failed
    rounds, the failure reasons (PqcaError.reason), the slowest round in ms, memory in KiB.
    PQCA_BENCH_PHASE names a file holding the current fault, copied into each line."""
    engine = Engine(cfg)
    begin, n = time.monotonic(), 0
    for second in range(1, seconds + 1):
        ok, reasons, slowest = 0, {}, 0.0
        while time.monotonic() - begin < second:
            t = time.monotonic()
            column = SETS[n % 2][0]
            pk = [f"failures-{n}"]
            n += 1
            try:
                stored = engine.protect_field("customers", column, pk, PLAIN, org_id=org)
                if engine.open_field("customers", column, pk, stored) != PLAIN:
                    raise AssertionError("wrong value")
                ok += 1
            except PqcaError as e:
                reasons[e.reason] = reasons.get(e.reason, 0) + 1
            took = time.monotonic() - t
            slowest = max(slowest, took * 1e3)
            time.sleep(max(0.0, 1 / rate - took))
        listed = ";".join(f"{r}:{c}" for r, c in reasons.items())
        phase = ""
        if os.environ.get("PQCA_BENCH_PHASE"):
            try:
                with open(os.environ["PQCA_BENCH_PHASE"]) as f:
                    phase = f.read().strip()
            except OSError:
                pass
        print(f"{second},{phase},{ok},{sum(reasons.values())},{listed},{slowest:.0f},{rss_kib()}", flush=True)
    engine.close()


def main():
    database, lasting, repetition, workers = sys.argv[1], float(sys.argv[2]), sys.argv[3], int(sys.argv[4])
    mode = os.environ.get("MODE", "processes")
    kind = "postgresql" if database.startswith("PostgreSQL") else "mysql"
    org = str(uuid.uuid4())
    service = f"bench-{uuid.uuid4()}"
    actor = Actor(actor_id=str(uuid.uuid4()), correlation_id=str(uuid.uuid4()), request_ref="BENCH")
    with Provisioning(config(kind, "PQCA_PROV", provisioning={"enforce_policy": False})) as prov:
        for column, kem, signature in SETS:
            prov.add_key_version(column, actor, org_id=org, encryption_algorithm="AES-256-CTR",
                                 ds_algorithm=signature, kem_algorithm=kem,
                                 blind_index_algorithm="HMAC-SHA512")
            prov.upsert_field_policy(actor, service_name=service, table_name="customers",
                                     column_name=column, classification="sensitive_searchable",
                                     key_label=column, blind_index_mode="standalone",
                                     normalization_rule="nfc_trim_lower")
    cfg = config(kind, "PQCA_DB", service_name=service)
    if os.environ.get("FAILURES"):
        failures(cfg, org, int(os.environ["FAILURES"]), float(os.environ.get("RATE", "50")))
        return
    if os.environ.get("SOAK"):
        ok = soak(cfg, org, workers, int(os.environ["SOAK"]), float(os.environ.get("RATE", "60")))
        sys.exit(0 if ok else 1)
    language = f"Python {sys.version.split()[0]} ({mode})"
    for column, operation in OPERATIONS:
        rate, us, memory = measure(cfg, org, column, operation, workers, lasting, mode)
        at = lambda p: us[(len(us) - 1) * p // 100]
        print(f"{database},{language},{column},{operation},{workers},{repetition},{rate:.0f},"
              f"{at(50):.0f},{at(95):.0f},{at(99):.0f},{memory}", flush=True)


if __name__ == "__main__":
    main()
