#!/usr/bin/env bash
# Runs benchmarks/bench.py in containers on this machine, one database at a time over TLS, with
# the databases, certificates and library build of the Rust repository's benchmarks
# (rust/benchmarks/databases.sh). Usage: benchmarks/run.sh [seconds] [repetitions]
#   RUNTIME=nerdctl  RUST_DIR=path (default: the rust submodule)  OUT=file
#   WORKERS="1 4 16 64"  MODE=processes|threads  DATABASES="PostgreSQL 19.0,MySQL 8.4,MariaDB 12.3.3"
#   SOAK=minutes (with WORKERS=one count, RATE=rounds a second per worker): the long run instead
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
seconds=${1:-3} repetitions=${2:-3} rt=${RUNTIME:-docker}
repo=$(pwd -W 2>/dev/null || pwd)
rustdir=$(cd "${RUST_DIR:-rust}" && (pwd -W 2>/dev/null || pwd))
rust=rust:1-bookworm net=pqca-bench pw=local-test-only here=$rustdir work=$rustdir/target/bench
out=${OUT:-benchmarks/results.csv}
image=pqca-bench-python
db=pqca-bench-db vault=pqca-bench-vault
clean() { "$rt" rm -f $db $vault >/dev/null 2>&1 || true; }
trap 'clean; "$rt" network rm $net >/dev/null 2>&1 || true' EXIT
clean
"$rt" network create $net >/dev/null 2>&1 || true
mkdir -p "$work"/{target,cargo,tls}
. "$rustdir/benchmarks/databases.sh"
(cd "$rustdir" && build bench)
# Python with cffi from requirements-test.txt (pinned, with hashes), once.
if ! "$rt" image inspect $image >/dev/null 2>&1; then
  "$rt" rm -f pqca-bench-python-build >/dev/null 2>&1 || true
  "$rt" run --name pqca-bench-python-build -v "$repo:/app:ro" python:3.14-slim-bookworm \
    pip install -q --no-cache-dir --require-hashes -r /app/requirements-test.txt >&2
  "$rt" commit pqca-bench-python-build $image >/dev/null && "$rt" rm pqca-bench-python-build >/dev/null
fi
[ -n "${SOAK:-}" ] || echo "database,language,keys,operation,workers,repetition,per_second,median_us,p95_us,p99_us,rss_kib" >"$out"
IFS=, read -r -a databases <<<"${DATABASES:-PostgreSQL 19.0,MySQL 8.4,MariaDB 12.3.3}"
for database in "${databases[@]}"; do
  clean
  (cd "$rustdir" && start "$database"; declare -p settings) > "$work/settings.sh"
  . <(grep '^declare' "$work/settings.sh")
  for n in $(seq 1 "$repetitions"); do
    echo "$database, repetition $n" >&2
    for workers in ${WORKERS:-1 4 16 64}; do
      pool=1; [ "${MODE:-processes}" = threads ] && pool=$workers
      "$rt" run --rm --name pqca-bench-client --network $net -v "$work/target:/target:ro" -v "$work/tls:/tls:ro" \
        -v "$repo:/app:ro" -w /app -e PQCA_LIBRARY=/target/release/libpqc_agility.so \
        "${settings[@]}" -e PQCA_DB_POOL_MAX=$pool -e MODE=${MODE:-processes} ${SOAK:+-e SOAK=$SOAK -e RATE=${RATE:-60}} \
        $image python -I benchmarks/bench.py "$database" "$seconds" "$n" "$workers" | tee -a "$out"
    done
    if [ -n "${SOAK:-}" ]; then break; fi # one long run
  done
done
