#!/usr/bin/env bash
# Runs the framework tests: FastAPI under Uvicorn (2 worker processes), Django under Gunicorn
# (3 sync workers, then 2 workers with 4 threads each and --preload, where the application is
# imported before the fork). Each server answers 400 requests, 16 at a time, from several
# processes. With PostgreSQL (PQCA_TEST_PG_HOST, PQCA_TEST_PG_PORT, PQCA_TEST_PG_CA_FILE), every
# request also protects and opens a field with Engine, as its own database user.
#
# Needs PQCA_LIBRARY and the packages of requirements-frameworks.txt (PYTHON picks the interpreter).
#   PQCA_LIBRARY=rust/target/debug/libpqc_agility.so integration/run.sh
set -euo pipefail
cd "$(dirname "$0")"
py=${PYTHON:-python3}
export PYTHONPATH="$PWD:$PWD/../src"
: "${PQCA_LIBRARY:?set PQCA_LIBRARY to the built native library}"

if [ -n "${PQCA_TEST_PG_HOST:-}" ]; then
  for role in POL:pqca_pol:pol PROV:pqca_prov:prov DB:pqca_rt:rt; do
    IFS=: read -r prefix user word <<<"$role"
    for setting in HOST=$PQCA_TEST_PG_HOST PORT=$PQCA_TEST_PG_PORT USER=$user PASSWORD=$word-test-only \
      CA_FILE=$PQCA_TEST_PG_CA_FILE APP_SCHEMA=app_service_example ACTOR_ID=0190f1a2-0000-7000-8000-000000000001; do
      export "PQCA_${prefix}_${setting}"
    done
  done
  PQCA_IT_ORG=$("$py" setup_fields.py)
  export PQCA_IT_ORG
  echo "field policy ready for tenant $PQCA_IT_ORG"
fi

server=""
stop() { [ -n "$server" ] && kill "$server" 2>/dev/null && wait "$server" 2>/dev/null; server=""; }
trap stop EXIT
start() {
  "$@" >/tmp/pqca-server.log 2>&1 &
  server=$!
  for _ in $(seq 1 60); do
    "$py" -c "import httpx; httpx.get('http://127.0.0.1:18120/inherited', timeout=2)" 2>/dev/null && return
    sleep 1
  done
  cat /tmp/pqca-server.log; exit 1
}
check() { MIN_PROCESSES=$1 "$py" check.py http://127.0.0.1:18120 "${@:2}" || { cat /tmp/pqca-server.log; exit 1; }; }

echo "== FastAPI, Uvicorn, 2 worker processes"
start "$py" -m uvicorn fastapi_app:app --port 18120 --workers 2 --log-level warning
check 2 /sign /sign-async
stop

echo "== Django, Gunicorn, 3 sync workers"
start "$py" -m gunicorn django_app --bind 127.0.0.1:18120 --workers 3 --log-level warning
check 3 /sign
stop

echo "== Django, Gunicorn, 2 workers with 4 threads, --preload (imported before the fork)"
start env PQCA_IT_OPEN_AT_IMPORT=1 "$py" -m gunicorn django_app --bind 127.0.0.1:18120 --workers 2 --threads 4 --preload --log-level warning
check 2 /sign --inherited
stop
echo "ok"
