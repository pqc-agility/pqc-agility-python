#!/usr/bin/env bash
# Runs the examples against PostgreSQL 19 over TLS in a container on this machine, then removes it.
# Usage: PQCA_LIBRARY=/path/to/libpqc_agility.so examples/run.sh [example ...]   (default: all)
# RUNTIME=nerdctl uses nerdctl instead of docker; PYTHON picks the interpreter (default python3).
# The rotation example writes its rows with psycopg (requirements-examples.txt).
# In CI the database already runs: CI=1 skips starting it and uses PQCA_TEST_PG_* instead.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
rt=${RUNTIME:-docker} py=${PYTHON:-python3} db=pqca-examples-db port=${PQCA_EXAMPLES_PORT:-15433}
: "${PQCA_LIBRARY:?set PQCA_LIBRARY to the built native library}"

if [ -z "${CI:-}" ]; then
  tls=$(mktemp -d)
  trap '"$rt" rm -f $db >/dev/null 2>&1 || true; rm -rf "$tls"' EXIT
  # A certificate authority and a server certificate for this run only.
  "$rt" run --rm -v "$(cd "$tls" && pwd -W 2>/dev/null || pwd):/tls" postgres:19.0 sh -ec '
    cd /tls; new="openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"
    $new -x509 -days 1 -keyout ca.key -out ca.crt -subj "/CN=examples CA" 2>/dev/null
    $new -keyout server.key -out server.csr -subj "/CN=127.0.0.1" 2>/dev/null
    echo "subjectAltName=IP:127.0.0.1" > ext
    openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out server.crt 2>/dev/null
    chmod 644 /tls/*'
  "$rt" run -d --name $db -p 127.0.0.1:$port:5432 -e POSTGRES_PASSWORD=local-test-only -e POSTGRES_DB=pqca \
    -v "$(cd "$tls" && pwd -W 2>/dev/null || pwd):/tls:ro" --entrypoint sh postgres:19.0 -c \
    'mkdir -p /certs; cp /tls/server.* /certs/; chmod 600 /certs/server.key; chown -R postgres /certs;
     exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key' >/dev/null
  for _ in $(seq 1 60); do "$rt" exec $db psql -qAt -h127.0.0.1 -Upostgres -dpqca -c "SELECT 1" >/dev/null 2>&1 && break; sleep 1; done
  for f in rust/spec/schema/postgresql/0*.sql rust/spec/policy-packs/core/2026.12.4/pack.postgresql.sql rust/ci/postgres-test-users.sql; do
    "$rt" exec -i $db psql -q -v ON_ERROR_STOP=1 -h127.0.0.1 -Upostgres -dpqca < "$f" >/dev/null 2>&1
  done
  ca=$tls/ca.crt; command -v cygpath >/dev/null && ca=$(cygpath -m "$ca") # a Windows path on Git Bash
  export PQCA_TEST_PG_HOST=127.0.0.1 PQCA_TEST_PG_PORT=$port PQCA_TEST_PG_CA_FILE=$ca
fi

# One database user per part: policy administration, provisioning, erasure, and the application
# (the test users of rust/ci/postgres-test-users.sql).
for role in POL:pqca_pol:pol PROV:pqca_prov:prov ERASE:pqca_erase:erase DB:pqca_rt:rt; do
  IFS=: read -r prefix user word <<<"$role"
  for setting in HOST=$PQCA_TEST_PG_HOST PORT=$PQCA_TEST_PG_PORT USER=$user PASSWORD=$word-test-only \
    CA_FILE=$PQCA_TEST_PG_CA_FILE APP_SCHEMA=app_service_example ACTOR_ID=0190f1a2-0000-7000-8000-000000000001; do
    export "PQCA_${prefix}_${setting}"
  done
done
examples=("$@")
[ ${#examples[@]} -gt 0 ] || examples=(fields envelope erasure rotation messages cbom files core)
for example in "${examples[@]}"; do
  echo "== $example"
  PYTHONPATH=src "$py" "examples/$example.py"
done
