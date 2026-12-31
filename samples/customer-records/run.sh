#!/usr/bin/env bash
# Runs the sample's tests against PostgreSQL over TLS, each part as its own database user. The
# database must already hold the library's schema, the test users (rust/ci/postgres-test-users.sql),
# and this sample's schema.sql and ci-roles.sql, as CI loads them.
# Needs PQCA_LIBRARY, PQCA_TEST_PG_HOST, PQCA_TEST_PG_PORT, PQCA_TEST_PG_CA_FILE, and the packages of
# requirements-frameworks.txt and requirements-examples.txt (PYTHON picks the interpreter, 3.14 or
# later for uuid.uuid7). The daily job's test erases every pending request in the database that is
# due: use a database for tests only.
set -euo pipefail
cd "$(dirname "$0")"
py=${PYTHON:-python3}
export PYTHONPATH="$PWD:$PWD/../../src"
: "${PQCA_LIBRARY:?set PQCA_LIBRARY to the built native library}"
for role in POL:pqca_pol:pol PROV:pqca_prov:prov ERASE:pqca_erase:erase DB:pqca_rt:rt; do
  IFS=: read -r prefix user word <<<"$role"
  for setting in HOST=$PQCA_TEST_PG_HOST PORT=$PQCA_TEST_PG_PORT USER=$user PASSWORD=$word-test-only \
    CA_FILE=$PQCA_TEST_PG_CA_FILE ACTOR_ID=0190f1a2-0000-7000-8000-000000000001; do
    export "PQCA_${prefix}_${setting}"
  done
done
SAMPLE_ORG_ID=$("$py" setup.py)
SAMPLE_API_TOKEN=$("$py" -c "import secrets; print(secrets.token_urlsafe(32))")
SAMPLE_ACTOR_ID=$("$py" -c "import uuid; print(uuid.uuid7())")
export SAMPLE_ORG_ID SAMPLE_API_TOKEN SAMPLE_ACTOR_ID
echo "== customer-records sample (tenant $SAMPLE_ORG_ID)"
"$py" -m unittest -v test_app 2>&1
