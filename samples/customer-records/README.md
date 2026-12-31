# customer-records: a sample service with FastAPI

A small HTTP service that keeps customer records the way an application using PQC Agility
should: personal data protected before it reaches the database, search without decrypting, and
erasure that respects retention rules and legal holds. It is a sample to read and copy from, not a
product: see [What it leaves out](#what-it-leaves-out).

| Route | What it does |
|---|---|
| `GET /health` | No token, no database: for the load balancer. |
| `POST /customers` | Protects the email and the tax ID under the customer's own keys, records a retention rule (KYC data kept five years), stores the row. |
| `GET /customers/{id}` | Opens the values; an erased value comes back as `null`. |
| `POST /customers/search` | Finds customers by email through its blind index (case and surrounding spaces ignored). The address goes in the body (`{"email": ...}`), so access logs and proxies, which record URLs, do not keep it. Client writers: never put it in the URL, even by mistake; the request is refused, but the access log has already recorded the URL. |
| `POST /customers/{id}/legal-holds` | Places a legal hold: nothing of the customer is erased while it is open. |
| `DELETE /customers/{id}/legal-holds/{hold_id}` | Releases it. |
| `POST /customers/{id}/erasure` | The customer asks to be forgotten: erases what nothing keeps, defers the rest. |

The request bodies, with their patterns, are in `/openapi.json`; the `curl` lines under
[Run it](#run-it) show each one.

`jobs.py process-due` is the daily job: it erases what a retention period or a hold kept until
now. Run it from a scheduler (a cron entry, a Kubernetes CronJob, a queue). It needs no API token.
Without a day it runs `process_due_today`: the library takes today's date in the erasure time zone
(`"erasure": {"time_zone": "Asia/Kolkata"}` in `pqca.json`, an IANA name; UTC without one), and the
service uses the same date (`erasure.today()`) for erasure requests and retention periods. Times in
the database stay in UTC. `jobs.py` refuses a day after today, which would erase data before its
retention period ends, and so does the library.

## How it uses the library

- **Per-person keys (Mode C).** Both protected columns use labels with `subject_kek`: each customer
  has their own keys. Erasing destroys them, so every copy of those values becomes unreadable,
  backups and replicas of the application's table included, without finding each copy, as long as
  no backup of the key store outlives the erasure (see the threat model on backups).
- **Search.** The email's policy keeps a standalone blind index (`email_bi`): the service searches
  with `blind_index_query` and `email_bi = ANY(...)`, without decrypting rows.
- **Retention and holds.** `POST /customers` records "AML record keeping" for the KYC label. An
  erasure request then erases the contact data at once and defers the tax ID until the rule ends;
  an open legal hold defers everything.
- **What the application still does.** After an erasure it clears the erased labels' columns (a
  blind index would still find the row) and the plain personal data (`display_name`), once nothing
  holds the customer. The library destroys keys; the application owns its rows. The library
  reports each erased label once, so the service marks the row (`erased_at`) before it asks for the
  erasure, and the daily job also sweeps the tenant's marked rows: a column whose value no longer
  opens (`key_not_found`) is cleared, even if an earlier cleanup failed or another tenant's job run
  erased it.
- **Separate database users.** The service runs the library as two users: the application
  (`PQCA_DB_*`) and the erasure operator (`PQCA_ERASE_*`). Keys and policies come from `setup.py`,
  run once by the people who manage them (`PQCA_POL_*`, `PQCA_PROV_*`). In production the erasure
  part is usually its own service.

## Security in the sample

- Every route but `/health` needs `Authorization: Bearer <SAMPLE_API_TOKEN>` (at least 32
  characters, compared in constant time). The token acts as one actor (`SAMPLE_ACTOR_ID`), which
  the audit trail records with each request's correlation id.
- Input is checked by length and pattern; unknown fields are refused. Errors name the fields, never
  the rejected values (they may be personal data), and carry a correlation id instead of internals.
- Every answer has `Cache-Control: no-store`, a `default-src 'none'` content security policy,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`.
- No interactive documentation pages (they load scripts from a CDN); `/openapi.json` stays.
- Database connections use verified TLS (`sslmode=verify-full`).
- Library errors are logged with their reason and the correlation id, not their detail (it may
  name values). `signature_invalid` or `subject_key_mismatch` there can mean a changed row.

## Scanned with OWASP ZAP

Scanned on 2026-12-31 with OWASP ZAP 2.17.1 (`zaproxy/zap-stable`), the service under Uvicorn
against PostgreSQL 19 over TLS, every request carrying the bearer token:

- **Baseline scan** (passive): 0 failures, 1 warning of 67 rules. The warning, *Non-Storable
  Content*, is the sample's own choice: answers carry personal data, so they are `no-store`.
- **API scan** (active, from `/openapi.json`, with the ids of a real customer and legal hold as the
  path parameters' examples, so the attacks reach each route's logic): 0 failures, 0 warnings of
  120 rules. About 950 attack requests: most stopped at input validation (422); the email search
  took 117 attack bodies through the library and SQL; no answer was a 500 and the service logged
  no error.

To repeat it against your own copy, run the service, then (`TOKEN` is `SAMPLE_API_TOKEN`; with a
real customer's ids added to the OpenAPI description as the parameters' examples, the active scan
reaches more of each route):

```bash
docker run --rm --network host zaproxy/zap-stable zap-api-scan.py \
  -t http://127.0.0.1:8000/openapi.json -f openapi -I \
  -z "-config replacer.full_list(0).description=auth -config replacer.full_list(0).enabled=true \
      -config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Authorization \
      -config replacer.full_list(0).regex=false -config replacer.full_list(0).replacement=Bearer\ $TOKEN"
```

A clean scan is evidence for this code and this configuration, not a certificate: ZAP does not
test authorization rules, business logic, or what runs in front of the service.

## Before real data

`pqca.json` uses the `development` profile and the development key store (`dev_database`): keys
are stored in the database itself, so this setup is for test data only, and the service logs a
warning when it starts with it. With real data, use the `production` profile and a key service
(`vault_kv` for Vault or OpenBao, or `aws_kms`), as in the
[Configuration guide](https://pqcagility.dev/docs/configuration/); the production profile refuses
the development store.

## What it leaves out

- Real identity: one static token instead of your identity provider (OAuth 2.0 or OpenID
  Connect, with roles that separate who may read records from who may erase or release a legal
  hold: here any holder of the token can do all of it).
- TLS in front of the service, rate limiting and request size limits: your gateway's job.
- A connection pool (`psycopg_pool`) and retries.
- One tenant per process (`SAMPLE_ORG_ID`); a multi-tenant service takes the tenant from the
  caller's identity.

## Run it

Python 3.14 or later (it uses `uuid.uuid7()`), the library (see the package README), and
PostgreSQL with the library's schema loaded as in the
[Configuration guide](https://pqcagility.dev/docs/configuration/#prepare-the-database). Then, as
the database administrator, load this sample's `schema.sql` and make the service's database user
a member of `customer_records_app`.

Each part connects as its own database user, set by four groups of variables. Each group takes
`HOST`, `PORT` (default 5432), `DATABASE` (default `pqca`), `USER`, `PASSWORD`, `CA_FILE` and
`ACTOR_ID` (the service account's id in the audit trail; see the Configuration guide):

| Prefix | Used by | Database role |
|---|---|---|
| `PQCA_POL_` | `setup.py` | `pqca_policy_admin` |
| `PQCA_PROV_` | `setup.py` | `pqca_provisioning` |
| `PQCA_DB_` | the service | `pqca_runtime`, and `customer_records_app` for the sample's table |
| `PQCA_ERASE_` | the service and the daily job | `pqca_erasure_operator` |

Once, when you set up (`setup.py` creates a new tenant each time it runs; keep the id it prints):

```bash
pip install --require-hashes -r ../../requirements-frameworks.txt -r ../../requirements-examples.txt
python setup.py   # prints the tenant id: keep it as SAMPLE_ORG_ID
python -c "import secrets; print(secrets.token_urlsafe(32))"   # SAMPLE_API_TOKEN, kept as a secret
python -c "import uuid; print(uuid.uuid7())"                   # SAMPLE_ACTOR_ID
```

Each time the service starts, with those three values and the `PQCA_DB_*` and `PQCA_ERASE_*`
variables set:

```bash
uvicorn app:app --no-server-header
```

```bash
auth="Authorization: Bearer $SAMPLE_API_TOKEN"; json="Content-Type: application/json"
curl -s -X POST localhost:8000/customers -H "$auth" -H "$json" \
  -d '{"display_name": "Alice Example", "email": "alice@example.com", "tax_id": "ABCDE1234F"}'
curl -s -X POST localhost:8000/customers/search -H "$auth" -H "$json" -d '{"email": "alice@example.com"}'
curl -s localhost:8000/customers/$CUSTOMER_ID -H "$auth"
curl -s -X POST localhost:8000/customers/$CUSTOMER_ID/legal-holds -H "$auth" -H "$json" \
  -d '{"reason": "Litigation LH-7", "case_ref": "LH-7"}'   # case_ref: letters, digits, . _ - (no personal data)
curl -s -X DELETE localhost:8000/customers/$CUSTOMER_ID/legal-holds/$HOLD_ID -H "$auth"
curl -s -X POST localhost:8000/customers/$CUSTOMER_ID/erasure -H "$auth" -H "$json" -d '{"request_ref": "DSR-7"}'
python jobs.py process-due
```

While a legal hold is open, the erasure answer defers each label with `"until": null` and
`"legal_hold": true`: the hold decides, not a date; the KYC retention rule still applies after the
last hold is released.

The tests (`test_app.py`) run in CI with `run.sh`, against a database used for tests only: the
daily job's test erases every erasure request that is due in it.
