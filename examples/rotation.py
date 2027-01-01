"""Key rotation: move a column's values from key version 1 to version 2, with a second person's
approval, checks before cutover, and version 1 disabled at the end.

1. The provisioning service adds version 2. New values are protected under it at once;
   version 1 moves to verify-and-decrypt only, so existing values still open.
2. A rotation job is planned, approved by a second person (nobody approves their own job),
   and started.
3. A worker re-protects the existing values under version 2, in batches. Here the rows are
   rotated in place, in the application table; the blueprint's main workflow (Section 11)
   reads from a replica and writes to a new database (``target_env_prefix``).
4. Validation reads every value back, checks it is under version 2, verifies and opens it,
   compares it with the source, and checks that its blind index still finds the row.
5. The checks are recorded, validation is completed, and the job cuts over: version 1 becomes
   disabled, and a value still under it no longer opens.

The application writes and reads its own rows with its database driver (here psycopg, connected
as the application's user, ``PQCA_DB``). Running services hold resolved keys for
``cache.key_ttl_seconds`` (default 300); this example sets 0 so each step shows at once.

Run: ``examples/run.sh rotation`` (see the README).
"""

import json
import os
import secrets
import time
from pathlib import Path

import psycopg

from pqc_agility import Actor, Engine, PqcaError, Provisioning

TABLE = "customers_example"
EMAILS = ["alice@example.com", "bob@example.com", "chen@example.com", "dana@example.com",
          "eve@example.com"]
# Where the values live: the email column of the customer table, with its signature and blind
# index columns next to it, and the row's key label and version columns.
LAYOUT = {"kind": "inline", "table": TABLE, "pk_columns": ["customer_id"],
          "fields": [{"column": "email", "searchable": True}]}


def main() -> None:
    config = json.loads(Path(config_file()).read_text())
    config["cache"] = {"key_ttl_seconds": 0}
    org = new_id()
    planner = Actor(actor_id=new_id(), correlation_id=new_id(), request_ref="CHG-2001")
    approver = Actor(actor_id=new_id(), correlation_id=new_id(), request_ref="CHG-2001")

    # ---- Setup: version 1 of the key, the field policy, and five customers under version 1
    with Provisioning(with_database(config, "PQCA_POL")) as admin:
        admin.assign_profile("NIST_FIPS", "2026-01-01", planner, org_id=org)
    provisioning = Provisioning(with_database(config, "PQCA_PROV"))
    key = {"ds_algorithm": "HMAC-SHA512", "blind_index_algorithm": "HMAC-SHA512"}
    v1 = provisioning.add_key_version("contact-pii", planner, org_id=org, **key)
    provisioning.upsert_field_policy(
        planner,
        service_name="customer-service", table_name=TABLE, column_name="email",
        classification="sensitive_searchable", key_label="contact-pii",
        blind_index_mode="standalone", normalization_rule="nfc_trim_lower",
    )

    engine = Engine(config)
    db = connect("PQCA_DB")
    customers = []
    for i, email in enumerate(EMAILS):
        customer = new_id()
        stored = engine.protect_field(TABLE, "email", [customer], email.encode(), org_id=org)
        db.execute(
            "INSERT INTO app_service_example.customers_example (customer_id, org_id, display_name, "
            "email, email_ds, email_bi, key_label, key_version, created_datetime, "
            "created_datetime_epoch) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now() AT TIME ZONE 'UTC', CAST(EXTRACT(EPOCH FROM now()) * 1000000 AS bigint))",
            (customer, org, f"Customer {i}", stored["ciphertext"], stored["signature"],
             stored["blind_index"], stored["key_label"], stored["key_version"]),
        )
        customers.append(customer)
    print(f"{len(customers)} customers under version {v1['key_version']} of {v1['key_label']}")
    # Kept to show at the end that a value still under version 1 no longer opens.
    before = read(db, customers[0])

    # ---- 1. Version 2
    v2 = provisioning.add_key_version("contact-pii", planner, org_id=org, **key)
    print(f"version {v2['key_version']} added; version 1 is verify-and-decrypt only")

    # ---- 2. The rotation job, approved by a second person
    job = provisioning.plan_rotation("contact-pii", v1["key_version"], v2["key_version"],
                                     "postgresql://customer-service", "postgresql://customer-service",
                                     planner, org_id=org)
    try:
        provisioning.approve_rotation(job, planner)
    except PqcaError as e:
        print(f"approval by the planner: refused ({e.reason})")
    else:
        raise SystemExit("self-approval was not refused")
    provisioning.approve_rotation(job, approver)
    provisioning.start_rotation(job, planner)
    print(f"rotation job {job} approved and started")

    # ---- 3. Re-protect the values under version 2, two per batch
    after, rotated = None, 0
    while True:
        progress = engine.rotate_batch(LAYOUT, TABLE, "email", v2["key_version"], org_id=org,
                                       after=after, limit=2)
        if progress["failed"]:
            raise SystemExit(f"not rotated: {progress['failed']}")
        rotated += progress["rotated"]
        if progress["done"]:
            break
        after = progress["next_after"]
    print(f"{rotated} values rotated to version {v2['key_version']}")

    # ---- 4. Validate before cutover: the report so far goes back in with each batch
    report, after = None, None
    while True:
        result = engine.validate_batch(LAYOUT, TABLE, "email", v2["key_version"], report=report,
                                       org_id=org, after=after, limit=2)
        report = result["report"]
        if report["done"]:
            break
        after = report["next_after"]
    checks = result["checks"]
    for c in checks:
        print(f"check {c['check_type']}: expected {c['expected']}, actual {c['actual']}, "
              f"{'passed' if c['passed'] else 'FAILED'}")

    # ---- 5. Record the checks, complete validation, cut over
    provisioning.record_checks(job, TABLE, checks, planner)
    if not provisioning.complete_validation(job, planner):
        raise SystemExit("validation failed; the job does not cut over")
    provisioning.cut_over(job, "validated rotation", planner)
    print("cut over: version 1 is disabled")

    # A rotated value opens under version 2, and is still found by its email.
    now = read(db, customers[0])
    plaintext = engine.open_field(TABLE, "email", [customers[0]], now)
    search = engine.blind_index_query(TABLE, "email", "Alice@Example.com", org_id=org)
    found = db.execute(
        "SELECT customer_id::text FROM app_service_example.customers_example "
        "WHERE org_id = %s AND email_bi = ANY(%s)", (org, search),
    ).fetchall()
    print(f"version {now['key_version']}: {plaintext.decode()} "
          f"(found by email: {found == [(customers[0],)]})")
    # The copy taken under version 1 no longer opens.
    try:
        engine.open_field(TABLE, "email", [customers[0]], before)
    except PqcaError as e:
        print(f"version 1 value: refused ({e.reason})")
    else:
        raise SystemExit("a value under the disabled version opened")
    db.close()
    engine.close()
    provisioning.close()


def connect(prefix: str) -> psycopg.Connection:
    """The application's own connection, from the same settings as the library's
    (``{prefix}_HOST``, ``_PORT``, ``_USER``, ``_PASSWORD``, ``_CA_FILE``), over verified TLS."""
    def env(k: str) -> str:
        return os.environ[f"{prefix}_{k}"]

    return psycopg.connect(host=env("HOST"), port=env("PORT"), dbname=os.environ.get(f"{prefix}_DATABASE", "pqca"),
                           user=env("USER"), password=env("PASSWORD"), sslmode="verify-full",
                           sslrootcert=env("CA_FILE"), autocommit=True)


def read(db: psycopg.Connection, customer: str) -> dict:
    """The stored form of a customer's email, as the application reads it from its row."""
    row = db.execute(
        "SELECT org_id::text, key_label, key_version, email, email_ds, email_bi "
        "FROM app_service_example.customers_example WHERE customer_id = %s", (customer,),
    ).fetchone()
    return dict(zip(["org_id", "key_label", "key_version", "ciphertext", "signature", "blind_index"], row))


def config_file() -> str:
    """The configuration file: ``PQCA_CONFIG``, or the development example next to this file."""
    return os.environ.get("PQCA_CONFIG") or str(Path(__file__).parent / "config" / "development.json")


def with_database(config: dict, prefix: str) -> dict:
    """The same configuration, connecting under another environment prefix (another database
    user). In a deployment, each service has its own configuration file."""
    return {**config, "database": {**config["database"], "env_prefix": prefix}}


def new_id() -> str:
    """A UUIDv7 (``uuid.uuid7()`` from Python 3.14)."""
    b = (int(time.time() * 1000).to_bytes(6, "big") + secrets.token_bytes(10)).hex()
    return f"{b[:8]}-{b[8:12]}-7{b[13:16]}-{'89ab'[int(b[16], 16) & 3]}{b[17:20]}-{b[20:32]}"


if __name__ == "__main__":
    main()
