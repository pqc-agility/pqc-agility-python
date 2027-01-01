"""Erasure with per-data-subject keys (Mode C): a customer asks to be forgotten.

Each customer's values are protected under their own key, wrapped by a key-encryption key.
Destroying the customer's key makes every copy of those values unreadable, including copies in
backups and replicas, without finding and deleting each one.

Retention rules come first: here the marketing email can be erased at once, while the tax ID
must be kept for anti-money-laundering record keeping until 2031. The erasure request erases
what it can now and defers the rest; a scheduled job (``process_due``) completes it later. A legal
hold keeps every label until it is released.

The erasure service runs under its own database user (``PQCA_ERASE``). Running services hold
resolved keys for ``cache.key_ttl_seconds`` (default 300), so an erasure takes effect in them
within that time; this example sets 0 so the effect shows at once.

Run: ``examples/run.sh erasure`` (see the README).
"""

import json
import os
import secrets
import tempfile
import time
from pathlib import Path

from pqc_agility import Actor, Engine, Erasure, PqcaError, Provisioning


def main() -> None:
    config = json.loads(Path(config_file()).read_text())
    config["cache"] = {"key_ttl_seconds": 0}
    org = new_id()

    def actor(reference: str) -> Actor:
        return Actor(actor_id=new_id(), correlation_id=new_id(), request_ref=reference)

    # ---- Setup (once): one label per category of personal data, each with a key-encryption key
    with Provisioning(with_database(config, "PQCA_POL")) as admin:
        admin.assign_profile("NIST_FIPS", "2026-01-01", actor("CHG-1003"), org_id=org)
    with Provisioning(with_database(config, "PQCA_PROV")) as provisioning:
        for label, column in [("marketing-pii", "newsletter_email"), ("kyc-pii", "tax_id")]:
            provisioning.add_key_version(
                label, actor("CHG-1003"), org_id=org, ds_algorithm="HMAC-SHA512",
                subject_kek=True,  # wraps each customer's own key
            )
            provisioning.upsert_field_policy(
                actor("CHG-1003"),
                service_name="customer-service", table_name="customers", column_name=column,
                classification="sensitive", key_label=label,
                data_subject_scope=True,  # one key per customer
            )

    # This example moves time forward to 2032, so its erasure service allows simulated dates.
    # Never set allow_simulated_dates where erasure runs on real data.
    simulating = {**with_database(config, "PQCA_ERASE"), "erasure": {"allow_simulated_dates": True}}
    with Engine(config) as engine, Erasure(simulating) as erasure:
        # ---- The application protects the customer's values under the customer's own keys
        customer = new_id()  # the data subject
        email = engine.protect_subject_field("customers", "newsletter_email", [customer],
                                             b"alice@example.com", data_subject_id=customer, org_id=org)
        tax_id = engine.protect_subject_field("customers", "tax_id", [customer], b"ABCDE1234F",
                                              data_subject_id=customer, org_id=org)

        def opens(column: str, value: dict) -> str:
            try:
                return engine.open_subject_field("customers", column, [customer], value,
                                                 data_subject_id=customer).decode()
            except PqcaError as e:
                return f"refused ({e.reason})"

        # ---- A legal hold keeps everything; released, erasure can go ahead
        hold = erasure.set_legal_hold(customer, "Litigation hold LH-12", actor("LH-12"), org_id=org)
        decision = erasure.request_erasure_all_labels(customer, "DSR-2026-000", "2026-12-22",
                                                      actor("DSR-2026-000"), org_id=org)
        print(f"legal hold {hold['legal_hold_id']} on {hold['keys']} keys: erased now {decision['erased']}")
        erasure.cancel_request(decision["request_id"], "superseded", actor("DSR-2026-000"))
        erasure.release_legal_hold(customer, hold["legal_hold_id"], actor("LH-12"), org_id=org)

        # ---- The erasure service: retention first, then the customer's request
        operator = actor("DSR-2026-001")
        erasure.set_retention(customer, "AML record keeping", operator, org_id=org,
                              key_label="kyc-pii", until="2031-12-31")
        decision = erasure.request_erasure_all_labels(customer, "DSR-2026-001", "2026-12-22", operator, org_id=org)
        print(f"erased now: {decision['erased']}")
        for d in decision["deferred"]:
            print(f"kept: {d['key_label']} until {d['until'] or 'its retention ends'}")

        # The marketing email no longer opens; the tax ID still does.
        print(f"newsletter email: {opens('newsletter_email', email)}")
        if not opens("newsletter_email", email).startswith("refused"):
            raise SystemExit("an erased value opened")
        print(f"tax ID: {opens('tax_id', tax_id)}")

        # In production, a daily job runs process_due_today(...) (today's date in the library's time_zone)
        # over every pending request and reports the labels it erased, so the application can clear
        # their blind indexes. A shared database may hold other pending requests, so this example
        # processes only its own: the same request again, dated the first day after the retention
        # ends, returns the existing request and erases the rest. A request passes today's date
        # (erasure.today()): a later day is refused, as it would erase data early. This example
        # moves time forward to 2032, so it asks for that explicitly.
        done = erasure.request_erasure_all_labels(customer, "DSR-2026-001", "2032-01-01", operator, org_id=org,
                                                  simulate_future_date=True)
        print(f"erased on 2032-01-01: {done['erased']}")
        print(f"tax ID: {opens('tax_id', tax_id)}")
        if not opens("tax_id", tax_id).startswith("refused"):
            raise SystemExit("an erased value opened")

    # ---- Evidence: a signed checkpoint of the erasure event chain
    # Every erasure and hold is an event in a hash chain. A checkpoint signs the chain's position
    # with a key the database cannot use, so someone with database access cannot rebuild or
    # shorten the chain unnoticed. In production the signer is a KMS key (audit_checkpoints.signer)
    # and the trusted public keys come from configuration; this example generates a key file.
    with Provisioning(with_database(config, "PQCA_PROV")) as provisioning:
        key = provisioning.generate_checkpoint_key()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "checkpoint-key.json")
        with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "w", encoding="utf-8") as f:
            f.write(key["key_file"])
        signed = {**with_database(config, "PQCA_ERASE"), "audit_checkpoints": {
            "signer": {"kind": "key_file", "path": path},
            "trusted_keys": {key["signer_key_id"]: key["public_key_b64"]},
        }}
        with Erasure(signed) as evidence:
            checkpoint = evidence.write_erasure_checkpoint()  # keep a copy outside the database
            report = evidence.verify_event_chain_with_checkpoints([checkpoint])
            print(f"erasure event chain intact: {report['events']} events, "
                  f"{report['checkpoints_checked']} checkpoint checked")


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
