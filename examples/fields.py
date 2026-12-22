"""Protect, search, and open a field: a customer's email address.

Setup, done once by the provisioning service: a policy profile for the tenant, a key version,
and a field policy. Then the application protects the email before it writes the row, finds the
row by email through the blind index, and opens the value it reads back.

Everything starts from one configuration file (``config/development.json``). Each part reads its
database connection from the environment under its own prefix, so each connects as its own
database user with only the rights it needs: ``PQCA_POL`` (policy administration), ``PQCA_PROV``
(provisioning), and ``PQCA_DB`` (the application). The application writes and reads its rows
with its own database driver; here the stored form is kept in a variable.

Run: ``examples/run.sh fields`` (see the README).
"""

import json
import os
import secrets
import time
from pathlib import Path

from pqc_agility import Actor, Engine, PqcaError, Provisioning


def main() -> None:
    config = json.loads(Path(config_file()).read_text())
    org = new_id()  # the tenant
    actor = Actor(actor_id=new_id(), correlation_id=new_id(), request_ref="CHG-1001")

    # ---- Setup (once): policy, key version, field policy

    # The policy administrator assigns a policy profile to the tenant.
    with Provisioning(with_database(config, "PQCA_POL")) as admin:
        admin.assign_profile("NIST_FIPS", "2026-01-01", actor, org_id=org)

    # The provisioning service creates the keys and says how the column is protected.
    with Provisioning(with_database(config, "PQCA_PROV")) as provisioning:
        binding = provisioning.add_key_version(
            "customer-pii", actor, org_id=org,
            ds_algorithm="HMAC-SHA512", blind_index_algorithm="HMAC-SHA512",
        )
        print(f"key version {binding['key_version']} of {binding['key_label']}")
        provisioning.upsert_field_policy(
            actor,
            service_name="customer-service", table_name="customers_example", column_name="email",
            classification="sensitive_searchable", key_label="customer-pii",
            blind_index_mode="standalone",
            normalization_rule="nfc_trim_lower",  # search ignores case and surrounding spaces
        )

    # ---- The application: protect, search, open

    with Engine(config) as engine:
        # Protect the email before writing the row: the stored form goes into the row's columns.
        customer = new_id()
        stored = engine.protect_field("customers_example", "email", [customer], b"alice@example.com",
                                      org_id=org)

        # Find the row by email: one blind index per usable key version.
        # SELECT ... WHERE org_id = %s AND email_bi = ANY(%s)
        search = engine.blind_index_query("customers_example", "email", " Alice@Example.com", org_id=org)
        if stored["blind_index"] not in search:
            raise SystemExit("the blind index does not find the row")
        print(f"found customer {customer} by email")

        # Open the value read back: the signature is checked before decryption.
        plaintext = engine.open_field("customers_example", "email", [customer], stored)
        print(f"email: {plaintext.decode()}")

        # A value moved to another row does not open: the row's key is part of what is signed.
        try:
            engine.open_field("customers_example", "email", [new_id()], stored)
        except PqcaError as e:
            print(f"moved to another row: refused ({e.reason})")
        else:
            raise SystemExit("a moved value opened")


def config_file() -> str:
    """The configuration file: ``PQCA_CONFIG``, or the development example next to this file."""
    return os.environ.get("PQCA_CONFIG") or str(Path(__file__).parent / "config" / "development.json")


def with_database(config: dict, prefix: str) -> dict:
    """The same configuration, connecting under another environment prefix (another database
    user). In a deployment, the provisioning service has its own configuration file."""
    return {**config, "database": {**config["database"], "env_prefix": prefix}}


def new_id() -> str:
    """A UUIDv7 (``uuid.uuid7()`` from Python 3.14)."""
    b = (int(time.time() * 1000).to_bytes(6, "big") + secrets.token_bytes(10)).hex()
    return f"{b[:8]}-{b[8:12]}-7{b[13:16]}-{'89ab'[int(b[16], 16) & 3]}{b[17:20]}-{b[20:32]}"


if __name__ == "__main__":
    main()
