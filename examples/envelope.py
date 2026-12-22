"""The public-key envelope: a customer's date of birth protected for a reader.

Each value gets its own data key by X25519MLKEM768 key encapsulation (a post-quantum hybrid), is
encrypted with AES-256-CTR, and is signed with ML-DSA-65. Protecting needs only the public key
and the signing key; opening needs the private key.

So a writer, such as an ingestion service, can be refused the private key by the secrets store (a
Vault, OpenBao, or AWS access policy on its path) and still protect values. If the writer is
broken into, the stored values cannot be read with what it holds. The development secrets store
used here is one table, so this example runs writer and reader as one service.

Run: ``examples/run.sh envelope`` (see the README).
"""

import json
import os
import secrets
import time
from pathlib import Path

from pqc_agility import Actor, Engine, Provisioning


def main() -> None:
    config = json.loads(Path(config_file()).read_text())
    org = new_id()
    actor = Actor(actor_id=new_id(), correlation_id=new_id(), request_ref="CHG-1002")

    # ---- Setup (once)
    with Provisioning(with_database(config, "PQCA_POL")) as admin:
        admin.assign_profile("NIST_FIPS", "2026-01-01", actor, org_id=org)
    with Provisioning(with_database(config, "PQCA_PROV")) as provisioning:
        provisioning.add_key_version(
            "customer-intake", actor, org_id=org,
            # The public-key envelope: a key pair instead of a shared encryption key.
            kem_algorithm="X25519MLKEM768", ds_algorithm="ML-DSA-65",
        )
        provisioning.upsert_field_policy(
            actor,
            service_name="customer-service", table_name="customers_example",
            column_name="date_of_birth", classification="sensitive", key_label="customer-intake",
            blind_index_mode="none",
        )

    # ---- Protect (what the writer does) and open (what the reader does)
    with Engine(config) as engine:
        row = [new_id()]
        stored = engine.protect_field("customers_example", "date_of_birth", row, b"1990-04-17", org_id=org)
        # The stored value carries its key encapsulation (1,120 bytes for X25519MLKEM768) and the
        # ML-DSA-65 signature (3,309 bytes), encoded as text.
        print(f"stored: value {len(stored['ciphertext'])} characters, "
              f"signature {len(stored['signature'])} characters")
        opened = engine.open_field("customers_example", "date_of_birth", row, stored)
        print(f"date of birth: {opened.decode()}")

        # Every value has its own data key: the same date protected twice looks different.
        again = engine.protect_field("customers_example", "date_of_birth", row, b"1990-04-17", org_id=org)
        print(f"same date, different stored value: {again['ciphertext'] != stored['ciphertext']}")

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
