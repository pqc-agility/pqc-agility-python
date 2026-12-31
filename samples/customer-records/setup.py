"""Once, by the people who manage keys and policy (not by the service): the tenant's policy
profile, one key label per category of personal data, and how each column is protected.
Prints the tenant id the service runs for (SAMPLE_ORG_ID).

Each label wraps per-person keys (``subject_kek``): destroying a person's key makes their values
unreadable everywhere, backups included.

Run: ``python setup.py`` with the PQCA_POL_* and PQCA_PROV_* variables (see README).
"""

import json
import uuid
from pathlib import Path

from pqc_agility import Actor, Provisioning

CONFIG = json.loads((Path(__file__).parent / "pqca.json").read_text())


def with_database(prefix: str) -> dict:
    return {**CONFIG, "database": {**CONFIG["database"], "env_prefix": prefix}}


def main() -> None:
    org = str(uuid.uuid7())
    actor = Actor(actor_id=str(uuid.uuid7()), correlation_id=str(uuid.uuid7()), request_ref="CHG-2001")
    with Provisioning(with_database("PQCA_POL")) as admin:
        admin.assign_profile("NIST_FIPS", "2026-01-01", actor, org_id=org)
    with Provisioning(with_database("PQCA_PROV")) as provisioning:
        # Contact data: erasable on request, and searchable by email.
        provisioning.add_key_version("records-contact", actor, org_id=org, ds_algorithm="HMAC-SHA512",
                                     blind_index_algorithm="HMAC-SHA512", subject_kek=True)
        provisioning.upsert_field_policy(
            actor, service_name="customer-records", table_name="customers", column_name="email",
            classification="sensitive_searchable", key_label="records-contact", data_subject_scope=True,
            blind_index_mode="standalone", normalization_rule="nfc_trim_lower",
        )
        # Know-your-customer data: kept for anti-money-laundering record keeping, then erasable.
        provisioning.add_key_version("records-kyc", actor, org_id=org, ds_algorithm="HMAC-SHA512",
                                     subject_kek=True)
        provisioning.upsert_field_policy(
            actor, service_name="customer-records", table_name="customers", column_name="tax_id",
            classification="sensitive", key_label="records-kyc", data_subject_scope=True,
        )
    print(org)


if __name__ == "__main__":
    main()
