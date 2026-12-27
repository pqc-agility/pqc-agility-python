"""Once, before the servers start: a tenant with a policy profile, a key version, and the field
policy the applications use (as in examples/fields.py). Prints the tenant id."""

import json
import uuid

from pqc_agility import Actor, Provisioning

import common


def with_database(config: dict, prefix: str) -> dict:
    return {**config, "database": {**config["database"], "env_prefix": prefix}}


config = json.loads(common.CONFIG.read_text())
org = str(uuid.uuid4())
actor = Actor(actor_id=str(uuid.uuid4()), correlation_id=str(uuid.uuid4()), request_ref="IT-1")
with Provisioning(with_database(config, "PQCA_POL")) as admin:
    admin.assign_profile("NIST_FIPS", "2026-01-01", actor, org_id=org)
with Provisioning(with_database(config, "PQCA_PROV")) as provisioning:
    provisioning.add_key_version("customer-pii", actor, org_id=org,
                                 ds_algorithm="HMAC-SHA512", blind_index_algorithm="HMAC-SHA512")
    provisioning.upsert_field_policy(
        actor, service_name="customer-service", table_name="customers_example", column_name="email",
        classification="sensitive_searchable", key_label="customer-pii", blind_index_mode="standalone",
        normalization_rule="nfc_trim_lower",
    )
print(org)
