"""The live CBOM: which algorithms protect which data, exported as CycloneDX 1.6.

A cryptography bill of materials (CBOM) lists the cryptographic assets in use. Source-code
scanners find the algorithms a program could call; the live CBOM is exported from the key
metadata itself, so it lists what is actually configured: each key version, its algorithms, and
its status. Feed it to an inventory tool, or compare exports over time during a migration.

By default the export groups keys by purpose and leaves out tenant identifiers; pass
``include_tenants=True`` to list them.

Run: ``examples/run.sh cbom`` (see the README).
"""

import json
import os
import secrets
import tempfile
import time
from pathlib import Path

from pqc_agility import Actor, Provisioning


def main() -> None:
    config = json.loads(Path(config_file()).read_text())
    org = new_id()
    actor = Actor(actor_id=new_id(), correlation_id=new_id(), request_ref="CHG-1006")

    # ---- Two purposes: a shared key for search and a public-key envelope for intake.
    with Provisioning(with_database(config, "PQCA_POL")) as admin:
        admin.assign_profile("NIST_FIPS", "2026-01-01", actor, org_id=org)
    with Provisioning(with_database(config, "PQCA_PROV")) as provisioning:
        provisioning.add_key_version("inventory-pii", actor, org_id=org, ds_algorithm="HMAC-SHA512",
                                     blind_index_algorithm="HMAC-SHA512")
        provisioning.add_key_version("inventory-intake", actor, org_id=org, kem_algorithm="X25519MLKEM768",
                                     ds_algorithm="ML-DSA-65", blind_index_algorithm="HMAC-SHA512")

        # ---- Export: CycloneDX 1.6.
        cbom = provisioning.export_cbom()
    text = json.dumps(cbom)
    print(f"{cbom['bomFormat']} {cbom['specVersion']}, {len(text)} bytes")
    # The algorithms in the export (this database may hold keys from other examples too).
    algorithms = sorted({c["name"] for c in cbom.get("components", [])
                         if c.get("cryptoProperties", {}).get("assetType") == "algorithm"})
    print(f"algorithms: {', '.join(algorithms)}")
    Path(tempfile.gettempdir(), "live-cbom.json").write_text(text)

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
