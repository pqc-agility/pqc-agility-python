"""Messages between two organizations: a bank sends a payment instruction to a partner bank.

The message travels as a ``WIRE:v1`` envelope: the payload is encrypted to the receiver's public
key (key encapsulation with X25519MLKEM768, a post-quantum hybrid) and signed with the sender's
ML-DSA-65 key. The receiver checks the signature, the endpoint the message was meant for, and that
it has not seen the message before (replay protection), then decrypts.

Each organization publishes its public keys and registers the other as a counterparty with a
channel policy. Both organizations share one database here; in practice each runs its own and
exchanges public keys out of band.

Run: ``examples/run.sh messages`` (see the README).
"""

import json
import os
import secrets
import time
from pathlib import Path

from pqc_agility import Actor, Engine, PqcaError, Provisioning

ENDPOINT = "POST /v1/payments"


def main() -> None:
    config = json.loads(Path(config_file()).read_text())
    sender, receiver = new_id(), new_id()
    actor = Actor(actor_id=new_id(), correlation_id=new_id(), request_ref="CHG-1005")

    # ---- Setup (once): each organization's own keys
    with Provisioning(with_database(config, "PQCA_POL")) as admin:
        for org in (sender, receiver):
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor, org_id=org)
    with Provisioning(with_database(config, "PQCA_PROV")) as provisioning:
        # The sender signs with "payments-out"; the receiver decrypts with "payments-in".
        signing = provisioning.add_key_version("payments-out", actor, org_id=sender, ds_algorithm="ML-DSA-65")
        receiving = provisioning.add_key_version("payments-in", actor, org_id=receiver,
                                                 kem_algorithm="X25519MLKEM768", ds_algorithm="ML-DSA-65")

    with Engine(config) as engine:
        # ---- Each organization publishes its public keys (sent to the other out of band).
        sender_keys = engine.public_keys("payments-out", signing["key_version"], org_id=sender)
        receiver_keys = engine.public_keys("payments-in", receiving["key_version"], org_id=receiver)

    # ---- Each registers the other, imports its public keys, and sets the channel policy.
    with Provisioning(with_database(config, "PQCA_PROV")) as provisioning:
        to_receiver = provisioning.register_counterparty(receiver, "Receiver Bank", actor, org_id=sender)
        provisioning.import_counterparty_keys(to_receiver, "payments-in", receiving["key_version"], actor,
                                              encryption=receiver_keys["encryption"])
        from_sender = provisioning.register_counterparty(sender, "Sender Bank", actor, org_id=receiver)
        provisioning.import_counterparty_keys(from_sender, "payments-out", signing["key_version"], actor,
                                              signature=sender_keys["signature"])
        for org, counterparty, direction in ((sender, to_receiver, "outbound"),
                                             (receiver, from_sender, "inbound")):
            provisioning.upsert_wire_channel_policy(
                actor, org_id=org, counterparty_id=counterparty, channel="b2b", direction=direction,
                signer_key_label="payments-out", recipient_key_label="payments-in",
                replay_window_seconds=300,
            )

    with Engine(config) as engine:
        # ---- The sender seals a message for the receiver.
        envelope = engine.seal_wire("b2b", sender, b'{"amount":"10.00","currency":"EUR"}',
                                    counterparty_id=to_receiver, message_id=new_id(), endpoint=ENDPOINT)
        print(f"envelope: {len(envelope)} bytes of JSON")

        # ---- The receiver opens it at the endpoint it was meant for.
        opened = engine.open_wire(envelope, "b2b", receiver, endpoint=ENDPOINT)
        who = "the sender bank" if opened["sender_org_id"] == sender else "someone else"
        print(f"from {who}: {opened['payload'].decode()}")

        # The same message again is a replay; at another endpoint it is out of context.
        for label, endpoint in (("sent again", ENDPOINT), ("at another endpoint", "POST /v1/refunds")):
            try:
                engine.open_wire(envelope, "b2b", receiver, endpoint=endpoint)
            except PqcaError as e:
                print(f"{label}: refused ({e.reason})")
            else:
                raise SystemExit(f"a message opened {label}")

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
