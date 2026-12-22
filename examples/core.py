"""Post-quantum algorithms without a database: ML-DSA-65 signatures and ML-KEM-768 key
encapsulation, straight from the core.

For applications that keep their own keys, or want one operation without the engine. The engine
adds what this leaves to you: key versions, policy, the formats that record which algorithm
protected each value, and rotation.

Run: ``examples/run.sh core`` (no database needed).
"""

import secrets
import time

from pqc_agility import Core


def main() -> None:
    with Core({"config_version": 1, "profile": "development", "io": "native"}) as core:
        # ---- ML-DSA-65 (FIPS 204): sign and verify
        private_key, public_key = core.generate_key("ML-DSA-65")
        message = b"Pay 10.00 EUR to account 12345"
        signature = core.sign("ML-DSA-65", private_key, message)
        print(f"ML-DSA-65: public key {len(public_key)} bytes, signature {len(signature)} bytes")
        print(f"signature valid: {core.verify('ML-DSA-65', public_key, message, signature)}")
        changed = b"Pay 99.00 EUR to account 12345"
        print(f"signature valid for a changed message: {core.verify('ML-DSA-65', public_key, changed, signature)}")

        # ---- ML-KEM-768 (FIPS 203): agree on a shared secret
        # The receiver publishes a public key; the sender encapsulates a fresh secret to it.
        receiver_private, receiver_public = core.generate_key("ML-KEM-768")
        ciphertext, sender_secret = core.kem_encapsulate("ML-KEM-768", receiver_public)
        receiver_secret = core.kem_decapsulate("ML-KEM-768", receiver_private, ciphertext)
        print(f"ML-KEM-768: public key {len(receiver_public)} bytes, ciphertext {len(ciphertext)} bytes")
        print(f"both sides hold the same {len(sender_secret)}-byte secret: {sender_secret == receiver_secret}")

def new_id() -> str:
    """A UUIDv7 (``uuid.uuid7()`` from Python 3.14)."""
    b = (int(time.time() * 1000).to_bytes(6, "big") + secrets.token_bytes(10)).hex()
    return f"{b[:8]}-{b[8:12]}-7{b[13:16]}-{'89ab'[int(b[16], 16) & 3]}{b[17:20]}-{b[20:32]}"


if __name__ == "__main__":
    main()
