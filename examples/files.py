"""Files: protect a document, open it whole, and detect a changed byte.

A protected file (``FILE:v1``) is split into chunks (1 MiB by default), each encrypted with
AES-256-CTR; the file is signed once over the list of chunk hashes. Protecting holds at most two
chunks in memory, so files of any size stream through. Opening verifies the file signature before
anything else, and each chunk before its plaintext is written.

In Python, files use the ``Core`` form: the application supplies the keys, for example from its
own secrets store, and the core needs no database. (Rust also protects files with keys the
library resolves itself.) Here the keys are made up on the spot.

Run: ``examples/run.sh files`` (see the README).
"""

import base64
import io
import secrets
import time

from pqc_agility import Core, PqcaError


def main() -> None:
    with Core({"config_version": 1, "profile": "development", "io": "native"}) as core:
        # One key version's keys, as the application's secrets store would hold them.
        binding = {"org_id": new_id(), "key_label": "documents", "key_version": 1}
        signing_key, public_key = core.generate_key("ML-DSA-65")
        keys = core.import_field_keys(
            {"binding": binding, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
             "key_b64": b64(secrets.token_bytes(32))},
            {"binding": binding, "status": "active", "algorithm": "ML-DSA-65",
             "public_key_b64": b64(public_key), "secret_b64": b64(signing_key)},
        )

        # ---- Protect a 3 MB document (a file opened in binary mode works the same way).
        document = bytes(i % 251 for i in range(3_000_000))
        protected = io.BytesIO()
        info = core.seal_file(keys, new_id(), io.BytesIO(document), protected)
        print(f"protected {info['plaintext_length']} bytes as {info['chunk_count']} chunks "
              f"({len(protected.getvalue())} bytes), file {info['file_id']}")

        # ---- Open it: every chunk verifies before its plaintext is written.
        opened = io.BytesIO()
        core.open_file(keys, protected, opened)
        print(f"opened: same bytes: {opened.getvalue() == document}")

        # ---- Change one byte: the file no longer opens.
        changed = bytearray(protected.getvalue())
        changed[len(changed) // 2] ^= 1
        try:
            core.open_file(keys, io.BytesIO(bytes(changed)), io.BytesIO())
        except PqcaError as e:
            print(f"one byte changed: refused ({e.reason})")
        else:
            raise SystemExit("a changed file opened")

def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def new_id() -> str:
    """A UUIDv7 (``uuid.uuid7()`` from Python 3.14)."""
    b = (int(time.time() * 1000).to_bytes(6, "big") + secrets.token_bytes(10)).hex()
    return f"{b[:8]}-{b[8:12]}-7{b[13:16]}-{'89ab'[int(b[16], 16) & 3]}{b[17:20]}-{b[20:32]}"


if __name__ == "__main__":
    main()
