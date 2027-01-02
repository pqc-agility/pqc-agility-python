# PQC Agility for Python

Post-quantum cryptographic agility for application data in Python: protect database fields,
log fields, files, and messages between organizations with algorithms chosen by policy, not by
code, so a deployment moves between algorithms without rewriting the application or its data.

This package implements the [PQC Agility specification](https://github.com/pqc-agility/spec)
(Blueprint v8.2). Today its cryptography and I/O come from the Rust core,
[`pqc-agility-rust`](https://github.com/pqc-agility/pqc-agility-rust), through its C ABI (`cffi`,
ABI mode, no compiler needed); a native backend on `cryptography` follows (Blueprint Section 6.4).

**Status:** pre-release. Not yet on PyPI; wheels that bundle the native library are a release task.

## Handles

| Handle | Use | I/O |
| :--- | :--- | :--- |
| `Engine` | Runtime role of one service: fields, blind-index queries, log fields, Mode C subject fields, wire envelopes, rotation batches | The library's adapters (PostgreSQL, MySQL / MariaDB; Vault / OpenBao, AWS Secrets Manager; Vault Transit, AWS KMS) |
| `Provisioning` | Key versions, field and wire-channel policies, counterparties, profiles, policy evaluation, audit-chain verification, rotation jobs | As above |
| `Erasure` | Retention rules, legal holds, erasure requests, and the scheduled job (the erasure operator's database user) | As above |
| `Core` | The sans-I/O core: the application resolves keys with its own drivers and SDKs (for example asynchronously) and passes them in once; fields, blind indexes, log fields, Mode C, wire envelopes, files; and single primitives for delegation | None |

Every handle takes a deployment configuration
([schema](https://github.com/pqc-agility/spec/blob/main/interfaces/schemas/deployment-config-v1.schema.json),
[examples](https://github.com/pqc-agility/spec/tree/main/interfaces/examples/deployment)). Secrets
(database passwords, tokens) come from the environment, never from the configuration. Calls
block; in asyncio, run them with `asyncio.to_thread`. Failures raise `PqcaError` with a reason
code and no secrets. The package needs a native library with C ABI 2 (released after
0.1.0-beta.4) and refuses an older one when it loads; a method whose operation the loaded library
lacks raises reason `unsupported`.

`Engine` and `Core` tell which provider runs each algorithm: `providers()` (for example
`{"ML-DSA-65": "aws-lc-rs", ...}`) and `backends()` (each registry algorithm: `core`, or `none`
where the core does not serve it). Python runs every algorithm in the Rust core; the settings
`crypto.backend`, `crypto.provider_order` and `crypto.algorithm_backends` are checked with the
same rules and messages as in the other languages, and a setting asking for a native backend
is refused when the handle opens.

Handles can be shared between threads, and closing one while other threads call it is safe:
those calls finish, later ones raise reason `closed`. Open handles in the process that uses
them: in a child after `fork()` a parent's handle raises reason `forked`, and closing it there
leaves the parent's connections alone. Handles cannot be copied or pickled.

```python
from pqc_agility import Engine

with Engine(config) as engine:
    stored = engine.protect_field("customers", "email", [row_id], b"alice@example.com", org_id=org)
    plaintext = engine.open_field("customers", "email", [row_id], stored)
```

## Examples

Complete programs in [`examples/`](examples/), run in CI against PostgreSQL 19 over TLS and shown in the [guides](https://pqcagility.dev/docs/guides/): `fields` (setup, protect, search, open), `envelope` (the public-key envelope), `erasure` (retention rules, a legal hold, and the scheduled job), `rotation` (a rotation job with a second person's approval, checks, and cutover), `messages` (two organizations), `cbom` (the live CBOM), `files` and `core` (no database). Each part connects as its own database user. To run them on your computer, with Docker or nerdctl, the native library built (see below), and psycopg for the rotation example, which writes its own rows (`pip install "psycopg[binary]==3.3.10"`):

```sh
PQCA_LIBRARY=rust/target/debug/libpqc_agility.so examples/run.sh            # every example
RUNTIME=nerdctl PQCA_LIBRARY=... examples/run.sh messages
```

## Building and testing

```bash
git clone --recurse-submodules https://github.com/pqc-agility/pqc-agility-python.git
cd pqc-agility-python
cargo build --locked --manifest-path rust/Cargo.toml -p pqc-agility-ffi
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements-test.txt
PYTHONPATH=src PQCA_LIBRARY="$PWD/rust/target/debug/libpqc_agility.so" .venv/bin/python -m unittest discover -s tests -v
```

The `rust` submodule pins the Rust core (which pins the specification); updates move the pin
explicitly. Tests that need PostgreSQL, OpenBao, or the Secrets Manager emulator are skipped
unless their environment variables are set; CI runs all of them (see `.github/workflows/ci.yml`).

**In web applications.** `integration/` runs FastAPI under Uvicorn and Django under Gunicorn, each
with several worker processes, signing with `Core` and protecting a field with `Engine` on every
request (`integration/run.sh`, in CI). Open the handles once per process, after the server has
forked its workers: a handle opened before `fork()` (Gunicorn `--preload`) is refused in the
worker with reason `forked`, so a worker never shares its parent's database connections.

**A whole service.** [`samples/customer-records/`](samples/customer-records/) is a small FastAPI
service: per-person keys, search by email, erasure with a retention rule and legal holds, and the
daily job, with a bearer token and security headers; tested in CI and scanned with OWASP ZAP.

**Conformance.** This package is the Python adapter for the C ABI ([interface contracts, Section 4.6](https://github.com/pqc-agility/spec/blob/main/interfaces/contracts.md#46-inbound-port-the-c-abi)), in three layers: loader, boundary and facades. Its tests run the spec's [`binding-requests-v1`](https://github.com/pqc-agility/spec/blob/main/conformance/bindings/binding-requests-v1.json) from the `rust` submodule, so it refuses the same requests, with the same reasons and messages, as every other language package.

## Security

See [SECURITY.md](SECURITY.md). Vulnerabilities in the Rust core are reported to
[`pqc-agility-rust`](https://github.com/pqc-agility/pqc-agility-rust/security).

## License

Apache-2.0.

Built by a person with AI: see [who is behind it](https://pqcagility.dev/about/#who-is-behind-it).
