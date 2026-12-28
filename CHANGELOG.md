# Changelog

Changes that matter to applications using this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[PEP 440](https://peps.python.org/pep-0440/) (`0.1.0b8` is 0.1.0-beta.8 in the other languages).
Before 1.0, a beta may change behaviour: each entry says what to check when you update. Changes in
the Rust core itself are in its [changelog](https://github.com/pqc-agility/pqc-agility-rust/blob/main/CHANGELOG.md).

## [Unreleased]

## [0.1.0b9] - 2026-12-28

### Changed (from the Rust core)
- **Public key fingerprints:** `public_keys` gives each key's `fingerprint` (SHA-256, 64 lowercase hex
  characters); `import_counterparty_keys` checks a key against a `fingerprint` given with it and refuses a mismatch
  with `fingerprint_mismatch`.
- **Clearer store errors:** a database failure inside a cryptographic operation names the
  application table and the SQLSTATE, for example `table wire_replay_guard in the application
  schema: undefined table (SQLSTATE 42P01)`. Cryptographic failures still give only their reason.
- **Versions as digit strings:** `key_version` and `row_version` may be given as a string of
  digits (`"7"`), as database drivers return `bigint` columns; anything else is still refused.

## [0.1.0b8] - 2026-12-27

First release on PyPI, as `0.1.0b8`, at the same version as the other language packages.

### Changed (since building from source at 0.1.0b1)
- **Requests the package refuses before a call follow the C ABI contract** (interface contracts,
  Section 4.6), with the same reasons and messages as every other language package:
  - NaN, infinity, integers beyond the range of a double, keys that are not text, text with a lone
    surrogate, and values of types with no JSON form (sets, bytes, objects) are `PqcaError` with
    `invalid_request`, "a value in the request has no JSON form" (a `TypeError` before, or the
    core's "request is not JSON");
  - more than 127 nested lists or dicts are `invalid_request`, "the request is nested more than
    127 levels";
  - text containing a NUL character, where the library reads a C string, is `invalid_request`,
    "text contains a NUL character".

  **Check:** code that caught `TypeError` from calls, or compared error messages; compare `reason`
  instead.

### Added
- Tests run the shared suite `binding-requests-v1` from the specification.
- Tested in web applications: FastAPI under Uvicorn and Django under Gunicorn, with several worker
  processes; a handle opened before Gunicorn's fork (`--preload`) is refused in the worker with
  `forked`. Open the handles once per process, after the fork.
