# Changelog

Changes that matter to applications using this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[PEP 440](https://peps.python.org/pep-0440/) (`0.1.0b8` is 0.1.0-beta.8 in the other languages).
Before 1.0, a beta may change behaviour: each entry says what to check when you update. Changes in
the Rust core itself are in its [changelog](https://github.com/pqc-agility/pqc-agility-rust/blob/main/CHANGELOG.md).

## [Unreleased]

### Added

- `Engine.providers()`, `Core.providers()`: the provider running each algorithm the Rust core
  serves (for example `aws-lc-rs`). `Engine.backends()`, `Core.backends()`: each algorithm of
  the registry (`pqc_agility.ALGORITHMS`) with `core`, or `none` where the core does not serve
  it. Python runs every algorithm in the core.

### Changed

- The backend settings (`crypto.backend`, `crypto.provider_order`, `crypto.algorithm_backends`)
  are checked by the core with the same rules and messages in every language. A setting asking
  for a native backend is refused when the handle opens, now with the message "... the
  language package runs every algorithm in the core"; `PQCA_CRYPTO_BACKEND` is not read through
  the C ABI. The core reports malformed ML-KEM ciphertexts and public keys, X25519 low-order
  points and ML-DSA contexts over 255 bytes as `invalid_input` (was `provider_failure`).

## [0.2.0b1] - 2027-01-01

0.2.0 starts afresh: every time in the database and in messages is in microseconds, and it needs
a new database created from the 0.2.0 schema; there is no upgrade from 0.1.0. See the Rust core's
[changelog](https://github.com/pqc-agility/pqc-agility-rust/blob/main/CHANGELOG.md) for the
fresh-start notes. Run one version of the library against one database.

**Uses the Rust core 0.2.0-beta.1.**

### Changed

- A check that ends with nothing checked is refused: `replay_erasure_events` with trusted keys and no checkpoints stored or given is refused (`invalid_request`; pass `include_stored=False` to replay on the hash chain alone), and a verification in which every checkpoint was signed by a `disabled` key fails (`store_data_invalid`). A checkpoint copy must carry every key.
- A configuration is refused (`invalid_config`) when a key listed in `erasure_checkpoints.trusted_keys` (by id or public key) is also trusted for the audit chain in `audit_checkpoints.trusted_keys`: give each chain its own key, or limit it there with `chains`.
- `replay_erasure_events(since_datetime_epoch, actor)`: the time is in microseconds since the
  Unix epoch (was `since_epoch_ms`, milliseconds). A time in milliseconds is refused.
- `Core.open_wire(keys_id, envelope, receiver_org_id, channel, now_datetime_epoch, window_seconds, ...)`:
  now in microseconds, the window in seconds (was `now_epoch_ms` and `window_ms`). A message
  header carries `sent_datetime_epoch` in microseconds (was `timestamp_epoch_ms`).
- `engine.security_counts()` returns `since_datetime_epoch` in microseconds (was `since_ms`).
- The time zone is one setting for the library: top-level `time_zone` (was `erasure.time_zone`,
  which is now refused). `erasure.time_zone()` and `erasure.today()` read it.
- `simulate_future_date=True` is refused unless the configuration sets
  `"erasure": {"allow_simulated_dates": true}`. Set it only in tests that move time forward.
- The production profile refuses `allow_simulated_dates`.
- The rotation example writes `created_datetime_epoch` in microseconds (it wrote milliseconds,
  which the 0.2.0 schema refuses).
- Opening an engine, provisioning or erasure service refuses a database that was not created
  from the 0.2.0 schema, with a message saying so.
- Signed checkpoints: the field `last_audit_event_id` is now `last_event_id` (both chains), and
  `event_count` and `created_datetime_epoch` are integers in the checkpoint objects. Copies kept
  in the old form are refused (`invalid_request`); the signatures themselves are unchanged.
- `audit_checkpoints.trusted_keys` also takes, per key id, `{ "public_key_b64", "status",
  "chains" }` with status `active`, `verify_decrypt_only`, `disabled`, `compromised_revoked` or
  `destroyed`; the signer must be an `active` trusted key. `trusted_keys` is keyed by the
  `signer_key_id` the signer writes (the full KMS ARN, or Transit `{mount}/{key}:v{N}`). Retire a
  key with `verify_decrypt_only`; never remove a key whose checkpoints are kept. An optional `erasure_checkpoints`
  section gives the erasure chain its own signer and trusted keys.

### Added

- `verify_audit_chain_report(checkpoints, include_stored, *, min_checkpoints, min_covered_events)`: `verify_audit_chain_with` returning the whole report (`events`, `checkpoints_checked`, `checkpoint_covered_events`, `checkpoints_skipped`, and `stored_not_in_copies` when copies are given without `include_stored`).
- `verify_audit_chain_with(checkpoints, include_stored, *, min_checkpoints, min_covered_events)`
  and `verify_event_chain_with_checkpoints(..., *, min_checkpoints, min_covered_events)`: a check
  that covers fewer checkpoints or events raises `PqcaError` with reason `store_data_invalid`.
- `verify_event_chain_with_checkpoints` also returns `checkpoint_covered_events`,
  `checkpoints_skipped` (ids signed by a disabled key) and, when copies were given without
  `include_stored`, `stored_not_in_copies` (stored checkpoint ids missing from the copies).
- `replay_erasure_events(since_datetime_epoch, actor, *, checkpoints, include_stored, min_checkpoints, min_covered_events)`:
  with trusted keys, the chain is checked against the stored checkpoints (and the copies given)
  before the replay.
- The provisioning and erasure services record their provider inventory at startup (with
  `service_name` and a node name: `<database env_prefix>_NODE_ID`, else `HOSTNAME` or
  `COMPUTERNAME`), including a checkpoint signer's connection, so a TLS 1.2
  opt-out there shows in the CBOM. A warning line names a missing `time_zone`.

## [0.1.0b15] - 2027-01-01

The last 0.1.0 release. Users of 0.1.0-beta.14 and earlier should upgrade: erasure no longer
runs on a future day by mistake, the erasure event chain can be certified by signed checkpoints,
and erasure dates can follow a named time zone. 0.2.0 starts afresh, with times in microseconds
and a fresh database (see the specification's
[project status](https://github.com/pqc-agility/spec/blob/main/docs/project-status.md)).

**Uses the Rust core 0.1.0-beta.15.** What to check when updating: run the schema upgrade
`2027-01-erasure-checkpoints.sql` (in the schema's `upgrades/` folder; safe to repeat) before
writing erasure checkpoints, and pass a simulated future date only in tests. Then check the
changes below; the Rust core's
[changelog](https://github.com/pqc-agility/pqc-agility-rust/blob/main/CHANGELOG.md) lists the rest.

### Added

- Erasure dates in a named time zone: configuration `erasure.time_zone`, an IANA name such as
  `Asia/Kolkata` or `America/New_York` (none by default: the UTC date, with one day of tolerance in the refusal). `Erasure.today()`, `Erasure.time_zone()` and `Erasure.process_due_today(actor, limit=100)`: today's date there, and the
  daily job without a date; a later day is then refused exactly. An unknown name, an abbreviation
  (`IST`), a fixed offset (`+05:30`) or other letter case is refused when the service starts
  (`invalid_config`). Times stay in UTC in the database.
- A sample service, `samples/customer-records/`: FastAPI with per-person keys, search by blind index, and
  erasure with a retention rule, legal holds and the daily job; bearer token, strict input checks and
  security headers. Its tests run in CI; scanned with OWASP ZAP (baseline and API scans, no
  failures; see its README).
- Signed checkpoints of the erasure event chain: `Erasure.write_erasure_checkpoint()`, `Erasure.erasure_checkpoints()` and
  `Erasure.verify_event_chain_with_checkpoints(checkpoints, include_stored=False, previous=None)`. One `audit_checkpoints` signer and its
  trusted keys serve both chains. A chain rebuilt with valid hashes, removed events, an unknown
  key, a checkpoint of the audit chain, or one past the end of the chain fail verification. The
  erasure example writes and checks a checkpoint. Needs the schema upgrade
  `2027-01-erasure-checkpoints.sql`.

### Changed

- `request_erasure`, `request_erasure_all_labels` and `process_due` refuse a `today` more than one
  day after the clock's UTC date (`invalid_request`): it would erase data before its retention
  ends. Tests that move time forward pass `simulate_future_date=True`.
- `verify_event_chain_with_checkpoints` refuses a call that ends with no checkpoint to check (an
  empty list without `include_stored`, or nothing stored); `checkpoints_checked` counts each
  checkpoint once.

### Documentation

- `reinstate`: erasure is one-way. A person who comes back gets a new data subject id; reinstate only to
  undo a mistaken erasure, after clearing the person's values from before it. Those never open again:
  `key_not_found` before reinstatement, `signature_invalid` after it.

## [0.1.0b14] - 2026-12-31

Users of 0.1.0-beta.13 and earlier should upgrade. This release fixes legal hold weaknesses: with
two holds on one data subject, releasing one lifted both, so a scheduled erasure could run under
the other; and a hold placed after a backup was lost when that backup was restored. Fixes go
into new releases only (see the specification's
[stability and versioning](https://github.com/pqc-agility/spec/blob/main/docs/stability-and-versioning.md)).

**Uses the Rust core 0.1.0-beta.14.** What to check when updating: run the schema upgrades first,
every file in the schema's `upgrades/` folder in name order (each is safe to repeat; this release
needs `2026-12-erasure-chain.sql`, `2026-12-head-ids.sql`, `2026-12-hold-placed.sql` and
`2026-12-legal-holds.sql`). Update every service that writes erasure data together. Then check
the changes below; the Rust core's
[changelog](https://github.com/pqc-agility/pqc-agility-rust/blob/main/CHANGELOG.md) has the details.

### Added
- `Erasure.verify_event_chain_with(previous)`: pass the report of an earlier verification, kept outside the database, and
  verification also fails unless its last hash is still the hash of event number `events`
  (events removed up to that position with the chain head set back). A missing report
  (`None`), or one whose `events` or `last_row_hash` is missing, null or of the wrong type, is
  refused with `invalid_request`, never read as "no earlier report";
  `verify_event_chain` itself takes no report. Verification also fails when a legal hold record
  has no matching event for its placement or release, or was re-opened directly. Needs the
  schema upgrades of this release.
- **Legal hold records.** Each legal hold is recorded with its own identifier; a data subject can
  have several, and its keys stay held until every one is released. `Erasure.release_legal_hold(...,
  legal_hold_id=None)` releases one hold by its identifier, or every open hold of the subject.
- `Erasure.replay_erasure_events(since_epoch_ms, actor)`: after a restore of the subject keys from
  a backup, verifies the erasure event chain first, then deletes again what was erased since (a key
  created after its erasure is kept) and sets legal holds again from the records. Each data subject
  whose keys changed gets a `replayed` erasure event recorded under `actor`. `since_epoch_ms` must
  be milliseconds and not in the future (`invalid_request` otherwise). Safe to repeat.
- **Files through the engine.** `Engine.protect_file(src, dst, key_label, org_id=None,
  chunk_size=...)` seals a stream under the current version of the label; the engine resolves the
  keys and makes the `file_id` (keep it with the object's reference). `Engine.open_file(src, dst,
  key_label, mode="whole_file", file_id=None)` opens it: `"whole_file"` checks every chunk before
  writing any plaintext, `"progressive"` writes each chunk once it is checked.
  `Engine.open_file_range(src, offset, length, dst, key_label, file_id=None)` writes only those
  bytes, reading only the chunks that hold them. Needs the Rust core from 0.1.0-beta.14; an older
  library refuses with `unsupported`.
- `Core.open_file_range(keys_id, src, offset, length, dst, file_id=None)`, and a `mode` for
  `Core.open_file` (default `"progressive"`, as before).
- The result of `seal_file` and `protect_file` includes `object_length`.
- `Erasure.verify_event_chain()` verifies the hash chain of erasure events: it raises if an event
  was changed outside the library or inserted between two others, if an event or the chain head is missing, or if the
  events written before the chain began changed. It returns `events`, `unchained_before_upgrade`
  (events written before the database upgrade that added the chain), `last_row_hash` and
  `last_erasure_event_id`; keep the hash and count outside the database and compare them next time.
  Needs the Rust core from 0.1.0-beta.14 and the schema upgrade `2026-12-erasure-chain.sql`.

### Changed
- **Breaking:** `release_retention(data_subject_id, key_label, basis_ref, actor, org_id=None)` needs the label; a rule set without a label, which covers every label
  of the subject, is released by `release_subject_retention(data_subject_id, basis_ref, actor, org_id=None)`. A missing label (`None`, as a misspelt key or a failed
  lookup gives) is refused with `invalid_request` instead of releasing the subject-wide rule,
  which could make every label of the subject erasable.
- **Breaking:** "all" has a method of its own. `release_legal_hold(data_subject_id, legal_hold_id, actor, org_id=None)` needs the hold id, and
  `release_all_legal_holds(data_subject_id, actor, org_id=None)` releases every open hold; `request_erasure(data_subject_id, key_label, request_ref, today, actor, org_id=None)` needs the label, and `request_erasure_all_labels(data_subject_id, request_ref, today, actor, org_id=None)` erases every label. A
  missing hold id or label (`None`, or an empty string, as a misspelt key or a failed lookup
  gives) is refused with `invalid_request` instead of meaning every hold or every label, which
  neither a release nor an erasure could undo. The new parameter order also makes a call
  written for 0.1.0-beta.13 fail instead of running with another meaning. What to check: replace
  calls without a hold id by `release_all_legal_holds`, and calls without a label by
  `request_erasure_all_labels`.
- Error messages from the library are clearer: a cryptographic failure says what its reason
  means (`mac_invalid`: "the value's authentication tag does not verify") instead of repeating
  the reason, settings errors name the variable with its prefix and give file paths, and an
  engine that cannot read the database at open gives the database's own reason. Match errors on
  their reason, which is unchanged; the message text may still change before 1.0.
- **Legal holds and erasure.** A key created while a legal hold is open starts out held, and an
  erasure request defers while any hold record of the subject is open. Placing a hold on a subject
  whose keys were held without a record (before this release) first records that hold, so releasing
  the new hold by its identifier keeps the old one.
- `Erasure.request_erasure(...)` for a subject with no keys and no erasure history returns
  `completed: False` with nothing erased (the request is closed as cancelled), and the same request
  again (same subject, label and `request_ref`) returns the existing request instead of a second.
- `Erasure.set_legal_hold(...)` returns `{"legal_hold_id", "keys"}` instead of the number of keys,
  and `Erasure.release_legal_hold(...)` returns `{"holds_released", "keys"}`. Needs the core library
  and database upgrade of the same release (`2026-12-legal-holds.sql`).

## [0.1.0b13] - 2026-12-30

### Changed
- **Uses the Rust core 0.1.0-beta.13.** What to check when updating: run the schema upgrade
  `upgrades/2026-12-erasure-head.sql` first (the key change check, now on by default, needs its
  table; an engine refuses to open without it), or set `cache.key_change_check` to `"off"`. A
  `<prefix>_APP_SCHEMA` that is set but empty is now refused with `invalid_input` when the part
  opens; unset it if the part needs no application schema.

### Added
- The result of `evaluate_policy` has `inventory_rows_skipped`, and a CBOM export that left inventory
  rows out has the property `pqc-agility:inventory_rows_skipped`.
- `security_counts()` on the engine: failures since it opened, by reason code and by operation, to
  export to your monitoring.
- `invalidate_keys(key_label, org_id)` on the engine: drops cached keys at once (every key, or every version of one
  label) when your queue or notification says a key was revoked; the next use reloads it.
- Key change check before every operation (`cache.key_change_check`, on by default): one small
  query reads the audit chain head and an erasure counter, and the keys changed since are dropped,
  so a revocation, new key version, partner suspension or erasure made through the library is
  seen by every service from its next operation.
- `cache.key_ttl_seconds_by_label`: how long unwrapped keys of each label may stay in memory
  (seconds for the most sensitive content, minutes for the rest).
- TLS client certificates for the databases: `<prefix>_CLIENT_CERT_FILE` and
  `<prefix>_CLIENT_KEY_FILE`.

### Fixed
- From the core: messages within one organization no longer load the other side's private key
  (the sending part's signing key when opening, the receiving part's decapsulation key when
  sending). Details in the core's changelog.

## [0.1.0b12] - 2026-12-29

### Changed
- **Uses the Rust core 0.1.0-beta.12.** No schema upgrade is needed. What to check when updating:
  a `<prefix>_KEYS_SCHEMA` or `<prefix>_SUBJECT_SCHEMA` that is set but empty is now refused with
  `invalid_input` (unset it to use the default schema), and a reader whose secrets-store policy
  allowed the signing key only so that reads worked can now be refused it.

### Added
- Open a file only if it is the one you expect: `open_file(keys_id, src, dst, file_id=...)` takes
  the file id you stored with the object's reference. Another file, even a valid one under the same
  key, fails with `context_mismatch` before any plaintext is written.

### Fixed
- From the core: a message whose sender's clock ran ahead could be accepted a second time after
  expired message IDs were purged; reading a protected value loaded the writer's signing key;
  data subjects' keys were cached without a limit. An inventory row that does not parse no longer
  stops the CBOM export or the policy evaluation (an `inventory_row_skipped` line counts such rows),
  and a long-running engine refreshes its inventory row once a day. Details in the core's
  changelog.

## [0.1.0b11] - 2026-12-28

### Changed
- **Uses the Rust core 0.1.0-beta.11** (0.1.0-beta.10 was tagged but never published). Before
  updating, run the schema upgrades `2026-12-inventory-connections.sql`, then
  `2026-12-inventory-content-hash.sql`, from `spec/schema/<dialect>/upgrades/`: the engine now
  records its provider inventory when it opens, one row per distinct observation, refreshed at most
  hourly. If that record cannot be written, the engine still opens and writes an
  `inventory_not_recorded` JSON line to standard error. In the production profile, set `<database prefix>_NODE_ID` where neither `HOSTNAME` nor
  `COMPUTERNAME` is set and the host is not Linux. A connection that accepts TLS 1.2
  (`<prefix>_TLS_MIN_VERSION=1.2`) writes one JSON line to standard error at startup.
- **The provisioning and erasure parts may leave out `secrets`** when they only administer policy;
  adding, importing or destroying key material without it fails with `invalid_config`.

### Added
- The engine names this package's runtime (`CPython 3.14.11`, for example) in the provider inventory, through
  the configuration key `language_runtime`; a value the application sets is kept. CI checks that
  the runtime was recorded.
- The live CBOM lists the TLS of each node's connections, and OIDs, classical security levels, key
  identifiers, sizes and activation dates (CERT-In's minimum elements).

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
