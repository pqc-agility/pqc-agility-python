"""Python binding of the PQC Agility library, over its C ABI (Blueprint Section 6.4).

Three handles, all usable from several threads and as context managers:

* :class:`Engine` - runtime role of one service: protect and open fields, blind-index queries;
  the library's adapters read keys and policies (``io = rust``).
* :class:`Provisioning` - provisioning or policy administration role: key versions, field
  policies, profile assignment, policy evaluation, audit-chain verification.
* :class:`Core` - the sans-I/O core (``io = native``): the application resolves keys with its own
  drivers and SDKs (for example asynchronously) and passes them in once; the core computes with
  no database, network, or file access.

All take a deployment configuration dictionary (``spec/interfaces/schemas/deployment-config-v1.schema.json``,
with examples in ``spec/interfaces/examples/deployment``); database
credentials come from the environment (``{env_prefix}_PASSWORD_FILE`` or ``{env_prefix}_PASSWORD``),
never from the configuration. Calls block; in an asyncio program run them with
``asyncio.to_thread``. Failures raise :class:`PqcaError` with a reason code and no secrets.

Opened plaintext is returned as ``bytes``; Python cannot wipe immutable objects, so keep
plaintext lifetimes short. The library wipes its own copies.
"""

from __future__ import annotations

import base64
import json
import platform
from dataclasses import dataclass
from typing import Any, Optional, Sequence

from ._ffi import ffi, lib

__all__ = ["ALGORITHMS", "Actor", "Core", "Engine", "Erasure", "PqcaError", "Provisioning", "version"]

#: The algorithm registry, in its order (spec/schemas; the backend-map-v1 vectors carry it too).
ALGORITHMS = (
    "AES-256-CTR",
    "XCHACHA20",
    "ML-KEM-768",
    "ML-KEM-1024",
    "X25519",
    "X25519MLKEM768",
    "X-WING",
    "HQC-KEM",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-256s",
    "Ed25519",
    "Ed448",
    "ECDSA-P384",
    "RSA-4096",
    "MLDSA65-Ed25519-SHA512",
    "MLDSA87-ECDSA-P384-SHA512",
    "MLDSA87-Ed448-SHAKE256",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "HMAC-SHA512",
    "KMAC256",
    "HKDF-SHA-256",
    "AES-256-KW",
    "SHA-512",
    "SHA-384",
    "SHA-256",
)


class PqcaError(Exception):
    """A failed call: ``reason`` is a stable code (e.g. ``key_not_found``, ``invalid_request``)."""

    def __init__(self, reason: str, message: str, correlation_id: Optional[str] = None):
        super().__init__(f"{reason}: {message}")
        self.reason = reason
        self.message = message
        self.correlation_id = correlation_id


def version() -> str:
    """The library version."""
    return ffi.string(lib.pqca_version()).decode("utf-8")


def _require_text(method: str, name: str, value) -> None:
    """A value that narrows a call to one hold or one label: a missing one (``None``, from a
    misspelt key, say) must not turn the call into one over every hold or label."""
    if not isinstance(value, str) or not value:
        raise PqcaError(
            "invalid_request",
            f"{method} needs {name} as a non-empty string; the method for all of them has its own name",
        )


def _take(p) -> Optional[str]:
    """Reads and frees (wipes) a string returned by the library."""
    if p == ffi.NULL:
        return None
    try:
        return ffi.string(p).decode("utf-8")
    finally:
        lib.pqca_string_free(p)


def _raise(code: int, error_p) -> None:
    text = _take(error_p)
    if text is None:
        raise PqcaError("internal", f"call failed with status {code}")
    e = json.loads(text)
    raise PqcaError(e.get("reason", "internal"), e.get("message", ""), e.get("correlation_id"))


def _cstr(s: str):
    # The library reads a C string only up to its first NUL: refuse rather than cut the text short.
    if "\0" in s:
        raise PqcaError("invalid_request", "text contains a NUL character")
    return ffi.new("char[]", s.encode("utf-8"))


_MAX_DEPTH = 127  # the deepest nesting of objects and arrays the core reads
_NO_JSON_FORM = "a value in the request has no JSON form"
_DOUBLE_MAX = 1.7976931348623157e308


def _check(v, depth: int) -> None:
    """The adapter's refusals 3 and 4 (interface contracts, Section 4.6): values with no JSON form
    the core accepts, and nesting past 127 levels. json.dumps would write NaN and Infinity, numbers
    of any size, and keys that are not text (as text), which the core reads otherwise."""
    if v is None or isinstance(v, bool):
        return
    if isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:  # a lone surrogate
            raise PqcaError("invalid_request", _NO_JSON_FORM) from None
        return
    if isinstance(v, int):
        if abs(v) > _DOUBLE_MAX:
            raise PqcaError("invalid_request", _NO_JSON_FORM)
        return
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            raise PqcaError("invalid_request", _NO_JSON_FORM)
        return
    if isinstance(v, (dict, list, tuple)):
        if depth + 1 > _MAX_DEPTH:
            raise PqcaError("invalid_request", "the request is nested more than 127 levels")
        if isinstance(v, dict):
            for k, x in v.items():
                if not isinstance(k, str):
                    raise PqcaError("invalid_request", _NO_JSON_FORM)
                _check(k, depth)
                _check(x, depth + 1)
        else:
            for x in v:
                _check(x, depth + 1)
        return
    raise PqcaError("invalid_request", _NO_JSON_FORM)


def _to_json(value) -> str:
    """A request (or configuration) as JSON, after the adapter's checks."""
    _check(value, 0)
    return json.dumps(value)


def _shown(name: str) -> str:
    """An operation name for an error message: echoed only when it looks like one (lowercase
    letters and ``_``, at most 40 characters), so a secret passed by mistake is never echoed."""
    ok = 0 < len(name) <= 40 and all(c == "_" or "a" <= c <= "z" for c in name)
    return name if ok else "(name not shown)"


def _read_exactly(stream, length: int) -> bytes:
    """Reads exactly ``length`` bytes of a sealed object, or raises invalid_request."""
    data = stream.read(length)
    if len(data) != length:
        raise PqcaError("invalid_request", "the sealed object is truncated")
    return data


@dataclass(frozen=True)
class Actor:
    """Who acts, for audit and approvals (canonical lowercase UUIDs)."""

    actor_id: str
    correlation_id: str
    request_ref: Optional[str] = None

    def to_json(self) -> dict:
        return {
            "actor_id": self.actor_id,
            "correlation_id": self.correlation_id,
            "request_ref": self.request_ref,
        }


# Each handle kind's operations as the loaded library reports them (see _Handle._operations).
_NOT_ASKED = object()
_operations: dict = {}


class _Handle:
    _ctype = ""

    @classmethod
    def _fn(cls, name: str):
        """The handle's C function, looked up on first use: a library older than this package may
        lack a handle's functions (the erasure ones arrived after 0.1.0-beta.4)."""
        try:
            return getattr(lib, f"{cls._ctype}_{name}")
        except AttributeError:
            raise PqcaError(
                "unsupported", f"the native library has no {cls._ctype}_{name} (too old for this package)"
            ) from None

    def __init__(self, config: dict):
        self._handle = None  # the library's number for the handle; it checks every use
        if self._ctype == "pqca_engine" and isinstance(config, dict) and "language_runtime" not in config:
            # The engine records the runtime in the provider inventory (the CBOM's modules).
            config = {**config, "language_runtime": f"{platform.python_implementation()} {platform.python_version()}"}
        open_fn = self._fn("open")
        out = ffi.new(f"{self._ctype} *")
        err = ffi.new("char **")
        code = open_fn(_cstr(_to_json(config)), out, err)
        if code != lib.PQCA_OK:
            _raise(code, err[0])
        self._handle = out[0]

    def call(self, operation: str, request: dict) -> dict:
        """Runs a named operation with a JSON-compatible request; returns the response."""
        handle = self._handle
        if handle is None:
            raise PqcaError("closed", "the handle is closed")
        if operation != "operations":
            known = _operations.get(self._ctype, _NOT_ASKED)
            if known is _NOT_ASKED:
                known = self._operations(handle)
            if known is not None and operation not in known:
                raise PqcaError(
                    "unsupported",
                    f"the native library {version()} has no {self._ctype} operation {_shown(operation)}",
                )
        return self._raw(handle, operation, request)

    def _operations(self, handle) -> Optional[frozenset]:
        """The library's operations for this kind of handle, asked once per process; None for a
        library that does not report them (0.1.0-beta.4 and older), which then gets every call."""
        try:
            known = frozenset(self._raw(handle, "operations", {})["operations"])
        except PqcaError as e:
            if e.reason != "invalid_request":
                raise
            known = None
        _operations[self._ctype] = known
        return known

    def _raw(self, handle, operation: str, request: dict) -> dict:
        resp = ffi.new("char **")
        err = ffi.new("char **")
        code = self._fn("call")(handle, _cstr(operation), _cstr(_to_json(request)), resp, err)
        if code != lib.PQCA_OK:
            _take(resp[0])
            _raise(code, err[0])
        text = _take(resp[0])
        return json.loads(text) if text else {}

    def providers(self) -> dict:
        """The provider running each algorithm the Rust core serves, for example
        ``{"ML-DSA-65": "aws-lc-rs", "KMAC256": "rustcrypto", ...}``. Python runs every algorithm
        in the core: the core's ``crypto.core_providers`` chooses among them."""
        return dict(self.call("providers", {})["providers"])

    def backends(self) -> dict:
        """Which backend runs each algorithm of the registry: ``"core"``, or ``"none"`` where
        the core does not serve it (the policy or the providers leave it out). Python has no
        native backend: a configuration asking for one (``crypto.backend`` ``native``, or a pin
        to ``native``) is refused when the handle opens, with the same message as in the other
        packages."""
        served = self.providers()
        return {a: ("core" if a in served else "none") for a in ALGORITHMS}

    def close(self) -> None:
        """Releases the handle. Calls still running on other threads finish first; later calls
        fail with reason ``closed``. In a child process after ``fork()`` nothing shared with the
        parent is released. Closing twice does nothing."""
        handle, self._handle = self._handle, None
        if handle is not None:
            self._fn("close")(handle)

    # A handle is one open resource: copies would close it under each other, and its number means
    # nothing in another process.
    def __copy__(self):
        raise TypeError(f"a {type(self).__name__} handle cannot be copied: open another")

    def __deepcopy__(self, memo):
        raise TypeError(f"a {type(self).__name__} handle cannot be copied: open another")

    def __reduce_ex__(self, protocol):
        raise TypeError(f"a {type(self).__name__} handle cannot be pickled: open one in each process")

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # noqa: BLE001 - never raise from a finalizer
            pass


class Engine(_Handle):
    """The runtime engine of one service."""

    _ctype = "pqca_engine"

    def protect_field(
        self,
        table: str,
        column: str,
        record_pk: Sequence[str],
        plaintext: bytes,
        org_id: Optional[str] = None,
        row_version: Optional[int] = None,
    ) -> dict:
        """Encrypts and signs a field value; returns the stored form (ciphertext, signature,
        blind index, key binding) for the application to write.

        Example::

            engine = Engine(json.load(open("pqc-agility.json")))
            stored = engine.protect_field("customers", "email", [customer_id], b"alice@example.com", org_id=org_id)
            # Write stored["ciphertext"], stored["signature"], stored["blind_index"], and the key
            # binding to the row's columns.

        Guide: https://pqcagility.dev/docs/guides/fields/
        """
        return self.call(
            "protect_field",
            {
                "table": table,
                "column": column,
                "record_pk": list(record_pk),
                "row_version": row_version,
                "org_id": org_id,
                "plaintext_b64": base64.b64encode(plaintext).decode("ascii"),
            },
        )

    def open_field(
        self,
        table: str,
        column: str,
        record_pk: Sequence[str],
        value: dict,
        row_version: Optional[int] = None,
    ) -> bytes:
        """Verifies, then decrypts a stored value of this record and column.

        Example::

            # `value` is the stored form read back from the row (as protect_field returned it).
            plaintext = engine.open_field("customers", "email", [customer_id], value)

        Guide: https://pqcagility.dev/docs/guides/fields/
        """
        r = self.call(
            "open_field",
            {
                "table": table,
                "column": column,
                "record_pk": list(record_pk),
                "row_version": row_version,
                "value": value,
            },
        )
        return base64.b64decode(r["plaintext_b64"])

    def blind_index_query(
        self, table: str, column: str, value: str, org_id: Optional[str] = None
    ) -> list:
        """Blind indexes to search a column for ``value``, one per usable key version.

        Example::

            # One value per usable key version; " Alice@Example.com" finds "alice@example.com"
            # when the field policy normalizes with nfc_trim_lower.
            search = engine.blind_index_query("customers", "email", " Alice@Example.com", org_id=org_id)
            # SELECT ... FROM customers WHERE org_id = %s AND email_bi = ANY(%s)

        Guide: https://pqcagility.dev/docs/guides/fields/
        """
        r = self.call(
            "blind_index_query", {"table": table, "column": column, "value": value, "org_id": org_id}
        )
        return list(r["blind_indexes"])


    def protect_subject_field(
        self,
        table: str,
        column: str,
        record_pk: Sequence[str],
        plaintext: bytes,
        data_subject_id: str,
        org_id: Optional[str] = None,
        row_version: Optional[int] = None,
    ) -> dict:
        """Mode C: encrypts with the data subject's key (created on first use, wrapped by the
        configured key-encryption key) and signs with the purpose key version.

        Example::

            stored = engine.protect_subject_field("customers", "tax_id", [customer_id], b"ABCDE1234F",
                                                  data_subject_id=customer_id, org_id=org_id)
            plaintext = engine.open_subject_field("customers", "tax_id", [customer_id], stored,
                                                  data_subject_id=customer_id)

        Guide: https://pqcagility.dev/docs/guides/erasure/
        """
        return self.call(
            "protect_subject_field",
            {"table": table, "column": column, "record_pk": list(record_pk), "row_version": row_version,
             "org_id": org_id, "data_subject_id": data_subject_id,
             "plaintext_b64": base64.b64encode(plaintext).decode("ascii")},
        )

    def open_subject_field(
        self,
        table: str,
        column: str,
        record_pk: Sequence[str],
        value: dict,
        data_subject_id: str,
        row_version: Optional[int] = None,
    ) -> bytes:
        """Mode C: verifies, then unwraps the subject key and decrypts. Fails with
        ``key_not_found`` once the data subject's key for the label is erased."""
        r = self.call(
            "open_subject_field",
            {"table": table, "column": column, "record_pk": list(record_pk), "row_version": row_version,
             "value": value, "data_subject_id": data_subject_id},
        )
        return base64.b64decode(r["plaintext_b64"])

    def seal_wire(
        self,
        channel: str,
        org_id: str,
        payload: bytes,
        counterparty_id: Optional[str] = None,
        message_id: Optional[str] = None,
        endpoint: Optional[str] = None,
        session_id: Optional[str] = None,
        stream_id: Optional[int] = None,
        sequence: Optional[int] = None,
        internal_receiver_org_id: Optional[str] = None,
    ) -> str:
        """Seals an outbound message under the channel policy; returns the envelope JSON text.

        Example::

            envelope = engine.seal_wire("b2b", org_id=sender_org_id, counterparty_id=receiver_id,
                                        endpoint="POST /v1/payments",
                                        payload=b'{"amount":"10.00","currency":"EUR"}')
            # Send `envelope` (JSON text) as the request body.

        Guide: https://pqcagility.dev/docs/guides/messages/
        """
        return self.call(
            "seal_wire",
            {"channel": channel, "org_id": org_id, "counterparty_id": counterparty_id,
             "internal_receiver_org_id": internal_receiver_org_id, "message_id": message_id,
             "endpoint": endpoint, "session_id": session_id,
             "stream_id": None if stream_id is None else str(stream_id),
             "sequence": None if sequence is None else str(sequence),
             "payload_b64": base64.b64encode(payload).decode("ascii")},
        )["envelope"]

    def open_wire(self, envelope: str, channel: str, org_id: str, endpoint: Optional[str] = None) -> dict:
        """Opens an inbound envelope (Section 9.5 receiver order; replay state recorded only on
        success). Returns ``sender_org_id``, ``message_id``, ``sequence``, and ``payload``.

        Example::

            opened = engine.open_wire(request_body, "b2b", org_id=receiver_org_id, endpoint="POST /v1/payments")
            print(opened["sender_org_id"], opened["payload"])

        Guide: https://pqcagility.dev/docs/guides/messages/
        """
        r = self.call("open_wire", {"envelope": envelope, "channel": channel, "org_id": org_id,
                                    "endpoint": endpoint})
        r["payload"] = base64.b64decode(r.pop("payload_b64"))
        return r

    def public_keys(self, key_label: str, key_version: int, org_id: Optional[str] = None) -> dict:
        """This organization's public keys of a key version, to give to partners.

        Example::

            # Read from the key metadata only: no private key is loaded.
            keys = engine.public_keys("payments-in", 1, org_id=org_id)
            # Give `keys` to the partner, who registers them with Provisioning.import_counterparty_keys.
            # Each key carries its `fingerprint` (SHA-256, 64 lowercase hex characters): read it
            # to the partner over a second channel, such as a call, so they can check the key.

        Guide: https://pqcagility.dev/docs/guides/messages/
        """
        return self.call("public_keys", {"org_id": org_id, "key_label": key_label, "key_version": key_version})

    def invalidate_counterparty(self, counterparty_id: str) -> None:
        """Drops cached records and keys of a counterparty."""
        self.call("invalidate_counterparty", {"counterparty_id": counterparty_id})

    def clear_wire_cache(self) -> None:
        """Drops every cached wire record and key."""
        self.call("clear_wire_cache", {})

    def invalidate_keys(self, key_label: Optional[str] = None, org_id: Optional[str] = None) -> None:
        """Drops cached keys at once: every key, or every version of ``key_label`` (of one
        organization when ``org_id`` is given). Call it when your queue or notification says a key
        was revoked, disabled or destroyed; the next use reloads the key and checks its status."""
        self.call("invalidate_keys", {"key_label": key_label, "org_id": org_id})

    def security_counts(self) -> dict:
        """Failures since the engine opened: ``since_datetime_epoch`` (microseconds), ``failures``, and counts ``by_reason``
        (for example ``signature_invalid``) and ``by_operation`` (for example ``open_field``).
        Read them on your own schedule and export them to your monitoring."""
        return self.call("security_counts", {})

    # Files (Blueprint Section 9.4): constant memory; the application moves the bytes, the engine
    # resolves the keys by key label.

    def protect_file(self, src, dst, key_label: str, *, org_id: Optional[str] = None,
                     chunk_size: int = 1024 * 1024) -> dict:
        """Seals the readable binary stream ``src`` into ``dst`` under the current version of
        ``key_label``; returns ``file_id`` (a new UUIDv7: keep it with the object's reference),
        ``binding``, ``file_signature_b64``, ``chunk_count``, ``plaintext_length``, and
        ``object_length``. ``chunk_size`` is a multiple of 16, at most 8 MiB.

        Guide: https://pqcagility.dev/docs/guides/files/
        """
        request = {"key_label": key_label}
        if org_id is not None:
            request["org_id"] = org_id
        return _seal_stream(self, request, src, dst, chunk_size)

    def open_file(self, src, dst, key_label: str, *, mode: str = "whole_file",
                  file_id: Optional[str] = None) -> int:
        """Verifies and opens the sealed object in the seekable binary stream ``src`` into
        ``dst``; returns the plaintext length. The object's key label must be ``key_label``
        (binding_mismatch otherwise); with ``file_id``, another file fails with context_mismatch
        before anything is written. ``mode``: ``"whole_file"`` (the default) checks every chunk
        before writing any plaintext (two passes over ``src``); ``"progressive"`` writes each
        chunk once it is checked, so on a failure the caller discards what was written."""
        return _open_stream(self, {"key_label": key_label}, src, dst, mode, file_id)

    def open_file_range(self, src, offset: int, length: int, dst, key_label: str, *,
                        file_id: Optional[str] = None) -> int:
        """Writes ``length`` plaintext bytes from ``offset`` of the sealed object in the seekable
        stream ``src`` to ``dst``, reading only the chunks that hold them (the file signature
        first, then each chunk checked); returns the number of bytes written."""
        return _open_range(self, {"key_label": key_label}, src, offset, length, dst, file_id)

    def rotate_batch(
        self,
        layout: dict,
        table: str,
        column: str,
        target_version: int,
        org_id: Optional[str] = None,
        after: Optional[Sequence[str]] = None,
        limit: int = 500,
        target_env_prefix: Optional[str] = None,
    ) -> dict:
        """One batch of a rotation job: re-protects values under ``target_version`` and writes
        them back (in place), or to the same layout in the database named by
        ``target_env_prefix``. Returns ``rotated``, ``failed`` (record keys and reasons),
        ``next_after``, and ``done``.

        ``layout`` says where the values live: ``{"kind": "inline", "table", "pk_columns",
        "fields": [{"column", "searchable"}]}`` (columns of the business table; optional
        ``org_column`` (``None`` for single-tenant tables), ``subject_column``,
        ``row_version_column``, and per field ``ds_column``, ``bi_column``, ``label_column`` with
        ``version_column``), or ``{"kind": "sidecar", "table": "crypto_envelopes"}``. It is checked
        against the database once and kept by the engine.

        Example::

            layout = {"kind": "inline", "table": "customers", "pk_columns": ["customer_id"],
                      "fields": [{"column": "email", "searchable": True}]}
            after = None
            while True:
                progress = engine.rotate_batch(layout, "customers", "email", 2, org_id=org_id,
                                               after=after, limit=500)
                if progress["done"]:
                    break
                after = progress["next_after"]

        Guide: https://pqcagility.dev/docs/guides/rotation/
        """
        return self.call(
            "rotate_batch",
            {"layout": layout, "target_env_prefix": target_env_prefix, "table": table,
             "column": column, "org_id": org_id, "target_version": target_version,
             "after": list(after) if after is not None else None, "limit": limit},
        )

    def validate_batch(
        self,
        layout: dict,
        table: str,
        column: str,
        target_version: int,
        report: Optional[dict] = None,
        org_id: Optional[str] = None,
        after: Optional[Sequence[str]] = None,
        limit: int = 500,
        target_env_prefix: Optional[str] = None,
    ) -> dict:
        """One batch of the validation before cutover: compares the target with the source
        (signatures, plaintext digests, blind indexes; never plaintext). Pass back the
        ``report`` returned by the previous batch; the result is ``{"report", "checks"}``, where
        ``checks`` is set on the last batch (``report["done"]``) for
        :meth:`Provisioning.record_checks`.

        Example::

            report, after = None, None
            while True:
                result = engine.validate_batch(layout, "customers", "email", 2, report=report,
                                               org_id=org_id, after=after)
                report = result["report"]
                if report["done"]:
                    break
                after = report["next_after"]
            provisioning.record_checks(job_id, "customers", result["checks"], actor)

        Guide: https://pqcagility.dev/docs/guides/rotation/
        """
        return self.call(
            "validate_batch",
            {"layout": layout, "target_env_prefix": target_env_prefix, "table": table,
             "column": column, "org_id": org_id, "target_version": target_version,
             "after": list(after) if after is not None else None, "limit": limit,
             "report": report},
        )

    def count_subject_values(
        self,
        layout: dict,
        table: str,
        column: str,
        org_id: Optional[str] = None,
        limit: int = 1000,
    ) -> dict:
        """Counts a per-person (Mode C) column's values by stored format, ``limit`` rows per call:
        ``committed`` (tied to their data subject's key), ``uncommitted`` (written by
        ``0.1.0-beta.4`` and earlier; they open only while ``subject_values.accept_v1`` is true),
        and ``unverifiable`` (record keys and reasons, for example an altered value or an erased
        data subject). Only signatures are checked: no subject key is unwrapped and nothing is
        decrypted. ``layout`` is as for :meth:`rotate_batch`.

        Before setting ``accept_v1`` to false, count each Mode C column, run a rotation job where
        ``uncommitted`` is not 0, and count again. Needs a native library released after
        ``0.1.0-beta.5``; with an older one it fails with reason ``unsupported``.

        Example::

            sidecar = {"kind": "sidecar", "table": "crypto_envelopes"}
            count = engine.count_subject_values(sidecar, "patients", "date_of_birth", org_id=org_id)
            if count["uncommitted"]:
                print(count["uncommitted"], "values in the old format: run a rotation job first")

        Guide: https://pqcagility.dev/docs/guides/erasure/
        """
        total: dict = {"committed": 0, "uncommitted": 0, "unverifiable": []}
        after = None
        while True:
            page = self.call(
                "count_subject_values",
                {"layout": layout, "table": table, "column": column, "org_id": org_id,
                 "after": after, "limit": limit},
            )
            total["committed"] += page["committed"]
            total["uncommitted"] += page["uncommitted"]
            total["unverifiable"].extend(page["unverifiable"])
            if page["done"]:
                return total
            after = page["next_after"]


class Provisioning(_Handle):
    """The provisioning service (provisioning or policy administration credential)."""

    _ctype = "pqca_provisioning"

    def add_key_version(
        self,
        key_label: str,
        actor: Actor,
        org_id: Optional[str] = None,
        encryption_algorithm: str = "AES-256-CTR",
        ds_algorithm: str = "ML-DSA-65",
        kem_algorithm: Optional[str] = None,
        blind_index_algorithm: Optional[str] = None,
        subject_kek: bool = False,
    ) -> dict:
        """Adds the next key version of a label (lock-step); returns its binding.

        Example::

            provisioning = Provisioning(config)  # connects as the provisioning database user
            actor = Actor(actor_id=admin_id, correlation_id=request_id, request_ref="CHG-1001")
            binding = provisioning.add_key_version("customer-pii", actor, org_id=org_id,
                                                   ds_algorithm="HMAC-SHA512",
                                                   blind_index_algorithm="HMAC-SHA512")
            print(binding["key_version"])

        Guide: https://pqcagility.dev/docs/guides/fields/
        """
        return self.call(
            "add_key_version",
            {
                "org_id": org_id,
                "key_label": key_label,
                "encryption_algorithm": encryption_algorithm,
                "kem_algorithm": kem_algorithm,
                "ds_algorithm": ds_algorithm,
                "blind_index_algorithm": blind_index_algorithm,
                "subject_kek": subject_kek,
                "actor": actor.to_json(),
            },
        )

    def change_key_status(
        self, key_label: str, key_version: int, status: str, reason: str, actor: Actor,
        org_id: Optional[str] = None,
    ) -> None:
        """Changes a key version's lifecycle status."""
        self.call(
            "change_key_status",
            {
                "org_id": org_id,
                "key_label": key_label,
                "key_version": key_version,
                "status": status,
                "reason": reason,
                "actor": actor.to_json(),
            },
        )

    def register_counterparty(
        self, partner_org_id: str, display_name: str, actor: Actor, org_id: Optional[str] = None
    ) -> str:
        """Registers a partner organization; returns its ``counterparty_id``."""
        return self.call(
            "register_counterparty",
            {"org_id": org_id, "partner_org_id": partner_org_id, "display_name": display_name,
             "actor": actor.to_json()},
        )["counterparty_id"]

    def set_counterparty_status(self, counterparty_id: str, status: str, reason: str, actor: Actor) -> None:
        """Suspends, reactivates, or offboards a counterparty."""
        self.call("set_counterparty_status", {"counterparty_id": counterparty_id, "status": status,
                                              "reason": reason, "actor": actor.to_json()})

    def import_counterparty_keys(
        self,
        counterparty_id: str,
        key_label: str,
        key_version: int,
        actor: Actor,
        encryption: Optional[dict] = None,
        signature: Optional[dict] = None,
    ) -> None:
        """Registers a partner's public keys: ``encryption`` (``cipher``, ``kem_algorithm``,
        ``public_key_b64``) and/or ``signature`` (``algorithm``, ``public_key_b64``), as
        :meth:`Engine.public_keys` returns them. When a key has a ``fingerprint``, the key is
        checked against it and refused with ``fingerprint_mismatch`` if it differs: set it to the
        fingerprint the partner confirmed over a second channel.

        Example::

            partner = provisioning.register_counterparty(partner_org_id, "Partner Bank", actor, org_id=org_id)
            keys = partner_engine.public_keys("payments-in", 1, org_id=partner_org_id)  # received from the partner
            provisioning.import_counterparty_keys(partner, "payments-in", 1, actor,
                                                  encryption=keys["encryption"], signature=keys["signature"])

        Guide: https://pqcagility.dev/docs/guides/messages/
        """
        self.call(
            "import_counterparty_keys",
            {"counterparty_id": counterparty_id, "key_label": key_label, "key_version": key_version,
             "encryption": encryption, "signature": signature, "actor": actor.to_json()},
        )

    def upsert_wire_channel_policy(self, actor: Actor, **policy: Any) -> None:
        """Inserts or updates a wire channel policy (``org_id``, ``counterparty_id``, ``channel``,
        ``direction``, ``signer_key_label``, ``recipient_key_label``, ``replay_window_seconds``)."""
        self.call("upsert_wire_channel_policy", dict(policy, actor=actor.to_json()))

    def upsert_field_policy(self, actor: Actor, **policy: Any) -> None:
        """Inserts or updates a field policy (``service_name``, ``table_name``, ``column_name``,
        ``classification``, ``key_label``, and optional settings).

        Example::

            provisioning.upsert_field_policy(
                actor,
                service_name="customer-service", table_name="customers", column_name="email",
                classification="sensitive_searchable", key_label="customer-pii",
                blind_index_mode="standalone", normalization_rule="nfc_trim_lower",
            )

        Guide: https://pqcagility.dev/docs/guides/fields/
        """
        self.call("upsert_field_policy", {**policy, "actor": actor.to_json()})

    def assign_profile(
        self, profile_name: str, effective_from: str, actor: Actor, org_id: Optional[str] = None
    ) -> str:
        """Assigns a policy profile to a tenant (or as the default when ``org_id`` is None).

        Example::

            provisioning.assign_profile("NIST_FIPS", "2026-01-01", actor, org_id=org_id)

        Guide: https://pqcagility.dev/docs/guides/fields/
        """
        r = self.call(
            "assign_profile",
            {
                "profile_name": profile_name,
                "effective_from": effective_from,
                "org_id": org_id,
                "actor": actor.to_json(),
            },
        )
        return r["assignment_id"]

    def evaluate_policy(self, as_of: str, actor: Actor) -> dict:
        """Evaluates active key versions against their profiles; records transition actions.

        Open actions about a key version that a rotation has since cut over become ``done``
        (``closed`` in the report). Needs the policy administration credential.
        """
        return self.call("evaluate_policy", {"as_of": as_of, "actor": actor.to_json()})

    def list_actions(
        self,
        *,
        states: Optional[Sequence[str]] = None,
        org_id: Optional[str] = None,
        key_label: Optional[str] = None,
        after: Optional[str] = None,
        limit: int = 100,
    ) -> list:
        """Transition actions, oldest first: by default the open ones (proposed, approved,
        in progress). Page with ``after``, the last ``action_id`` seen; at most 500 a call.
        Needs a native library released after ``0.1.0-beta.5``, as does ``set_action_state``;
        with an older one both fail with reason ``unsupported``.

        Example::

            due = [(a["internal_due_date"], a["action_id"]) for a in provisioning.list_actions(key_label="customer-pii")]
        """
        request: dict = {"org_id": org_id, "key_label": key_label, "after": after, "limit": limit}
        if states is not None:
            request["states"] = list(states)
        return self.call("list_actions", request)["actions"]

    def set_action_state(self, action_id: str, state: str, reason: str, actor: Actor) -> None:
        """Moves a transition action on: proposed to approved or dismissed; approved to
        in_progress, done or dismissed; in_progress to done or dismissed. Needs the policy
        administration credential; the database refuses the provisioning one
        (``store_refused``)."""
        self.call(
            "set_action_state",
            {"action_id": action_id, "state": state, "reason": reason, "actor": actor.to_json()},
        )

    def export_cbom(self, *, include_tenants: bool = False, include_nodes: bool = False) -> dict:
        """The live CBOM (CycloneDX 1.6) of the current keys, algorithms, and crypto modules.

        Never contains key material or secret-store references. Tenant identifiers and node names
        are left out unless asked for.


        Example::

            cbom = provisioning.export_cbom()
            json.dump(cbom, open("live-cbom.json", "w"))

        Guide: https://pqcagility.dev/docs/guides/cbom/
        """
        return self.call("export_cbom", {"include_tenants": include_tenants, "include_nodes": include_nodes})

    def plan_rotation(
        self,
        key_label: str,
        from_version: int,
        to_version: int,
        source_replica_ref: str,
        target_database_ref: str,
        actor: Actor,
        org_id: Optional[str] = None,
    ) -> str:
        """Plans a rotation job from one key version to the next; returns the job identifier.
        A second person approves it (:meth:`approve_rotation`) before it starts.

        Example::

            job_id = provisioning.plan_rotation("customer-pii", 1, 2, "in-place", "in-place",
                                                planner, org_id=org_id)
            provisioning.approve_rotation(job_id, approver)  # a different person
            provisioning.start_rotation(job_id, planner)
            # ... engine.rotate_batch and engine.validate_batch, then:
            provisioning.record_checks(job_id, "customers", checks, planner)
            if provisioning.complete_validation(job_id, planner):
                provisioning.cut_over(job_id, "validated", approver)

        Guide: https://pqcagility.dev/docs/guides/rotation/
        """
        return self.call(
            "plan_rotation",
            {"org_id": org_id, "key_label": key_label, "from_version": from_version,
             "to_version": to_version, "source_replica_ref": source_replica_ref,
             "target_database_ref": target_database_ref, "actor": actor.to_json()},
        )["job_id"]

    def approve_rotation(self, job_id: str, actor: Actor) -> None:
        """Approves a planned job; refused (``same_actor``) for the person who planned it."""
        self.call("approve_rotation", {"job_id": job_id, "actor": actor.to_json()})

    def start_rotation(self, job_id: str, actor: Actor) -> None:
        """Starts an approved job (batches may run)."""
        self.call("start_rotation", {"job_id": job_id, "actor": actor.to_json()})

    def cancel_rotation(self, job_id: str, actor: Actor) -> None:
        """Cancels a job before cutover."""
        self.call("cancel_rotation", {"job_id": job_id, "actor": actor.to_json()})

    def record_checks(self, job_id: str, table_name: str, checks: list, actor: Actor) -> None:
        """Records the validation checks of one table (from :meth:`Engine.validate_batch`)."""
        self.call("record_checks", {"job_id": job_id, "table_name": table_name, "checks": checks,
                                    "actor": actor.to_json()})

    def complete_validation(self, job_id: str, actor: Actor) -> bool:
        """Ends validation; returns whether every recorded check passed."""
        return bool(self.call("complete_validation", {"job_id": job_id, "actor": actor.to_json()})["passed"])

    def cut_over(self, job_id: str, reason: str, actor: Actor) -> None:
        """Cuts over after a passed validation: the old version stops being used."""
        self.call("cut_over", {"job_id": job_id, "reason": reason, "actor": actor.to_json()})

    def verify_audit_chain(self) -> int:
        """Verifies the audit hash chain; returns the number of events.

        Example::

            events = provisioning.verify_audit_chain()  # raises if an event was altered or removed
        """
        return int(self.call("verify_audit_chain", {})["events"])

    def verify_audit_chain_with(self, checkpoints: Sequence[dict], include_stored: bool = False, *,
                                min_checkpoints: Optional[int] = None,
                                min_covered_events: Optional[int] = None) -> int:
        """Verifies the audit hash chain and checks it against signed checkpoints, under the
        ``audit_checkpoints.trusted_keys`` of the configuration; returns the number of events.
        A rebuilt chain, or removed events, raise.

        Pass the copies kept outside the database; ``include_stored`` also checks the rows in
        ``audit_checkpoints``. ``min_checkpoints`` (distinct checkpoints checked) and
        ``min_covered_events`` (events covered by the newest one) raise unless that much was
        checked. :meth:`verify_audit_chain_report` returns what was covered too.

        Example::

            events = provisioning.verify_audit_chain_with(load_external_copies())
        """
        return self.verify_audit_chain_report(checkpoints, include_stored, min_checkpoints=min_checkpoints,
                                              min_covered_events=min_covered_events)["events"]

    def verify_audit_chain_report(self, checkpoints: Sequence[dict], include_stored: bool = False, *,
                                  min_checkpoints: Optional[int] = None,
                                  min_covered_events: Optional[int] = None) -> dict:
        """:meth:`verify_audit_chain_with`, returning the whole report: ``events``,
        ``checkpoints_checked`` (distinct checkpoints), ``checkpoint_covered_events`` (events
        covered by the newest one), ``checkpoints_skipped`` (ids signed by a disabled key) and,
        when copies were given without ``include_stored``, ``stored_not_in_copies`` (stored
        checkpoint ids missing from the copies)."""
        if isinstance(checkpoints, (str, bytes, dict)) or not isinstance(checkpoints, Sequence):
            raise PqcaError("invalid_request", "checkpoints is a list of checkpoints")
        if not isinstance(include_stored, bool):
            raise PqcaError("invalid_request", "include_stored is True or False")
        r = self.call("verify_audit_chain", {"checkpoints": list(checkpoints), "include_stored": include_stored,
                                             **_coverage_rule(min_checkpoints, min_covered_events)})
        report = {
            "events": int(r["events"]),
            "checkpoints_checked": int(r["checkpoints_checked"]),
            "checkpoint_covered_events": int(r["checkpoint_covered_events"]),
            "checkpoints_skipped": list(r.get("checkpoints_skipped", [])),
        }
        if "stored_not_in_copies" in r:
            report["stored_not_in_copies"] = list(r["stored_not_in_copies"])
        return report

    def write_checkpoint(self) -> dict:
        """Writes a signed checkpoint of the audit chain with ``audit_checkpoints.signer``
        (policy administration credential). Keep the returned record outside the database too:
        a write-once bucket, a ticket, or a log service."""
        return self.call("write_checkpoint", {})

    def checkpoints(self) -> list:
        """The checkpoints stored in ``audit_checkpoints``, oldest first."""
        return list(self.call("checkpoints", {})["checkpoints"])

    def generate_checkpoint_key(self) -> dict:
        """Generates an ML-DSA-65 checkpoint key file: ``key_file`` (the private key: keep it in a
        secrets store), ``signer_key_id``, and ``public_key_b64`` for
        ``audit_checkpoints.trusted_keys``. Prefer a KMS key in production."""
        return self.call("generate_checkpoint_key", {})


class Erasure(_Handle):
    """Retention-aware erasure (the erasure operator's database user). A label of a data
    subject is erased only when no retention rule and no legal hold keeps it; the rest waits for
    :meth:`process_due`, run daily."""

    _ctype = "pqca_erasure"

    def set_retention(
        self,
        data_subject_id: str,
        basis_ref: str,
        actor: Actor,
        org_id: Optional[str] = None,
        key_label: Optional[str] = None,
        until: Optional[str] = None,
        trigger: Optional[str] = None,
        days: Optional[int] = None,
    ) -> str:
        """Records a retention rule (``key_label`` ``None``: every label): keep until a date
        (``until="YYYY-MM-DD"``), or for ``days`` after the application reports ``trigger``.
        Returns the constraint identifier.

        Example::

            erasure = Erasure(config)  # connects as the erasure operator's database user
            erasure.set_retention(customer_id, "AML record keeping", operator, org_id=org_id,
                                  key_label="kyc-pii", until="2031-12-31")
            decision = erasure.request_erasure_all_labels(customer_id, "DSR-2026-001", "2026-12-22",
                                                          operator, org_id=org_id)
            print(decision["erased"], decision["deferred"])
            erased = erasure.process_due("2032-01-01", operator)  # the daily job

        Guide: https://pqcagility.dev/docs/guides/erasure/
        """
        rule = {"until": until} if trigger is None else {"trigger": trigger, "days": days}
        return self.call(
            "set_retention",
            {"org_id": org_id, "data_subject_id": data_subject_id, "key_label": key_label,
             "basis_ref": basis_ref, "rule": rule, "actor": actor.to_json()},
        )["constraint_id"]

    def record_trigger(
        self, data_subject_id: str, trigger_name: str, occurred_on: str, actor: Actor,
        org_id: Optional[str] = None,
    ) -> int:
        """Records that the application's trigger occurred (e.g. ``loan_settled``); returns the
        number of retention rules whose period now runs."""
        return int(self.call(
            "record_trigger",
            {"org_id": org_id, "data_subject_id": data_subject_id, "trigger_name": trigger_name,
             "occurred_on": occurred_on, "actor": actor.to_json()},
        )["constraints"])

    def release_retention(
        self, data_subject_id: str, key_label: str, basis_ref: str, actor: Actor,
        org_id: Optional[str] = None,
    ) -> int:
        """Releases the retention rule ``basis_ref`` of the subject's label ``key_label`` (e.g. the
        obligation ended early); for a rule set without a label, which covers every label of the
        subject, call :meth:`release_subject_retention`. Returns the number released."""
        _require_text("release_retention", "key_label", key_label)
        return self._release_retention(data_subject_id, key_label, basis_ref, actor, org_id)

    def release_subject_retention(
        self, data_subject_id: str, basis_ref: str, actor: Actor, org_id: Optional[str] = None,
    ) -> int:
        """Releases the retention rule ``basis_ref`` set without a label (it covers every label of
        the subject); returns the number released."""
        return self._release_retention(data_subject_id, None, basis_ref, actor, org_id)

    def _release_retention(self, data_subject_id, key_label, basis_ref, actor, org_id) -> int:
        return int(self.call(
            "release_retention",
            {"org_id": org_id, "data_subject_id": data_subject_id, "key_label": key_label,
             "basis_ref": basis_ref, "actor": actor.to_json()},
        )["released"])

    def set_legal_hold(
        self, data_subject_id: str, reason: str, actor: Actor, org_id: Optional[str] = None,
    ) -> dict:
        """Places a legal hold on a data subject: records it, with its own identifier, and holds
        every key of the subject; erasure waits until every hold on the subject is released. The
        reason must not contain personal data. Returns ``legal_hold_id`` and ``keys`` (keys held).

        Example::

            hold = erasure.set_legal_hold(customer_id, "Litigation hold LH-12", operator, org_id=org_id)
            erasure.release_legal_hold(customer_id, hold["legal_hold_id"], operator, org_id=org_id)

        Guide: https://pqcagility.dev/docs/guides/erasure/
        """
        r = self.call(
            "set_legal_hold",
            {"org_id": org_id, "data_subject_id": data_subject_id, "reason": reason,
             "actor": actor.to_json()},
        )
        return {"legal_hold_id": r["legal_hold_id"], "keys": int(r["keys"])}

    def release_legal_hold(
        self, data_subject_id: str, legal_hold_id: str, actor: Actor, org_id: Optional[str] = None,
    ) -> dict:
        """Releases the hold ``legal_hold_id`` (from :meth:`set_legal_hold`); to release every
        open hold of the subject, call :meth:`release_all_legal_holds`. The keys stay held while
        another hold is open; otherwise a waiting erasure runs at the next :meth:`process_due`.
        Returns ``holds_released`` and ``keys`` (keys released: 0 while another hold stays
        open)."""
        _require_text("release_legal_hold", "legal_hold_id", legal_hold_id)
        return self._release_holds(data_subject_id, legal_hold_id, actor, org_id)

    def release_all_legal_holds(
        self, data_subject_id: str, actor: Actor, org_id: Optional[str] = None,
    ) -> dict:
        """Releases every open legal hold of the subject, including holds placed before the
        hold records existed. Returns ``holds_released`` and ``keys``."""
        return self._release_holds(data_subject_id, None, actor, org_id)

    def _release_holds(self, data_subject_id, legal_hold_id, actor, org_id) -> dict:
        r = self.call(
            "release_legal_hold",
            {"org_id": org_id, "data_subject_id": data_subject_id,
             "legal_hold_id": legal_hold_id, "actor": actor.to_json()},
        )
        return {"holds_released": int(r["holds_released"]), "keys": int(r["keys"])}

    def request_erasure(
        self, data_subject_id: str, key_label: str, request_ref: str, today: str, actor: Actor,
        org_id: Optional[str] = None, *, simulate_future_date: bool = False,
    ) -> dict:
        """Requests erasure of the subject's key ``key_label``; to erase every label, call
        :meth:`request_erasure_all_labels`. Erases what nothing keeps and defers the rest.
        Returns ``request_id``, ``erased`` (labels), ``deferred`` (label, ``until``, ``bases``,
        ``legal_hold``), and ``completed``.

        ``today`` is today's date (:meth:`today`): a later day is refused (``invalid_request``), as
        it would erase data before its retention ends; exactly with ``time_zone``, and with
        one day of tolerance without it (today is then the UTC date). ``simulate_future_date=True`` is
        only for tests that move time forward."""
        _require_text("request_erasure", "key_label", key_label)
        return self._request_erasure(data_subject_id, key_label, request_ref, today, actor, org_id, simulate_future_date)

    def request_erasure_all_labels(
        self, data_subject_id: str, request_ref: str, today: str, actor: Actor,
        org_id: Optional[str] = None, *, simulate_future_date: bool = False,
    ) -> dict:
        """Requests erasure of every key of the subject (every label), as
        :meth:`request_erasure` does for one."""
        return self._request_erasure(data_subject_id, None, request_ref, today, actor, org_id, simulate_future_date)

    def _request_erasure(self, data_subject_id, key_label, request_ref, today, actor, org_id, simulate_future_date) -> dict:
        return self.call(
            "request_erasure",
            {"org_id": org_id, "data_subject_id": data_subject_id, "key_label": key_label,
             "request_ref": request_ref, "today": today, "actor": actor.to_json(),
             **_future_day("request_erasure", simulate_future_date)},
        )

    def process_due(self, today: str, actor: Actor, limit: int = 100, *, simulate_future_date: bool = False) -> list:
        """The daily job: erases deferred labels that nothing keeps any more (at most ``limit``
        requests). Returns the labels erased, so the application can clear their blind indexes.

        ``today`` is today's date (:meth:`today`): a later day is refused (``invalid_request``), as
        it would erase data before its retention ends. A daily job calls :meth:`process_due_today`;
        a date is for catching up a missed day. ``simulate_future_date=True`` is only for tests that
        move time forward."""
        return self.call("process_due", {"today": today, "limit": limit, "actor": actor.to_json(),
                                         **_future_day("process_due", simulate_future_date)})["erased"]

    def process_due_today(self, actor: Actor, limit: int = 100) -> list:
        """:meth:`process_due` for today's date in the configured erasure time zone
        (``time_zone``, UTC without one): what a daily job calls, so it never passes a
        date."""
        return self.call("process_due", {"limit": limit, "actor": actor.to_json()})["erased"]

    def today(self) -> str:
        """Today's date (``YYYY-MM-DD``) in the library's time zone (``time_zone``,
        an IANA name such as ``Asia/Kolkata``; UTC without one): the date for :meth:`request_erasure`
        and retention rules."""
        return str(self.call("today", {})["today"])

    def time_zone(self) -> Optional[str]:
        """The library's time zone (configuration ``time_zone``), or ``None``."""
        return self.call("today", {})["time_zone"]

    def cancel_request(self, request_id: str, reason: str, actor: Actor) -> None:
        """Cancels a pending request."""
        self.call("cancel_request", {"request_id": request_id, "reason": reason, "actor": actor.to_json()})

    def reinstate(self, data_subject_id: str, key_label: str, actor: Actor, org_id: Optional[str] = None) -> int:
        """Lifts the tombstone of an erased label, so new values may be written under it again;
        returns the number of tombstones lifted.

        Erasure is one-way: give a person who comes back a new ``data_subject_id``, so their old
        history stays apart. Keep this for undoing a mistaken erasure, after clearing the person's
        values from before it: those never open again (``key_not_found`` before reinstatement,
        ``signature_invalid`` after it, as they are checked against the new key)."""
        return int(self.call(
            "reinstate",
            {"org_id": org_id, "data_subject_id": data_subject_id, "key_label": key_label,
             "actor": actor.to_json()},
        )["reinstated"])

    def verify_event_chain(self) -> dict:
        """Verifies the erasure event hash chain; raises if an event was changed outside the
        library or inserted between two others, if an event or the chain head is missing, if the
        events written before the chain began changed, or if a legal hold record has no matching
        event for its placement or release. Returns ``events`` (chained events, all checked),
        ``unchained_before_upgrade`` (events written before the database upgrade that added the
        chain: counted, not checked), ``last_row_hash`` and ``last_erasure_event_id``. Keep the
        result outside the database and pass it to :meth:`verify_event_chain_with` next time."""
        return self._verify_event_chain({})

    def verify_event_chain_with(self, previous: dict) -> dict:
        """:meth:`verify_event_chain`, and also checks the chain against ``previous``, the result
        of an earlier verification kept outside the database: its ``last_row_hash`` must still be
        the hash of event number ``events``, so events removed up to that position with the chain
        head set back to match raise too (only those two keys are read). A missing report
        (``None``), or one whose values are missing or of the wrong type, is refused, never read
        as "no earlier report"."""
        return self._verify_event_chain(_previous_report(previous, "verify_event_chain_with"))

    def verify_event_chain_with_checkpoints(
        self, checkpoints: Sequence[dict], include_stored: bool = False, previous: Optional[dict] = None, *,
        min_checkpoints: Optional[int] = None, min_covered_events: Optional[int] = None
    ) -> dict:
        """:meth:`verify_event_chain` (with ``previous``: :meth:`verify_event_chain_with`), and
        also checks the chain against signed checkpoints, under
        ``erasure_checkpoints.trusted_keys`` (``audit_checkpoints.trusted_keys`` without that section): pass the copies kept outside the database; ``include_stored`` also checks the rows in ``data_subject_erasure_checkpoints``.
        A rebuilt chain, removed events, an unknown key, a checkpoint of the audit chain, or one
        past the end of the chain raise, and so does a call that ends with no checkpoint to check
        (an empty list without ``include_stored``, or nothing stored): a missing set of copies
        never passes as checked; ``min_checkpoints`` and ``min_covered_events`` raise unless that
        much was checked. Returns the :meth:`verify_event_chain` result plus
        ``checkpoints_checked`` (each checkpoint counted once), ``checkpoint_covered_events``
        (events covered by the newest one), ``checkpoints_skipped`` (ids signed by a disabled key)
        and, when copies were given without ``include_stored``, ``stored_not_in_copies`` (stored
        checkpoint ids missing from the copies).

        Example::

            report = erasure.verify_event_chain_with_checkpoints(load_external_copies())
        """
        if isinstance(checkpoints, (str, bytes, dict)) or not isinstance(checkpoints, Sequence):
            raise PqcaError("invalid_request",
                            "verify_event_chain_with_checkpoints needs a list of checkpoints (empty only with "
                            "include_stored=True; the chain alone is verify_event_chain)")
        if not isinstance(include_stored, bool):
            raise PqcaError("invalid_request", "include_stored is True or False")
        request = {"checkpoints": list(checkpoints), "include_stored": include_stored,
                   **_coverage_rule(min_checkpoints, min_covered_events)}
        if previous is not None:
            request.update(_previous_report(previous, "verify_event_chain_with_checkpoints"))
        return self._verify_event_chain(request)

    def write_erasure_checkpoint(self) -> dict:
        """Writes a signed checkpoint of the erasure event chain with ``erasure_checkpoints.signer``
        (``audit_checkpoints.signer`` without that section; erasure operator credential). Keep the returned record
        outside the database too: a write-once bucket, a ticket, or a log service."""
        return self.call("write_erasure_checkpoint", {})

    def erasure_checkpoints(self) -> list:
        """The checkpoints stored in ``data_subject_erasure_checkpoints``, oldest first."""
        return list(self.call("erasure_checkpoints", {})["checkpoints"])

    def _verify_event_chain(self, request: dict) -> dict:
        r = self.call("verify_event_chain", request)
        report = {
            "events": int(r["events"]),
            "unchained_before_upgrade": int(r["unchained_before_upgrade"]),
            "last_row_hash": r["last_row_hash"],
            "last_erasure_event_id": r.get("last_erasure_event_id"),
        }
        if "checkpoints" in request:
            report["checkpoints_checked"] = int(r["checkpoints_checked"])
            report["checkpoint_covered_events"] = int(r["checkpoint_covered_events"])
            report["checkpoints_skipped"] = list(r.get("checkpoints_skipped", []))
            if "stored_not_in_copies" in r:
                report["stored_not_in_copies"] = list(r["stored_not_in_copies"])
        return report

    def replay_erasure_events(self, since_datetime_epoch: int, actor: Actor, *,
                              checkpoints: Optional[Sequence[dict]] = None,
                              include_stored: Optional[bool] = None,
                              min_checkpoints: Optional[int] = None,
                              min_covered_events: Optional[int] = None) -> dict:
        """After a restore of the subject keys from a backup taken at ``since_datetime_epoch``
        (microseconds since the Unix epoch, not later than now): verifies the event chain first
        (raises if it fails), then deletes again every key erased since (a key created after its
        erasure is kept) and every key with a tombstone, and sets legal holds again from the hold
        records. Each data subject whose keys changed gets a ``replayed`` event recorded under
        ``actor``. Safe to repeat. Returns ``keys_deleted`` and ``hold_changes``.

        With trusted keys under ``erasure_checkpoints.trusted_keys`` (``audit_checkpoints.trusted_keys`` without that section), the chain is also
        checked against the stored checkpoints first (without trusted keys, the hash chain alone,
        and a ``min_checkpoints`` of 1 or more then raises); ``checkpoints`` adds copies kept outside the
        database, ``include_stored`` (default: True when keys are trusted) says whether the stored
        ones count, and ``min_checkpoints`` / ``min_covered_events`` raise unless that much was
        checked."""
        request = {"since_datetime_epoch": since_datetime_epoch, "actor": actor.to_json(),
                   **_coverage_rule(min_checkpoints, min_covered_events)}
        if checkpoints is not None:
            if isinstance(checkpoints, (str, bytes, dict)) or not isinstance(checkpoints, Sequence):
                raise PqcaError("invalid_request", "checkpoints is a list of checkpoints")
            request["checkpoints"] = list(checkpoints)
        if include_stored is not None:
            if not isinstance(include_stored, bool):
                raise PqcaError("invalid_request", "include_stored is True or False")
            request["include_stored"] = include_stored
        r = self.call("replay_erasure_events", request)
        return {"keys_deleted": int(r["keys_deleted"]), "hold_changes": int(r["hold_changes"])}


def _coverage_rule(min_checkpoints: Optional[int], min_covered_events: Optional[int]) -> dict:
    """The coverage rule of a checkpoint verification, as request fields."""
    rule = {}
    for name, value in (("min_checkpoints", min_checkpoints), ("min_covered_events", min_covered_events)):
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise PqcaError("invalid_request", f"{name} is a non-negative integer")
        rule[name] = value
    return rule


def _seal_stream(h: "_Handle", start_request: dict, src, dst, chunk_size: int) -> dict:
    """Seals ``src`` into ``dst`` through a handle's file steps; returns the result with
    ``object_length`` (bytes written to ``dst``)."""
    start = h.call("seal_file_start", {**start_request, "chunk_size": chunk_size})
    state = start["file_state_id"]
    written = 0
    try:
        prefix = base64.b64decode(start["prefix_b64"])
        dst.write(prefix)
        written += len(prefix)
        chunk = _read_exact(src, chunk_size)
        while True:
            nxt = _read_exact(src, chunk_size) if len(chunk) == chunk_size else b""
            final = len(nxt) == 0
            if chunk or final:
                r = h.call("seal_file_chunk", {"file_state_id": state, "plaintext_b64": _b64(chunk),
                                               "is_final": final})
                ct = base64.b64decode(r["ciphertext_b64"])
                dst.write(ct)
                written += len(ct)
            if final:
                break
            chunk = nxt
        r = h.call("seal_file_finish", {"file_state_id": state})
    except BaseException:
        h.call("file_close", {"file_state_id": state})
        raise
    suffix = base64.b64decode(r.pop("suffix_b64"))
    dst.write(suffix)
    r["object_length"] = str(written + len(suffix))
    return r


def _frame(h: "_Handle", src) -> tuple:
    """The prefix and footer of the sealed object in the seekable stream ``src``."""
    end = src.seek(0, 2)
    if end < 16:
        raise PqcaError("invalid_request", "the sealed object is too short")
    src.seek(0)
    plen = int(h.call("file_prefix_length", {"head_b64": _b64(_read_exactly(src, 8))})["length"])
    src.seek(end - 8)
    flen = int(h.call("file_footer_length", {"tail_b64": _b64(_read_exactly(src, 8))})["length"])
    # Lengths read from the object must fit inside it before they are used to seek.
    if plen + flen + 8 > end:
        raise PqcaError("invalid_request", "the sealed object is truncated")
    src.seek(0)
    prefix = _read_exactly(src, plen)
    src.seek(end - 8 - flen)
    return prefix, _read_exactly(src, flen)


def _chunk(h: "_Handle", state: str, src, index: int) -> bytes:
    loc = h.call("file_chunk_location", {"file_state_id": state, "index": index})
    src.seek(int(loc["offset"]))
    return _read_exactly(src, int(loc["length"]))


def _open_start(h: "_Handle", keys: dict, src, file_id: Optional[str]) -> tuple:
    prefix, footer = _frame(h, src)
    request = {**keys, "prefix_b64": _b64(prefix), "footer_b64": _b64(footer)}
    if file_id is not None:
        request["file_id"] = file_id
    return h.call("open_file_start", request), prefix, footer


def _open_stream(h: "_Handle", keys: dict, src, dst, mode: str, file_id: Optional[str]) -> int:
    if mode not in ("whole_file", "progressive"):
        raise PqcaError("invalid_request", "mode is whole_file or progressive")
    info, prefix, footer = _open_start(h, keys, src, file_id)
    state = info["file_state_id"]
    count = int(info["chunk_count"])
    try:
        if mode == "whole_file":
            # Every chunk checked against the signed footer before any plaintext is written.
            request = {**keys, "prefix_b64": _b64(prefix)}
            if file_id is not None:
                request["file_id"] = file_id
            checking = h.call("verify_file_start", request)["file_state_id"]
            try:
                for index in range(count):
                    h.call("verify_file_chunk", {"file_state_id": checking,
                                                 "ciphertext_b64": _b64(_chunk(h, state, src, index)),
                                                 "is_final": index == count - 1})
            except BaseException:
                h.call("file_close", {"file_state_id": checking})
                raise
            h.call("verify_file_finish", {"file_state_id": checking, "footer_b64": _b64(footer)})
        for index in range(count):
            ct = _chunk(h, state, src, index)
            r = h.call("open_file_chunk", {"file_state_id": state, "index": index, "ciphertext_b64": _b64(ct)})
            dst.write(base64.b64decode(r["plaintext_b64"]))
    finally:
        h.call("file_close", {"file_state_id": state})
    return int(info["plaintext_length"])


def _open_range(h: "_Handle", keys: dict, src, offset: int, length: int, dst, file_id: Optional[str]) -> int:
    info, _, _ = _open_start(h, keys, src, file_id)
    state = info["file_state_id"]
    written = 0
    try:
        r = h.call("file_chunks_for_range", {"file_state_id": state, "offset": offset, "length": length})
        size = int(info["chunk_size"])
        for index in range(int(r["first"]), int(r["last"]) + 1):
            ct = _chunk(h, state, src, index)
            pt = base64.b64decode(h.call("open_file_chunk", {"file_state_id": state, "index": index,
                                                             "ciphertext_b64": _b64(ct)})["plaintext_b64"])
            begin = max(offset - index * size, 0)
            end = min(offset + length - index * size, len(pt))
            dst.write(pt[begin:end])
            written += end - begin
    finally:
        h.call("file_close", {"file_state_id": state})
    return written


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _read_exact(src, n: int) -> bytes:
    """Reads up to ``n`` bytes, fewer only at the end of the stream."""
    parts, have = [], 0
    while have < n:
        b = src.read(n - have)
        if not b:
            break
        parts.append(b)
        have += len(b)
    return b"".join(parts)


class Core(_Handle):
    """The sans-I/O core: same byte formats and rules as :class:`Engine`, keys supplied by the
    application.

    A key set is the resolved keys of one key version: ``encryption`` (``binding``, ``status``,
    ``cipher``, and ``mode`` ``symmetric`` with ``key_b64``, or ``kem`` with ``algorithm``,
    ``public_key_b64`` and, to read, ``private_key_b64``), ``authentication`` (``binding``,
    ``status``, ``algorithm``, ``secret_b64`` and/or ``public_key_b64``), and optional
    ``blind_index`` keys. Material is in the stored formats of Blueprint Section 9.2, Base64.
    """

    _ctype = "pqca_core"

    def import_field_keys(
        self, encryption: dict, authentication: dict, blind_index: Optional[list] = None
    ) -> str:
        """Imports one key set; returns its ``keys_id``. Private keys given with their public
        key are checked against it."""
        req: dict = {"encryption": encryption, "authentication": authentication}
        if blind_index:
            req["blind_index"] = blind_index
        return self.call("import_field_keys", req)["keys_id"]

    def release_keys(self, keys_id: str) -> bool:
        """Drops a key set (its material is wiped); returns whether it was held."""
        return bool(self.call("release_keys", {"keys_id": keys_id})["released"])

    def protect_field(
        self,
        keys_id: str,
        table: str,
        column: str,
        record_pk: Sequence[str],
        plaintext: bytes,
        normalized_for_index: Optional[str] = None,
        row_version: Optional[int] = None,
    ) -> dict:
        """Encrypts and signs a field value; returns ``binding``, ``ciphertext_b64``,
        ``signature_b64``, ``blind_index_b64``, and ``row_version``.

        Example (runs as a doctest):

        >>> import secrets
        >>> core = Core({"config_version": 1, "profile": "development", "io": "native"})
        >>> b = {"org_id": "0190f1a2-0000-7000-8000-00000000000a", "key_label": "customer-pii", "key_version": 1}
        >>> secret = lambda n: base64.b64encode(secrets.token_bytes(n)).decode()
        >>> keys = core.import_field_keys(
        ...     {"binding": b, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric", "key_b64": secret(32)},
        ...     {"binding": b, "status": "active", "algorithm": "HMAC-SHA512", "secret_b64": secret(64)})
        >>> value = core.protect_field(keys, "customers", "email", ["c-1"], b"alice@example.com")
        >>> core.open_field(keys, "customers", "email", ["c-1"], value)
        b'alice@example.com'
        >>> core.open_field(keys, "customers", "email", ["c-2"], value)  # moved to another row
        Traceback (most recent call last):
          ...
        pqc_agility.PqcaError: ...

        Guide: https://pqcagility.dev/docs/guides/fields/
        """
        return self.call(
            "protect_field",
            {
                "keys_id": keys_id,
                "table": table,
                "column": column,
                "record_pk": list(record_pk),
                "row_version": row_version,
                "plaintext_b64": _b64(plaintext),
                "normalized_for_index": normalized_for_index,
            },
        )

    def open_field(
        self,
        keys_id: str,
        table: str,
        column: str,
        record_pk: Sequence[str],
        value: dict,
        row_version: Optional[int] = None,
    ) -> bytes:
        """Verifies, then decrypts a value of this record and column."""
        r = self.call(
            "open_field",
            {
                "keys_id": keys_id,
                "table": table,
                "column": column,
                "record_pk": list(record_pk),
                "row_version": row_version,
                "value": value,
            },
        )
        return base64.b64decode(r["plaintext_b64"])

    def blind_indexes(self, keys_id: str, table: str, column: str, normalized: str) -> list:
        """Blind indexes of a normalized value, one per usable blind-index key."""
        r = self.call(
            "blind_indexes",
            {"keys_id": keys_id, "table": table, "column": column, "normalized": normalized},
        )
        return [base64.b64decode(b) for b in r["blind_indexes_b64"]]

    def protect_log_field(
        self, keys_id: str, log_stream: str, field_name: str, log_event_id: str, plaintext: bytes
    ) -> dict:
        """Encrypts and signs a log field (Blueprint Section 9.7)."""
        return self.call(
            "protect_log_field",
            {
                "keys_id": keys_id,
                "log_stream": log_stream,
                "field_name": field_name,
                "log_event_id": log_event_id,
                "plaintext_b64": _b64(plaintext),
            },
        )

    def open_log_field(
        self, keys_id: str, log_stream: str, field_name: str, log_event_id: str, value: dict
    ) -> bytes:
        """Verifies, then decrypts a log field."""
        r = self.call(
            "open_log_field",
            {
                "keys_id": keys_id,
                "log_stream": log_stream,
                "field_name": field_name,
                "log_event_id": log_event_id,
                "value": value,
            },
        )
        return base64.b64decode(r["plaintext_b64"])

    # Files (Blueprint Section 9.4): constant memory; the application moves the bytes.

    def seal_file(self, keys_id: str, file_id: str, src, dst, chunk_size: int = 1024 * 1024) -> dict:
        """Seals the readable binary stream ``src`` into ``dst``; returns ``file_id``,
        ``binding``, ``file_signature_b64``, ``chunk_count``, and ``plaintext_length``.
        ``chunk_size`` is a multiple of 16, at most 8 MiB.

        Example (runs as a doctest):

        >>> import io, secrets
        >>> core = Core({"config_version": 1, "profile": "development", "io": "native"})
        >>> b = {"org_id": "0190f1a2-0000-7000-8000-00000000000a", "key_label": "documents", "key_version": 1}
        >>> secret = lambda n: base64.b64encode(secrets.token_bytes(n)).decode()
        >>> keys = core.import_field_keys(
        ...     {"binding": b, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric", "key_b64": secret(32)},
        ...     {"binding": b, "status": "active", "algorithm": "HMAC-SHA512", "secret_b64": secret(64)})
        >>> document = secrets.token_bytes(3 * 4096 + 7)
        >>> sealed = io.BytesIO()
        >>> info = core.seal_file(keys, "0190f1a2-0000-7000-8000-0000000000f1", io.BytesIO(document), sealed, chunk_size=4096)
        >>> int(info["chunk_count"])  # 64-bit numbers arrive as strings
        4
        >>> opened = io.BytesIO()
        >>> core.open_file(keys, sealed, opened) == len(document) and opened.getvalue() == document
        True

        Guide: https://pqcagility.dev/docs/guides/files/
        """
        return _seal_stream(self, {"keys_id": keys_id, "file_id": file_id}, src, dst, chunk_size)

    def open_file(self, keys_id: str, src, dst, *, file_id: Optional[str] = None,
                  mode: str = "progressive") -> int:
        """Verifies and opens a sealed object from the seekable binary stream ``src`` into
        ``dst``; returns the plaintext length. The file signature is verified before any
        decryption, and each chunk is checked before its plaintext is written. With ``file_id``
        (the file_id stored with the object's reference), another file, even a valid one under
        the same keys, fails with context_mismatch before anything is written. ``mode``:
        ``"progressive"`` (the default here) writes each chunk once it is checked, so on a
        failure the caller discards what was written; ``"whole_file"`` checks every chunk
        first and writes only if all pass (two passes over ``src``)."""
        return _open_stream(self, {"keys_id": keys_id}, src, dst, mode, file_id)

    def open_file_range(self, keys_id: str, src, offset: int, length: int, dst, *,
                        file_id: Optional[str] = None) -> int:
        """Writes ``length`` plaintext bytes from ``offset`` of the sealed object in the seekable
        stream ``src`` to ``dst``, reading only the chunks that hold them (the file signature
        first, then each chunk checked); returns the number of bytes written."""
        return _open_range(self, {"keys_id": keys_id}, src, offset, length, dst, file_id)

    # Mode C subject fields (Blueprint Section 9.2): the subject key is unwrapped by the
    # application, and only after verify_subject_field succeeds.

    def protect_subject_field(
        self,
        keys_id: str,
        table: str,
        column: str,
        record_pk: Sequence[str],
        data_subject_id: str,
        subject_key_id: str,
        subject_key: bytes,
        plaintext: bytes,
        normalized_for_index: Optional[str] = None,
    ) -> dict:
        """Encrypts with the subject key and signs with the purpose key version."""
        return self.call(
            "protect_subject_field",
            {"keys_id": keys_id, "table": table, "column": column, "record_pk": list(record_pk),
             "data_subject_id": data_subject_id, "subject_key_id": subject_key_id,
             "subject_key_b64": _b64(subject_key), "plaintext_b64": _b64(plaintext),
             "normalized_for_index": normalized_for_index},
        )

    def verify_subject_field(
        self,
        keys_id: str,
        table: str,
        column: str,
        record_pk: Sequence[str],
        data_subject_id: str,
        subject_key_id: str,
        value: dict,
    ) -> str:
        """Verifies a Mode C value; returns a single-use ``verified_id``."""
        return self.call(
            "verify_subject_field",
            {"keys_id": keys_id, "table": table, "column": column, "record_pk": list(record_pk),
             "data_subject_id": data_subject_id, "subject_key_id": subject_key_id, "value": value},
        )["verified_id"]

    def decrypt_subject_field(self, verified_id: str, subject_key: bytes) -> bytes:
        """Decrypts a verified Mode C value with the (now unwrapped) subject key."""
        r = self.call(
            "decrypt_subject_field",
            {"verified_id": verified_id, "subject_key_b64": _b64(subject_key)},
        )
        return base64.b64decode(r["plaintext_b64"])

    # Wire envelopes (Blueprint Section 9.5).

    def import_wire_keys(self, signer: dict, recipient: dict) -> str:
        """Imports the signer key (authentication shape) and the recipient key (encryption
        shape); returns a ``keys_id``."""
        return self.call("import_wire_keys", {"signer": signer, "recipient": recipient})["keys_id"]

    def parse_wire(self, envelope: str) -> dict:
        """Checks an envelope (receiver step 1); returns its header, naming the keys to resolve."""
        return self.call("parse_wire", {"envelope": envelope})["header"]

    def seal_wire(self, keys_id: str, header: dict, payload: bytes) -> str:
        """Seals a payload; returns the envelope JSON text."""
        return self.call(
            "seal_wire", {"keys_id": keys_id, "header": header, "payload_b64": _b64(payload)}
        )["envelope"]

    def open_wire(
        self,
        keys_id: str,
        envelope: str,
        receiver_org_id: str,
        channel: str,
        now_datetime_epoch: int,
        window_seconds: int,
        message_id_seen: bool = False,
        last_sequence: Optional[int] = None,
        endpoint: Optional[str] = None,
    ) -> dict:
        """Opens an envelope in the Section 9.5 receiver order (``now_datetime_epoch`` in microseconds
        since the Unix epoch, ``window_seconds`` in seconds). Record ``message_id`` or
        ``sequence`` in the replay store only after this returns."""
        r = self.call(
            "open_wire",
            {"keys_id": keys_id, "envelope": envelope, "receiver_org_id": receiver_org_id,
             "channel": channel, "now_datetime_epoch": str(now_datetime_epoch),
             "window_seconds": str(window_seconds),
             "message_id_seen": message_id_seen,
             "last_sequence": None if last_sequence is None else str(last_sequence),
             "endpoint": endpoint},
        )
        r["payload"] = base64.b64decode(r.pop("payload_b64"))
        return r

    # Provider form: single primitives, keys in their stored formats (Blueprint Section 9.2).

    def generate_key(self, algorithm: str) -> tuple:
        """A new key: (secret in its stored format, public key or None)."""
        r = self.call("generate_key", {"algorithm": algorithm})
        pk = r.get("public_key_b64")
        return base64.b64decode(r["secret_b64"]), (base64.b64decode(pk) if pk else None)

    def kem_encapsulate(self, algorithm: str, public_key: bytes) -> tuple:
        """(ciphertext, shared secret); X25519MLKEM768 returns the ML-KEM then the X25519 secret.

        Example (runs as a doctest):

        >>> core = Core({"config_version": 1, "profile": "development", "io": "native"})
        >>> private_key, public_key = core.generate_key("ML-KEM-768")
        >>> ciphertext, sender_secret = core.kem_encapsulate("ML-KEM-768", public_key)
        >>> core.kem_decapsulate("ML-KEM-768", private_key, ciphertext) == sender_secret
        True

        Guide: https://pqcagility.dev/docs/guides/core/
        """
        r = self.call("kem_encapsulate", {"algorithm": algorithm, "public_key_b64": _b64(public_key)})
        return base64.b64decode(r["ciphertext_b64"]), base64.b64decode(r["shared_secret_b64"])

    def kem_decapsulate(self, algorithm: str, private_key: bytes, ciphertext: bytes) -> bytes:
        """The shared secret."""
        r = self.call(
            "kem_decapsulate",
            {"algorithm": algorithm, "private_key_b64": _b64(private_key), "ciphertext_b64": _b64(ciphertext)},
        )
        return base64.b64decode(r["shared_secret_b64"])

    def sign(self, algorithm: str, private_key: bytes, message: bytes, context: bytes = b"") -> bytes:
        """A signature (ML-DSA, SLH-DSA, or an RFC 10073 composite).

        Example (runs as a doctest):

        >>> core = Core({"config_version": 1, "profile": "development", "io": "native"})
        >>> private_key, public_key = core.generate_key("ML-DSA-65")
        >>> message = b"Pay 10.00 EUR to account 12345"
        >>> signature = core.sign("ML-DSA-65", private_key, message)
        >>> core.verify("ML-DSA-65", public_key, message, signature)
        True
        >>> core.verify("ML-DSA-65", public_key, b"Pay 99.00 EUR to account 12345", signature)
        False

        Guide: https://pqcagility.dev/docs/guides/core/
        """
        r = self.call(
            "sign",
            {"algorithm": algorithm, "private_key_b64": _b64(private_key), "message_b64": _b64(message),
             "context_b64": _b64(context)},
        )
        return base64.b64decode(r["signature_b64"])

    def verify(self, algorithm: str, public_key: bytes, message: bytes, signature: bytes,
               context: bytes = b"") -> bool:
        """Whether the signature is valid."""
        r = self.call(
            "verify",
            {"algorithm": algorithm, "public_key_b64": _b64(public_key), "message_b64": _b64(message),
             "signature_b64": _b64(signature), "context_b64": _b64(context)},
        )
        return bool(r["valid"])

    def mac(self, algorithm: str, key: bytes, data: bytes) -> bytes:
        """A MAC tag (HMAC-SHA256/384/512, KMAC256)."""
        r = self.call("mac", {"algorithm": algorithm, "key_b64": _b64(key), "data_b64": _b64(data)})
        return base64.b64decode(r["tag_b64"])

    def digest(self, algorithm: str, data: bytes) -> bytes:
        """A SHA-2 digest."""
        return base64.b64decode(self.call("digest", {"algorithm": algorithm, "data_b64": _b64(data)})["digest_b64"])

    def random_bytes(self, length: int) -> bytes:
        """Random bytes from the core's first provider."""
        return base64.b64decode(self.call("random_bytes", {"length": length})["bytes_b64"])


def _future_day(method: str, allow: object) -> dict:
    """The request field for a future day, sent only when asked for (tests that move time forward)."""
    if not isinstance(allow, bool):
        raise PqcaError("invalid_request", f"{method}: simulate_future_date is True or False")
    return {"simulate_future_date": True} if allow else {}


def _previous_report(previous: Any, method: str) -> dict:
    """The request fields of a report saved from an earlier verification; a missing or malformed
    report is refused, never read as "no earlier report"."""
    events = previous.get("events") if isinstance(previous, dict) else None
    last = previous.get("last_row_hash") if isinstance(previous, dict) else None
    if (
        not isinstance(events, int) or isinstance(events, bool) or events < 0
        or not isinstance(last, str) or not last
    ):
        raise PqcaError(
            "invalid_request",
            f"{method} needs the result of an earlier verification "
            "(events, last_row_hash); without one, call verify_event_chain",
        )
    return {"previous_events": events, "previous_last_row_hash": last}
