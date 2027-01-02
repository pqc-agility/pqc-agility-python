"""Tests of the Python binding over the C ABI.

Without a database: the declarations match the C header, versions and errors work. With
``PQCA_TEST_PG_HOST`` and ``PQCA_TEST_PG_PORT`` (a disposable PostgreSQL 19 server loaded as in
the ``postgres`` CI job): provisioning and the engine end to end, each under its own role.
"""

from __future__ import annotations

import base64
import datetime
import inspect
import json
import os
import re
import secrets
import tempfile
import threading
import time
import unittest
from pathlib import Path

import pqc_agility
from pqc_agility import Actor, Core, Engine, Erasure, PqcaError, Provisioning
from pqc_agility._ffi import CDEF

# The Rust repository, pinned as the `rust` submodule (PQCA_RUST_DIR overrides it).
RUST = Path(os.environ.get("PQCA_RUST_DIR") or Path(__file__).resolve().parents[1] / "rust")
HEADER = RUST / "crates" / "pqc-agility-ffi" / "include" / "pqc_agility.h"
ACTOR_ID = "0190f1a2-0000-7000-8000-000000000001"


def uuid7() -> str:
    """A canonical lowercase UUIDv7 (Python 3.12 has no uuid.uuid7)."""
    ms = int(time.time() * 1000)
    rand = bytearray(secrets.token_bytes(10))
    rand[0] = 0x70 | (rand[0] & 0x0F)
    rand[2] = 0x80 | (rand[2] & 0x3F)
    b = ms.to_bytes(6, "big") + bytes(rand)
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def declarations(text: str) -> set:
    """Each C declaration and typedef naming pqca_, comments and preprocessor lines removed and
    whitespace collapsed, so a changed parameter type differs too."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    text = re.sub(r"(extern \"C\" \{|\})", " ", text)
    return {" ".join(d.split()) for d in text.split(";") if "pqca_" in d}


class WithoutDatabase(unittest.TestCase):
    def test_declarations_match_the_header(self):
        header = HEADER.read_text(encoding="utf-8")
        self.assertEqual(declarations(CDEF), declarations(header))

    def test_every_method_names_an_operation_of_the_library(self):
        # Each method's self.call("name", ...) must be an operation the library lists for that
        # handle (the operations are read from the Rust core, which refuses any other name).
        lists = RUST.joinpath("crates", "pqc-agility-ffi", "src", "lib.rs").read_text(encoding="utf-8")
        for cls in (c for c in pqc_agility._Handle.__subclasses__() if c.__module__ == "pqc_agility"):
            kind = cls._ctype.removeprefix("pqca_").upper()
            block = re.search(rf"pub const {kind}: &\[&str\] = &\[(.*?)\];", lists, re.S)
            self.assertIsNotNone(block, kind)
            listed = set(re.findall(r'"([a-z_]+)"', block.group(1)))
            used = set(re.findall(r'self\.call\(\s*"([a-z_]+)"', inspect.getsource(cls)))
            self.assertTrue(used, cls.__name__)
            self.assertEqual(used - listed, set(), cls.__name__)

    def test_every_handle_in_the_header_has_a_class(self):
        # A handle the core adds (typedef uint64_t pqca_x) must get a class here too.
        header = HEADER.read_text(encoding="utf-8")
        handles = set(re.findall(r"typedef uint64_t (pqca_[a-z_]+);", header))
        classes = {c._ctype for c in pqc_agility._Handle.__subclasses__() if c.__module__ == "pqc_agility"}
        self.assertTrue(handles)
        self.assertEqual(handles, classes)

    def test_version(self):
        self.assertRegex(pqc_agility.version(), r"^\d+\.\d+\.\d+")

    def test_missing_functions_are_refused_on_use(self):
        # An older native library lacks newer handles' functions (the erasure ones arrived after
        # 0.1.0-beta.4): the package still imports, and only that handle is refused.
        class Missing(pqc_agility._Handle):
            _ctype = "pqca_not_in_this_library"

        with self.assertRaises(PqcaError) as e:
            Missing({})
        self.assertEqual(e.exception.reason, "unsupported")

    def test_unknown_operation_names_are_echoed_only_when_name_like(self):
        with Core({"config_version": 1, "profile": "development"}) as core:
            with self.assertRaises(PqcaError) as e:
                core.call("not_an_operation", {})
            self.assertIn("not_an_operation", str(e.exception))
            for op in ("00112233445566778899aabbccddeeff", "PQCA-CANARY-1", "a" * 41):
                with self.assertRaises(PqcaError) as e:
                    core.call(op, {})
                self.assertEqual(e.exception.reason, "unsupported")
                self.assertNotIn(op, str(e.exception))

    def test_configuration_errors(self):
        with self.assertRaises(PqcaError) as e:
            Engine({"service_name": "x"})
        self.assertEqual(e.exception.reason, "invalid_config")
        production = config("PQCA_UNSET", service_name="x")
        production["profile"] = "production"
        with self.assertRaises(PqcaError) as e:
            Engine(production)
        self.assertIn("development", e.exception.message)

    def test_spec_deployment_examples(self):
        examples = RUST / "spec" / "interfaces" / "examples" / "deployment"
        invalid = sorted((examples / "invalid").glob("*.json"))
        self.assertGreaterEqual(len(invalid), 4)
        for path in invalid:
            with self.assertRaises(PqcaError, msg=path.name) as e:
                Engine(json.loads(path.read_text(encoding="utf-8")))
            self.assertEqual(e.exception.reason, "invalid_config", path.name)

    def test_uuid7_helper(self):
        u = uuid7()
        self.assertRegex(u, r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


HOST = os.environ.get("PQCA_TEST_PG_HOST")
PG_CA = os.environ.get("PQCA_TEST_PG_CA_FILE")
AWS_SM = os.environ.get("PQCA_TEST_AWS_SM_ENDPOINT")
PORT = os.environ.get("PQCA_TEST_PG_PORT")


def role_env(prefix: str, user: str, password: str) -> None:
    os.environ.update(
        {
            f"{prefix}_HOST": HOST or "",
            f"{prefix}_PORT": PORT or "",
            f"{prefix}_DATABASE": "pqca",
            f"{prefix}_USER": user,
            f"{prefix}_PASSWORD": password,
            f"{prefix}_ACTOR_ID": ACTOR_ID,
            f"{prefix}_APP_SCHEMA": "app_service_example",
        }
    )
    # Verified TLS when the test server has a certificate (required by the production profile).
    if PG_CA:
        os.environ.update({f"{prefix}_REQUIRE_TLS": "true", f"{prefix}_CA_FILE": PG_CA})
    else:
        os.environ[f"{prefix}_REQUIRE_TLS"] = "false"


def config(prefix: str, required=None, **extra) -> dict:
    """A deployment configuration (spec interfaces/schemas/deployment-config-v1.schema.json)."""
    crypto = {"backend": "auto", "core_providers": ["aws-lc", "rustcrypto"]}
    if required:
        crypto["required_algorithms"] = required
    return {
        "config_version": 1,
        "profile": "development",
        "crypto": crypto,
        "io": "rust",
        "database": {"kind": "postgresql", "env_prefix": prefix},
        "secrets": {"kind": "dev_database", "schema": "security_keys_dev"},
        **extra,
    }


def actor(ref: str = "PY-1") -> Actor:
    return Actor(actor_id=uuid7(), correlation_id=uuid7(), request_ref=ref)


@unittest.skipUnless(HOST and PORT, "PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set")
class WithPostgreSQL(unittest.TestCase):
    def test_erasure_event_chain(self):
        role_env("PQCA_PY_ERA", "pqca_erase", "erase-test-only")
        with Erasure(config("PQCA_PY_ERA")) as erasure:
            since = time.time_ns() // 1000  # microseconds
            subject = uuid7()
            erasure.set_retention(subject, "py-chain", actor(), until="2030-01-01")
            # Two holds on one subject: each has its own record; releasing one leaves the other.
            h1 = erasure.set_legal_hold(subject, "Litigation hold LH-1", actor("LH-1"))
            h2 = erasure.set_legal_hold(subject, "Regulator hold RH-1", actor("RH-1"))
            self.assertNotEqual(h1["legal_hold_id"], h2["legal_hold_id"])
            self.assertEqual(
                erasure.release_legal_hold(subject, h1["legal_hold_id"], actor("LH-1")),
                {"holds_released": 1, "keys": 0})
            # A missing hold id or label is refused, never read as "all".
            for bad in (None, "", {"legal_hold_id": h2["legal_hold_id"]}):
                with self.assertRaises(PqcaError) as e:
                    erasure.release_legal_hold(subject, bad, actor("RH-1"))
                self.assertEqual(e.exception.reason, "invalid_request")
                with self.assertRaises(PqcaError) as e:
                    erasure.request_erasure(subject, bad, "py-none", "2026-12-30", actor("RH-1"))
                self.assertEqual(e.exception.reason, "invalid_request")
            self.assertEqual(erasure.release_all_legal_holds(subject, actor("RH-1"))["holds_released"], 1)
            report = erasure.verify_event_chain()
            self.assertGreaterEqual(report["events"], 5)
            self.assertEqual(report["unchained_before_upgrade"], 0)
            self.assertRegex(report["last_row_hash"], r"^[0-9a-f]{64}$")
            self.assertTrue(report["last_erasure_event_id"])
            # A report kept from an earlier verification is checked against the chain.
            self.assertEqual(erasure.verify_event_chain_with(report), report)
            with self.assertRaises(PqcaError):
                erasure.verify_event_chain_with(dict(report, events=report["events"] + 1))
            # A missing earlier report is refused, never read as "no earlier report".
            for bad in (
                None, {}, {"events": report["events"]},
                {"events": None, "last_row_hash": None},
                dict(report, events=None), dict(report, last_row_hash=None),
                dict(report, events=True), dict(report, events=-1), dict(report, last_row_hash=""),
            ):
                with self.assertRaises(PqcaError) as e:
                    erasure.verify_event_chain_with(bad)
                self.assertEqual(e.exception.reason, "invalid_request")
            # Replay checks the chain first; the counts cover the whole database.
            replay = erasure.replay_erasure_events(since, actor("RESTORE-1"))
            self.assertEqual(set(replay), {"keys_deleted", "hold_changes"})
            # A time in seconds, or in the future, is refused.
            for bad in (since // 1000, since + 3_600_000_000):  # milliseconds, or in the future
                with self.assertRaises(PqcaError) as e:
                    erasure.replay_erasure_events(bad, actor("RESTORE-2"))
                self.assertEqual(e.exception.reason, "invalid_request")
            # A retention rule of one label needs the label; the subject-wide rule has its own method.
            for bad in (None, ""):
                with self.assertRaises(PqcaError) as e:
                    erasure.release_retention(subject, bad, "py-chain", actor())
                self.assertEqual(e.exception.reason, "invalid_request")
            self.assertEqual(erasure.release_retention(subject, "py-none", "py-chain", actor()), 0)
            self.assertEqual(erasure.release_subject_retention(subject, "py-chain", actor()), 1)

    def test_provision_protect_search_open(self):
        role_env("PQCA_PY_POL", "pqca_pol", "pol-test-only")
        role_env("PQCA_PY_PROV", "pqca_prov", "prov-test-only")
        role_env("PQCA_PY_RT", "pqca_rt", "rt-test-only")
        org, service = uuid7(), f"py-{uuid7()[24:]}"

        # Policy administration: the tenant follows NIST_FIPS.
        with Provisioning(config("PQCA_PY_POL")) as admin:
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)

        # Provisioning: a searchable label and its field policy, checked against the profile.
        with Provisioning(config("PQCA_PY_PROV")) as prov:
            b = prov.add_key_version(
                "py-contact", actor(), org_id=org, ds_algorithm="ML-DSA-65",
                blind_index_algorithm="HMAC-SHA512",
            )
            self.assertEqual((b["org_id"], b["key_label"], b["key_version"]), (org, "py-contact", 1))
            with self.assertRaises(PqcaError) as e:
                prov.add_key_version("py-weak", actor(), org_id=org, ds_algorithm="SLH-DSA-SHA2-128s")
            self.assertEqual(e.exception.reason, "policy_refused")
            prov.upsert_field_policy(
                actor(),
                service_name=service,
                table_name="customers",
                column_name="email",
                classification="sensitive_searchable",
                key_label="py-contact",
                blind_index_mode="standalone",
                normalization_rule="nfc_trim_lower",
            )
            self.assertGreaterEqual(prov.verify_audit_chain(), 2)
            # The provisioning role may not write checkpoints.
            key = prov.generate_checkpoint_key()
            self.assertTrue(key["signer_key_id"].startswith("sha256:"))
            bom = prov.export_cbom()
            self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.6"))
            self.assertIn("py-contact v1 (encryption)", [c["name"] for c in bom["components"]])
            self.assertNotIn(org, str(bom))
            self.assertIn(org, str(prov.export_cbom(include_tenants=True)))

        # Signed checkpoints, by the policy administration role.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "checkpoint-key.json")
            with open(path, "w", encoding="utf-8") as f:
                f.write(key["key_file"])
            signed = {"signer": {"kind": "key_file", "path": path},
                      "trusted_keys": {key["signer_key_id"]: key["public_key_b64"]}}
            with Provisioning(config("PQCA_PY_POL", audit_checkpoints=signed)) as admin:
                cp = admin.write_checkpoint()
                self.assertEqual(cp["signer_key_id"], key["signer_key_id"])
                self.assertIn(cp, admin.checkpoints())
                self.assertGreaterEqual(admin.verify_audit_chain_with([cp]), 2)
                # The whole report: what the checkpoints covered, and the stored ones without a copy.
                others = [c["checkpoint_id"] for c in admin.checkpoints() if c["checkpoint_id"] != cp["checkpoint_id"]]
                audit = admin.verify_audit_chain_report([cp], min_checkpoints=1)
                self.assertEqual(audit, {"events": audit["events"], "checkpoints_checked": 1,
                                         "checkpoint_covered_events": cp["event_count"],
                                         "checkpoints_skipped": [], "stored_not_in_copies": others})
                self.assertGreaterEqual(audit["events"], cp["event_count"])
                self.assertIsInstance(cp["event_count"], int)  # integers in the JSON form (0.2.0)
                self.assertTrue(cp["last_event_id"])
                forged = dict(cp, event_count=cp["event_count"] + 1)
                with self.assertRaises(PqcaError):
                    admin.verify_audit_chain_with([forged])
                # The coverage rule: the checkpoint covers its events, not more.
                self.assertGreaterEqual(admin.verify_audit_chain_with(
                    [cp], min_checkpoints=1, min_covered_events=cp["event_count"]), 2)
                for rule in ({"min_checkpoints": 2}, {"min_covered_events": cp["event_count"] + 1}):
                    with self.assertRaises(PqcaError) as e:
                        admin.verify_audit_chain_with([cp], **rule)
                    self.assertEqual(e.exception.reason, "store_data_invalid")
                # A bad rule, and the field name before 0.2.0, are refused.
                old = {k: v for k, v in cp.items() if k != "last_event_id"}
                old["last_audit_event_id"] = cp["last_event_id"]
                for bad in ({"checkpoints": [cp], "min_checkpoints": -1},
                            {"checkpoints": [cp], "min_covered_events": True}, {"checkpoints": [old]}):
                    with self.assertRaises(PqcaError) as e:
                        admin.verify_audit_chain_with(**bad)
                    self.assertEqual(e.exception.reason, "invalid_request")
            with Provisioning(config("PQCA_PY_PROV", audit_checkpoints=signed)) as prov:
                with self.assertRaises(PqcaError):
                    prov.write_checkpoint()
            # The same signer serves the erasure event chain, under the erasure operator's role.
            role_env("PQCA_PY_ERA", "pqca_erase", "erase-test-only")
            with Erasure(config("PQCA_PY_ERA", audit_checkpoints=signed)) as erasure:
                report = erasure.verify_event_chain()
                cp = erasure.write_erasure_checkpoint()
                self.assertEqual(cp["chain_name"], "data_subject_erasure_events")
                self.assertEqual(cp["event_count"], report["events"])
                self.assertIn(cp, erasure.erasure_checkpoints())
                # Stored checkpoints too: those of other runs in a shared database are under keys
                # not trusted here, and are refused.
                stored = erasure.erasure_checkpoints()
                covered = dict(report, checkpoint_covered_events=report["events"], checkpoints_skipped=[])
                if all(c["signer_key_id"] == key["signer_key_id"] for c in stored):
                    checked = erasure.verify_event_chain_with_checkpoints([cp], include_stored=True, previous=report)
                    # The kept copy and its stored row are one checkpoint.
                    self.assertEqual(checked, dict(covered, checkpoints_checked=len(stored)))
                else:
                    with self.assertRaises(PqcaError):
                        erasure.verify_event_chain_with_checkpoints([cp], include_stored=True)
                # Copies without the stored rows: the report names the stored checkpoints not among them.
                missing = [c["checkpoint_id"] for c in stored if c["checkpoint_id"] != cp["checkpoint_id"]]
                self.assertEqual(erasure.verify_event_chain_with_checkpoints([cp], previous=report),
                                 dict(covered, checkpoints_checked=1, stored_not_in_copies=missing))
                with self.assertRaises(PqcaError) as e:
                    erasure.verify_event_chain_with_checkpoints([cp], min_checkpoints=2)
                self.assertEqual(e.exception.reason, "store_data_invalid")
                # The replay checks the chain against the checkpoints first, with the same rule.
                since = time.time_ns() // 1000 - 60_000_000
                replayed = erasure.replay_erasure_events(since, actor(), checkpoints=[cp],
                                                         include_stored=False, min_checkpoints=1)
                self.assertEqual(sorted(replayed), ["hold_changes", "keys_deleted"])
                with self.assertRaises(PqcaError) as e:
                    erasure.replay_erasure_events(since, actor(), checkpoints=[cp],
                                                  include_stored=False, min_checkpoints=2)
                self.assertEqual(e.exception.reason, "store_data_invalid")
                past = dict(cp, event_count=report["events"] + 1)
                with self.assertRaises(PqcaError):
                    erasure.verify_event_chain_with_checkpoints([past])
                # No checkpoint to check is refused, never passed as checked.
                for bad in ({"checkpoints": cp}, {"checkpoints": [cp], "previous": {}},
                            {"checkpoints": [cp], "include_stored": "yes"}, {"checkpoints": []}):
                    with self.assertRaises(PqcaError) as e:
                        erasure.verify_event_chain_with_checkpoints(**bad)
                    self.assertEqual(e.exception.reason, "invalid_request")

        # Runtime: protect, search, open; tampering and record substitution fail closed.
        with Engine(config("PQCA_PY_RT", required=["AES-256-CTR", "ML-DSA-65", "HMAC-SHA512"], service_name=service)) as engine:
            # The engine runs everything in the core and names the core's providers.
            self.assertEqual(engine.backends()["ML-DSA-65"], "core")
            self.assertTrue(set(engine.providers()) <= {a for a, b in engine.backends().items() if b == "core"})
            row = uuid7()
            stored = engine.protect_field("customers", "email", [row], b"Alice@Example.com", org_id=org)
            self.assertEqual(stored["key_label"], "py-contact")
            self.assertTrue(stored["blind_index"])
            q = engine.blind_index_query("customers", "email", "  ALICE@example.COM ", org_id=org)
            self.assertIn(stored["blind_index"], q)
            self.assertEqual(engine.open_field("customers", "email", [row], stored), b"Alice@Example.com")
            # The format count is for per-person (Mode C) columns only.
            with self.assertRaises(PqcaError) as e:
                engine.count_subject_values({"kind": "sidecar", "table": "crypto_envelopes"},
                                            "customers", "email", org_id=org)
            self.assertEqual(e.exception.reason, "policy_not_supported")

            other = uuid7()
            with self.assertRaises(PqcaError):
                engine.open_field("customers", "email", [other], stored)
            tampered = dict(stored, signature=stored["signature"][:-2] + ("AA" if not stored["signature"].endswith("AA") else "BB"))
            with self.assertRaises(PqcaError) as e:
                engine.open_field("customers", "email", [row], tampered)
            self.assertNotIn("Alice", e.exception.message)
            with self.assertRaises(PqcaError) as e:
                engine.call("no_such_operation", {})
            self.assertEqual(e.exception.reason, "unsupported")

            # Failures are counted for monitoring (an unknown operation is not an engine failure).
            counts = engine.security_counts()
            self.assertEqual(counts["failures"], 3)
            self.assertEqual(counts["by_operation"], {"open_field": 2, "count_subject_values": 1})
            self.assertEqual(counts["by_reason"].get("policy_not_supported"), 1)
            # Cached keys dropped at once (one label, then all) reload on the next use.
            engine.invalidate_keys("py-contact", org_id=org)
            engine.invalidate_keys()
            self.assertEqual(engine.open_field("customers", "email", [row], stored), b"Alice@Example.com")
            with self.assertRaises(PqcaError) as e:
                engine.invalidate_keys(org_id=org)
            self.assertEqual(e.exception.reason, "invalid_request")

            # Files by key label: the engine resolves the keys and makes the file_id.
            import io as _io
            data = secrets.token_bytes(4096 * 2 + 100)
            sealed = _io.BytesIO()
            info = engine.protect_file(_io.BytesIO(data), sealed, "py-contact", org_id=org, chunk_size=4096)
            self.assertEqual((info["binding"]["key_label"], info["chunk_count"]), ("py-contact", "3"))
            for mode in ("whole_file", "progressive"):
                out = _io.BytesIO()
                self.assertEqual(engine.open_file(sealed, out, "py-contact", mode=mode,
                                                  file_id=info["file_id"]), len(data))
                self.assertEqual(out.getvalue(), data)
            out = _io.BytesIO()
            self.assertEqual(engine.open_file_range(sealed, 4090, 20, out, "py-contact"), 20)
            self.assertEqual(out.getvalue(), data[4090:4110])
            with self.assertRaises(PqcaError) as e:
                engine.open_file(sealed, _io.BytesIO(), "py-other")
            self.assertEqual(e.exception.reason, "binding_mismatch")
            with self.assertRaises(PqcaError) as e:
                engine.open_file(sealed, _io.BytesIO(), "py-contact", file_id=uuid7())
            self.assertEqual(e.exception.reason, "context_mismatch")

            # The handle is shared by threads.
            results, errors = [], []

            def worker(i: int) -> None:
                try:
                    pk = [uuid7()]
                    v = engine.protect_field("customers", "email", pk, f"u{i}@example.com".encode(), org_id=org)
                    results.append(engine.open_field("customers", "email", pk, v))
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            self.assertEqual(sorted(results), sorted(f"u{i}@example.com".encode() for i in range(8)))

        with self.assertRaises(PqcaError) as e:
            engine.protect_field("customers", "email", ["x"], b"x")
        self.assertEqual(e.exception.reason, "closed")



VAULT_ADDR = os.environ.get("PQCA_TEST_VAULT_TLS_ADDR")
VAULT_TOKEN = os.environ.get("PQCA_TEST_VAULT_TOKEN")
VAULT_CA = os.environ.get("PQCA_TEST_VAULT_CA_FILE")


@unittest.skipUnless(
    HOST and PORT and PG_CA and VAULT_ADDR and VAULT_TOKEN and VAULT_CA,
    "PostgreSQL and a TLS-enabled OpenBao or Vault (PQCA_TEST_VAULT_TLS_ADDR, _TOKEN, _CA_FILE) not set",
)
class ProductionProfileWithVaultKv(unittest.TestCase):
    """The production profile end to end: key material in OpenBao KV over TLS, never in the
    database; the development store is refused."""

    def test_production_keys_in_vault_kv(self):
        role_env("PQCA_PY_POL", "pqca_pol", "pol-test-only")
        role_env("PQCA_PY_PROV", "pqca_prov", "prov-test-only")
        role_env("PQCA_PY_RT", "pqca_rt", "rt-test-only")
        os.environ.update({"PQCA_PY_KV_ADDR": VAULT_ADDR, "PQCA_PY_KV_TOKEN": VAULT_TOKEN, "PQCA_PY_KV_CA_FILE": VAULT_CA})
        org, service = uuid7(), f"py-prod-{uuid7()[24:]}"

        def production(prefix: str, **extra) -> dict:
            c = config(prefix, **extra)
            c["profile"] = "production"
            c["secrets"] = {"kind": "vault_kv", "env_prefix": "PQCA_PY_KV", "path_prefix": "pqc-agility-ci"}
            return c

        # The development store is refused in production.
        with self.assertRaises(PqcaError) as e:
            Engine(dict(config("PQCA_PY_RT", service_name=service), profile="production"))
        self.assertIn("development", e.exception.message)

        # A database connection without TLS is refused in production.
        os.environ["PQCA_PY_RT_REQUIRE_TLS"] = "false"
        with self.assertRaises(PqcaError) as e:
            Engine(production("PQCA_PY_RT", service_name=service))
        self.assertIn("REQUIRE_TLS", e.exception.message)
        os.environ["PQCA_PY_RT_REQUIRE_TLS"] = "true"

        with Provisioning(production("PQCA_PY_POL")) as admin:
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)
        with Provisioning(production("PQCA_PY_PROV")) as prov:
            b = prov.add_key_version("py-prod", actor(), org_id=org, ds_algorithm="ML-DSA-65",
                                     blind_index_algorithm="HMAC-SHA512")
            self.assertEqual(b["key_version"], 1)
            prov.upsert_field_policy(
                actor(), service_name=service, table_name="accounts", column_name="iban",
                classification="sensitive_searchable", key_label="py-prod",
                blind_index_mode="standalone", normalization_rule="nfc_trim_lower",
            )
        with Engine(production("PQCA_PY_RT", service_name=service)) as engine:
            row = uuid7()
            stored = engine.protect_field("accounts", "iban", [row], b"DE89370400440532013000", org_id=org)
            self.assertEqual(engine.open_field("accounts", "iban", [row], stored), b"DE89370400440532013000")
            q = engine.blind_index_query("accounts", "iban", "de89370400440532013000", org_id=org)
            self.assertIn(stored["blind_index"], q)

        # A wrong token cannot read the key material: opening fails closed.
        os.environ["PQCA_PY_KV_TOKEN"] = "not-the-token"
        with Engine(production("PQCA_PY_RT", service_name=service)) as engine:
            with self.assertRaises(PqcaError):
                engine.open_field("accounts", "iban", [row], stored)


@unittest.skipUnless(
    HOST and PORT and PG_CA and VAULT_ADDR and VAULT_TOKEN and VAULT_CA,
    "PostgreSQL and OpenBao with the database secrets engine not set",
)
class ProductionProfileWithDynamicDatabaseUsers(unittest.TestCase):
    """No database password anywhere: each handle's database user is issued by the OpenBao
    database secrets engine (60-second lease), renewed transparently, with key material in KV."""

    def test_dynamic_database_users(self):
        for prefix in ("PQCA_PY_DPOL", "PQCA_PY_DPROV", "PQCA_PY_DRT"):
            role_env(prefix, "", "")
            del os.environ[f"{prefix}_USER"]
            del os.environ[f"{prefix}_PASSWORD"]
        for prefix in ("PQCA_PY_KV", "PQCA_PY_DBC"):
            os.environ.update({f"{prefix}_ADDR": VAULT_ADDR, f"{prefix}_TOKEN": VAULT_TOKEN, f"{prefix}_CA_FILE": VAULT_CA})
        org, service = uuid7(), f"py-dyn-{uuid7()[24:]}"

        def production(prefix: str, role: str, **extra) -> dict:
            c = config(prefix, **extra)
            c["profile"] = "production"
            c["database"] = {
                "kind": "postgresql", "env_prefix": prefix, "authentication": "vault_dynamic",
                "credentials": {"env_prefix": "PQCA_PY_DBC", "role": role},
            }
            c["secrets"] = {"kind": "vault_kv", "env_prefix": "PQCA_PY_KV", "path_prefix": "pqc-agility-ci"}
            return c

        with Provisioning(production("PQCA_PY_DPOL", "pqca-policy")) as admin:
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)
        with Provisioning(production("PQCA_PY_DPROV", "pqca-provisioning")) as prov:
            prov.add_key_version("py-dyn", actor(), org_id=org, ds_algorithm="ML-DSA-65")
            prov.upsert_field_policy(
                actor(), service_name=service, table_name="patients", column_name="mrn",
                classification="sensitive", key_label="py-dyn",
            )
        with Engine(production("PQCA_PY_DRT", "pqca-runtime", service_name=service, cache={"key_ttl_seconds": 0})) as engine:
            row = uuid7()
            stored = engine.protect_field("patients", "mrn", [row], b"MRN-0001", org_id=org)
            self.assertEqual(engine.open_field("patients", "mrn", [row], stored), b"MRN-0001")
            # After two thirds of the lease the pool retires its connections and the next ones use
            # newly issued credentials; the old user is revoked when its lease ends.
            time.sleep(45)
            self.assertEqual(engine.open_field("patients", "mrn", [row], stored), b"MRN-0001")
            stored2 = engine.protect_field("patients", "mrn", [uuid7()], b"MRN-0002", org_id=org)
            self.assertEqual(stored2["key_label"], "py-dyn")

        # A role the secrets engine does not have is refused.
        with self.assertRaises(PqcaError):
            with Engine(production("PQCA_PY_DRT", "no-such-role", service_name=service)) as engine:
                engine.protect_field("patients", "mrn", [uuid7()], b"x", org_id=org)


@unittest.skipUnless(HOST and PORT and AWS_SM, "PostgreSQL and the Secrets Manager emulator not set")
class KeysInAwsSecretsManager(unittest.TestCase):
    """Key material in AWS Secrets Manager (moto emulator, plain HTTP, so the development profile);
    the production profile refuses a plain-HTTP endpoint."""

    def test_keys_in_secrets_manager(self):
        role_env("PQCA_PY_SPOL", "pqca_pol", "pol-test-only")
        role_env("PQCA_PY_SPROV", "pqca_prov", "prov-test-only")
        role_env("PQCA_PY_SRT", "pqca_rt", "rt-test-only")
        os.environ.update({
            "PQCA_PY_SM_REGION": "eu-west-2", "PQCA_PY_SM_ENDPOINT": AWS_SM,
            "PQCA_PY_SM_ALLOW_PLAIN_HTTP": "true",
            "AWS_ACCESS_KEY_ID": "AKIDEXAMPLE", "AWS_SECRET_ACCESS_KEY": "emulator-only",
        })
        org, service = uuid7(), f"py-sm-{uuid7()[24:]}"

        def with_sm(prefix: str, **extra) -> dict:
            c = config(prefix, **extra)
            c["secrets"] = {"kind": "aws_secrets_manager", "env_prefix": "PQCA_PY_SM", "name_prefix": "pqc-agility-ci/"}
            return c

        with self.assertRaises(PqcaError) as e:
            Engine(dict(with_sm("PQCA_PY_SRT", service_name=service), profile="production"))
        self.assertIn("plain HTTP", e.exception.message)

        with Provisioning(with_sm("PQCA_PY_SPOL")) as admin:
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)
        with Provisioning(with_sm("PQCA_PY_SPROV")) as prov:
            prov.add_key_version("py-sm", actor(), org_id=org, ds_algorithm="ML-DSA-65")
            prov.upsert_field_policy(
                actor(), service_name=service, table_name="patients", column_name="mrn",
                classification="sensitive", key_label="py-sm",
            )
        with Engine(with_sm("PQCA_PY_SRT", service_name=service)) as engine:
            row = uuid7()
            stored = engine.protect_field("patients", "mrn", [row], b"MRN-0001", org_id=org)
            self.assertEqual(engine.open_field("patients", "mrn", [row], stored), b"MRN-0001")


class SansIoCore(unittest.TestCase):
    """The sans-I/O core: keys resolved by the application, no database."""

    def test_operations_are_reported_and_others_refused(self):
        with Core({"config_version": 1, "profile": "development", "io": "native"}) as core:
            r = core.call("operations", {})
            self.assertIn("protect_field", r["operations"])
            self.assertRegex(r["abi"], r"^\d+\.\d+$")
            with self.assertRaises(PqcaError) as e:
                core.call("not_an_operation", {})
            self.assertEqual(e.exception.reason, "unsupported")
            self.assertIn("not_an_operation", e.exception.message)

    def test_fields_blind_indexes_log_fields_and_release(self):
        b = {"org_id": uuid7(), "key_label": "py-core", "key_version": 1}
        enc = {"binding": b, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
               "key_b64": base64.b64encode(secrets.token_bytes(32)).decode()}
        auth = {"binding": b, "status": "active", "algorithm": "HMAC-SHA512",
                "secret_b64": base64.b64encode(secrets.token_bytes(64)).decode()}
        bi = [{"binding": b, "status": "active", "algorithm": "HMAC-SHA256",
               "key_b64": base64.b64encode(secrets.token_bytes(32)).decode()}]
        with self.assertRaises(PqcaError) as e:
            Core({"config_version": 1, "profile": "development", "io": "rust"})
        self.assertIn("engine form", e.exception.message)
        with Core({"config_version": 1, "profile": "development", "io": "native"}) as core:
            keys = core.import_field_keys(enc, auth, bi)
            row = [uuid7()]
            v = core.protect_field(keys, "patients", "mrn", row, b"MRN-0001", normalized_for_index="mrn-0001")
            self.assertEqual(core.open_field(keys, "patients", "mrn", row, v), b"MRN-0001")
            self.assertEqual(core.blind_indexes(keys, "patients", "mrn", "mrn-0001"),
                             [base64.b64decode(v["blind_index_b64"])])
            with self.assertRaises(PqcaError) as e:
                core.open_field(keys, "patients", "mrn", [uuid7()], v)
            self.assertEqual(e.exception.reason, "mac_invalid")

            log_id = uuid7()
            lv = core.protect_log_field(keys, "api", "email", log_id, b"a@b.example")
            self.assertEqual(core.open_log_field(keys, "api", "email", log_id, lv), b"a@b.example")

            # Calls from several threads share the handle.
            results = []
            def work():
                results.append(core.open_field(keys, "patients", "mrn", row, v))
            threads = [threading.Thread(target=work) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(results, [b"MRN-0001"] * 8)

            self.assertTrue(core.release_keys(keys))
            with self.assertRaises(PqcaError) as e:
                core.open_field(keys, "patients", "mrn", row, v)
            self.assertEqual(e.exception.reason, "key_not_found")


class ProviderForm(unittest.TestCase):
    """Single primitives through the core handle (for a native backend running auto)."""

    def test_kem_signature_mac_digest(self):
        with Core({"config_version": 1, "profile": "development"}) as core:
            sk, pk = core.generate_key("X25519MLKEM768")
            ct, ss = core.kem_encapsulate("X25519MLKEM768", pk)
            self.assertEqual(core.kem_decapsulate("X25519MLKEM768", sk, ct), ss)
            self.assertEqual(len(ss), 64)
            sk, pk = core.generate_key("MLDSA65-Ed25519-SHA512")
            sig = core.sign("MLDSA65-Ed25519-SHA512", sk, b"message")
            self.assertTrue(core.verify("MLDSA65-Ed25519-SHA512", pk, b"message", sig))
            self.assertFalse(core.verify("MLDSA65-Ed25519-SHA512", pk, b"other", sig))
            self.assertEqual(len(core.mac("HMAC-SHA512", secrets.token_bytes(64), b"d")), 64)
            self.assertEqual(core.digest("SHA-256", b"abc").hex()[:8], "ba7816bf")
            self.assertEqual(len(core.random_bytes(16)), 16)
            with self.assertRaises(PqcaError) as e:
                core.generate_key("Ed25519")
            self.assertEqual(e.exception.reason, "algorithm_not_served")



def _b64s(b: bytes) -> str:
    return base64.b64encode(b).decode()


class SansIoWireAndModeC(unittest.TestCase):
    """Wire envelopes and Mode C subject fields through the core handle."""

    def test_wire_and_subject_fields(self):
        with Core({"config_version": 1, "profile": "development"}) as core:
            sender, receiver = uuid7(), uuid7()
            ds_sk, ds_pk = core.generate_key("ML-DSA-65")
            kem_sk, kem_pk = core.generate_key("ML-KEM-768")
            sb = {"org_id": sender, "key_label": "pay-sign", "key_version": 1}
            rb = {"org_id": receiver, "key_label": "pay-in", "key_version": 1}

            def recipient(private: bool) -> dict:
                e = {"binding": rb, "status": "active", "cipher": "AES-256-CTR", "mode": "kem",
                     "algorithm": "ML-KEM-768", "public_key_b64": _b64s(kem_pk)}
                if private:
                    e["private_key_b64"] = _b64s(kem_sk)
                return e

            def signer(secret: bool) -> dict:
                a = {"binding": sb, "status": "active", "algorithm": "ML-DSA-65",
                     "public_key_b64": _b64s(ds_pk)}
                if secret:
                    a["secret_b64"] = _b64s(ds_sk)
                return a

            out_keys = core.import_wire_keys(signer(True), recipient(False))
            in_keys = core.import_wire_keys(signer(False), recipient(True))
            now = time.time_ns() // 1000  # microseconds
            header = {"channel": "b2b", "sender_org_id": sender, "receiver_org_id": receiver,
                      "signer_key_label": "pay-sign", "signer_key_version": 1,
                      "recipient_key_label": "pay-in", "recipient_key_version": 1,
                      "message_id": uuid7(), "endpoint": "POST /v1/payments", "sent_datetime_epoch": now}
            payload = json.dumps({"amount": "10.00"}).encode()
            env = core.seal_wire(out_keys, header, payload)
            self.assertEqual(core.parse_wire(env)["signer_key_label"], "pay-sign")
            opened = core.open_wire(in_keys, env, receiver, "b2b", now, 300, endpoint="POST /v1/payments")
            self.assertEqual(opened["payload"], payload)
            with self.assertRaises(PqcaError) as e:
                core.open_wire(in_keys, env, receiver, "b2b", now, 300, message_id_seen=True)
            self.assertEqual(e.exception.reason, "replay_detected")

            pb = {"org_id": uuid7(), "key_label": "records", "key_version": 1}
            purpose = core.import_field_keys(
                {"binding": pb, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
                 "key_b64": _b64s(secrets.token_bytes(32))},
                {"binding": pb, "status": "active", "algorithm": "HMAC-SHA512",
                 "secret_b64": _b64s(secrets.token_bytes(64))})
            subject_key, _ = core.generate_key("AES-256-CTR")
            row, ds, sk_id = [uuid7()], uuid7(), uuid7()
            v = core.protect_subject_field(purpose, "records", "diagnosis", row, ds, sk_id, subject_key, b"flu")
            vid = core.verify_subject_field(purpose, "records", "diagnosis", row, ds, sk_id, v)
            self.assertEqual(core.decrypt_subject_field(vid, subject_key), b"flu")
            with self.assertRaises(PqcaError) as e:
                core.decrypt_subject_field(vid, subject_key)
            self.assertEqual(e.exception.reason, "not_verified")
            # Another subject key (for example a swapped wrapped-key row): refused by the key
            # commitment before anything is decrypted.
            other_key, _ = core.generate_key("AES-256-CTR")
            vid = core.verify_subject_field(purpose, "records", "diagnosis", row, ds, sk_id, v)
            with self.assertRaises(PqcaError) as e:
                core.decrypt_subject_field(vid, other_key)
            self.assertEqual(e.exception.reason, "subject_key_mismatch")


class SansIoFiles(unittest.TestCase):
    """Files through the core handle: streamed sealing and verified opening."""

    def test_seal_and_open_streams(self):
        import io as _io
        with Core({"config_version": 1, "profile": "development"}) as core:
            b = {"org_id": uuid7(), "key_label": "docs", "key_version": 1}
            keys = core.import_field_keys(
                {"binding": b, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
                 "key_b64": _b64s(secrets.token_bytes(32))},
                {"binding": b, "status": "active", "algorithm": "HMAC-SHA512",
                 "secret_b64": _b64s(secrets.token_bytes(64))})
            for size in (0, 15, 4096, 4096 * 3 + 7):
                data = secrets.token_bytes(size)
                sealed = _io.BytesIO()
                info = core.seal_file(keys, uuid7(), _io.BytesIO(data), sealed, chunk_size=4096)
                self.assertEqual(int(info["plaintext_length"]), size)
                out = _io.BytesIO()
                self.assertEqual(core.open_file(keys, sealed, out), size)
                self.assertEqual(out.getvalue(), data)
            obj = bytearray(sealed.getvalue())
            obj[200] ^= 1
            with self.assertRaises(PqcaError):
                core.open_file(keys, _io.BytesIO(bytes(obj)), _io.BytesIO())

    def test_ranges_and_verification_modes(self):
        import io as _io
        with Core({"config_version": 1, "profile": "development"}) as core:
            b = {"org_id": uuid7(), "key_label": "docs", "key_version": 1}
            keys = core.import_field_keys(
                {"binding": b, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
                 "key_b64": _b64s(secrets.token_bytes(32))},
                {"binding": b, "status": "active", "algorithm": "HMAC-SHA512",
                 "secret_b64": _b64s(secrets.token_bytes(64))})
            data = secrets.token_bytes(4096 * 3 + 7)
            sealed = _io.BytesIO()
            info = core.seal_file(keys, uuid7(), _io.BytesIO(data), sealed, chunk_size=4096)
            self.assertEqual(int(info["object_length"]), len(sealed.getvalue()))
            for offset, length in ((0, 1), (4000, 200), (4096, 4096), (len(data) - 7, 7), (0, len(data))):
                out = _io.BytesIO()
                self.assertEqual(core.open_file_range(keys, sealed, offset, length, out), length)
                self.assertEqual(out.getvalue(), data[offset:offset + length])
            with self.assertRaises(PqcaError) as e:
                core.open_file_range(keys, sealed, len(data) - 1, 2, _io.BytesIO())
            self.assertEqual(e.exception.reason, "invalid_input")
            # A changed third chunk: whole_file writes nothing; progressive stops at that chunk.
            obj = bytearray(sealed.getvalue())
            obj[len(obj) - 2000] ^= 1
            for mode, written in (("whole_file", 0), ("progressive", 8192)):
                out = _io.BytesIO()
                with self.assertRaises(PqcaError):
                    core.open_file(keys, _io.BytesIO(bytes(obj)), out, mode=mode)
                self.assertEqual(len(out.getvalue()), written, mode)
            out = _io.BytesIO()
            self.assertEqual(core.open_file(keys, sealed, out, mode="whole_file"), len(data))
            self.assertEqual(out.getvalue(), data)
            with self.assertRaises(PqcaError) as e:
                core.open_file(keys, sealed, _io.BytesIO(), mode="later")
            self.assertEqual(e.exception.reason, "invalid_request")

    def test_open_with_file_id_refuses_another_valid_file(self):
        import io as _io
        with Core({"config_version": 1, "profile": "development"}) as core:
            b = {"org_id": uuid7(), "key_label": "docs", "key_version": 1}
            keys = core.import_field_keys(
                {"binding": b, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
                 "key_b64": _b64s(secrets.token_bytes(32))},
                {"binding": b, "status": "active", "algorithm": "HMAC-SHA512",
                 "secret_b64": _b64s(secrets.token_bytes(64))})
            ids, objects = [uuid7(), uuid7()], []
            for i, file_id in enumerate(ids):
                sealed = _io.BytesIO()
                core.seal_file(keys, file_id, _io.BytesIO(secrets.token_bytes(5000 + i)), sealed, chunk_size=4096)
                objects.append(sealed)
            self.assertEqual(core.open_file(keys, objects[0], _io.BytesIO(), file_id=ids[0]), 5000)
            out = _io.BytesIO()
            with self.assertRaises(PqcaError) as e:
                core.open_file(keys, objects[1], out, file_id=ids[0])
            self.assertEqual(e.exception.reason, "context_mismatch")
            self.assertEqual(out.getvalue(), b"")

    def test_open_refuses_short_and_inconsistent_objects(self):
        # A footer length or size that does not fit the object is a PqcaError (invalid_request),
        # never a ValueError or OverflowError from seeking, and nothing is written.
        import io as _io
        import struct
        with Core({"config_version": 1, "profile": "development"}) as core:
            b = {"org_id": uuid7(), "key_label": "docs", "key_version": 1}
            keys = core.import_field_keys(
                {"binding": b, "status": "active", "cipher": "AES-256-CTR", "mode": "symmetric",
                 "key_b64": _b64s(secrets.token_bytes(32))},
                {"binding": b, "status": "active", "algorithm": "HMAC-SHA512",
                 "secret_b64": _b64s(secrets.token_bytes(64))})
            sealed = _io.BytesIO()
            core.seal_file(keys, uuid7(), _io.BytesIO(secrets.token_bytes(5000)), sealed, chunk_size=4096)
            good = sealed.getvalue()
            cases = [b"", good[:7], good[:15]]
            for flen in (len(good) - 8, len(good), len(good) + 100, 2**63 - 1, 2**64 - 1):
                cases.append(good[:-8] + struct.pack(">Q", flen))
            cases.append(good[:len(good) // 2] + good[-8:])
            for obj in cases:
                out = _io.BytesIO()
                with self.assertRaises(PqcaError) as e:
                    core.open_file(keys, _io.BytesIO(obj), out)
                self.assertIn(e.exception.reason, ("invalid_request", "value_malformed", "size_limit_exceeded"))
                self.assertEqual(out.getvalue(), b"")


@unittest.skipUnless(HOST and PORT, "PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set")
class TransitionActions(unittest.TestCase):
    def test_list_and_move_actions(self):
        role_env("PQCA_PY_APOL", "pqca_pol", "pol-test-only")
        role_env("PQCA_PY_APROV", "pqca_prov", "prov-test-only")
        org = uuid7()
        with Provisioning(config("PQCA_PY_APOL")) as admin:
            # A new key version is checked against the tenant's profile, so the tenant needs one.
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)
        with Provisioning(config("PQCA_PY_APROV")) as prov:
            prov.add_key_version("py-pre-hybrid", actor(), org_id=org)
        with Provisioning(config("PQCA_PY_APOL")) as admin:
            # The tenant then follows a profile that asks for hybrids: version 1 draws findings.
            admin.assign_profile("EU_BSI_HYBRID", "2026-12-01", actor(), org_id=org)
            report = admin.evaluate_policy("2026-12-25", actor())
            self.assertEqual(report["closed"], 0)
            mine = admin.list_actions(org_id=org, key_label="py-pre-hybrid")
            self.assertTrue(mine, report)
            self.assertTrue(all(a["state"] == "proposed" and a["key_version"] == 1 for a in mine))
            self.assertEqual(admin.list_actions(org_id=org, key_label="py-pre-hybrid", limit=1), mine[:1])
            admin.set_action_state(mine[0]["action_id"], "approved", "rotate to a hybrid", actor())
            approved = admin.list_actions(org_id=org, key_label="py-pre-hybrid", states=["approved"])
            self.assertEqual([a["action_id"] for a in approved], [mine[0]["action_id"]])
            self.assertEqual(approved[0]["state_reason"], "rotate to a hybrid")
            with self.assertRaises(PqcaError) as e:
                admin.set_action_state(mine[0]["action_id"], "proposed", "undo", actor())
            self.assertEqual(e.exception.reason, "transition_not_allowed")
            with self.assertRaises(PqcaError) as e:
                admin.list_actions(limit=0)
            self.assertEqual(e.exception.reason, "invalid_request")
        with Provisioning(config("PQCA_PY_APROV")) as prov:
            # Reading needs no more than the provisioning credential; changing is refused.
            self.assertEqual(len(prov.list_actions(org_id=org, key_label="py-pre-hybrid", states=["proposed", "approved"])), len(mine))
            with self.assertRaises(PqcaError) as e:
                prov.set_action_state(mine[0]["action_id"], "done", "rotated", actor())
            self.assertEqual(e.exception.reason, "store_refused")


@unittest.skipUnless(HOST and PORT, "PQCA_TEST_PG_HOST / PQCA_TEST_PG_PORT not set")
class EngineModeCAndWire(unittest.TestCase):
    """Mode C subject fields and wire envelopes through the engine form (Rust adapters do the I/O)."""

    def test_subject_fields_and_wire_between_two_organizations(self):
        role_env("PQCA_PY_WPOL", "pqca_pol", "pol-test-only")
        role_env("PQCA_PY_WPROV", "pqca_prov", "prov-test-only")
        role_env("PQCA_PY_WRT", "pqca_rt", "rt-test-only")
        sender, receiver, service = uuid7(), uuid7(), f"py-w-{uuid7()[24:]}"
        # Both organizations follow NIST_FIPS (new key versions are checked against a profile).
        with Provisioning(config("PQCA_PY_WPOL")) as admin:
            for org in (sender, receiver):
                admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)
        with Provisioning(config("PQCA_PY_WPROV")) as prov:
            prov.add_key_version("py-subj", actor(), org_id=sender, subject_kek=True)
            prov.upsert_field_policy(
                actor(), service_name=service, table_name="patients", column_name="diagnosis",
                classification="sensitive", key_label="py-subj", data_subject_scope=True,
            )
            prov.add_key_version("py-out", actor(), org_id=sender)
            prov.add_key_version("py-in", actor(), org_id=receiver, kem_algorithm="ML-KEM-768")

        with Engine(config("PQCA_PY_WRT", service_name=service)) as engine:
            # Mode C: a per-subject key, verified before it is unwrapped.
            row, subject = [uuid7()], uuid7()
            v = engine.protect_subject_field("patients", "diagnosis", row, b"flu", subject, org_id=sender)
            self.assertEqual(engine.open_subject_field("patients", "diagnosis", row, v, subject), b"flu")
            with self.assertRaises(PqcaError):
                engine.open_subject_field("patients", "diagnosis", row, v, uuid7())

            # Each organization publishes its public keys and registers the other as a counterparty.
            sign_pub = engine.public_keys("py-out", 1, org_id=sender)
            kem_pub = engine.public_keys("py-in", 1, org_id=receiver)
            self.assertIsNotNone(sign_pub["signature"])
            self.assertEqual(kem_pub["encryption"]["kem_algorithm"], "ML-KEM-768")

        with Provisioning(config("PQCA_PY_WPROV")) as prov:
            to_receiver = prov.register_counterparty(receiver, "Receiver Bank", actor(), org_id=sender)
            prov.import_counterparty_keys(to_receiver, "py-in", 1, actor(), encryption=kem_pub["encryption"])
            prov.upsert_wire_channel_policy(
                actor(), org_id=sender, counterparty_id=to_receiver, channel="b2b", direction="outbound",
                signer_key_label="py-out", recipient_key_label="py-in", replay_window_seconds=300,
            )
            from_sender = prov.register_counterparty(sender, "Sender Bank", actor(), org_id=receiver)
            prov.import_counterparty_keys(from_sender, "py-out", 1, actor(), signature=sign_pub["signature"])
            prov.upsert_wire_channel_policy(
                actor(), org_id=receiver, counterparty_id=from_sender, channel="b2b", direction="inbound",
                signer_key_label="py-out", recipient_key_label="py-in", replay_window_seconds=300,
            )

        with Engine(config("PQCA_PY_WRT", service_name=service)) as engine:
            message_id = uuid7()
            env = engine.seal_wire("b2b", sender, b'{"amount":"10.00"}', counterparty_id=to_receiver,
                                   message_id=message_id, endpoint="POST /v1/payments")
            opened = engine.open_wire(env, "b2b", receiver, endpoint="POST /v1/payments")
            self.assertEqual(opened["payload"], b'{"amount":"10.00"}')
            self.assertEqual((opened["sender_org_id"], opened["message_id"]), (sender, message_id))
            with self.assertRaises(PqcaError) as e:
                engine.open_wire(env, "b2b", receiver, endpoint="POST /v1/payments")
            self.assertEqual(e.exception.reason, "replay_detected")
            with self.assertRaises(PqcaError) as e:
                engine.open_wire(env, "b2b", receiver, endpoint="POST /v1/refunds")
            self.assertEqual(e.exception.reason, "context_mismatch")

    def test_erasure_of_subject_fields(self):
        """Erasure end to end: one label now; every label, with one kept by a retention rule until
        the daily job erases it; erased values no longer open, kept ones do; a reinstated label
        takes new values."""
        role_env("PQCA_PY_WPOL", "pqca_pol", "pol-test-only")
        role_env("PQCA_PY_WPROV", "pqca_prov", "prov-test-only")
        role_env("PQCA_PY_WRT", "pqca_rt", "rt-test-only")
        role_env("PQCA_PY_ERA", "pqca_erase", "erase-test-only")
        org, service = uuid7(), f"py-e-{uuid7()[24:]}"
        with Provisioning(config("PQCA_PY_WPOL")) as admin:
            admin.assign_profile("NIST_FIPS", "2026-01-01", actor(), org_id=org)
        with Provisioning(config("PQCA_PY_WPROV")) as prov:
            for label, column in (("py-contact-c", "email"), ("py-kyc-c", "tax_id")):
                prov.add_key_version(label, actor(), org_id=org, subject_kek=True)
                prov.upsert_field_policy(
                    actor(), service_name=service, table_name="people", column_name=column,
                    classification="sensitive", key_label=label, data_subject_scope=True,
                )
        subject, row = uuid7(), [uuid7()]
        with Engine(config("PQCA_PY_WRT", service_name=service)) as engine, Erasure(config("PQCA_PY_ERA")) as erasure:
            def opens(column, value, refused="key_not_found"):
                try:
                    return engine.open_subject_field("people", column, row, value, subject)
                except PqcaError as e:
                    self.assertEqual(e.reason, refused)
                    return None

            email = engine.protect_subject_field("people", "email", row, b"a@example.com", subject, org_id=org)
            tax_id = engine.protect_subject_field("people", "tax_id", row, b"ABCDE1234F", subject, org_id=org)
            erasure.set_retention(subject, "AML record keeping", actor(), org_id=org, key_label="py-kyc-c",
                                  until="2031-12-31")

            one = erasure.request_erasure(subject, "py-contact-c", "PY-DSR-1", "2026-12-31", actor(), org_id=org)
            self.assertEqual((one["erased"], one["deferred"], one["completed"]), (["py-contact-c"], [], True))
            self.assertIsNone(opens("email", email))
            self.assertEqual(opens("tax_id", tax_id), b"ABCDE1234F")

            every = erasure.request_erasure_all_labels(subject, "PY-DSR-2", "2026-12-31", actor(), org_id=org)
            self.assertEqual(every["erased"], [])
            self.assertEqual([(d["key_label"], d["until"], d["legal_hold"]) for d in every["deferred"]],
                             [("py-kyc-c", "2031-12-31", False)])
            self.assertFalse(every["completed"])

            # The daily job (it serves every request in the database): nothing of this subject
            # while the rule runs; the tax ID once it has ended.
            def job(today):
                mine = []
                for _ in range(50):
                    batch = simulated.process_due(today, actor("DAILY-ERASURE"), simulate_future_date=True)
                    mine += [e for e in batch if e["data_subject_id"] == subject]
                    if not batch:
                        return mine
                self.fail("process_due kept erasing")

            # A day after the clock's date is refused unless the caller moves time forward on
            # purpose: it would erase the tax ID five years early.
            for early in (lambda: erasure.process_due("2032-01-01", actor("DAILY-ERASURE")),
                          lambda: erasure.request_erasure_all_labels(subject, "PY-DSR-3", "2032-01-01", actor(), org_id=org),
                          lambda: erasure.process_due("2032-01-01", actor(), simulate_future_date="yes")):
                with self.assertRaises(PqcaError) as e:
                    early()
                self.assertEqual(e.exception.reason, "invalid_request")
            self.assertEqual(opens("tax_id", tax_id), b"ABCDE1234F")
            # A simulated date needs erasure.allow_simulated_dates (tests only), a boolean.
            with self.assertRaises(PqcaError) as e:
                erasure.process_due("2032-01-01", actor(), simulate_future_date=True)
            self.assertEqual(e.exception.reason, "invalid_request")
            self.assertIn("erasure.allow_simulated_dates", str(e.exception))
            with self.assertRaises(PqcaError) as e:
                Erasure(config("PQCA_PY_ERA", erasure={"allow_simulated_dates": "true"}))
            self.assertEqual(e.exception.reason, "invalid_config")
            simulated = Erasure(config("PQCA_PY_ERA", erasure={"allow_simulated_dates": True}))
            self.addCleanup(simulated.close)

            # Today in the library's time zone (none configured: the UTC date), and the job without
            # a date. A named zone (UTC+14 here) moves today and makes the refusal exact; an
            # abbreviation is refused when the service starts.
            def day(offset):
                return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=offset)).date().isoformat()
            self.assertIn(erasure.today(), (day(0), day(-1)))
            self.assertIsNone(erasure.time_zone())
            self.assertIsInstance(erasure.process_due_today(actor("DAILY-ERASURE"), limit=1), list)
            with Erasure(config("PQCA_PY_ERA", time_zone="Pacific/Kiritimati")) as zoned:
                self.assertEqual(zoned.time_zone(), "Pacific/Kiritimati")
                local = zoned.today()
                self.assertIn(local, (day(0), day(1), day(-1)))
                tomorrow = (datetime.date.fromisoformat(local) + datetime.timedelta(days=1)).isoformat()
                with self.assertRaises(PqcaError) as e:
                    zoned.process_due(tomorrow, actor("DAILY-ERASURE"))
                self.assertEqual(e.exception.reason, "invalid_request")
            for zone in ("IST", "+05:30", "asia/kolkata"):
                with self.assertRaises(PqcaError) as e:
                    Erasure(config("PQCA_PY_ERA", time_zone=zone))
                self.assertEqual(e.exception.reason, "invalid_config", zone)
                self.assertIn("time_zone: ", str(e.exception))
            # The 0.1.0 place of the setting is refused, not ignored.
            with self.assertRaises(PqcaError) as e:
                Erasure(config("PQCA_PY_ERA", erasure={"time_zone": "Asia/Kolkata"}))
            self.assertEqual(e.exception.reason, "invalid_config")
            self.assertEqual(job("2031-12-30"), [])
            self.assertEqual(opens("tax_id", tax_id), b"ABCDE1234F")
            done = job("2032-01-01")
            self.assertEqual([(e["request_id"], e["org_id"], e["key_label"]) for e in done],
                             [(every["request_id"], org, "py-kyc-c")])
            self.assertIsNone(opens("tax_id", tax_id))

            # Reinstated (undoing a mistaken erasure): new values, under a new key.
            self.assertEqual(erasure.reinstate(subject, "py-contact-c", actor(), org_id=org), 1)
            again = engine.protect_subject_field("people", "email", row, b"b@example.com", subject, org_id=org)
            self.assertEqual(opens("email", again), b"b@example.com")
            # A value from before the erasure stays refused. The value does not name its subject
            # key, so it is checked against the new key and fails as signature_invalid.
            self.assertIsNone(opens("email", email, refused="signature_invalid"))


if __name__ == "__main__":
    unittest.main()
