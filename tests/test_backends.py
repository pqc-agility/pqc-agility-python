"""The backend settings: the same rules and messages in every language (spec
conformance/vectors/backend-map-v1.json). Python has no native backend, so every algorithm the
core serves runs in the core, and a configuration asking for native is refused."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from pqc_agility import ALGORITHMS, Core, PqcaError

RUST = Path(os.environ.get("PQCA_RUST_DIR") or Path(__file__).resolve().parents[1] / "rust")
VECTORS = json.loads((RUST / "spec" / "conformance" / "vectors" / "backend-map-v1.json").read_text(encoding="utf-8"))
BASE = {"config_version": 1, "profile": "development"}
THROUGH_C_ABI = "the language package runs every algorithm in the core"


class Backends(unittest.TestCase):
    def test_the_registry_is_the_spec_registry(self):
        self.assertEqual(list(ALGORITHMS), VECTORS["registry"])

    def test_every_served_algorithm_runs_in_the_core(self):
        with Core(BASE) as core:
            providers = core.providers()
            backends = core.backends()
        self.assertEqual(list(backends), list(ALGORITHMS))
        self.assertEqual(backends["ML-DSA-65"], "core")
        self.assertTrue(providers["ML-DSA-65"])
        for algorithm, backend in backends.items():
            self.assertIn(backend, ("core", "none"))
            self.assertEqual(backend == "core", algorithm in providers, algorithm)

    def test_the_core_settings_are_accepted(self):
        for crypto in ({"backend": "core"}, {"backend": "auto", "provider_order": ["core", "native"]}, {"algorithm_backends": {"ML-DSA-65": "core"}}):
            with Core({**BASE, "crypto": crypto}) as core:
                self.assertEqual(core.backends()["ML-DSA-65"], "core")

    def test_native_settings_are_refused_with_the_shared_messages(self):
        for crypto, needle in (
            ({"backend": "native"}, "crypto.backend native: " + THROUGH_C_ABI),
            ({"backend": "auto", "provider_order": ["native"]}, "crypto.provider_order without core: " + THROUGH_C_ABI),
            ({"algorithm_backends": {"ML-DSA-65": "native"}}, "crypto.algorithm_backends: ML-DSA-65 is pinned to native, which cannot serve it: " + THROUGH_C_ABI),
            ({"backend": "fast"}, "crypto.backend must be core, native, or auto"),
            ({"algorithm_backends": {"MD5": "core"}}, "crypto.algorithm_backends: MD5 is not in the algorithm registry"),
        ):
            with self.subTest(crypto=crypto):
                with self.assertRaises(PqcaError) as e:
                    Core({**BASE, "crypto": crypto})
                self.assertEqual(e.exception.reason, "invalid_config")
                self.assertIn(needle, e.exception.message)


if __name__ == "__main__":
    unittest.main()
