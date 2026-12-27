"""The adapter's own refusals (interface contracts, Section 4.6), case by case from the spec's
binding-requests-v1 suite: every case is mapped to Python values here, or named as one Python
cannot express."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from pqc_agility import Core, PqcaError, _cstr, version

RUST = Path(os.environ.get("PQCA_RUST_DIR") or Path(__file__).resolve().parents[1] / "rust")
SUITE = json.loads((RUST / "spec" / "conformance" / "bindings" / "binding-requests-v1.json").read_text(encoding="utf-8"))
CONFIG = {"config_version": 1, "profile": "development"}


def nested(levels: int) -> list:
    v: list = []
    for _ in range(levels - 1):
        v = [v]
    return v


def closed_handle(_core):
    core = Core(CONFIG)
    core.close()
    return core.call("random_bytes", {"length": 4})


CASES = {
    "closed_handle": closed_handle,
    "unknown_operation": lambda core: core.call("not_an_operation", {}),
    "unknown_operation_not_name_like": lambda core: core.call("PQCA-CANARY-1", {}),
    "operation_with_nul": lambda core: core.call("random_bytes\0x", {"length": 4}),
    "number_nan": lambda core: core.call("random_bytes", {"length": float("nan")}),
    "number_positive_infinity": lambda core: core.call("random_bytes", {"length": float("inf")}),
    "number_negative_infinity": lambda core: core.call("random_bytes", {"length": float("-inf")}),
    "number_beyond_double": lambda core: core.call("random_bytes", {"length": 10**400}),
    "key_not_text": lambda core: core.call("random_bytes", {"length": 4, 1: True}),
    "text_not_unicode": lambda core: core.call("digest", {"algorithm": "\ud800", "data_b64": ""}),
    "type_without_json_form": lambda core: core.call("random_bytes", {"length": {1, 2}}),
    "nested_128": lambda core: core.call("random_bytes", {"length": 4, "x": nested(127)}),
    "nested_127": lambda core: core.call("random_bytes", {"length": 4, "x": nested(126)}),
    "nul_in_c_string": lambda _core: _cstr("random_bytes\0x"),
    "nul_inside_request_text": lambda core: core.digest("SHA-256", b"a\0b"),
}
NOT_EXPRESSIBLE: set = set()  # Python can build every case
BOUNDARY_MESSAGES = {m for m in SUITE["messages"].values() if "<" not in m}


class BindingRequestsV1(unittest.TestCase):
    def test_every_case_is_mapped_or_named(self):
        for c in SUITE["cases"]:
            self.assertTrue(c["id"] in CASES or c["id"] in NOT_EXPRESSIBLE, c["id"])

    def test_cases(self):
        for c in SUITE["cases"]:
            if c["id"] not in CASES:
                continue
            with self.subTest(c["id"]), Core(CONFIG) as core:
                if c.get("boundary") is False:
                    try:
                        r = CASES[c["id"]](core)
                        if c["id"] == "nul_inside_request_text":
                            self.assertEqual(len(r), 32)
                    except PqcaError as e:
                        self.assertNotIn(e.message, BOUNDARY_MESSAGES, "answered by the adapter")
                    continue
                with self.assertRaises(PqcaError) as e:
                    CASES[c["id"]](core)
                self.assertEqual(e.exception.reason, c["reason"])
                self.assertEqual(e.exception.message, c["message"].replace("<version>", version()))


if __name__ == "__main__":
    unittest.main()
