"""The examples in the docstrings.

``Core`` examples are doctests: they run here (no database needed). ``Engine`` and
``Provisioning`` examples need a database, so they are checked without running: each parses,
and every call on ``engine``, ``provisioning``, ``erasure``, or ``core`` names a method that exists and
passes arguments its signature accepts. A renamed method or parameter fails this test.
"""

import ast
import doctest
import inspect
import re
import unittest

import pqc_agility
from pqc_agility import Core, Engine, Erasure, Provisioning

RECEIVERS = {"engine": Engine, "partner_engine": Engine, "provisioning": Provisioning, "core": Core,
             "erasure": Erasure}
BLOCK = re.compile(r"Example::\n\n((?:(?: {4,}.*)?\n)+)")


def load_tests(loader, tests, pattern):
    tests.addTests(
        doctest.DocTestSuite(
            pqc_agility, optionflags=doctest.ELLIPSIS | doctest.IGNORE_EXCEPTION_DETAIL
        )
    )
    return tests


def examples():
    """(qualified name, code) of every ``Example::`` block in the public classes."""
    for cls in (Engine, Provisioning, Core):
        for name, member in vars(cls).items():
            doc = inspect.getdoc(member) if callable(member) else None
            for block in BLOCK.findall((doc or "") + "\n"):
                yield f"{cls.__name__}.{name}", inspect.cleandoc(block)


class DocstringExamples(unittest.TestCase):
    def test_there_are_examples(self):
        found = {name for name, _ in examples()}
        self.assertGreaterEqual(len(found), 10, found)
        doctests = doctest.DocTestFinder().find(pqc_agility)
        self.assertGreaterEqual(sum(1 for t in doctests if t.examples), 4)

    def test_calls_match_the_api(self):
        for where, code in examples():
            with self.subTest(where):
                tree = ast.parse(code)
                for node in ast.walk(tree):
                    if not (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id in RECEIVERS
                    ):
                        continue
                    cls = RECEIVERS[node.func.value.id]
                    method = getattr(cls, node.func.attr, None)
                    self.assertIsNotNone(method, f"{cls.__name__}.{node.func.attr} does not exist")
                    # Placeholders stand in for the argument values; binding checks count and names.
                    args = [None] * len(node.args)
                    kwargs = {k.arg: None for k in node.keywords if k.arg is not None}
                    try:
                        inspect.signature(method).bind(None, *args, **kwargs)
                    except TypeError as e:
                        self.fail(f"{cls.__name__}.{node.func.attr}: {e}")


if __name__ == "__main__":
    unittest.main()
