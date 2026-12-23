"""Misuse of handles must raise an error, never crash: copies, pickling, use after close, double
close, close while calls run on other threads, another kind's functions, invented numbers, and
use in a forked child. The library checks every handle number (C ABI 2)."""

from __future__ import annotations

import copy
import json
import os
import pickle
import sys
import threading
import unittest

from pqc_agility import Core, PqcaError
from pqc_agility._ffi import ffi, lib

CONFIG = {"config_version": 1, "profile": "development"}


def raw_call(fn, handle: int, operation: str) -> tuple[int, dict]:
    """Calls a C function directly with any handle number; returns the status and the JSON."""
    resp = ffi.new("char **")
    err = ffi.new("char **")
    code = fn(handle, operation.encode(), b"{}", resp, err)
    out = resp[0] if code == lib.PQCA_OK else err[0]
    text = ffi.string(out).decode() if out != ffi.NULL else "{}"
    lib.pqca_string_free(resp[0])
    lib.pqca_string_free(err[0])
    return code, json.loads(text)


class Handles(unittest.TestCase):
    def test_copies_and_pickles_are_refused(self):
        with Core(CONFIG) as core:
            for attempt in (copy.copy, copy.deepcopy, pickle.dumps):
                with self.assertRaises(TypeError, msg=attempt.__name__):
                    attempt(core)
            self.assertEqual(len(core.random_bytes(8)), 8)

    def test_use_after_close_and_double_close(self):
        core = Core(CONFIG)
        number = core._handle
        core.close()
        core.close()
        with self.assertRaises(PqcaError) as e:
            core.random_bytes(8)
        self.assertEqual(e.exception.reason, "closed")
        # The number itself, used again through the C function, is refused by the library.
        code, error = raw_call(lib.pqca_core_call, number, "operations")
        self.assertEqual((code, error["reason"]), (lib.PQCA_ERROR, "closed"))
        lib.pqca_core_close(number)

    def test_wrong_kind_and_invented_numbers(self):
        with Core(CONFIG) as core:
            for fn in (lib.pqca_engine_call, lib.pqca_provisioning_call, lib.pqca_erasure_call):
                code, error = raw_call(fn, core._handle, "operations")
                self.assertEqual((code, error["reason"]), (lib.PQCA_ERROR, "invalid_handle"))
            lib.pqca_engine_close(core._handle)
            lib.pqca_erasure_close(core._handle)
            self.assertEqual(len(core.random_bytes(8)), 8, "another kind's close closed it")
            for number in (core._handle + 10_000, 2**64 - 1):
                code, error = raw_call(lib.pqca_core_call, number, "operations")
                self.assertEqual((code, error["reason"]), (lib.PQCA_ERROR, "closed"))
            code, _ = raw_call(lib.pqca_core_call, 0, "operations")
            self.assertEqual(code, lib.PQCA_INVALID_ARGUMENT)

    def test_strings_freed_twice_or_foreign_are_ignored(self):
        with Core(CONFIG) as core:
            resp = ffi.new("char **")
            err = ffi.new("char **")
            self.assertEqual(lib.pqca_core_call(core._handle, b"operations", b"{}", resp, err), lib.PQCA_OK)
            lib.pqca_string_free(resp[0])
            lib.pqca_string_free(resp[0])
            mine = ffi.new("char[]", b"host-owned")
            lib.pqca_string_free(mine)
            self.assertEqual(ffi.string(mine), b"host-owned")

    def test_close_while_other_threads_call(self):
        failures = []
        for _ in range(20):
            core = Core(CONFIG)
            start = threading.Barrier(5)

            def work():
                start.wait()
                for _ in range(200):
                    try:
                        core.random_bytes(16)
                    except PqcaError as e:
                        if e.reason != "closed":
                            failures.append(e.reason)
                        return

            threads = [threading.Thread(target=work) for _ in range(4)]
            for t in threads:
                t.start()
            start.wait()
            core.close()
            for t in threads:
                t.join()
        self.assertEqual(failures, [])

    @unittest.skipUnless(hasattr(os, "fork"), "no fork() on this platform")
    def test_a_forked_child_is_refused_and_the_parent_keeps_its_handle(self):
        with Core(CONFIG) as core:
            self.assertEqual(len(core.random_bytes(8)), 8)
            read, write = os.pipe()
            pid = os.fork()
            if pid == 0:  # the child: report the reason, close, and leave without cleanup
                try:
                    core.random_bytes(8)
                    reason = "allowed"
                except PqcaError as e:
                    reason = e.reason
                core.close()
                os.write(write, reason.encode())
                os._exit(0)
            os.close(write)
            _, status = os.waitpid(pid, 0)
            reason = os.read(read, 64).decode()
            os.close(read)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertEqual(reason, "forked")
            self.assertEqual(len(core.random_bytes(8)), 8, "the child's close released the parent's handle")

    @unittest.skipUnless(hasattr(os, "fork"), "no fork() on this platform")
    def test_forks_while_other_threads_call_never_hang_the_child(self):
        # A lock another thread holds at fork() is never released in the child: the child must
        # not wait for the inherited tables. Each child gets 10 seconds (SIGALRM) or fails.
        import signal
        import warnings

        with Core(CONFIG) as core:
            stop = threading.Event()

            def busy():
                while not stop.is_set():
                    core.random_bytes(16)

            threads = [threading.Thread(target=busy) for _ in range(3)]
            for t in threads:
                t.start()
            try:
                for _ in range(30):
                    with warnings.catch_warnings():
                        warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
                        pid = os.fork()
                    if pid == 0:
                        signal.alarm(10)
                        try:
                            try:
                                core.random_bytes(8)
                                code = 2
                            except PqcaError as e:
                                code = 0 if e.reason == "forked" else 3
                            if code == 0:
                                with Core(CONFIG) as mine:
                                    code = 0 if len(mine.random_bytes(8)) == 8 else 4
                        finally:
                            os._exit(locals().get("code", 5))
                    _, status = os.waitpid(pid, 0)
                    self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            finally:
                stop.set()
                for t in threads:
                    t.join()
            self.assertEqual(len(core.random_bytes(8)), 8)


if __name__ == "__main__":
    sys.exit(unittest.main())
