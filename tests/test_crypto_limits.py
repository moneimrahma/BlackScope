"""What reading one file may take. The readers here are made to take too much."""

import gc
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
import weakref
from unittest.mock import patch

from blackscope import crypto_registry, crypto_walk, stopping, system
from blackscope.crypto_analysis import Analysis, Use
from tests import test_crypto_check

# Ctrl-C comes when a file has been read, just before its limit is taken away.
STOPPED = """
import os, signal, sys
from types import SimpleNamespace
from blackscope import cli, crypto_registry, stopping
def held():
    os.kill(os.getpid(), signal.SIGINT)
    return stopping.held()
crypto_registry.stopping = SimpleNamespace(held=held)
crypto_registry.EVERY = 0.001
sys.exit(cli.main())
"""


def endless(path, content):
    """Not quite, so that a missing limit fails a test and does not hang it."""
    end = time.process_time() + 5
    while time.process_time() < end:
        sum(range(1000))
    return Analysis("python")


def swallowing(path, content):
    end = time.process_time() + 5
    while time.process_time() < end:
        try:
            sum(range(1000))
        except Exception:
            continue
    return Analysis("python")


def greedy(path, content):
    held = []
    held.append(held)
    for _ in range(50_000):
        held.append(bytearray(b"x") * 10_000)  # Zeros may take no memory yet.
    return Analysis("python")


def lost(path, content):
    """The first exceptions come where Python ignores them."""
    seen = []

    def callback(_):
        seen.append(1)
        end = time.process_time() + 1
        while time.process_time() < end:
            sum(range(1000))

    with patch("sys.unraisablehook", lambda _: seen.append(2)):
        for _ in range(2):
            thing = set()
            reference = weakref.ref(thing, callback)
            del thing
            assert reference() is None
        assert seen == [1, 2, 1, 2]
        return endless(path, content)


def reader(analyze):
    return test_crypto_check.Fictional(
        LANGUAGE="python",
        wants=lambda path, head: path.endswith(".fictional"),
        analyze=analyze,
    )


class OneFile(test_crypto_check.Code):
    def setUp(self):
        super().setUp()
        self.enterContext(patch.object(crypto_registry, "SECONDS", 0.2))
        self.enterContext(patch.object(crypto_registry, "EVERY", 0.05))

    def given(self, analyze):
        known = (reader(analyze), *crypto_registry.ANALYZERS)
        return patch.object(crypto_registry, "ANALYZERS", known)

    def assert_restored(self):
        self.assertEqual(signal.getsignal(signal.SIGPROF), signal.SIG_DFL)
        self.assertEqual(signal.getitimer(signal.ITIMER_PROF), (0, 0))
        self.assertTrue(gc.isenabled())

    def test_a_file_that_takes_too_long_is_skipped_and_the_rest_is_not(self):
        self.write("zz.py", test_crypto_check.WEAK)
        before = self.scan()
        self.write("b.fictional", "x")
        for analyze in (endless, swallowing, lost):
            with self.subTest(analyze=analyze.__name__), self.given(analyze):
                report = self.scan()
                self.assertEqual(self.reasons(report), {"b.fictional": "too-complex"})
                self.assertEqual(report["items"], before["items"])
                self.assertEqual(report["summary"]["files"]["skipped"], 1)
                self.assert_restored()
        with self.given(endless):
            text = self.call("check", self.code, "--confirm-permission")
        self.assertIn("1 file not read: too complex to read within the limits", text)

    def test_a_file_that_takes_too_much_memory_is_skipped(self):
        self.write("b.fictional", "x")
        with (
            self.given(greedy),
            patch.object(crypto_registry, "SECONDS", 60),
            patch.object(crypto_registry, "MEMORY", 100_000_000),
        ):
            used = system.memory()
            report = self.scan()
            # What it held refers to itself, so it must have been collected.
            self.assertLess(system.memory(), used + 50_000_000)
        self.assertEqual(self.reasons(report), {"b.fictional": "too-complex"})
        self.assert_restored()

    def test_many_such_files_end_at_the_limit_for_all(self):
        for number in range(200):
            self.write(f"{number}.fictional", "x")
        start = time.monotonic()
        with self.given(endless), patch.object(crypto_walk, "MAX_SECONDS", 1):
            report = self.scan()
        self.assertLess(time.monotonic() - start, 20)
        self.assertFalse(report["complete"])
        counts = report["skipped"]["counts"]
        self.assertEqual(set(counts), {"too-complex", "time-limit"})
        self.assertGreater(counts["time-limit"], 100)

    def test_a_stop_during_such_a_file_stays_a_stop(self):
        def stopped(path, content):
            os.kill(os.getpid(), signal.SIGINT)
            return endless(path, content)

        with stopping.stoppable() as stop:
            stop.open()
            with self.assertRaises(KeyboardInterrupt):
                crypto_registry.analyze(reader(stopped), "a", b"")
            self.assertEqual(stop.received, [signal.SIGINT])
        self.assert_restored()

    def test_a_stop_just_after_a_file_ends_as_a_stop(self):
        command = ["crypto", "scan", str(self.code), "--confirm-permission"]
        done = subprocess.run(
            [sys.executable, "-B", "-c", STOPPED, *command],
            env=os.environ | {"PYTHONPATH": str(test_crypto_check.CRASH.parents[1])},
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 128 + signal.SIGINT, done.stderr)
        self.assertIn(b"No record was created", done.stderr)

    def test_what_was_there_before_is_put_back(self):
        calls = []

        def before(*_):
            calls.append(1)

        self.addCleanup(signal.signal, signal.SIGPROF, signal.SIG_DFL)
        self.addCleanup(signal.setitimer, signal.ITIMER_PROF, 0)
        signal.signal(signal.SIGPROF, before)
        signal.setitimer(signal.ITIMER_PROF, 50, 7)
        gc.disable()
        self.addCleanup(gc.enable)
        analysis = crypto_registry.analyze(reader(endless), "a", b"")
        self.assertEqual(analysis.problem, "too-complex")
        self.assertIs(signal.getsignal(signal.SIGPROF), before)
        left, again = signal.getitimer(signal.ITIMER_PROF)
        self.assertGreater(left, 40)
        self.assertEqual((again, calls), (7, []))
        self.assertFalse(gc.isenabled())

    def test_another_thread_reads_without_the_limit(self):
        def slow(path, content):
            end = time.thread_time() + 0.5
            while time.thread_time() < end:
                sum(range(1000))
            return Analysis("python", [Use("fictional", "RSA")])

        done = []
        thread = threading.Thread(
            target=lambda: done.append(crypto_registry.analyze(reader(slow), "a", b""))
        )
        thread.start()
        thread.join()
        self.assertEqual((len(done[0].uses), done[0].problem), (1, None))
        self.assert_restored()


if __name__ == "__main__":
    unittest.main()
