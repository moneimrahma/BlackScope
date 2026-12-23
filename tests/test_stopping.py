"""A stop signal must end the command even when Python ignores its exception."""

import itertools
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

from blackscope import status
from tests.systems import complete
from tests.test_findings import EXAMPLES
from tests.test_recovery import CRASH, FLAGS, Store

ROOT = CRASH.parents[1]
STOPPED = 128 + signal.SIGINT
START = """
import os, signal, sys, threading, time
from pathlib import Path
from unittest.mock import patch
from blackscope import cli, system, workflow
from tests.crash import lose
key = sys.argv[1]
note = lambda name: Path.home().joinpath(name).touch()
"""


class Lost(Store):
    def lose(self, stop, *args):
        """Lose a signal at write number stop. Return stderr, or None past the end."""
        done = subprocess.run(
            [sys.executable, "-B", CRASH, f"lose:{stop}", *map(str, args)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        lost = json.loads((self.root.parent / "lost.json").read_text())
        if lost["signal"] is None:
            self.assertEqual(done.returncode, 0, done.stderr)
            return None
        self.assertEqual(done.returncode, STOPPED, done.stderr)
        self.assertIn("Interrupted: ", done.stderr)
        if lost["signal"] != "raised":
            self.assertIn("already complete", done.stderr)
        for noise in ("Traceback", "ignored", "Denied"):
            self.assertNotIn(noise, done.stderr)
        for event, name in lost["later"]:
            self.assertEqual((event, name), ("os.rename", "findings-head.json"))
        if done.stdout:
            self.assertIn("already complete", done.stderr)
        return done.stderr

    def each(self, prepare, command):
        """Yield once per write boundary, after a signal was lost at it."""
        for stop in itertools.count(1):
            self.fresh()
            key = prepare()
            before = self.files(key).keys()
            err = self.lose(stop, *command(key))
            if err is None:
                self.assertGreater(stop, 5)
                return
            yield key, self.files(key).keys() - before, err

    def demo(self):
        return self.call("init", "--demo")

    def reported(self):
        key = self.demo()
        self.call("assess", key)
        self.call("report", key)
        return key

    def test_a_findings_import_is_whole_or_absent_and_says_which(self):
        def prepare():
            for name in ("permission.json", "review.json"):
                path = self.root.parent / name
                path.write_bytes((EXAMPLES / name).read_bytes())
                path.chmod(0o600)
            grant = self.root.parent / "permission.json"
            return self.call("findings", "init", "--authorization", grant)

        def command(key):
            return "findings", "import", key, self.root.parent / "review.json"

        outcomes = set()
        for key, saved, err in self.each(prepare, command):
            whole = "findings-event-000001.json" in saved
            outcomes.add(whole)
            self.assertEqual("already complete" in err, whole, err)
            self.assertEqual("findings-event-000001.json" in err, whole, err)
            self.settle(key)
            self.call(*command(key))
        self.assertEqual(outcomes, {False, True})

    def test_a_save_is_whole_or_absent_and_says_which(self):
        def approve(key):
            fingerprint = status.describe(key)["report_sha256"]
            consent = ("--rule", "hsts", "--report-sha256", fingerprint, *FLAGS)
            return "approve", key, *consent

        for prepare, command, files in (
            (self.demo, lambda key: ("assess", key), {"evidence.json", "receipt.json"}),
            (self.demo, lambda key: ("revoke", key), {"revoked.json"}),
            (self.reported, approve, {"approval.json", "education.md"}),
        ):
            outcomes = set()
            for key, saved, err in self.each(prepare, command):
                self.assertIn(saved, (set(), files))
                outcomes.add(bool(saved))
                self.assertEqual("already complete" in err, bool(saved), err)
                self.assertEqual({name for name in files if name in err}, saved)
                self.settle(key)
            self.assertEqual(outcomes, {False, True}, files)

    @complete
    def test_rehearsal_starts_nothing_more(self):
        for stop in (2, 9, 14, 17, 26, 40):
            with self.subTest(stop=stop):
                self.fresh()
                err = self.lose(stop, "rehearse")
                made = len(self.keys())
                told = f"{made} private record" if made else "No record was created."
                self.assertIn(told, err)
                for key in self.keys():
                    self.settle(key)

    def run_script(self, script, *args):
        done = subprocess.run(
            [sys.executable, "-B", "-c", START + script, *args],
            env=os.environ | {"PYTHONPATH": str(ROOT)},
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(done.returncode, STOPPED, done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        self.assertIn("Interrupted: ", done.stderr)
        self.assertEqual("already complete" in done.stderr, bool(done.stdout))
        return {p.name for p in Path.home().iterdir()}

    @complete
    def test_a_permitted_request_is_never_opened_or_continued(self):
        """The real collector, connected to the fictional application only."""
        script = """
import socket, ssl
from blackscope import collection, rehearsal
from tests.test_collection import IsolatedSocket, answer
point = sys.argv[2]

def at(name, function):
    def call(*args, **options):
        note(name)
        if name == point and lose() == "raised":
            note("lost")
        return function(*args, **options)
    return call

class Fixture(IsolatedSocket):
    connect = at("connect", IsolatedSocket.connect)

with rehearsal._channel(False) as (client, trust):
    with (
        patch.object(socket, "getaddrinfo", return_value=[answer()]),
        patch.object(socket, "socket", lambda *_: Fixture(fileno=client.detach())),
        patch.object(collection, "tls_context", at("tls", lambda: trust)),
        patch.object(collection, "resolve", at("resolve", collection.resolve)),
        patch.object(collection, "browser", at("browser", collection.browser)),
        patch.object(ssl.SSLSocket, "sendall", at("send", ssl.SSLSocket.sendall)),
        patch.object(ssl.SSLSocket, "recv", at("receive", ssl.SSLSocket.recv)),
    ):
        sys.exit(cli.main(["collect", key, "--confirm-https"]))
"""
        steps = ("resolve", "tls", "connect", "send", "receive", "browser")
        for index, point in enumerate(steps):
            with self.subTest(point=point):
                self.fresh()
                key = self.call("init", "--live-authorization", self.live)
                notes = self.run_script(script, key, point)
                self.assertIn("lost", notes)
                self.assertEqual(notes & set(steps), set(steps[: index + 1]))
                self.assertEqual(
                    self.files(key).keys(), {"authorization.json", "attempt.json"}
                )
                self.assertEqual(self.settle(key)["attempt"], "spent")

    def test_a_further_signal_stops_a_command_that_lost_the_first(self):
        script = """
def collect(record, current):
    if lose() == "raised":
        note("lost")
    threading.Timer(0.3, os.kill, (os.getpid(), signal.SIGTERM)).start()
    time.sleep(60)

system.complete = lambda: True
with patch.object(workflow, "collect", collect):
    sys.exit(cli.main(["collect", key, "--confirm-https"]))
"""
        key = self.call("init", "--live-authorization", self.live)
        notes = self.run_script(script, key)
        self.assertIn("lost", notes)

    def test_a_further_signal_does_not_cut_cleanup_short(self):
        script = """
save, unlink = workflow.save, Path.unlink

def second(path, value):
    if path.name == "receipt.json":
        os.kill(os.getpid(), signal.SIGINT)
    save(path, value)

def cleaning(path, **options):
    if path.name == "evidence.json":
        os.kill(os.getpid(), signal.SIGTERM)
        note("again")
    unlink(path, **options)

with patch.object(workflow, "save", second), patch.object(Path, "unlink", cleaning):
    sys.exit(cli.main(["assess", key]))
"""
        key = self.demo()
        notes = self.run_script(script, key)
        self.assertIn("again", notes)
        self.assertEqual(self.files(key).keys(), {"authorization.json"})

    def test_a_signal_while_handlers_change_is_not_lost(self):
        """The first and the last moment at which this command handles signals."""
        script = """
install, calls = signal.signal, []

def change(number, handler):
    previous = install(number, handler)
    calls.append(number)
    if len(calls) == int(sys.argv[2]):
        os.kill(os.getpid(), signal.SIGINT)
        note("sent")
    return previous

with patch.object(signal, "signal", change):
    sys.exit(cli.main(["assess", key]))
"""
        for call, saved in ((1, False), (3, False), (4, True), (5, True)):
            with self.subTest(call=call):
                self.fresh()
                key = self.demo()
                notes = self.run_script(script, key, str(call))
                self.assertIn("sent", notes)
                self.assertEqual("evidence.json" in self.files(key), saved)
