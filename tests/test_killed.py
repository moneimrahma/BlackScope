"""BlackScope itself is killed, so none of its own cleaning up can run."""

import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from blackscope import programs, recovery, status
from tests import test_general_check, test_repository
from tests.test_repository import ADDRESS, ROOT, gone

CHECK = """
import sys
from blackscope import cli, repository
repository.LOGIN += ("GIT_EXEC_PATH", "GIT_CONFIG_NOSYSTEM", "STAND_IN")
sys.exit(cli.main())
"""
# The program is started, and BlackScope is gone before anything watches it.
EARLY = """
import os, signal, sys, time
from pathlib import Path
from blackscope import programs
def late(lifeline, original=programs._guard):
    Path(sys.argv[1]).write_text(str(os.getpid()))
    parent = os.getppid()
    os.kill(parent, signal.SIGKILL)
    while os.getppid() == parent:
        time.sleep(0.01)
    original(lifeline)
programs._guard = late
command = ["/bin/sleep", "1000"]
with programs.started(command, env={}, cwd="/", file_size=1):
    time.sleep(10)
"""
CLOSED = """
import os
from blackscope import programs
answer = os.dup(1)
for number in range(3):
    os.close(number)
_, out, _ = programs.run(
    ["/bin/sh", "-c", "sleep 0.5; echo done"],
    env={}, cwd="/", file_size=1, seconds=20, output=100,
)
os.write(answer, out)
"""


@contextmanager
def python(script, *words, **options):
    with subprocess.Popen(
        [sys.executable, "-B", "-c", script, *map(str, words)],
        **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE} | options,
    ) as child:
        try:
            yield child
        finally:
            child.kill()


class Git(test_repository.Served):
    words = (ADDRESS, "--confirm-permission", "--confirm-download", ADDRESS)

    def prepare(self):
        self.simple()
        (self.base / "hang").touch()
        return self.base / "running"


class Opengrep(test_general_check.Scanner):
    @property
    def words(self):
        return (self.code, "--confirm-permission", "--general-rules", self.rules)

    def prepare(self):
        self.plan(hang=True)
        return self.tools / "running"


class Killed:
    def left(self, environment):
        with python(CHECK, "status", "--json", env=environment) as child:
            out, err = child.communicate(timeout=30)
        self.assertEqual(child.returncode, 0, err)
        inside = environment["TMPDIR"] + "/"
        found = json.loads(out)["temporary_folders"]
        return [path for path in found if path.startswith(inside)]

    def test_git_and_the_scanner_end_with_blackscope(self):
        running = self.prepare()
        temporary = self.base.resolve() / "temporary"
        temporary.mkdir()
        environment = os.environ | {"PYTHONPATH": str(ROOT), "TMPDIR": str(temporary)}
        quiet = dict.fromkeys(("stdout", "stderr"), subprocess.DEVNULL)
        with python(CHECK, "check", *self.words, env=environment, **quiet) as child:
            deadline = time.monotonic() + 20
            while not running.exists():
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.02)
            numbers = [int(word) for word in running.read_text().split()]
            self.assertEqual(self.left(environment), [])
            self.assertFalse(any(map(gone, numbers)))
            child.kill()
            child.wait(timeout=20)
        self.assertEqual(child.returncode, -signal.SIGKILL)
        deadline = time.monotonic() + 5
        while not all(map(gone, numbers)) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual([n for n in numbers if not gone(n)], [])
        (folder,) = temporary.iterdir()
        self.assertEqual(self.left(environment), [str(folder)])
        self.assertTrue(folder.exists())


class KilledGit(Killed, Git):
    pass


class KilledScanner(Killed, Opengrep):
    pass


class Watching(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def test_blackscope_may_be_gone_before_the_program_is_watched(self):
        noted = self.base / "noted"
        with python(EARLY, noted, env=os.environ | {"PYTHONPATH": str(ROOT)}) as child:
            child.communicate(timeout=20)
        self.assertEqual(child.returncode, -signal.SIGKILL)
        number = int(noted.read_text())
        deadline = time.monotonic() + 5
        while not gone(number) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(gone(number))

    def test_the_end_of_a_thread_ends_nothing(self):
        command = ["/bin/sh", "-c", "sleep 1; echo done"]
        run = programs.started(command, env={}, cwd="/", file_size=1)
        held = []
        thread = threading.Thread(target=lambda: held.append(run.__enter__()))
        thread.start()
        thread.join()
        try:
            self.assertEqual(b"".join(programs.chunks(held[0], 20)), b"done\n")
        finally:
            run.__exit__(None, None, None)

    def test_blackscope_may_have_no_open_input_or_output(self):
        environment = os.environ | {"PYTHONPATH": str(ROOT)}
        with python(CLOSED, env=environment) as child:
            out, _ = child.communicate(timeout=30)
        self.assertEqual(out, b"done\n")

    def test_no_file_of_blackscope_stays_open_afterwards(self):
        before = len(os.listdir("/proc/self/fd"))
        options = {"env": {}, "cwd": "/", "file_size": 1, "seconds": 20, "output": 9}
        programs.run(["/bin/true"], **options)
        with self.assertRaises(programs.Failed):
            programs.run([str(self.base / "missing")], **options)
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_only_unused_folders_of_this_account_are_named(self):
        def make(name, mode=0o700):
            path = self.base / name
            path.mkdir()
            path.chmod(mode)
            return path

        left = make("blackscope-aaaa_111")
        used = make("blackscope-bbbbbbbb")
        make("blackscope-cccccccc", 0o755)
        make("blackscope-demo-dddddddd")
        make("blackscope")
        (self.base / "blackscope-eeeeeeee").symlink_to(left)
        (self.base / "blackscope-ffffffff").write_text("")

        def named():
            inside = f"{self.base}/"
            return [p for p in recovery.leftovers() if p.startswith(inside)]

        home = make("home")
        with (
            patch.object(tempfile, "tempdir", str(self.base)),
            patch.dict(os.environ, HOME=str(home)),
        ):
            mark = recovery.hold(used)
            self.assertEqual(named(), [str(left)])
            with recovery.activity(create=True):
                # It may belong to the running command, which has not marked it yet.
                self.assertEqual(named(), [])
                old = time.time() - 2 * recovery.YOUNG
                os.utime(left, (old, old))
                self.assertEqual(named(), [str(left)])
            os.close(mark)
            self.assertEqual(named(), [str(left), str(used)])
            with patch.object(os, "geteuid", lambda: os.getuid() + 1):
                self.assertEqual(recovery.leftovers(), [])

    def test_status_shows_the_command_that_removes_a_folder(self):
        folder = "/tmp/a b/blackscope-aaaaaaaa"
        with patch.object(recovery, "leftovers", lambda: [folder]):
            text = [line for line, _ in status.render(status.survey())]
        self.assertIn(f"  rm -rf -- '{folder}'", text)


if __name__ == "__main__":
    unittest.main()
