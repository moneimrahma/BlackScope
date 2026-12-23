import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from blackscope import cli, policy, recovery, status, storage, workflow
from scripts.audit import check_file
from tests.systems import COMPLETE, ONLY, complete
from tests.test_findings import EXAMPLES

CRASH = Path(__file__).with_name("crash.py")
KILLED = -signal.SIGKILL
FLAGS = [
    "--founder-notified",
    "--acknowledged",
    "--remediation-confirmed",
    "--publication-approved",
]


class Store(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fresh()

    def fresh(self):
        home = Path(tempfile.mkdtemp(dir=self.home))
        self.enterContext(patch.dict(os.environ, HOME=str(home)))
        self.root = home / ".blackscope"
        grant = workflow.demo(policy.now()) | {
            "activities": ["public-https-metadata"],
            "resource": "https://demo.example/",
        }
        self.live = home / "live.json"
        storage.save(self.live, grant)

    def call(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            actual = cli.main(list(map(str, args)))
        self.assertEqual(actual, code, err.getvalue())
        for private in ("demo.example", "Synthetic Owner", "Example Workshop"):
            if args[0] not in ("review", "compare"):
                self.assertNotIn(private, out.getvalue() + err.getvalue())
        return out.getvalue().strip()

    def kill(self, stop, *args):
        done = subprocess.run(
            [sys.executable, "-B", CRASH, str(stop), *map(str, args)],
            capture_output=True,
            timeout=60,
        )
        self.assertIn(done.returncode, (0, KILLED), done.stderr)
        return done.returncode == KILLED

    def keys(self):
        return sorted(p.name for p in self.root.iterdir()) if self.root.exists() else []

    def files(self, key):
        folder = self.root / key
        if not folder.exists():
            return {}
        return {p.name: p.read_bytes() for p in folder.iterdir()}

    def code(self, key):
        plan = self.call("recover", key)
        return plan.rpartition("--confirm ")[2] if "--confirm" in plan else None

    def settle(self, key):
        """Follow only what the CLI says until the record needs no recovery."""
        before = self.files(key)
        for _ in range(3):
            view = json.loads(self.call("status", key, "--json"))["records"][0]
            if view["condition"] != "interrupted":
                break
            self.assertEqual(view["next"][0]["command"], f"blackscope recover {key}")
            present = self.files(key)
            code = self.code(key)
            self.assertEqual(self.files(key), present)
            self.call("recover", key, "--confirm", code)
            if not (self.root / key).exists():
                self.assertNotIn("authorization.json", before)
                return None
        self.assertIn(view["condition"], ("normal", "retired"), view)
        after = self.files(key)
        if view["condition"] == "normal":
            self.call("retention", key)
            for name in ("authorization.json", "attempt.json", "revoked.json"):
                if name in before:
                    self.assertEqual(before[name], after[name])
            if "evidence.json" in before:
                self.assertEqual(before["evidence.json"], after["evidence.json"])
            self.assertEqual("approval.json" in after, "education.md" in after)
        return view

    def each_kill(self, prepare, *command):
        """Yield once per write boundary, after a real SIGKILL at that boundary."""
        stop = 0
        while True:
            stop += 1
            self.fresh()
            key = prepare() if prepare else None
            killed = self.kill(stop, *(key if part is ID else part for part in command))
            if not killed:
                self.assertGreater(stop, 5)
                return
            yield key


class Killed(Store):
    def demo(self):
        return self.call("init", "--demo")

    def assessed(self):
        key = self.demo()
        self.call("assess", key)
        return key

    def reported(self):
        key = self.assessed()
        self.call("report", key)
        return key

    def test_init_demo_and_live(self):
        for flags in (["--demo"], ["--live-authorization", LIVE]):
            stop = 0
            while True:
                stop += 1
                self.fresh()
                args = [str(self.live) if flag is LIVE else flag for flag in flags]
                if not self.kill(stop, "init", *args):
                    break
                with self.subTest(flags=flags[0], stop=stop):
                    for key in self.keys():
                        view = self.settle(key)
                        if view:
                            self.call("validate", key)
                    if flags[0] != "--demo" and not self.keys():
                        self.call("init", *args)
            self.assertGreater(stop, 5)

    def test_a_failed_start_keeps_a_record_that_can_be_used(self):
        """Another command may use it as soon as its permission is in place."""
        save, permission = workflow.save, EXAMPLES / "permission.json"

        def attempt(start, use, saved, error, code):
            self.fresh()
            grant = self.live.with_name("findings.json")
            storage.save(grant, json.loads(permission.read_bytes()))
            args = [{LIVE: self.live, GRANT: grant}.get(part, part) for part in start]
            used = {}

            def stopped(path, value):
                if saved:
                    save(path, value)
                    key = path.parent.name
                    if use:
                        self.assertFalse(self.kill(0, use[0], key, *use[1:]))
                    used.update(self.files(key))
                raise error

            with patch.object(workflow, "save", stopped):
                self.call(*args, code=code)
            if not saved:
                self.assertEqual(self.keys(), [])
                self.call(*args)
                return
            (key,) = self.keys()
            self.assertEqual(self.files(key), used)
            self.assertEqual(self.settle(key)["condition"], "normal")
            if LIVE in start:
                self.assertIn("attempt.json", used)
                self.call(*args, code=2)
                self.call("collect", key, "--confirm-https", code=2)

        for start, use in (
            (("init", "--demo"), ("assess",)),
            (("init", "--live-authorization", LIVE), ("collect", "--confirm-https")),
            (("findings", "init", "--authorization", GRANT), None),
            (("rehearse",), None),
        ):
            for saved in (False, True):
                for error, code in ((KeyboardInterrupt, 130), (OSError, 2)):
                    with self.subTest(start=start[0], saved=saved, code=code):
                        if start == ("rehearse",) and not COMPLETE:
                            self.skipTest(ONLY)
                        attempt(start, use, saved, error, code)

    def test_assess(self):
        for key in self.each_kill(self.demo, "assess", ID):
            view = self.settle(key)
            if view["evidence"] == "none":
                self.call("assess", key)
            self.call("review", key)
            self.call("report", key)

    def test_collect_never_repeats_the_request(self):
        def prepare():
            return self.call("init", "--live-authorization", self.live)

        outcomes = set()
        for key in self.each_kill(prepare, "collect", ID, "--confirm-https"):
            spent = "attempt.json" in self.files(key)
            view = self.settle(key)
            self.assertEqual(view["attempt"], "spent" if spent else "available")
            outcomes.add((spent, view["evidence"]))
            if spent:
                with patch.object(workflow, "collect", side_effect=AssertionError):
                    self.call("collect", key, "--confirm-https", code=2)
                    self.call("init", "--live-authorization", self.live, code=2)
            if view["evidence"] == "recorded":
                self.call("report", key)
        self.assertEqual(
            outcomes, {(False, "none"), (True, "none"), (True, "recorded")}
        )

    def test_report(self):
        for key in self.each_kill(self.assessed, "report", ID):
            view = self.settle(key)
            if view["report"] == "none":
                self.call("report", key)
                view = status.describe(key)
            saved = (self.root / key / "report.json").read_bytes()
            self.assertEqual(view["report_sha256"], sha256(saved).hexdigest())
            self.call(
                "approve",
                key,
                "--rule",
                "hsts",
                "--report-sha256",
                view["report_sha256"],
                *FLAGS,
            )

    def test_approve_needs_fresh_consent(self):
        for stop in range(1, 40):
            self.fresh()
            key = self.reported()
            fingerprint = status.describe(key)["report_sha256"]
            command = ["approve", key, "--rule", "hsts", "--report-sha256", fingerprint]
            if not self.kill(stop, *command, *FLAGS):
                break
            with self.subTest(stop=stop):
                had_draft = "education.md" in self.files(key)
                view = self.settle(key)
                self.assertEqual(view["draft"], "recorded" if had_draft else "none")
                if not had_draft:
                    self.call(*command, *FLAGS)
        self.assertGreater(stop, 5)

    def test_revoke_is_never_reversed_or_hidden(self):
        for key in self.each_kill(self.reported, "revoke", ID):
            files = self.files(key)
            complete = any(b'"revoked"' in data for data in files.values())
            if complete:
                self.call("review", key, code=2)
                self.call("report", key, code=2)
            view = self.settle(key)
            if complete:
                self.assertEqual(view["permission"]["state"], "withdrawn")
                self.call("review", key, code=2)
            else:
                self.call("revoke", key)
            self.call("review", key, code=2)

    def test_delete(self):
        for stop in range(1, 40):
            self.fresh()
            key = self.reported()
            digest = json.loads(self.call("retention", key))["inventory_sha256"]
            command = ["delete", key, "--confirm-delete", key, "--inventory-sha256"]
            if not self.kill(stop, *command, digest):
                break
            with self.subTest(stop=stop):
                started = ".retired" in self.files(key)
                view = self.settle(key)
                self.assertEqual(view["condition"], "retired" if started else "normal")
                if started:
                    self.assertEqual(self.files(key), {".retired": b""})
                    self.call("validate", key, code=2)
        self.assertGreater(stop, 5)

    def test_recovery_itself(self):
        """Break each kind of record, then kill recovery at every boundary."""

        def broken(kind):
            self.fresh()
            if kind == "evidence":
                key = self.assessed()
                (self.root / key / "receipt.json").unlink()
            elif kind == "ended evidence":
                key = self.assessed()
                (self.root / key / "receipt.json").unlink()
                self.call("revoke", key)
            elif kind == "report":
                key = self.reported()
                (self.root / key / "report.md").unlink()
            elif kind == "withdrawal":
                key = self.reported()
                self.call("revoke", key)
                (self.root / key / "revoked.json").rename(
                    self.root / key / "tmpabcdefgh"
                )
            else:
                key = self.reported()
                (self.root / key / ".retired").touch(mode=0o600)
                (self.root / key / "attempt.json").unlink(missing_ok=True)
            return key

        for kind in ("evidence", "ended evidence", "report", "withdrawal", "deletion"):
            for stop in range(1, 40):
                key = broken(kind)
                code = self.code(key)
                if not self.kill(stop, "recover", key, "--confirm", code):
                    break
                with self.subTest(kind=kind, stop=stop):
                    evidence = self.files(key).get("evidence.json")
                    for _ in range(3):
                        view = status.describe(key)
                        if view["condition"] != "interrupted":
                            break
                        self.call("recover", key, "--confirm", self.code(key))
                    if kind == "deletion":
                        self.assertEqual(view["condition"], "retired")
                        continue
                    self.assertEqual(view["condition"], "normal")
                    self.call("retention", key)
                    if kind == "withdrawal":
                        self.assertEqual(view["permission"]["state"], "withdrawn")
                    if kind == "ended evidence":
                        self.assertEqual(view["evidence"], "none")
                    else:
                        self.assertEqual(self.files(key)["evidence.json"], evidence)
            self.assertGreater(stop, 2)

    @complete
    def test_rehearsal_and_signals(self):
        for stop in (3, 9, 14, 17, 26, 40):
            self.fresh()
            self.assertTrue(self.kill(stop, "rehearse"))
            for key in self.keys():
                self.settle(key)
        for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            self.fresh()
            process = subprocess.Popen(
                [sys.executable, "-B", CRASH, "0", "rehearse"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            limit = time.monotonic() + 20
            while not any(self.root.glob("*/attempt.json")):
                self.assertLess(time.monotonic(), limit)
                time.sleep(0.01)
            process.send_signal(number)
            out, err = process.communicate(timeout=20)
            self.assertEqual(process.returncode, 128 + number, err)
            self.assertEqual(out, b"")
            self.assertTrue(err.startswith(b"Interrupted: "), err)
            self.assertNotIn(b"Traceback", err)
            for key in self.keys():
                self.settle(key)

    @complete
    def test_a_signal_while_waiting_for_a_child_never_hangs(self):
        """A signal just after Popen polls for its lock leaves the lock taken.

        Newer Python waits without polling, unless the system lacks pidfd_open.
        Both ways are tried there. A run that never sent its signal proves nothing.
        """
        script = """
import os, subprocess, sys
from pathlib import Path
from blackscope import cli
point, turn, number = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
create, wait = subprocess.Popen.__init__, subprocess.Popen._wait

def reached(here):
    global turn
    turn -= here == point
    if here == point and turn == 0:
        Path.home().joinpath("sent").touch()
        os.kill(os.getpid(), number)

class Lock:
    def __init__(self, lock):
        self.lock = lock

    def acquire(self, *args):
        taken = self.lock.acquire(*args)
        reached("poll")
        return taken

    def release(self):
        self.lock.release()

    def __enter__(self):
        self.lock.acquire()

    def __exit__(self, *_):
        self.lock.release()

def created(self, *args, **options):
    create(self, *args, **options)
    self._waitpid_lock = Lock(self._waitpid_lock)

def waiting(self, timeout):
    reached("wait")
    return wait(self, timeout)

if point == "poll":
    subprocess._CAN_USE_PIDFD_OPEN = False
subprocess.Popen.__init__, subprocess.Popen._wait = created, waiting
sys.exit(cli.main(["rehearse"]))
"""
        for point, turn in (("poll", 1), ("poll", 5), ("wait", 1), ("wait", 3)):
            for number in (signal.SIGINT, signal.SIGTERM):
                with self.subTest(point=point, turn=turn, number=number):
                    self.fresh()
                    done = subprocess.run(
                        [sys.executable, "-B", "-c", script]
                        + [point, str(turn), str(int(number))],
                        env=os.environ | {"PYTHONPATH": str(CRASH.parents[1])},
                        capture_output=True,
                        timeout=20,
                    )
                    self.assertTrue((self.root.parent / "sent").exists(), "unsent")
                    self.assertEqual(done.returncode, 128 + number, done.stderr)
                    self.assertTrue(done.stderr.startswith(b"Interrupted: "))
                    for key in self.keys():
                        self.settle(key)


ID, LIVE, GRANT = object(), object(), object()


class Refusals(Store):
    def test_unknown_or_unsafe_files_are_never_touched(self):
        for kind in ("extra", "outside link", "symlink", "mode", "missing"):
            with self.subTest(kind=kind):
                self.fresh()
                key = self.call("init", "--demo")
                self.call("assess", key)
                self.call("report", key)
                folder = self.root / key
                (folder / "report.md").unlink()
                other = self.home / kind
                match kind:
                    case "extra":
                        (folder / "CANARY").write_text("mine")
                    case "outside link":
                        other.write_text("mine")
                        other.chmod(0o600)
                        (folder / "tmpaaaaaaaa").hardlink_to(other)
                    case "symlink":
                        (folder / "tmpaaaaaaaa").symlink_to(folder / "evidence.json")
                    case "mode":
                        (folder / "tmpaaaaaaaa").touch(mode=0o644)
                    case "missing":
                        (folder / "receipt.json").unlink()
                before = self.files(key)
                view = json.loads(self.call("status", "--json"))["records"][0]
                self.assertEqual(view["condition"], "damaged")
                self.call("recover", key, code=2)
                self.call("recover", key, "--confirm", "0" * 12, code=2)
                self.assertEqual(self.files(key), before)

    def test_tampered_evidence_gets_no_receipt(self):
        key = self.call("init", "--demo")
        self.call("assess", key)
        folder = self.root / key
        (folder / "receipt.json").unlink()
        path = folder / "evidence.json"
        path.write_bytes(path.read_bytes().replace(b"demo.example", b"evil.example"))
        self.call("recover", key, "--confirm", self.code(key), code=2)
        self.assertFalse((folder / "receipt.json").exists())
        self.assertTrue(path.exists())

    def test_a_recovery_that_cannot_finish_names_a_way_out(self):
        def older(folder):
            """0.1.0 stopped between its two report files."""
            (folder / "report.md").unlink()
            for name in ("authorization.json", "report.json"):
                record = json.loads((folder / name).read_bytes())
                for field in ("seal", "opened", "summary"):
                    record.pop(field, None)
                (folder / name).write_bytes(policy.encode(record))

        def damaged(folder):
            for name in ("receipt.json", "report.json", "report.md"):
                (folder / name).unlink()
            path = folder / "evidence.json"
            path.write_bytes(path.read_bytes()[:-30])

        for change in (older, damaged):
            with self.subTest(change=change.__name__):
                self.fresh()
                key = self.call("init", "--demo")
                self.call("assess", key)
                self.call("report", key)
                change(self.root / key)
                code, err = self.code(key), io.StringIO()
                with redirect_stderr(err):
                    self.assertEqual(cli.main(["recover", key, "--confirm", code]), 2)
                self.assertIn("Recovery cannot finish this record", err.getvalue())
                command = err.getvalue().rpartition("blackscope ")[2].split()
                self.assertEqual(command, ["retention", key, "--unverified"])
                digest = json.loads(self.call(*command))["inventory_sha256"]
                self.call(
                    *("delete", key, "--confirm-delete", key),
                    *("--inventory-sha256", digest, "--unverified"),
                )

    def test_recovery_never_removes_evidence_of_another_record(self):
        for mixed in (False, True):
            with self.subTest(mixed=mixed):
                self.fresh()
                key, other = (self.call("init", "--demo") for _ in range(2))
                for each in (key, other):
                    self.call("assess", each)
                    self.call("revoke", each)
                folder = self.root / key
                (folder / "receipt.json").unlink()
                self.assertIn("evidence.json", self.call("recover", key))
                names = ("evidence.json",) if mixed else self.files(key)
                for name in names:
                    (folder / name).write_bytes((self.root / other / name).read_bytes())
                before = self.files(key)
                self.call("recover", key, code=2)
                self.call("recover", key, "--confirm", "0" * 12, code=2)
                self.assertEqual(self.files(key), before)

    def test_plan_names_every_temporary_file_it_removes(self):
        key = self.call("init", "--demo")
        path = self.root / key / "tmp_notes_1"
        path.write_text("mine")
        path.chmod(0o600)
        plan = self.call("recover", key)
        self.assertIn("Removes temporary files: tmp_notes_1", plan)
        self.assertIn("If one is yours, move it out first", plan)
        self.assertTrue(path.exists())

    def test_plan_is_bound_to_the_record_and_waits_for_other_commands(self):
        key = self.call("init", "--demo")
        self.call("assess", key)
        folder = self.root / key
        (folder / "receipt.json").unlink()
        code = self.code(key)
        with recovery.activity():
            self.assertTrue(
                json.loads(self.call("status", "--json"))["command_running"]
            )
            self.call("recover", key, "--confirm", code, code=2)
        self.assertFalse((folder / "receipt.json").exists())
        self.assertFalse(json.loads(self.call("status", "--json"))["command_running"])
        self.call("revoke", key)
        self.call("recover", key, "--confirm", code, code=2)
        self.assertTrue((folder / "evidence.json").exists())
        self.assertIn("evidence.json", self.call("recover", key))
        self.call("status", "CANARY", code=2)

    def test_signal_after_second_write_keeps_the_pair(self):
        key = self.call("init", "--demo")
        save = workflow.save

        def late(path, value):
            save(path, value)
            if path.name == "receipt.json":
                raise KeyboardInterrupt

        with patch.object(workflow, "save", side_effect=late):
            self.call("assess", key, code=130)
        self.call("review", key)


class Status(Store):
    def test_every_stage_names_a_command_that_works(self):
        key = self.call("init", "--demo")
        self.assertEqual(
            status.headline(status.describe(key))[0], "waiting for evidence"
        )
        for title in ("ready to report", "report written"):
            command = status.describe(key)["next"][-1]["command"].split()[1:]
            self.call(*command)
            self.assertEqual(status.headline(status.describe(key))[0], title)
        later = policy.now() + timedelta(days=2)
        view = status.describe(key, at=later)
        self.assertEqual(view["permission"]["state"], "ended")
        self.assertTrue(view["retention"]["due"])
        self.call("revoke", key)
        view = status.describe(key)
        self.assertEqual(view["permission"]["state"], "withdrawn")
        self.call(*view["next"][0]["command"].split()[1:])

    def test_an_edited_draft_is_noticed_as_retention_does(self):
        for name in ("education.md", "approval.json"):
            with self.subTest(name=name):
                self.fresh()
                key = self.call("init", "--demo")
                self.call("assess", key)
                self.call("report", key)
                fingerprint = status.describe(key)["report_sha256"]
                self.call(
                    *("approve", key, "--rule", "hsts"),
                    *("--report-sha256", fingerprint, *FLAGS),
                )
                self.assertEqual(status.describe(key)["draft"], "recorded")
                path = self.root / key / name
                path.write_bytes(path.read_bytes().replace(b"hsts", b"csp") + b" ")
                view = status.describe(key)
                self.assertEqual(view["draft"], "cannot be checked")
                self.assertEqual(status.headline(view)[0], "draft cannot be checked")
                self.assertIn("Do not share it", self.call("status", key))
                self.call("retention", key, code=2)
                for step in view["next"]:
                    self.call(*step["command"].split()[1:])
                self.call("revoke", key)
                (step,) = status.describe(key)["next"]
                self.call(*step["command"].split()[1:])

    def test_changes_nothing_and_counts_other_items(self):
        with self.assertRaises(SystemExit):
            check_file(Path("notes.txt"), self.call("status", "--json").encode())
        self.assertIn("0 private records", self.call("status"))
        self.assertFalse(self.root.exists())
        key = self.call("init", "--demo")
        (self.root / "CANARY-folder").mkdir()
        before = self.files(key), (self.root / key).stat().st_mtime_ns
        text = self.call("status")
        self.assertIn("1 other item(s)", text)
        self.assertNotIn("CANARY", text)
        self.assertEqual(
            before, (self.files(key), (self.root / key).stat().st_mtime_ns)
        )

    def test_other_kinds_are_not_called_damaged(self):
        key = self.call("init", "--demo")
        path = self.root / key / "authorization.json"
        record = json.loads(path.read_bytes()) | {"source": "CANARY"}
        path.write_bytes(policy.encode(record))
        self.assertIn("DO NOT USE", self.call("status"))
        del record["seal"]
        path.write_bytes(policy.encode(record | {"seal": policy.digest(record)}))
        (self.root / key / "other.json").touch(mode=0o600)
        text = self.call("status")
        self.assertIn("other kind of record", text)
        self.assertNotIn("CANARY", text)
        self.call("recover", key, code=2)

        def known(folder, record):
            return {"condition": "normal", "detail": folder.name, "evidence": "none"}

        with patch.dict(status.OTHER_KINDS, CANARY=known):
            self.assertEqual(status.describe(key)["detail"], key)

    def test_tampering_is_reported_without_content(self):
        key = self.call("init", "--demo")
        self.call("assess", key)
        path = self.root / key / "evidence.json"
        path.write_bytes(path.read_bytes().replace(b'"hsts": false', b'"hsts": true'))
        text = self.call("status")
        self.assertIn("DO NOT USE", text)
        self.assertIn("integrity", text)
        self.assertNotIn("hsts", text)


if __name__ == "__main__":
    unittest.main()
