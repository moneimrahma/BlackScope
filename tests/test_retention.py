import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from blackscope import cli, policy, rehearsal, storage, workflow


class Retention(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, HOME=str(self.home)))
        self.at = policy.now()

    def invoke(self, *args, denied=False):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(args))
        self.assertEqual(code, 2 if denied else 0, err.getvalue())
        if denied:
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue().startswith("Denied:"))
        for private in ("demo.example", "Synthetic Owner", "CANARY", "hsts"):
            self.assertNotIn(private, out.getvalue() + err.getvalue())
        return out.getvalue().strip()

    def inspect(self, key):
        return json.loads(self.invoke("retention", key))

    def confirmation(self, key):
        return (
            "--confirm-delete",
            key,
            "--inventory-sha256",
            self.inspect(key)["inventory_sha256"],
        )

    def test_manual_deadline_and_expired_housekeeping(self):
        deadline = self.at + timedelta(hours=1)
        with patch("blackscope.workflow.now", return_value=self.at):
            for value in (
                "tomorrow",
                policy.stamp(self.at),
                policy.stamp(self.at + timedelta(days=2)),
            ):
                self.invoke("init", "--demo", "--delete-by", value, denied=True)
            key = self.invoke("init", "--demo", "--delete-by", policy.stamp(deadline))
            self.invoke("assess", key)
            fingerprint = self.invoke("report", key)
            workflow.approve(
                key, "hsts", fingerprint, **dict.fromkeys(workflow.ATTESTATIONS, True)
            )
        folder = storage.workspace(key)
        before = {p: p.read_bytes() for p in folder.iterdir()}
        self.assertFalse(self.inspect(key)["due"])
        with (
            patch("blackscope.workflow.now", return_value=deadline),
            patch("blackscope.retention.now", return_value=deadline),
        ):
            summary = self.inspect(key)
            self.assertEqual(summary["delete_by"], policy.stamp(deadline))
            self.assertTrue(summary["due"])
            self.assertEqual(summary["files"], sorted(p.name for p in before))
            for command in ("validate", "review", "report"):
                self.invoke(command, key, denied=True)
            self.assertEqual(before, {p: p.read_bytes() for p in folder.iterdir()})
            self.invoke("delete", key, *self.confirmation(key))
        self.assertEqual(list(folder.iterdir()), [folder / ".retired"])
        self.assertEqual((folder / ".retired").read_bytes(), b"")

    def test_confirmation_binds_one_current_inventory(self):
        key, other = workflow.initialize(), workflow.initialize()
        args = self.confirmation(key)
        for wrong in (
            (),
            args[:2],
            args[2:],
            (*args, *args),
            (args[0], other, *args[2:]),
            self.confirmation(other),
        ):
            self.invoke("delete", key, *wrong, denied=True)
        self.invoke("delete", other, args[0], other, *args[2:], denied=True)
        self.invoke("delete", "../" + key, *args, denied=True)
        workflow.assess(key)
        self.invoke("delete", key, *args, denied=True)
        args = self.confirmation(key)
        workflow.revoke(key)
        self.invoke("delete", key, *args, denied=True)
        self.invoke("review", key, denied=True)
        self.assertTrue(self.inspect(key)["due"])
        args = self.confirmation(key)
        self.invoke("delete", key, *args)
        self.invoke("delete", key, *args, denied=True)
        self.invoke("validate", key, denied=True)
        self.invoke("validate", other)

    def test_operator_and_https_are_never_managed(self):
        for live in (False, True):
            grant = workflow.demo(self.at)
            if live:
                grant.update(
                    activities=["public-https-metadata"],
                    resource="https://demo.example/",
                )
            path = self.home / str(live)
            storage.save(path, grant)
            key = workflow.initialize(path, live=live)
            self.invoke(
                "init",
                "--live-authorization" if live else "--authorization",
                str(path),
                "--delete-by",
                grant["expires"],
                denied=True,
            )
            if live:
                with patch("blackscope.workflow.collect", side_effect=OSError):
                    self.invoke("collect", key, "--confirm-https", denied=True)
            workflow.revoke(key)
            self.invoke("retention", key, denied=True)
            self.invoke(
                "delete",
                key,
                "--confirm-delete",
                key,
                "--inventory-sha256",
                "0" * 64,
                denied=True,
            )
            self.assertEqual(storage.load(path), grant)
            if live:
                self.assertTrue((storage.workspace(key) / "attempt.json").exists())
                with self.assertRaises(FileExistsError):
                    workflow.initialize(path, live=True)

    def test_lab_pair_and_replay(self):
        changes = rehearsal.run(approve_outline=True)
        first, second = changes["before"], changes["after"]
        grant = workflow.validate(first)[1]["authorization"]
        workflow.revoke(first)
        self.invoke("delete", second, *self.confirmation(second))
        self.invoke("delete", first, *self.confirmation(first))
        with self.assertRaises(FileExistsError):
            workflow.begin(grant, "lab", policy.now())
        self.invoke("validate", first, denied=True)

    def test_ambiguous_or_substituted_records_are_untouched(self):
        for problem in (
            "extra",
            "wrong-id",
            "mode",
            "directory",
            "symlink",
            "hardlink",
            "tamper",
            "missing",
            "replacement",
        ):
            with self.subTest(problem=problem):
                key = workflow.initialize()
                workflow.assess(key)
                workflow.write_report(key)
                args = self.confirmation(key)
                folder = storage.workspace(key)
                target = folder / "report.md"
                outside = self.home / key
                outside.write_bytes(target.read_bytes())
                outside.chmod(0o600)
                original = outside.read_bytes()
                match problem:
                    case "extra":
                        (folder / "CANARY").write_text("private")
                    case "wrong-id":
                        other = storage.workspace(workflow.initialize())
                        (folder / "authorization.json").write_bytes(
                            (other / "authorization.json").read_bytes()
                        )
                    case "mode":
                        target.chmod(0o644)
                    case "directory":
                        folder.chmod(0o755)
                    case "symlink":
                        target.unlink()
                        target.symlink_to(outside)
                    case "hardlink":
                        target.unlink()
                        target.hardlink_to(outside)
                    case "tamper":
                        target.write_text("CANARY")
                    case "missing":
                        target.unlink()
                    case "replacement":
                        target.rename(self.home / (key + "-old"))
                        target.write_bytes(original)
                        target.chmod(0o600)
                names = set(folder.iterdir())
                if problem != "replacement":
                    self.invoke("retention", key, denied=True)
                self.invoke("delete", key, *args, denied=True)
                self.assertEqual(set(folder.iterdir()), names)
                self.assertEqual(outside.read_bytes(), original)

    def test_lock_failure_and_interrupted_deletion(self):
        key = workflow.initialize()
        workflow.assess(key)
        args = self.confirmation(key)
        folder = storage.workspace(key)
        with storage.locked(folder):
            self.invoke("delete", key, *args, denied=True)
        self.invoke("validate", key)
        with patch(
            "blackscope.retention.os.unlink", side_effect=PermissionError("CANARY")
        ):
            self.invoke("delete", key, *args, denied=True)
        self.assertTrue((folder / "authorization.json").exists())
        self.assertTrue((folder / ".retired").exists())
        for command in ("retention", "report", "revoke", "validate", "review"):
            self.invoke(command, key, denied=True)
        self.invoke("delete", key, *args, denied=True)

    def test_interruption_after_unlink_never_restores_spent_lab(self):
        grant = workflow.lab_grant(self.at, "lab-" + "a" * 32)
        key = workflow.begin(grant, "lab", self.at)
        with patch("blackscope.rehearsal.observe", side_effect=OSError):
            with self.assertRaises(OSError):
                workflow._capture(key, "lab", hardened=False)
        args = self.confirmation(key)
        folder = storage.workspace(key)
        unlink = os.unlink

        def interrupt(name, *, dir_fd):
            unlink(name, dir_fd=dir_fd)
            raise KeyboardInterrupt

        with patch("blackscope.retention.os.unlink", side_effect=interrupt):
            self.invoke("delete", key, *args, denied=True)
        self.assertFalse((folder / "attempt.json").exists())
        self.assertTrue((folder / "authorization.json").exists())
        self.invoke("validate", key, denied=True)
        with self.assertRaises(policy.Denied):
            workflow._capture(key, "lab", hardened=False)
        with self.assertRaises(FileExistsError):
            workflow.begin(grant, "lab", policy.now())
