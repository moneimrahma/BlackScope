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
from tests.systems import complete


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

    def test_only_exact_legacy_or_source_labeled_demo_approval(self):
        key = workflow.initialize()
        workflow.assess(key)
        workflow.approve(
            key,
            "hsts",
            workflow.write_report(key),
            **dict.fromkeys(workflow.ATTESTATIONS, True),
        )
        path = storage.workspace(key) / "approval.json"
        legacy = storage.load(path)
        legacy.pop("source", None)
        legacy.pop("simulated", None)
        legacy["remediation_status"] = "operator-confirmed-closed"
        labeled = legacy | {
            "source": "synthetic",
            "simulated": True,
            "remediation_status": "simulated-closure",
        }
        for record in (legacy, labeled):
            path.write_bytes(policy.encode(record))
            self.inspect(key)
        args = self.confirmation(key)
        for invalid in (
            legacy | {"simulated": True},
            labeled | {"source": "operator"},
            labeled | {"simulated": False},
            labeled | {"remediation_status": "operator-confirmed-closed"},
            labeled | {"acknowledged": False},
        ):
            path.write_bytes(policy.encode(invalid))
            self.invoke("retention", key, denied=True)
            self.invoke("delete", key, *args, denied=True)
            self.assertEqual(storage.load(path), invalid)

    def test_due_inventory_never_allows_explanation(self):
        for revoked in (False, True):
            key = workflow.initialize()
            workflow.assess(key)
            if revoked:
                workflow.revoke(key)
            at = policy.now() if revoked else self.at + timedelta(days=2)
            folder = storage.workspace(key)
            before = {p: p.read_bytes() for p in folder.iterdir()}
            with (
                patch.object(workflow, "now", return_value=at),
                patch("blackscope.retention.now", return_value=at),
                patch("socket.socket.connect", side_effect=AssertionError),
            ):
                self.assertTrue(self.inspect(key)["due"])
                args = ("explain", key, "--rule", "hsts", "--provider")
                self.invoke(*args, "exchange", denied=True)
                self.invoke(*args, "local", "--confirm-local", denied=True)
                self.assertEqual(before, {p: p.read_bytes() for p in folder.iterdir()})
                self.invoke("delete", key, *self.confirmation(key))
                self.invoke("retention", key, denied=True)
                self.invoke(*args, "local", "--confirm-local", denied=True)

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

    def test_operator_and_https_inputs_are_never_managed(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError))
        self.enterContext(
            patch("blackscope.workflow.collect", side_effect=AssertionError)
        )
        for live in (False, True):
            grant = workflow.demo(self.at) | {"owner": "CANARY"}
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
            folder, context = workflow.validate(key)
            if live:
                self.write_attempt(folder, context)
            else:
                snapshot = self.home / "snapshot"
                facts = {"asset": "demo.example", "controls": {"hsts": False}}
                storage.save(snapshot, facts)
                workflow.assess(key, snapshot)
                workflow.write_report(key)
            workflow.revoke(key)
            self.invoke("review", key, denied=True)
            self.assertTrue(self.inspect(key)["due"])
            self.invoke(
                "delete",
                key,
                "--confirm-delete",
                key,
                "--inventory-sha256",
                "0" * 64,
                denied=True,
            )
            if live:
                self.assertTrue((folder / "attempt.json").exists())
            self.invoke("delete", key, *self.confirmation(key))
            self.assertEqual(list(folder.iterdir()), [folder / ".retired"])
            self.invoke("validate", key, denied=True)
            self.assertEqual(storage.load(path), grant)
            if live:
                with self.assertRaises(FileExistsError):
                    workflow.initialize(path, live=True)
            else:
                self.assertEqual(storage.load(snapshot), facts)

    def write_attempt(self, folder, context):
        attempt = {
            "assessment_id": context["assessment_id"],
            "authorization_sha256": policy.digest(context),
            "started": context["opened"],
        }
        storage.save(folder / "attempt.json", attempt)
        return attempt

    def test_expired_https_report_and_spent_reference_without_collection(self):
        self.enterContext(patch("socket.socket", side_effect=AssertionError))
        self.enterContext(
            patch("blackscope.workflow.collect", side_effect=AssertionError)
        )
        grant = workflow.demo(self.at) | {
            "activities": ["public-https-metadata"],
            "resource": "https://demo.example/.well-known/security.txt",
        }
        key = workflow.begin(grant, "https", self.at)
        folder, context = workflow.validate(key)
        attempt = self.write_attempt(folder, context)
        workflow.record_evidence(
            folder,
            context,
            "demo.example",
            dict(
                https=True,
                tls_modern=True,
                certificate_valid=True,
                security_contact=False,
                disclosure_policy=False,
            ),
            resource=grant["resource"],
            transport={"protocol": "TLSv1.3", "certificate_expires": grant["expires"]},
            attempt_sha256=policy.digest(attempt),
        )
        fingerprint = workflow.write_report(key)
        workflow.approve(
            key,
            "security_contact",
            fingerprint,
            **dict.fromkeys(workflow.ATTESTATIONS, True),
        )
        expiry = policy.timestamp(grant["expires"])
        with (
            patch("blackscope.workflow.now", return_value=expiry),
            patch("blackscope.retention.now", return_value=expiry),
        ):
            self.invoke("review", key, denied=True)
            self.assertTrue(self.inspect(key)["due"])
            self.invoke("delete", key, *self.confirmation(key))
        with self.assertRaises(FileExistsError):
            workflow.begin(grant, "https", self.at)
        self.invoke("validate", key, denied=True)

    def test_unsealed_operator_or_mismatched_attempt_denied(self):
        grant = workflow.demo(self.at)
        key = workflow.begin(grant, "operator", self.at)
        folder, context = workflow.validate(key)
        args = self.confirmation(key)
        del context["opened"], context["seal"]
        (folder / "authorization.json").write_bytes(policy.encode(context))
        self.invoke("retention", key, denied=True)
        self.invoke("delete", key, *args, denied=True)
        grant.update(
            activities=["public-https-metadata"], resource="https://demo.example/"
        )
        live = workflow.begin(grant, "https", self.at)
        folder, context = workflow.validate(live)
        args = self.confirmation(live)
        self.write_attempt(folder, context | {"assessment_id": key})
        self.invoke("retention", live, denied=True)
        self.invoke("delete", live, *args, denied=True)
        self.assertTrue((folder / "attempt.json").exists())

    @complete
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
