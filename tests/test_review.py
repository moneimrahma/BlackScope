import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from blackscope import assessment, policy, storage, workflow
from blackscope.advisory import explain
from tests.benchmark import SNAPSHOTS, check_report

ATTEST = dict.fromkeys(workflow.ATTESTATIONS, True)


class Review(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, HOME=str(self.home)))
        self.at = policy.now()
        self.clock = self.enterContext(
            patch("blackscope.workflow.now", return_value=self.at)
        )
        self.grant = assessment.demo(self.at)
        self.auth = self.home / "grant"
        storage.save(self.auth, self.grant)

    def capture(self, controls, **fields):
        self.clock.return_value += timedelta(seconds=1)
        self.auth.write_bytes(policy.encode(self.grant | fields))
        key = workflow.initialize(self.auth)
        snapshot = self.home / "input"
        snapshot.write_bytes(
            policy.encode({"asset": "demo.example", "controls": controls})
        )
        workflow.assess(key, snapshot)
        return key

    def test_stable_and_scoped(self):
        first = self.capture(
            {"hsts": False, "privacy_notice": True, "secure": False, "csp": False}
        )
        next_id = self.capture({"hsts": False, "privacy_notice": False, "secure": True})
        changes = workflow.compare(first, next_id)["controls"]
        self.assertEqual(
            {k: v["status"] for k, v in changes.items()},
            {
                "hsts": "still observed",
                "privacy_notice": "new gap",
                "secure": "indicator now present",
                "csp": "unknown",
            },
        )
        for key in (first, next_id):
            result = workflow.review(key)[2]
            for item in result["findings"]:
                self.assertEqual(
                    item["finding_id"], changes[item["rule"]]["finding_id"]
                )
                self.assertEqual(item["verification"], "observation")
        self.assertEqual(workflow.review(first)[2]["findings"][0]["rule"], "secure")
        for pair in ((first, first), (next_id, first)):
            with self.assertRaises(policy.Denied):
                workflow.compare(*pair)
        for fields in (
            {"owner": "Other"},
            {"organization": "Other"},
            {"assets": ["demo.example", "other.example"]},
            {"exclusions": []},
            {"disclosure": "private"},
        ):
            other = self.capture({"secure": True}, **fields)
            with self.assertRaises(policy.Denied):
                workflow.compare(first, other)
        workflow.revoke(first)
        with self.assertRaises(policy.Denied):
            workflow.compare(first, next_id)

    def test_comparison_approval(self):
        first = self.capture({"hsts": False, "secure": False, "privacy_notice": False})
        second = self.capture({"hsts": True, "secure": False})
        before = workflow.write_report(first)
        after = workflow.write_report(second)
        for rule, fp in (
            ("secure", after),
            ("privacy_notice", after),
            ("hsts", None),
            ("hsts", before),
        ):
            with self.assertRaises(policy.Denied):
                workflow.approve(
                    first, rule, before, after=second, after_sha256=fp, **ATTEST
                )
        self.assertFalse((storage.workspace(first) / "approval.json").exists())
        workflow.approve(
            first, "hsts", before, after=second, after_sha256=after, **ATTEST
        )
        draft = (storage.workspace(first) / "education.md").read_text()
        self.assertIn("later snapshot", draft)
        for private in (
            "demo.example",
            first,
            second,
            after,
            "privacy notice",
            "Secure cookie",
        ):
            self.assertNotIn(private, draft)

    def test_benchmark_rejects_misleading_rendering(self):
        key = self.capture(SNAPSHOTS["cookie"][0])
        workflow.write_report(key)
        folder = storage.workspace(key)
        report = storage.load(folder / "report.json")
        text = (folder / "report.md").read_text()
        check_report("cookie", key, report, text)
        for old, new in (
            ("low confidence", "high confidence"),
            ("No verified findings", "All independently verified"),
            ("No live checks", "Live checks performed"),
            ("Offline operator review", "Live network assessment"),
            (
                "Neither independently verified findings nor verified remediation",
                "Verified remediation",
            ),
        ):
            with self.subTest(old=old), self.assertRaises(AssertionError):
                check_report("cookie", key, report, text.replace(old, new, 1))
        first, second = [i["evidence"] for i in report["findings"]]
        swapped = (
            text.replace(first, "TEMP").replace(second, first).replace("TEMP", second)
        )
        with self.assertRaises(AssertionError):
            check_report("cookie", key, report, swapped)

    def test_exchange_cycle(self):
        key = self.capture({"secure": False})
        result = workflow.review(key)[2]
        path = self.home / "cycle"
        path.symlink_to(path.name)
        self.assertEqual(
            explain(result, "secure", path)["status"], "deterministic fallback"
        )

    def test_exchange(self):
        key = self.capture({"secure": False})
        result = workflow.review(key)[2]
        self.assertEqual(
            explain(result, "secure"),
            {
                "rule": "secure",
                "observed": False,
                "choices": ["impact", "limits", "remedy"],
            },
        )
        path = self.home / "response"
        good = {"rule": "secure", "choice": "remedy", "tokens": "24"}
        storage.save(path, good)
        answer = explain(result, "secure", path)
        self.assertEqual(answer["tokens"], "24")
        self.assertEqual(answer["advice"], assessment.RULES["secure"][2])
        for fields in (
            {"tool": "publish"},
            {"tokens": True},
            {"tokens": "-1"},
            {"tokens": "999999999"},
            {"rule": "hsts"},
            {"choice": []},
            {"choice": "read private file"},
        ):
            path.write_bytes(policy.encode(good | fields))
            self.assertEqual(
                explain(result, "secure", path)["status"], "deterministic fallback"
            )
        path.unlink()
        self.assertEqual(
            explain(result, "secure", path)["status"], "deterministic fallback"
        )
        with self.assertRaises(policy.Denied):
            explain(result, "hsts", path)
        self.assertEqual(result, workflow.review(key)[2])

    def test_live_consistency_and_expiry(self):
        record = self.grant | {
            "activities": ["public-https-metadata"],
            "resource": "https://demo.example/",
        }
        self.auth.write_bytes(policy.encode(record))
        key = workflow.initialize(self.auth, live=True)
        controls = {
            "https": True,
            "certificate_valid": True,
            "tls_modern": True,
            "csp": True,
            "hsts": False,
            "frame_protection": True,
            "referrer_policy": True,
        }
        transport = {
            "protocol": "TLSv1.3",
            "certificate_expires": policy.stamp(self.at + timedelta(days=30)),
        }
        with patch("blackscope.workflow.collect", return_value=(controls, transport)):
            workflow.collect_once(key, confirmed=True)
        folder, _, result = workflow.review(key)
        self.assertIn("within 30 days", result["expiry_review"])
        self.assertIn("renewal_ready", result["unknown_controls"])
        self.assertEqual(result["findings"][0]["confidence"], "medium")
        evidence = storage.load(folder / "evidence.json")
        for extra in (
            {"secure": True},
            {"privacy_notice": True},
            {"certificate_valid": False},
            {"security_contact": False},
        ):
            changed = evidence | {"controls": controls | extra}
            (folder / "evidence.json").write_bytes(policy.encode(changed))
            (folder / "receipt.json").write_bytes(
                policy.encode({"sha256": policy.digest(changed)})
            )
            with self.assertRaises(policy.Denied):
                workflow.review(key)
