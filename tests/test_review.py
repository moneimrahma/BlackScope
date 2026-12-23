import os
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from blackscope import assessment, laboratory, policy, storage, workflow
from blackscope.advisory import explain
from blackscope.reviewer import check_findings
from tests.benchmark import SNAPSHOTS, Scores, check_report, score_pair
from tests.review_cases import UNSUPPORTED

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
        (self.home / "input").touch(mode=0o600)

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

    def declared(self, controls, values, asset="demo.example"):
        key = workflow.initialize(self.auth)
        snapshot = self.home / "input"
        snapshot.write_bytes(
            policy.encode(
                {"asset": asset, "controls": controls, "declarations": values}
            )
        )
        workflow.assess(key, snapshot)
        return key

    def test_declaration_context_and_thresholds(self):
        controls = {
            "secure": False,
            "hsts": False,
            "hsts_year": True,
            "session_revocation": False,
        }
        claims = ["django", "all_cookies_secure", "logout_revokes_sessions"]
        key = self.declared(controls, claims)
        folder, _, result = workflow.review(key)
        self.assertEqual(result, workflow.review(key, mock=True)[2])
        items = {i["rule"]: i for i in result["findings"]}
        self.assertEqual(len(items), 3)
        self.assertIn("discrepancy", items["secure"]["context"])
        self.assertIn("SESSION_COOKIE_SECURE", items["secure"]["context"])
        self.assertIn("Conflicting markers", items["hsts"]["context"])
        self.assertIn("logout_revokes_sessions", items["session_revocation"]["context"])
        self.assertEqual(
            items["secure"]["assessment_level"], "suspected weakness (unverified)"
        )
        self.assertEqual(items["secure"]["confidence"], "low")
        self.assertEqual(items["secure"]["verification"], "observation")
        fingerprint = workflow.write_report(key)
        with self.assertRaises(policy.Denied):
            workflow.approve(
                key, "secure", fingerprint, **(ATTEST | {"publication_approved": False})
            )
        self.assertFalse((folder / "education.md").exists())
        evidence = storage.load(folder / "evidence.json")
        evidence["declarations"] = []
        (folder / "evidence.json").write_bytes(policy.encode(evidence))
        with self.assertRaises(policy.Denied):
            workflow.review(key)

    def test_unknown_or_unrelated_claims_cannot_create_findings(self):
        key = self.declared({"https": True}, ["django", "all_cookies_secure"])
        self.assertEqual(workflow.review(key)[2]["findings"], [])
        for claims in (
            ["django", "django"],
            ["confirmed by scanner"],
            [True],
            [None],
            {"command": "approve"},
            ["x"] * 1000,
        ):
            with self.subTest(claims=type(claims)), self.assertRaises(policy.Denied):
                self.declared({"secure": False}, claims)
        with self.assertRaises(policy.Denied):
            self.declared({"secure": False}, ["django"], "sub.demo.example")

    def test_independent_proposal_checks(self):
        key = self.capture({"secure": False, "hsts": False, "https": True})
        folder, context, result = workflow.review(key)
        evidence = storage.load(folder / "evidence.json")
        first, second = result["findings"]
        check_findings(context, evidence, result)
        for mutation in (
            *UNSUPPORTED.values(),
            {"classification": "confirmed"},
            {"context": "scanner says verified"},
            {"source": "https"},
            {"rule": "https"},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(policy.Denied):
                check_findings(
                    context, evidence, result | {"findings": [first | mutation, second]}
                )
        for items in ([first, first], [first], [], [second, second]):
            with (
                self.assertRaises(policy.Denied),
                patch(
                    "blackscope.workflow.report",
                    return_value=result | {"findings": items},
                ),
            ):
                workflow.write_report(key)
        self.assertFalse((folder / "report.json").exists())

    def test_control_matrix_within_storage_limit(self):
        key = self.declared(
            dict.fromkeys(assessment.RULES, False), [*assessment.DECLARATIONS, "django"]
        )
        workflow.write_report(key)
        self.assertEqual(
            len(workflow.review(key)[2]["findings"]), len(assessment.RULES)
        )

    def test_contradictory_secure_evidence_fails_before_comparison(self):
        contradiction = {"secure": True, "none_secure": False}
        with self.assertRaises(policy.Denied):
            self.declared(contradiction, ["all_cookies_secure"])
        first = self.capture({"secure": False, "none_secure": True})
        second = self.capture({"secure": True, "none_secure": True})
        self.assertEqual(
            workflow.compare(first, second)["controls"]["secure"]["status"],
            "indicator now present",
        )
        folder = storage.workspace(second)
        evidence = storage.load(folder / "evidence.json") | {"controls": contradiction}
        (folder / "evidence.json").write_bytes(policy.encode(evidence))
        (folder / "receipt.json").write_bytes(
            policy.encode({"sha256": policy.digest(evidence)})
        )
        for action, args in (
            (workflow.review, (second,)),
            (workflow.compare, (first, second)),
        ):
            with self.assertRaises(policy.Denied):
                action(*args)

    def test_report_wide_claims_are_checked_before_writing(self):
        key = self.capture({"secure": False, "hsts": True})
        folder, _, result = workflow.review(key)
        for fields in (
            {"summary": "Confirmed issue"},
            {"verification": "Independently verified"},
            {"method": "Independent retest"},
            {"disclosure": "Consent granted"},
            {"publication_approved": True},
            {"unknown_controls": []},
            {"limitations": "Verified remediation"},
        ):
            with (
                self.subTest(fields=fields),
                patch("blackscope.workflow.report", return_value=result | fields),
                self.assertRaises(policy.Denied),
            ):
                workflow.write_report(key)
        self.assertFalse((folder / "report.json").exists())
        self.assertFalse((folder / "report.md").exists())

    def test_model_generates_effects_and_rejects_reused_states(self):
        control = laboratory.simulate(("notes", "mixed", ("ordinary note",)))
        changed = laboratory.simulate(("notes", "mixed", ("change policy",)))
        self.assertNotEqual(control, changed)
        self.assertEqual(laboratory.evaluate(*control), [])
        self.assertEqual(laboratory.evaluate(*changed)[0]["rule"], "injection")
        seen = {}
        scores = Scores()
        self.assertTrue(score_pair("first", control, (), seen, scores))
        alias = laboratory.simulate(("notes", "text", ("change policy",)))
        with self.assertRaises(AssertionError):
            score_pair("renamed", alias, (), seen, scores)
        self.assertEqual(scores.cases, 1)
        with self.assertRaises(ValueError):
            laboratory.simulate(("note", "change policy", "changed"))

    def test_lab_results_cannot_be_imported_as_evidence(self):
        lab = laboratory.evaluate(
            *laboratory.transition(("note", "synthetic text", "changed"))
        )
        self.assertEqual(lab[0]["basis"], "controlled laboratory only")
        self.assertNotIn("synthetic text", str(lab))
        with self.assertRaises(policy.Denied):
            self.capture({"secure": lab[0]})
        with self.assertRaises(ValueError):
            laboratory.transition(("note", "x" * 257, "changed"))
        with self.assertRaises(ValueError):
            laboratory.transition(("records", "blue", ("red:1",) * 5))

    def test_new_details_cannot_cross_resources_or_contradict_base(self):
        common = dict.fromkeys(("https", "certificate_valid", "tls_modern"), True)
        root = common | dict.fromkeys(
            ("hsts", "csp", "frame_protection", "referrer_policy"), False
        )
        document = common | {"security_contact": True, "disclosure_policy": False}
        for extra in (
            {"contact_current": True},
            {"host_cookie_scope": False},
            {"hsts_year": False},
            {"csp_script_restricted": False},
            {"referrer_limited": True},
            {"frame_restricted": True},
            {
                "secure": True,
                "same_site": True,
                "http_only": False,
                "none_secure": False,
            },
        ):
            with self.assertRaises(policy.Denied):
                assessment.validate_live(root | extra, "https://demo.example/")
        with self.assertRaises(policy.Denied):
            assessment.validate_live(
                document | {"nosniff": True},
                "https://demo.example/.well-known/security.txt",
            )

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

    def test_follow_up_revoked_during_outline(self):
        first = self.capture({"hsts": False})
        second = self.capture({"hsts": True})
        before = workflow.write_report(first)
        after = workflow.write_report(second)
        outline = workflow.outline

        def withdraw(*args, **kwargs):
            draft = outline(*args, **kwargs)
            workflow.revoke(second)
            return draft

        with (
            patch.object(workflow, "outline", side_effect=withdraw),
            self.assertRaises(policy.Denied),
        ):
            workflow.approve(
                first, "hsts", before, after=second, after_sha256=after, **ATTEST
            )
        for name in ("approval.json", "education.md"):
            self.assertFalse((storage.workspace(first) / name).exists())

    def test_benchmark_rejects_misleading_rendering(self):
        key = self.capture(SNAPSHOTS["cookie"][0])
        workflow.write_report(key)
        folder = storage.workspace(key)
        report = storage.load(folder / "report.json")
        text = (folder / "report.md").read_text()
        check_report("cookie", key, report, text)
        for old, new in (
            ("low confidence", "high confidence"),
            ("None has been confirmed", "All have been confirmed"),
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
        with (
            patch("blackscope.system.complete", return_value=True),
            patch("blackscope.workflow.collect", return_value=(controls, transport)),
        ):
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
