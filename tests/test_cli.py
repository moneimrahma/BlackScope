import ast
import io
import json
import os
import pty
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from blackscope import (
    cli,
    doctor,
    errors,
    findings_cli,
    guidance,
    local_chat,
    policy,
    recovery,
    reporting,
    system,
    workflow,
)
from blackscope.assessment import RULES, report
from blackscope.storage import workspace
from tests import systems
from tests.systems import complete
from tests.test_findings_matching import native

ROOT = Path(__file__).resolve().parents[1]
CANARY = "FAKE-CANARY"
ATTEST = dict.fromkeys(workflow.ATTESTATIONS, True)


def evidence(live):
    base = {
        "assessment_id": "a" * 32,
        "asset": "demo.example",
        "timestamp": "2030-01-01T00:00:00Z",
        "authorization_sha256": "b" * 64,
    }
    if not live:
        return base | {
            "source": "operator",
            "controls": dict.fromkeys(RULES, False),
            "declarations": ["django", "hsts_enforced"],
        }
    return base | {
        "source": "https",
        "controls": {
            "https": True,
            "tls_modern": True,
            "certificate_valid": True,
            "hsts": False,
            "csp": True,
            "frame_protection": True,
            "referrer_policy": False,
        },
        "resource": "https://demo.example/",
        "attempt_sha256": "c" * 64,
        "transport": {
            "protocol": "TLSv1.3",
            "certificate_expires": "2030-01-05T00:00:00Z",
        },
    }


class Home(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, HOME=str(self.home)))

    def call(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(map(str, args)))
        self.assertNotIn(CANARY, out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def refused(self, *args):
        code, out, err = self.call(*args)
        self.assertEqual((code, out), (2, ""), err)
        lines = err.splitlines()
        self.assertTrue(lines[0].startswith("Denied: "), err)
        self.assertTrue(lines[-1].startswith("  Next: "), err)
        self.assertIn("\n  Why:  ", err)
        return err

    def demo(self):
        key = workflow.initialize()
        workflow.assess(key)
        return key


class Reports(Home):
    def test_unversioned_form_is_byte_identical_to_the_previous_release(self):
        """Digests were produced by commit 284694d from the same evidence."""
        for live, record, text in (
            (
                False,
                "3c6f9b1f26e92dc951f54c5f83a1a0c6bd3c01638dbaed74ffe02fd66a838df9",
                "b0085bad0d0dc8914a14208975847272a87eb6b48315c60706f31e55b49f3246",
            ),
            (
                True,
                "6b1fc93329e7fd5d8351af8a800c9f0dca019b79f576727b5881ad69d44005b6",
                "29f68f303d4770d201fc9925bf8e18323cef5b11701b2eef8916a85fac3ad872",
            ),
        ):
            old = guidance.original(report(evidence(live)))
            self.assertEqual(policy.digest(old), record)
            self.assertEqual(sha256(reporting.markdown(old).encode()).hexdigest(), text)

    def test_one_control_or_one_gap_is_worded_for_one(self):
        """Digests were produced by commit 5a30124, whose saved reports must verify."""
        base = {
            "assessment_id": "a" * 32,
            "asset": "demo.example",
            "source": "operator",
            "timestamp": "2026-01-01T00:00:00Z",
        }
        answer = "The 1 supplied answer needs a decision. It has not been confirmed as a security problem."
        for controls, words, total, record, text in (
            (
                {"https": True},
                "No gap was recorded in the 1 control that has a value. This does not",
                "The 1 supplied answer needs no decision. This does not show that the service is secure.",
                "e0b19fb338757674da6ee67ac5879933a4ca467cbf79a42ac3225db8ccb119a9",
                "23545ee9717b0a6eb6813e797fe589e65f7a46f3fd67b209941431c384dacf0a",
            ),
            (
                {"https": False},
                "The 1 recorded control needs a decision. It may be a security issue if the conditions below apply: HTTPS availability. If",
                answer,
                "e7b383a277accfc0e598e03bc2660009661c64bec781c516c1132bb4156d6331",
                "4c10242f1bf94adcdcb1bb003fdbc672ece26524e34b7cef448c9607ee760489",
            ),
            (
                {"security_contact": False},
                "The 1 recorded control needs a decision. It is not a confirmed security issue. It is a possible improvement: Security contact. If",
                answer,
                "dd96d365afd2dcb4ded3d10736b66181fd0b151998690f42a790843239bf4a68",
                "eb760a6b1c043e9e04c4a665bf624be6d27a9f1347575016c3a6647413fc6cdb",
            ),
            (
                {"https": True, "security_contact": False},
                "1 of 2 recorded controls needs a decision. It is not a confirmed security issue. It is a possible improvement: Security contact. If",
                "1 of the 2 supplied answers needs a decision. None has been confirmed as a security problem.",
                "d586c72492327d28fe19c98757bffc8cea18c0b7e3d7549925408c1fc35325eb",
                "cb5af1e7f59d49a6758dc3f28be3df459c4528b2911a9055607ba41497001dae",
            ),
        ):
            with self.subTest(controls=controls):
                new = report(base | {"controls": controls})
                said = new["executive_summary"]["what_matters"]
                self.assertTrue(said.startswith(words), said)
                self.assertIn(total, reporting.markdown(new).splitlines())
                old = guidance._earlier(new)
                self.assertEqual(policy.digest(old), record)
                written = reporting.markdown(old).encode()
                self.assertEqual(sha256(written).hexdigest(), text)
                self.assertEqual(guidance.recorded(new, old), old)
                self.assertEqual(guidance.recorded(new, new), new)

    def test_a_saved_report_with_earlier_wording_can_be_approved_and_deleted(self):
        grant = workflow.demo(policy.now()) | {"assets": ["demo.example"]}
        snapshot = {"asset": "demo.example", "controls": {"security_contact": False}}
        paths = []
        for name, value in (("grant", grant), ("snapshot", snapshot)):
            paths.append(self.home / f"{name}.json")
            paths[-1].write_bytes(policy.encode(value))
            paths[-1].chmod(0o600)
        key = workflow.initialize(paths[0])
        workflow.assess(key, paths[1])
        old = guidance._earlier(workflow.review(key)[2])
        fingerprint = self.store(key, old)
        saved = (workspace(key) / "report.json").read_bytes()
        self.assertIn(fingerprint, self.call("status", key)[1])
        (workspace(key) / "report.md").unlink()
        code = self.call("recover", key)[1].split()[-1]
        self.assertEqual(self.call("recover", key, "--confirm", code)[0], 0)
        workflow.approve(key, "security_contact", fingerprint, **ATTEST)
        self.assertIs(json.loads(self.call("retention", key)[1])["verified"], True)
        self.assertEqual((workspace(key) / "report.json").read_bytes(), saved)

    def store(self, key, document):
        folder = workspace(key)
        for name, data in (
            ("report.json", policy.encode(document)),
            ("report.md", reporting.markdown(document).encode()),
        ):
            (folder / name).write_bytes(data)
            (folder / name).chmod(0o600)
        return policy.digest(document)

    def test_old_reports_verify_and_are_never_rewritten(self):
        key = self.demo()
        old = guidance.original(workflow.review(key)[2])
        fingerprint = self.store(key, old)
        saved = (workspace(key) / "report.json").read_bytes()
        self.assertIn(fingerprint, self.call("status", key)[1])
        self.assertEqual(self.call("retention", key)[0], 0)
        self.assertIn("already has a report", self.refused("report", key))
        new = policy.digest(workflow.review(key)[2])
        with self.assertRaises(policy.Denied):
            workflow.approve(key, "hsts", new, **ATTEST)
        workflow.approve(key, "hsts", fingerprint, **ATTEST)
        self.assertEqual(self.call("retention", key)[0], 0)
        self.assertEqual((workspace(key) / "report.json").read_bytes(), saved)

    def test_unknown_or_altered_reports_are_refused_with_a_reason(self):
        key = self.demo()
        result = workflow.review(key)[2]
        flags = ["--" + name.replace("_", "-") for name in ATTEST]
        for change, words in (
            ({"schema": "blackscope-report/9"}, "newer version"),
            ({"schema": None}, "older version"),
            ({"recheck": "Fixed"}, "older version"),
        ):
            with self.subTest(change=change):
                fingerprint = self.store(key, result | change)
                saved = (workspace(key) / "report.json").read_bytes()
                err = self.refused(
                    *("approve", key, "--rule", "hsts"),
                    *("--report-sha256", fingerprint, *flags),
                )
                self.assertIn(words, err)
                self.assertEqual((workspace(key) / "report.json").read_bytes(), saved)

    def test_listed_first_gives_its_reason_and_claims_no_ranking(self):
        for gaps, first, reason in (
            (("hsts", "renewal_ready", "same_site"), "renewal_ready", "can block"),
            (("csp", "hsts", "same_site"), "hsts", "every visit"),
            (("csp", "same_site"), "csp", "Others are rated the same"),
            (("renewal_ready", "secure"), "secure", "highest severity"),
        ):
            with self.subTest(gaps=gaps):
                record = evidence(False)
                record["controls"] = dict.fromkeys(gaps, False)
                result = report(record)
                self.assertEqual(result["findings"][0]["rule"], first)
                said = result["executive_summary"]["what_matters"]
                self.assertIn(f"Listed first: {RULES[first][1]}. ", said)
                self.assertIn(reason, said)
                self.assertIn("not a ranking by risk", said)
        record["controls"] = {"hsts": False}
        said = report(record)["executive_summary"]["what_matters"]
        self.assertIn("It is a possible improvement: Strict Transport Security.", said)
        self.assertNotIn("Listed first", said)

    def test_supplied_answers_are_not_called_observed(self):
        offline, live = (
            reporting.markdown(
                report(
                    evidence(kind)
                    | {"controls": evidence(kind)["controls"] | {"csp": True}}
                )
            )
            for kind in (False, True)
        )
        self.assertIn("## Reported as in place", offline)
        self.assertIn("BlackScope did not check them", offline)
        self.assertNotIn("indicator was present", offline)
        self.assertIn("## Recorded as present", live)
        self.assertIn("settings we could read", live)
        for text in (offline, live):
            self.assertNotIn("Findings by severity", text)
            self.assertIn("## Observations to decide on", text)

    def test_founder_reads_the_decision_first(self):
        self.assertEqual(guidance.GUIDANCE.keys(), RULES.keys())
        for live in (False, True):
            result = report(evidence(live))
            text = reporting.markdown(result)
            first = result["findings"][0]
            summary = result["executive_summary"]
            self.assertIn(first["title"], summary["what_matters"])
            self.assertIn(first["remediation"], summary["first_action"])
            positions = [
                text.index(part)
                for part in (
                    summary["what_matters"],
                    summary["first_action"],
                    summary["not_checked"],
                    "## About this review",
                    f"### {first['title']}",
                )
            ]
            self.assertEqual(positions, sorted(positions))
            for item in result["findings"]:
                section = text.split(f"\n### {item['title']}\n")[1].split("\n### ")[0]
                for field in (
                    "evidence",
                    "confidence_basis",
                    "remediation",
                    "may_not_apply",
                    "verify_change",
                    "unknown",
                ):
                    self.assertIn(item[field], section)
            for rule in result["unknown_controls"]:
                self.assertIn(f"- {RULES[rule][1]}\n", text)
        clean = evidence(True)
        clean["controls"] |= {"hsts": True, "referrer_policy": True}
        summary = report(clean)["executive_summary"]
        self.assertIn("does not show that the service is secure", str(summary))


class Removal(Home):
    """A person can always delete their own record, after saying so twice."""

    def reported(self):
        key = self.demo()
        workflow.write_report(key)
        return key

    def delete(self, key, digest, *flags, code=0):
        args = ("--confirm-delete", key, "--inventory-sha256", digest)
        actual, _, err = self.call("delete", key, *args, *flags)
        self.assertEqual(actual, code, err)

    def files(self, key):
        return {p.name: p.read_bytes() for p in workspace(key).iterdir()}

    def test_records_that_cannot_be_checked(self):
        def unsealed(folder):
            path = folder / "authorization.json"
            context = json.loads(path.read_bytes())
            del context["seal"], context["opened"]
            path.write_bytes(policy.encode(context))

        def garbled(folder):
            (folder / "authorization.json").write_text("{" + CANARY)

        def evidence_changed(folder):
            (folder / "evidence.json").write_text(CANARY)

        def reworded(folder):
            path = folder / "report.md"
            path.write_bytes(path.read_bytes() + b"Older wording")

        def incomplete(folder):
            (folder / "receipt.json").unlink()

        for change in (unsealed, garbled, evidence_changed, reworded, incomplete):
            with self.subTest(change=change.__name__):
                key = self.reported()
                ordinary = json.loads(self.call("retention", key)[1])
                self.assertIs(ordinary["verified"], True)
                change(workspace(key))
                before = self.files(key)
                err = self.refused("retention", key)
                self.assertIn(f"blackscope retention {key} --unverified", err)
                self.assertIn("--unverified", self.call("status", key)[1])
                code, out, err = self.call("retention", key, "--unverified")
                summary = json.loads(out)
                self.assertEqual(code, 0)
                self.assertIs(summary["verified"], False)
                self.assertEqual(summary["files"], sorted(before))
                self.assertIn("cannot check the content", err)
                digest = summary["inventory_sha256"]
                self.delete(key, digest, code=2)
                self.delete(key, ordinary["inventory_sha256"], "--unverified", code=2)
                self.assertEqual(self.files(key), before)
                self.delete(key, digest, "--unverified")
                self.assertEqual(self.files(key), {".retired": b""})

    def test_other_text_after_an_upgrade_blocks_approval_but_not_removal(self):
        key = self.reported()
        fingerprint = json.loads(self.call("status", key, "--json")[1])["records"][0][
            "report_sha256"
        ]
        category, title, _ = RULES["hsts"]
        with patch.dict(RULES, hsts=(category, title, "New advice.")):
            self.assertIn("report cannot be checked", self.call("status", key)[1])
            self.assertEqual(self.call("review", key)[0], 0)
            flags = ["--" + name.replace("_", "-") for name in ATTEST]
            err = self.refused(
                *("approve", key, "--rule", "hsts"),
                *("--report-sha256", fingerprint, *flags),
            )
            self.assertIn("an older version wrote it", err)
            self.refused("retention", key)
            out = self.call("retention", key, "--unverified")[1]
            self.delete(key, json.loads(out)["inventory_sha256"], "--unverified")

    def test_unverified_never_covers_the_wrong_record_or_unsafe_files(self):
        other = self.reported()
        for kind in ("wrong record", "extra", "link", "hard link", "mode", "folder"):
            with self.subTest(kind=kind):
                key = self.reported()
                folder, target = workspace(key), workspace(key) / "report.md"
                outside = self.home / kind
                outside.write_text("mine")
                outside.chmod(0o600)
                match kind:
                    case "wrong record":
                        source = workspace(other) / "authorization.json"
                        (folder / "authorization.json").write_bytes(source.read_bytes())
                    case "extra":
                        (folder / CANARY).touch(mode=0o600)
                    case "link":
                        target.unlink()
                        target.symlink_to(outside)
                    case "hard link":
                        target.unlink()
                        target.hardlink_to(outside)
                    case "mode":
                        target.chmod(0o644)
                    case "folder":
                        target.unlink()
                        target.mkdir()
                names = set(folder.iterdir())
                self.refused("retention", key, "--unverified")
                self.delete(key, "0" * 64, "--unverified", code=2)
                self.assertEqual(set(folder.iterdir()), names)
                self.assertEqual(outside.read_text(), "mine")

    def test_unverified_refuses_when_any_file_names_another_record(self):
        def cut(path):
            path.write_bytes(path.read_bytes()[:-20])

        def number(path):
            path.write_bytes(
                path.read_bytes().replace(b'"source"', b'"n": 3, "source"')
            )

        flags = ["--" + name.replace("_", "-") for name in ATTEST]

        def spaced(path):
            path.write_bytes(path.read_bytes().replace(b'_id": ', b'_id":\n\t'))

        def escaped(path):
            path.write_bytes(path.read_bytes().replace(b'_id"', b'_\\u0069d"'))

        for change in (spaced, escaped):
            with self.subTest(change=change.__name__):
                key, other = self.reported(), self.reported()
                path = workspace(key) / "authorization.json"
                path.write_bytes((workspace(other) / path.name).read_bytes())
                change(path)
                args = ("retention", key, "--unverified")
                self.assertIn("names another record", self.refused(*args))
        for change in (cut, number, Path.unlink):
            with self.subTest(change=change.__name__):
                key, other = self.reported(), self.reported()
                shutil.rmtree(workspace(key))
                workspace(other).rename(workspace(other).with_name(key))
                change(workspace(key) / "authorization.json")
                before = self.files(key)
                for extra in ([], ["--unidentified"]):
                    err = self.refused("retention", key, "--unverified", *extra)
                    self.assertIn("names another record", err)
                    self.assertNotIn(other, err)
                    self.delete(key, "0" * 64, "--unverified", *extra, code=2)
                self.assertNotIn("--unverified", self.call("status", key)[1])
                self.assertEqual(self.files(key), before)

        approved = self.reported()
        fingerprint = sha256(self.files(approved)["report.json"]).hexdigest()
        self.call(
            *("approve", approved, "--rule", "hsts"),
            *("--report-sha256", fingerprint, *flags),
        )
        for name, data in self.files(approved).items():
            with self.subTest(name=name):
                key = self.reported()
                folder = workspace(key)
                (folder / "tmpabcdefgh").write_bytes(data)
                (folder / "tmpabcdefgh").chmod(0o600)
                (folder / "authorization.json").write_text("{")
                args = ("retention", key, "--unverified")
                if name in ("receipt.json", "education.md"):
                    summary = json.loads(self.call(*args)[1])
                    self.assertNotIn("tmpabcdefgh", summary["named_by"])
                else:
                    self.assertIn("names another record", self.refused(*args))
                    place = data.index(approved.encode())
                    (folder / "tmpabcdefgh").write_bytes(data[: place + 9])
                    self.assertIn("names another record", self.refused(*args))

    def test_files_that_name_no_record_need_their_own_confirmation(self):
        key = self.reported()
        folder = workspace(key)
        for name in ("report.json", "report.md"):
            (folder / name).unlink()
        (folder / "evidence.json").write_text("{")
        (folder / "authorization.json").write_text("{" + CANARY)
        before = self.files(key)
        self.assertIn("--unverified --unidentified", self.refused("retention", key))
        self.assertIn("--unverified --unidentified", self.call("status", key)[1])
        err = self.refused("retention", key, "--unverified")
        for text in (*before, "None of them names a record", "--unidentified"):
            self.assertIn(text, err)
        code, out, err = self.call("retention", key, "--unverified", "--unidentified")
        summary = json.loads(out)
        self.assertEqual((code, summary["files"]), (0, sorted(before)))
        self.assertIs(summary["identified"], False)
        self.assertIn("Nothing in the folder says which record this is", err)
        self.assertNotIn("checked the ID", err)
        digest = summary["inventory_sha256"]
        self.delete(key, digest, code=2)
        self.delete(key, digest, "--unverified", code=2)
        self.assertEqual(self.files(key), before)
        self.delete(key, digest, "--unverified", "--unidentified")
        self.assertEqual(self.files(key), {".retired": b""})

    def test_the_message_names_only_files_that_were_found_to_match(self):
        key = self.reported()
        (workspace(key) / "authorization.json").write_text("{")
        _, out, err = self.call("retention", key, "--unverified")
        named = ["evidence.json", "report.json", "report.md"]
        self.assertEqual(json.loads(out)["named_by"], named)
        self.assertIn(f"This record's ID is in: {', '.join(named)}.", err)

    def test_an_id_is_found_across_read_boundaries(self):
        key = "a" * 32
        text = f'"assessment_id": "{key}"'.encode()
        for cut in range(len(text) + 1):
            data = b" " * (recovery.CHUNK - cut) + text + b" "
            args = "report.json", key
            self.assertTrue(recovery.names_record(io.BytesIO(data), *args))
            with self.assertRaises(policy.Denied):
                data = data.replace(b"a" * 32, b"a" * 31 + b"b")
                recovery.names_record(io.BytesIO(data), *args)

    def test_a_file_over_the_usual_size_can_be_deleted(self):
        key = self.reported()
        path = workspace(key) / "report.md"
        path.write_bytes(path.read_bytes() + b"note\n" * 14000)
        self.assertIn("--unverified", self.refused("retention", key))
        out = self.call("retention", key, "--unverified")[1]
        self.delete(key, json.loads(out)["inventory_sha256"], "--unverified")

    def test_a_record_that_checks_out_ignores_the_flag(self):
        key = self.reported()
        self.assertEqual(
            self.call("retention", key), self.call("retention", key, "--unverified")
        )


class Messages(Home):
    def test_every_refusal_has_its_own_explanation(self):
        found = set()
        for path in (ROOT / "blackscope").glob("*.py"):
            if path.stem in ("_workshop", "collection", "local_chat", "laboratory"):
                continue
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Call):
                    name = getattr(node.func, "id", "")
                    index = {"require": 1, "require_absent": 1, "Denied": 0}.get(name)
                    if index is not None and len(node.args) > index:
                        reason = node.args[index]
                        if isinstance(reason, ast.Constant):
                            found.add(reason.value)
                        elif isinstance(reason, ast.JoinedStr):
                            parts = [getattr(p, "value", "") for p in reason.values]
                            texts = [
                                "".join(p if type(p) is str else fill for p in parts)
                                for fill in ("F-0", "0")
                            ]
                            self.assertTrue(any(map(errors.guidance, texts)), texts)
        found.discard("Stopped")
        self.assertGreater(len(found), 40)
        self.assertEqual({r for r in found if errors.guidance(r) is None}, set())

    def test_a_refusal_keeps_its_explanation_after_the_delivery_note(self):
        delivery = local_chat.Delivery()
        for sent in (False, True):
            delivery.sent = sent
            for reason in ("Authorization revoked", local_chat.UNCHECKED):
                self.assertIsNotNone(errors.guidance(reason))
                self.assertEqual(
                    errors.guidance(delivery.after(reason)), errors.guidance(reason)
                )

    def test_bad_arguments_are_explained_without_repeating_them(self):
        key = self.demo()
        for args, words in (
            ((), "Choose a command"),
            ((CANARY,), "not a BlackScope command"),
            (("reprot",), "Did you mean: blackscope report"),
            (("review",), "also needs: id"),
            (("review", key, CANARY), "not recognized"),
            (("review", key, "--" + CANARY), "not recognized"),
            (("explain", key, "--provider", CANARY, "--rule", "x"), "not accepted"),
            (("explain", key, "--provider", "local", "--rule"), "--rule needs a value"),
            (("init",), "Choose one of: --demo"),
            (("init", "--demo", "--authorization", CANARY), "cannot be combined"),
        ):
            with self.subTest(args=args):
                self.assertIn(words, self.refused(*args))

    def test_bad_input_files_are_explained_by_field(self):
        path = self.home / f"{CANARY}.json"
        source = ROOT / "examples/synthetic_demo"
        good = json.loads((source / "authorization.json").read_text())
        live = good | {
            "assets": ["demo.example"],
            "activities": ["public-https-metadata"],
            "resource": "https://demo.example/",
        }

        def write(value):
            path.write_text(value if type(value) is str else json.dumps(value))
            path.chmod(0o600)

        for flag, value, words in (
            ("--authorization", "{", "JSON"),
            ("--authorization", [CANARY], "one JSON object"),
            ("--authorization", good | {CANARY: "x"}, "1 field(s)"),
            ("--authorization", live, "belongs only in a --live-authorization"),
            ("--authorization", good | {"owner": [CANARY]}, "Check this field: owner"),
            ("--authorization", good | {"assets": [CANARY]}, "field: assets"),
            ("--authorization", good | {"exclusions": CANARY}, "field: exclusions"),
            ("--authorization", good | {"starts": CANARY}, "field: starts"),
            (
                "--authorization",
                good | {"expires": good["starts"]},
                "outside the start",
            ),
            ("--live-authorization", good, "Missing fields: resource"),
            ("--live-authorization", live | {"resource": CANARY}, "home page"),
        ):
            with self.subTest(flag=flag, words=words):
                write(value)
                err = self.refused("init", flag, path)
                self.assertIn(words, err)
                self.assertIn("No record was created.", err)
        self.assertIn("does not exist", self.refused("init", "--authorization", CANARY))
        write(good)
        key = workflow.initialize(path)
        for value, words in (
            ({"asset": "workshop.example"}, "Missing fields: controls"),
            ({"asset": "workshop.example", "controls": {CANARY: True}}, "1 control"),
            ({"asset": CANARY, "controls": {"csp": True}}, "Check the asset name"),
            ({"asset": "a.example", "controls": {"csp": True}}, "does not list"),
        ):
            with self.subTest(words=words):
                write(value)
                err = self.refused("assess", key, "--snapshot", path)
                self.assertIn(words, err)
                self.assertIn("Nothing in the record was changed.", err)

    def test_state_explains_what_to_do(self):
        key = workflow.initialize()
        self.assertIn(f"blackscope assess {key}", self.refused("report", key))
        workflow.assess(key)
        self.assertIn("already has evidence", self.refused("assess", key))
        self.assertIn("no record with this ID", self.refused("review", "a" * 32))
        self.assertIn("no record with this ID", self.refused("compare", key, "a" * 32))
        later = workflow.initialize()
        self.assertIn(f"blackscope assess {later}", self.refused("compare", key, later))
        self.refused("status", CANARY)
        (workspace(later) / "tmpaaaaaaaa").touch(mode=0o600)
        self.assertIn(f"blackscope recover {later}", self.refused("retention", later))
        workflow.revoke(key)
        self.assertIn("already withdrawn", self.refused("revoke", key))
        self.assertIn("was withdrawn", self.refused("review", key))

    def test_spent_attempt_is_named_after_a_failed_request(self):
        grant = workflow.demo(policy.now()) | {
            "activities": ["public-https-metadata"],
            "resource": "https://demo.example/",
        }
        key = workflow.begin(grant, "https", policy.now())
        with (
            patch.object(system, "complete", return_value=True),
            patch.object(workflow, "collect", side_effect=ConnectionError(CANARY)),
        ):
            err = self.refused("collect", key, "--confirm-https")
        for words in ("attempt.json", "is used", "Do not try again"):
            self.assertIn(words, err)

    def test_withdrawal_during_approval_leaves_no_draft(self):
        key = self.demo()
        fingerprint = workflow.write_report(key)
        save = workflow.save

        def late(path, value):
            save(path, value)
            if path.name == "education.md":
                workflow.revoke(key)

        flags = ["--" + name.replace("_", "-") for name in ATTEST]
        with patch.object(workflow, "save", side_effect=late):
            err = self.refused(
                *("approve", key, "--rule", "hsts"),
                *("--report-sha256", fingerprint, *flags),
            )
        self.assertIn("Denied: Authorization revoked", err)
        names = {path.name for path in workspace(key).iterdir()}
        self.assertFalse(names & {"approval.json", "education.md"})
        self.assertEqual(self.call("retention", key)[0], 0)

    def test_faults_hide_details_and_use_their_own_exit_code(self):
        key = self.demo()
        with patch.object(workflow, "review", side_effect=KeyError(CANARY)):
            code, out, err = self.call("review", key)
        self.assertEqual((code, out), (3, ""))
        self.assertTrue(err.startswith("Failed: "))
        self.assertIn("KeyError", err)

    def test_other_modules_add_a_group_with_one_line(self):
        def register(commands):
            parser = commands.add_parser("findings", description="Track findings")
            nested = parser.add_subparsers(dest="action", required=True)
            nested.add_parser("list").set_defaults(run=lambda args: print("listed"))
            nested.add_parser("fail").set_defaults(
                run=lambda args: policy.require(False, "New reason")
            )

        entry = ("Track findings from elsewhere", "findings", register)
        with patch.object(cli, "EXTENSIONS", (entry,)):
            self.assertEqual(self.call("findings", "list"), (0, "listed\n", ""))
            err = self.refused("findings", "fail")
            self.assertTrue(err.startswith("Denied: New reason\n"), err)
            self.assertIn("Next: blackscope findings fail --help", err)
            self.refused("findings")
            self.assertIn("Track findings from elsewhere", self.help())

    def help(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["--help"])
        return out.getvalue()

    def test_help_lists_every_command_with_an_example(self):
        text = self.help()
        names = [name for _, group in cli.GROUPS for name in group]
        self.assertEqual(sorted(names), sorted(cli.COMMANDS))
        for name in names:
            self.assertRegex(text, rf"\n  {name} +\S.*\n +\$ blackscope {name}")


class Terminal(Home):
    def command(self, *args):
        return [sys.executable, "-B", "-m", "blackscope.cli", *args]

    def environment(self, **extra):
        env = {k: v for k, v in os.environ.items() if k != "NO_COLOR"}
        return env | {"TERM": "xterm", "PYTHONPATH": str(ROOT)} | extra

    def terminal(self, *args, both=False, **extra):
        """Run with stderr on a real terminal and stdout in a pipe or there too."""
        master, slave = pty.openpty()
        try:
            process = subprocess.Popen(
                self.command(*args),
                stdout=slave if both else subprocess.PIPE,
                stderr=slave,
                env=self.environment(**extra),
            )
            os.close(slave)
            text = b""
            while True:
                try:
                    part = os.read(master, 4096)
                except OSError:
                    break
                if not part:
                    break
                text += part
            out = process.communicate(timeout=30)[0]
        finally:
            os.close(master)
        return process.returncode, (out or b"").decode(), text.decode()

    @complete
    def test_progress_and_color_only_on_a_terminal(self):
        code, out, err = self.terminal("rehearse")
        self.assertEqual(code, 0)
        self.assertEqual(len(re.findall(r"\.\.\. ", err)), 3)
        self.assertIn("\x1b[", err)
        self.assertNotIn("\x1b", out)
        json.loads(out)
        for extra in ({"NO_COLOR": "1"}, {"TERM": "dumb"}):
            code, out, err = self.terminal("review", "x", **extra)
            self.assertEqual((code, out), (2, ""))
            self.assertNotIn("\x1b", err)
        done = subprocess.run(
            self.command("rehearse"), capture_output=True, env=self.environment()
        )
        self.assertEqual(done.returncode, 0)
        self.assertNotIn(b"... ", done.stderr)
        self.assertNotIn(b"Next:", done.stderr)
        self.assertNotIn(b"\x1b", done.stdout + done.stderr)

    @complete
    def test_a_person_gets_the_next_command_instead_of_json(self):
        code, _, text = self.terminal("rehearse", both=True)
        self.assertEqual(code, 0)
        self.assertNotIn("{", text)
        command = text[text.index("blackscope compare ") :].split()[1:4]
        self.assertEqual(self.call(*command)[0], 0)

    def test_findings_list_names_its_columns_for_people_only(self):
        for name in ("permission.json", "review.json"):
            (self.home / name).write_bytes(
                (ROOT / "examples/findings" / name).read_bytes()
            )
            (self.home / name).chmod(0o600)
        grant = ("--authorization", self.home / "permission.json")
        key = self.call("findings", "init", *grant)[1].strip()
        listing = ("findings", "list", key)
        self.assertNotIn("Item  ", self.terminal(*listing, both=True)[2])
        self.call("findings", "import", key, self.home / "review.json")
        text = self.terminal(*listing, both=True, NO_COLOR="1")[2].splitlines()
        self.assertTrue(text[0].startswith("Item  "), text)
        self.assertEqual(text[0].index("State"), text[2].index("external-report"))
        self.assertNotIn("Item  ", self.terminal(*listing)[1])

    def test_findings_list_uses_the_whole_line_before_shortening(self):
        grant = self.home / "permission.json"
        grant.write_bytes((ROOT / "examples/findings/permission.json").read_bytes())
        grant.chmod(0o600)
        key = self.call("findings", "init", "--authorization", grant)[1].strip()
        titles = [
            f"Members of a shared workspace can open another member's {thing} "
            "without being its owner"
            for thing in ("booking", "invoice", "\u4e88\u7d04" * 20)
        ]
        source = self.home / "input.json"
        findings = [
            {"source_id": f"EX-{n}", "title": title} for n, title in enumerate(titles)
        ]
        source.write_text(json.dumps(native(*findings)))
        source.chmod(0o600)
        self.assertEqual(self.call("findings", "import", key, source)[0], 0)
        listing = ("findings", "list", key)
        piped = self.call(*listing)[1].splitlines()
        marked = "".join(line[4:] for line in piped if line.startswith("  | "))
        for title in titles:
            self.assertIn(title.replace(" ", ""), marked.replace(" ", ""))
        for columns, whole in ((80, False), (200, True)):
            text = self.terminal(*listing, both=True, COLUMNS=str(columns))[2]
            shown = [line for line in text.splitlines()[2:] if line.startswith("  | ")]
            self.assertEqual(len(set(shown)), 3, shown)
            for line in shown:
                self.assertLess(findings_cli._wide(line), columns)
                self.assertEqual(line.endswith("..."), not whole)
                if not whole:
                    self.assertGreater(findings_cli._wide(line), columns - 6)

    def test_help_that_cannot_be_delivered_is_a_lost_result(self):
        for args in (["--help"], ["--version"], ["findings", "list", "--help"]):
            with self.subTest(args=args), systems.full() as full:
                done = subprocess.run(
                    self.command(*args),
                    stdout=full,
                    stderr=subprocess.PIPE,
                    env=self.environment(),
                )
                self.assertEqual(done.returncode, 3)
                self.assertIn(b"could not be written", done.stderr)
                self.assertNotIn(b"Exception", done.stderr)

    def test_ctrl_c_while_starting_prints_no_traceback(self):
        (self.home / "difflib.py").write_text(
            "import os, signal, time\n"
            "os.kill(os.getpid(), signal.SIGINT)\n"
            "time.sleep(5)\n"
        )
        done = subprocess.run(
            self.command("status"),
            capture_output=True,
            env=self.environment(PYTHONPATH=f"{self.home}:{ROOT}"),
            timeout=30,
        )
        self.assertEqual((done.returncode, done.stderr), (-signal.SIGINT, b""))

    def test_lost_result_is_reported_and_can_be_found_again(self):
        key = self.demo()
        with systems.full() as full:
            done = subprocess.run(
                self.command("report", key),
                stdout=full,
                stderr=subprocess.PIPE,
                env=self.environment(),
            )
        self.assertEqual(done.returncode, 3)
        self.assertIn(b"report.json, report.md", done.stderr)
        self.assertNotIn(b"Exception", done.stderr)
        saved = (workspace(key) / "report.json").read_bytes()
        self.assertIn(sha256(saved).hexdigest(), self.call("status", key)[1])

    def test_missing_streams(self):
        for redirect, code in ((">&-", 3), ("2>&-", 0)):
            done = subprocess.run(
                ["/bin/sh", "-c", f'"$@" {redirect}', "sh"]
                + self.command("status", "--json"),
                capture_output=True,
                env=self.environment(),
            )
            self.assertEqual(done.returncode, code, done.stderr)


class Doctor(Home):
    @complete
    def test_names_the_affected_features(self):
        done = SimpleNamespace(returncode=1, stdout=b"")
        with patch.object(doctor.subprocess, "run", return_value=done):
            code, out, _ = self.call("doctor", "--json")
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(
            data["features"],
            {"all private records": True, "rehearse": False, "collect": True},
        )
        self.assertFalse((self.home / ".blackscope").exists())

    def test_home_and_space(self):
        def failed():
            code, out, _ = self.call("doctor", "--json")
            self.assertEqual(code, 1)
            return [c["name"] for c in json.loads(out)["checks"] if not c["passed"]]

        self.home.chmod(0o777)
        self.assertEqual(failed(), ["Home folder permissions"])
        self.home.chmod(0o700)
        (self.home / ".blackscope").mkdir(mode=0o755)
        self.assertEqual(failed(), ["Home folder permissions"])
        (self.home / ".blackscope").chmod(0o700)
        full = SimpleNamespace(f_bavail=1, f_frsize=4096, f_files=0, f_favail=0)
        with patch.object(doctor.os, "statvfs", return_value=full):
            self.assertEqual(failed(), ["Free disk space"])

    def test_this_computer(self):
        code, out, _ = self.call("doctor")
        self.assertEqual(code, 0, out)
        self.assertIn("Ready: check, paste, again and all private records", out)
        self.assertNotIn("FIX", out)
        self.assertEqual("Ready: rehearse" in out, systems.COMPLETE)
        self.assertEqual(
            "rehearse and collect work only on" in out, not systems.COMPLETE
        )

    def test_a_system_without_rehearse_is_ready_for_the_rest(self):
        for name in system.SUPPORTED[1:]:
            with self.subTest(name=name), patch.object(system, "name", lambda: name):
                code, out, _ = self.call("doctor", "--json")
                data = json.loads(out)
                self.assertEqual(code, 0, out)
                self.assertEqual(
                    data["features"],
                    {"all private records": True, "rehearse": False, "collect": False},
                )
                self.assertEqual(data["not_on_this_system"], ["rehearse", "collect"])
        with patch.object(system, "name", lambda: ("darwin", "x86_64")):
            code, out, _ = self.call("doctor")
        self.assertEqual(code, 1)
        self.assertIn("FIX  Supported system: darwin x86_64", out)


if __name__ == "__main__":
    unittest.main()
