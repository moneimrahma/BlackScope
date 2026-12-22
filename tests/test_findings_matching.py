import json
import unittest
from hashlib import sha256
from itertools import count

from blackscope.findings_checks import view
from blackscope.findings_dedup import Matcher, suspected
from blackscope.findings_import import read
from blackscope.findings_state import EVENT, Record

KEY = "0" * 32


def native(*findings, name="Example Review"):
    base = {
        "source_id": "EX-1",
        "title": "Title",
        "category": "access-control",
        "component": "billing",
        "severity": "low",
        "description": "",
        "evidence": [],
        "remediation": "",
    }
    return {
        "schema": "blackscope-findings/1",
        "source": {"name": name, "version": "1", "prepared": "2026-01-05"},
        "findings": [base | finding for finding in findings],
    }


def result(rule="rule-a", uri="src/a.py", line=1, **extra):
    record = {"ruleId": rule, "message": {"text": "Message"}, **extra}
    if uri is not None:
        record["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        ]
    return record


def sarif(*runs, name="Example Analyzer", version="1"):
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": name, "version": version}},
                "results": list(results),
            }
            for results in runs
        ],
    }


class Imported(unittest.TestCase):
    def setUp(self):
        self.record = Record(KEY)
        self.numbers = count()

    def load(self, document):
        parsed = read(json.dumps(document).encode())
        findings = parsed.pop("findings")
        sequence = self.record.sequence + 1
        ids = Matcher(KEY, self.record.items, sequence).assign(findings)
        event = {
            "schema": EVENT,
            "record_id": KEY,
            "sequence": sequence,
            "previous": self.record.previous,
            "at": "2026-01-05T00:00:00Z",
            "action": "import",
            "source": parsed,
            "findings": findings,
            "items": ids,
        }
        fingerprint = sha256(str(next(self.numbers)).encode()).hexdigest()
        self.record.apply(event, fingerprint)
        return ids

    def pairs(self):
        found, truncated = suspected(self.record.items, self.record.distinct)
        self.assertFalse(truncated)
        return {tuple(pair["items"]): pair["reasons"] for pair in found}

    def assert_pair(self, first, second, reason):
        self.assertNotEqual(first, second)
        self.assertIn(reason, self.pairs().get(tuple(sorted((first, second))), []))


class Matching(Imported):
    def test_native_identity(self):
        first, same, other_component, other_id = self.load(
            native(
                {},
                {"category": "Access Control", "title": "Reworded"},
                {"component": "accounts"},
                {"source_id": "EX-2"},
            )
        )
        self.assertEqual(first, same)
        self.assertEqual(len({first, other_component, other_id}), 3)
        self.assertEqual(len(self.record.items[first]["occurrences"]), 2)
        self.assert_pair(first, other_component, "same-source-id")
        self.assertEqual(len(self.pairs()), 1)

    def test_native_separated_items_stay_separate(self):
        first, second = self.load(native({}, {"source_id": "EX-2"}))
        self.assertEqual(self.pairs(), {})
        again, third = self.load(native({}, {"source_id": "EX-3"}))
        self.assertEqual(again, first)
        self.assert_pair(second, third, "same-category-and-component")
        self.assertEqual(len(self.pairs()), 1)

    def test_items_apart_stay_apart_despite_a_later_partial_fingerprint(self):
        one, two = ({"partialFingerprints": {"line": value}} for value in "12")
        items = self.load(sarif([result(**one), result(line=9, **two)]))
        self.assertEqual(self.pairs(), {})
        again = self.load(sarif([result(**two), result(line=9, **two)]))
        self.assertEqual(again, items)
        self.assertEqual(self.pairs(), {})
        (third,) = self.load(sarif([result(line=20, **two)]))
        for item in items:
            self.assert_pair(item, third, "same-partial-fingerprint")
        self.assertEqual(len(self.pairs()), 2)

    def test_native_shared_evidence_is_suspected_in_one_file(self):
        proof = {"reference": "notes/1.txt", "kind": "document"}
        blank = {"reference": " ", "kind": "document"}
        first, second, _, _ = self.load(
            native(
                {"evidence": [proof]},
                {"source_id": "EX-2", "evidence": [proof]},
                {"source_id": "EX-3", "evidence": [blank]},
                {"source_id": "EX-4", "evidence": [blank]},
            )
        )
        self.assert_pair(first, second, "shared-evidence")
        self.assertEqual(len(self.pairs()), 1)

    def test_sources_never_collapse_and_know_no_synonyms(self):
        (first,) = self.load(native({}))
        (second,) = self.load(native({}, name="Second Review"))
        (third,) = self.load(sarif([result("Access_Control", "billing")]))
        self.load(native({"category": "authorization"}, name="Third Review"))
        self.assertEqual(len({first, second, third}), 3)
        for pair in ((first, second), (first, third), (second, third)):
            self.assert_pair(*pair, "same-category-and-component")
        self.assertEqual(len(self.pairs()), 3)

    def test_same_location_collapses_and_other_rules_do_not(self):
        first, same, rule, component = self.load(
            sarif([result(), result(), result("rule-b"), result(uri="src/b.py")])
        )
        self.assertEqual(first, same)
        self.assertEqual(len({first, rule, component}), 3)
        self.assertEqual(self.pairs(), {})
        self.assertEqual(self.load(sarif([result()], version="2")), [first])

    def test_moved_location_between_runs_only(self):
        first, second = self.load(sarif([result(), result(line=9)]))
        self.assertEqual(self.pairs(), {})
        again, third = self.load(sarif([result(), result(line=20)]))
        self.assertEqual(again, first)
        self.assert_pair(second, third, "same-rule-different-location")
        self.assertEqual(len(self.pairs()), 1)

    def test_two_runs_of_one_file_are_compared_as_runs(self):
        first, second = self.load(sarif([result()], [result(line=2)]))
        self.assert_pair(first, second, "same-rule-different-location")

    def test_fingerprints(self):
        prints = {"fingerprints": {"v1": "abc"}}
        (first,) = self.load(sarif([result(**prints)]))
        moved, other_rule = self.load(
            sarif([result(line=9, **prints), result("rule-b", line=9, **prints)])
        )
        self.assertEqual(moved, first)
        self.assert_pair(first, other_rule, "same-fingerprint-different-rule")
        self.load(sarif([result("rule-c", "x.py", **prints)], name="Other Tool"))
        self.assertEqual(len(self.pairs()), 1)

    def test_one_fingerprint_twice_in_a_run_is_suspected(self):
        prints = {"fingerprints": {"v1": "abc"}}
        first, second = self.load(sarif([result(**prints), result(line=9, **prints)]))
        self.assert_pair(first, second, "same-fingerprint-different-location")
        (first,) = self.load(sarif([result(uri="src/z.py", fingerprints={"v1": "z"})]))
        prints = {"fingerprints": {"v1": "z"}}
        found = [
            result(uri="src/z.py", **prints),
            result(uri="src/z.py", line=9, **prints),
        ]
        for results in (found, found[::-1]):
            again = self.load(sarif(results))
            self.assertIn(first, again)
            self.assertEqual(len(set(again)), 2)

    def test_competing_fingerprint_matches_do_not_depend_on_order(self):
        prints = {"fingerprints": {"v1": "abc"}}
        for lines in ((5, 6), (6, 5)):
            self.record = Record(KEY)
            (first,) = self.load(sarif([result(**prints)]))
            later = self.load(sarif([result(line=n, **prints) for n in lines]))
            self.assertEqual(len({first, *later}), 3)
            self.assertEqual(len(self.pairs()), 3)

    def test_conflicting_or_partial_fingerprints_are_suspected(self):
        first, second = self.load(
            sarif(
                [
                    result(fingerprints={"v1": "abc"}),
                    result(fingerprints={"v1": "xyz"}),
                ]
            )
        )
        self.assert_pair(first, second, "same-location-different-fingerprint")
        self.record = Record(KEY)
        partial = {"partialFingerprints": {"line": "abc"}}
        first, second = self.load(sarif([result(**partial), result(line=9, **partial)]))
        self.assert_pair(first, second, "same-partial-fingerprint")

    def test_redacted_matches_are_at_most_suspected(self):
        def mail(name):
            return native({"component": f"{name}@mail.example"})

        first = self.load(mail("one"))
        second = self.load(mail("two"))
        self.assert_pair(*first, *second, "redacted-match")
        literal = self.load(native({"component": "[redacted:email]"}))
        self.assertNotIn(literal[0], (*first, *second))
        self.assertNotIn(self.load(mail("six"))[0], literal)
        self.record = Record(KEY)
        one, two = (
            result(uri=f"{name}@mail.example/x", fingerprints={"v1": "a@mail.example"})
            for name in ("one", "two")
        )
        first, second = self.load(sarif([one, two]))
        self.assert_pair(first, second, "redacted-match")

    def test_redacted_messages_without_a_location_never_collapse(self):
        def exposed(name):
            message = {"text": f"Account {name}@mail.example exposed"}
            return result(uri=None) | {"message": message}

        first, second = self.load(sarif([exposed("a"), exposed("b")]))
        self.assert_pair(first, second, "redacted-match")
        located = [result(message=exposed(name)["message"]) for name in ("a", "b")]
        self.assertEqual(len(set(self.load(sarif(located)))), 1)

    def test_remote_locations_are_dropped_and_never_matched(self):
        first, second = self.load(
            sarif(
                [
                    result(uri="https://one.example/a"),
                    result(uri="//two.example/a"),
                ]
            )
        )
        self.assertNotEqual(first, second)
        shown = view(self.record, first)
        self.assertNotIn("one.example", json.dumps(self.record.items))
        self.assertIsNone(shown["component"])
        self.assertFalse(shown["evidence"][0]["held"])

    def test_ids_are_scoped_and_built_from_sanitized_text(self):
        document = native({"component": "one@mail.example"})
        parsed = read(json.dumps(document).encode())["findings"]
        other = json.loads(json.dumps(document).replace("one@", "two@"))
        second = read(json.dumps(other).encode())["findings"]
        ids = [Matcher(KEY, {}, 1).assign(found) for found in (parsed, second)]
        self.assertEqual(*ids)
        self.assertNotEqual(ids[0], Matcher("1" * 32, {}, 1).assign(parsed))

    def test_pair_output_is_bounded(self):
        self.load(native(*({"source_id": f"A-{n}"} for n in range(300))))
        self.load(native(*({"source_id": f"B-{n}"} for n in range(300))))
        found, truncated = suspected(self.record.items, [])
        self.assertTrue(truncated)
        self.assertEqual(len(found), 10000)


class Severity(unittest.TestCase):
    def severity(self, default=None, **extra):
        document = sarif([result(**extra)])
        if default:
            document["runs"][0]["tool"]["driver"]["rules"] = [
                {"id": "rule-a", "defaultConfiguration": {"level": default}}
            ]
        return read(json.dumps(document).encode())["findings"][0]

    def test_level_kind_and_rule_default(self):
        for expected, default, extra in (
            ("high", None, {"level": "error"}),
            ("medium", None, {}),
            ("low", "note", {}),
            ("high", "note", {"level": "error"}),
            ("informational", "error", {"kind": "pass"}),
            ("high", "error", {"kind": "fail"}),
        ):
            with self.subTest(extra=extra, default=default):
                self.assertEqual(self.severity(default, **extra)["severity"], expected)

    def test_suppressions_and_baseline(self):
        for expected, extra in (
            ({"suppressed": True}, {"suppressions": [{"kind": "external"}]}),
            ({}, {"suppressions": []}),
            (
                {},
                {"suppressions": [{"status": "accepted"}, {"status": "underReview"}]},
            ),
            ({}, {"suppressions": [{"status": "rejected"}]}),
            ({"absent": True}, {"baselineState": "absent"}),
            ({}, {"baselineState": "unchanged"}),
        ):
            with self.subTest(extra=extra):
                self.assertEqual(self.severity(**extra)["claims"], expected)


class Evidence(Imported):
    def checks(self, **finding):
        self.record = Record(KEY)
        (item,) = self.load(native(finding))
        return set(view(self.record, item)["checks"])

    def test_checks(self):
        good = {"reference": "notes/1.txt", "kind": "document"}
        blank = good | {"reference": " "}
        control = good | {"reference": "notes\u0007.txt"}
        claims = {"verified": True}
        self.assertEqual(self.checks(), {"no-evidence"})
        self.assertEqual(self.checks(severity="high", evidence=[good]), set())
        self.assertEqual(
            self.checks(severity="critical", claims=claims),
            {"no-evidence", "claim-without-evidence", "severity-without-evidence"},
        )
        for broken in (blank, control):
            self.assertEqual(
                self.checks(severity="high", claims=claims, evidence=[broken]),
                {
                    "reference-malformed",
                    "claim-without-evidence",
                    "severity-without-evidence",
                },
            )
        self.assertEqual(
            self.checks(severity="high", evidence=[good | {"sha256": "abc"}]),
            {"digest-malformed"},
        )
        self.assertEqual(
            self.checks(
                evidence=[good | {"sha256": "a" * 64}, good | {"sha256": "A" * 64}]
            ),
            set(),
        )
        self.assertEqual(
            self.checks(
                evidence=[good | {"sha256": "a" * 64}, good | {"sha256": "b" * 64}]
            ),
            {"reference-digest-conflict"},
        )
        for name in ("verified", "fixed"):
            self.assertEqual(
                self.checks(
                    evidence=[good], claims={name: True, "false_positive": True}
                ),
                {"contradictory-claims"},
            )
        self.assertEqual(
            self.checks(evidence=[good], claims={"verified": True, "fixed": True}),
            set(),
        )

    def test_duplicate_differences_are_conflicts(self):
        good = {"reference": "notes/1.txt", "kind": "document"}
        first, _ = self.load(
            native(
                {"claims": {"verified": True}, "evidence": [good]},
                {"claims": {"false_positive": True}, "severity": "high"},
            )
        )
        shown = view(self.record, first)
        self.assertEqual(shown["checks"], [])
        self.assertEqual(shown["conflicts"], ["severity", "source-claims"])
        self.assertEqual(shown["severity"], "high")
        self.assertEqual(shown["state"], "external-report")


if __name__ == "__main__":
    unittest.main()
