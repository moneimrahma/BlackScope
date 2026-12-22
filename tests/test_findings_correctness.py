import errno
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from blackscope import cli, findings_store, storage
from blackscope.findings_dedup import suspected
from blackscope.findings_import import remote
from blackscope.policy import Denied
from tests.test_findings import Findings
from tests.test_findings_matching import Imported, native, result, sarif

# The fixture blocks new processes. Only the second command may start one.
POPEN = subprocess.Popen


def prints(value):
    return {"fingerprints": {"k": value}}


def words(text="Weak key {0}", **extra):
    return {"ruleId": "rule-a", "message": {"text": text, **extra}}


class Matching(Imported):
    def test_items_kept_apart_stay_apart_for_every_reason(self):
        proof = [{"reference": name, "kind": "document"} for name in ("x", "y")]
        partial = [{"partialFingerprints": {"h": value}} for value in "12"]
        for first, second in (
            (
                sarif([result(line=10, **prints("a")), result(line=20, **prints("b"))]),
                sarif([result(line=20, **prints("a")), result(line=30, **prints("b"))]),
            ),
            (
                sarif([result(line=1, **partial[0]), result(line=2, **partial[1])]),
                sarif([result(line=1, **partial[1])]),
            ),
            (
                native(
                    {"evidence": proof[:1]},
                    {"source_id": "EX-2", "evidence": proof[1:]},
                ),
                native({"evidence": proof[1:]}),
            ),
        ):
            with self.subTest(second=second):
                self.setUp()
                self.assertEqual(len(set(self.load(first))), 2)
                self.assertEqual(self.pairs(), {})
                self.load(second)
                self.assertEqual(len(self.record.items), 2)
                self.assertEqual(self.pairs(), {})

    def test_items_linked_inside_a_file_stay_suspected(self):
        document = sarif([result(**prints("a")), result(line=9, **prints("a"))])
        first, second = self.load(document)
        self.load(sarif([result(uri="src/other.py")]))
        self.assert_pair(first, second, "same-fingerprint-different-location")

    def test_two_tools_in_one_file_are_still_compared(self):
        document = sarif([result(line=1)])
        document["runs"] += sarif([result(line=2)], name="Other Tool")["runs"]
        for _ in range(2):
            first, second = self.load(document)
            self.assert_pair(first, second, "same-category-and-component")

    def test_a_marked_duplicate_does_not_link_what_a_source_kept_apart(self):
        first, second = self.load(native({}, {"source_id": "EX-2"}))
        (other,) = self.load(native({"source_id": "EX-3"}))
        self.assertEqual(len(self.pairs()), 2)
        self.record.items[other].update(state="duplicate", duplicate_of=first)
        self.assertEqual(self.pairs(), {})

    def test_results_without_a_location_need_equal_details(self):
        def place(**fields):
            return words("Same") | {"locations": [fields]}

        for one, two in (
            (words(arguments=["alpha"]), words(arguments=["beta"])),
            (words(id="a"), words(id="b")),
            (
                place(physicalLocation={"artifactLocation": {"index": 0}}),
                place(physicalLocation={"artifactLocation": {"index": 1}}),
            ),
            (
                place(logicalLocations=[{"name": "f"}]),
                place(logicalLocations=[{"name": "g"}]),
            ),
        ):
            with self.subTest(one=one):
                self.setUp()
                first, second = self.load(sarif([one, two]))
                self.assert_pair(first, second, "same-message-without-location")
                self.assertEqual(
                    self.load(sarif([one, two, one])), [first, second, first]
                )
        self.setUp()
        one, two = (words(arguments=[f"{n}@mail.example"]) for n in ("a", "b"))
        first, second = self.load(sarif([one, two]))
        self.assert_pair(first, second, "redacted-match")
        self.assertNotIn("mail.example", json.dumps(self.record.items))

    def test_details_that_vary_between_runs_do_not_matter(self):
        one, two = (words() | {"rank": n, "provenance": {"n": n}} for n in (1.5, 2.5))
        first, second = self.load(sarif([one, two]))
        self.assertEqual(first, second)
        shown = [result(rank=1.5), result(properties={"a": 1})]
        self.assertEqual(len(set(self.load(sarif(shown)))), 1)

    def test_one_fingerprint_at_one_place_is_exact_whatever_the_component(self):
        def named(name, line=1):
            found = result(line=line, **prints("a"))
            found["locations"][0]["logicalLocations"] = [{"fullyQualifiedName": name}]
            return found

        first, second = self.load(sarif([named("f"), named("g")]))
        self.assertEqual(first, second)
        self.setUp()
        plain = [words(text) | prints("a") for text in ("3 hits", "4 hits")]
        self.assertEqual(len(set(self.load(sarif(plain)))), 1)
        self.setUp()
        self.assertEqual(len(set(self.load(sarif([named("f"), named("g", 2)])))), 2)

    def test_volatile_fields_do_not_make_a_new_result(self):
        def found(n):
            name = {"fullyQualifiedName": "f", "name": f"f{n}", "index": n}
            place = {"id": n, "logicalLocations": [name | {"parentIndex": n}]}
            message = {"text": "Same", "markdown": f"*{n}*", "arguments": ["a"]}
            return {
                "ruleId": "rule-a",
                "message": message,
                "locations": [place | {"properties": {"n": n}}],
                "guid": f"g-{n}",
                "correlationGuid": f"c-{n}",
                "properties": {"time": n + 0.5},
                "rank": n + 0.5,
            }

        first, second = self.load(sarif([found(1), found(2)]))
        self.assertEqual(first, second)
        self.assertEqual(self.load(sarif([found(3)])), [first])
        self.assertEqual(self.pairs(), {})

    def test_settled_items_do_not_hide_new_pairs(self):
        proof = [{"reference": "shared", "kind": "document"}]
        many = [{"source_id": f"A-{n}", "evidence": proof} for n in range(700)]
        for state, others in (
            ("false-positive", {}),
            ("closed", {}),
            ("duplicate", {"duplicate_of": None}),
        ):
            with self.subTest(state=state):
                self.setUp()
                old = self.load(native(*many))
                for key in old[1:] if others else old:
                    self.record.items[key]["state"] = state
                    if others:
                        self.record.items[key]["duplicate_of"] = old[0]
                new = {"category": "zz", "component": "q"}
                (first,) = self.load(native(new, name="One"))
                (second,) = self.load(native(new, name="Two"))
                self.assert_pair(first, second, "same-category-and-component")
                self.assertFalse(suspected(self.record.items, self.record.distinct)[1])

    def test_settled_items_of_two_sources_cost_no_work(self):
        many = [{"source_id": f"A-{n}"} for n in range(500)]
        for name in ("One", "Two"):
            for key in self.load(native(*many, name=name)):
                self.record.items[key]["state"] = "false-positive"
        (new,) = self.load(native({"source_id": "B"}, name="Two"))
        found, truncated = suspected(self.record.items, self.record.distinct)
        self.assertFalse(truncated)
        self.assertEqual(len(found), 1000)
        self.assertTrue(all(new in pair["items"] for pair in found))

    def test_a_reopened_item_is_compared_again(self):
        proof = [{"reference": "shared", "kind": "document"}]
        items = self.load(
            native({"evidence": proof}, {"source_id": "EX-2", "evidence": proof})
        )
        items += self.load(native({}, name="Other"))
        for key in items:
            self.record.items[key]["state"] = "closed"
        self.assertEqual(self.pairs(), {})
        self.record.items[items[0]]["state"] = "confirmed"
        self.assertEqual(
            set(self.pairs()), {tuple(sorted((items[0], key))) for key in items[1:]}
        )

    def test_decided_pairs_do_not_hide_new_ones(self):
        proof = [{"reference": "shared", "kind": "document"}]
        many = [{"source_id": f"A-{n}", "evidence": proof} for n in range(640)]
        self.record.distinct.append(self.load(native(*many)))
        first, second = self.load(
            native(
                {"source_id": "B-1", "component": "x", "evidence": proof},
                {"source_id": "B-2", "component": "x", "evidence": proof},
            )
        )
        self.assertEqual(list(self.pairs()), [tuple(sorted((first, second)))])
        (late,) = self.load(native({"source_id": "A-new", "evidence": proof}))
        found, truncated = suspected(self.record.items, self.record.distinct)
        self.assertFalse(truncated)
        self.assertEqual(sum(late in pair["items"] for pair in found), 640)


class Rules(Imported):
    def found(self, change, *rules, extensions=None):
        document = sarif([result() | change])
        tool = document["runs"][0]["tool"]
        if rules:
            tool["driver"]["rules"] = list(rules)
        if extensions is not None:
            tool["extensions"] = extensions
        self.setUp()
        (key,) = self.load(document)
        shown = self.record.items[key]["occurrences"][0]
        unresolved = self.record.imports[0]["ignored"]["unresolved_rules"]
        return shown["title"], shown["severity"], unresolved

    def rule(self, name, level, title):
        return {
            "id": name,
            "shortDescription": {"text": title},
            "defaultConfiguration": {"level": level},
        }

    def test_rules_come_from_the_component_a_result_names(self):
        driver = self.rule("other", "note", "Driver rule")
        pack = {
            "name": "pack",
            "guid": "g",
            "rules": [self.rule("rule-a", "error", "Pack")],
        }
        right, default = ("Pack", "high", 0), ("rule-a", "medium", 1)

        def point(at=0, **component):
            return {"rule": {"index": at, "toolComponent": component}}

        for expected, change in (
            (right, point(index=0)),
            (right, point(name="pack")),
            (right, point(guid="g", index=0)),
            (right, point(-1, index=0)),
            (default, point(index=3)),
            (default, point(index="0")),
            (default, point(name="missing")),
            (default, point()),
            (default, {"ruleIndex": 0}),
            (default, {"ruleIndex": 7}),
        ):
            for rules in ((driver,), ()):
                with self.subTest(change=change, rules=len(rules)):
                    found = self.found(change, *rules, extensions=[pack])
                    self.assertEqual(found, expected)
        many = [{"name": f"empty-{n}"} for n in range(60)]
        found = self.found(point(name="pack"), extensions=[*many, pack])
        self.assertEqual(found, right)
        wrong = pack | {"rules": [self.rule("other", "error", "Not this one")]}
        self.assertEqual(self.found(point(index=0), extensions=[wrong]), default)

    def test_a_refusal_names_the_extension_counted_from_one(self):
        with self.assertRaisesRegex(Denied, "Run 1, extension 2, rule 1: "):
            self.found({}, extensions=[{"name": "a"}, {"rules": [{"id": 5}]}])

    def test_the_rule_id_wins_over_a_wrong_index(self):
        rules = self.rule("rule-a", "note", "A"), self.rule("rule-b", "error", "B")
        self.assertEqual(self.found({"ruleIndex": 1}, *rules), ("A", "low", 0))
        self.assertEqual(self.found({"ruleIndex": 0}, *rules), ("A", "low", 0))

    def test_rules_that_share_an_id(self):
        rules = self.rule("rule-a", "note", "One"), self.rule("rule-a", "error", "Two")
        self.assertEqual(self.found({"ruleIndex": 1}, *rules), ("Two", "high", 0))
        self.assertEqual(self.found({}, *rules), ("rule-a", "medium", 1))

    def test_a_result_without_any_rule_is_kept_and_never_merged(self):
        found = [result(), result()]
        for entry in found:
            del entry["ruleId"]
        first, second = self.load(sarif(found))
        self.assertNotEqual(first, second)
        self.assertEqual(
            self.record.items[first]["occurrences"][0]["severity"], "medium"
        )

    def test_windows_device_paths_to_other_hosts_are_refused(self):
        for uri in (
            "\\??\\UNC\\evil.example\\share\\a",
            "/??/UNC/evil.example/a",
            "\\GLOBAL??\\UNC\\evil.example\\a",
            "\\DosDevices\\UNC\\evil.example\\a",
            "\\Device\\Mup\\evil.example\\a",
            "\\\\?\\UNC\\evil.example\\a",
            "%5C??%5CUNC%5Cevil.example",
        ):
            with self.subTest(uri=uri):
                self.assertTrue(remote(uri))
        self.assertFalse(remote("/device/driver.c"))


class History(Findings):
    def test_a_shortened_history_is_refused(self):
        def closed():
            (item,) = self.start(native({}))
            self.act("confirm", item, evidence=["a"])
            self.act("claim-fixed", item, by="Bo Kim")
            self.act("close", item, by="Cy Fox", evidence=["b"])
            return item

        head = "findings-head.json"
        events = [f"findings-event-00000{n}.json" for n in (1, 2, 3, 4)]
        for lost in (
            [*events[1:], head],
            [*events, head],
            [head],
            events[1:],
            events,
            events[3:],
        ):
            with self.subTest(lost=lost):
                item = closed()
                for name in lost:
                    (self.folder / name).unlink()
                before = self.bytes()
                self.denied("status", self.key)
                self.denied("reject", self.key, item, "--by", "A", "--reason", "x")
                self.denied("import", self.key, self.private(native({})))
                self.assertEqual(self.bytes(), before)

    def test_a_new_record_has_a_head_and_an_unfinished_one_can_be_deleted(self):
        self.start()
        self.assertTrue((self.folder / "findings-head.json").exists())
        self.assertEqual(self.ok("status", self.key)["items"], 0)
        grant = self.private(self.grant, "permission")
        root = self.folder.parent
        known = set(root.iterdir())
        for broken in ("findings_store.commit", "workflow.save", "storage.os.link"):
            with patch(f"blackscope.{broken}", side_effect=OSError):
                self.denied("init", "--authorization", grant)
            self.assertEqual(set(root.iterdir()), known)
        (self.folder / "findings-head.json").unlink()
        self.denied("status", self.key)
        code, out, _ = self.raw("retention", self.key)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["files"], ["authorization.json"])

    def test_recovery_removes_only_a_record_that_never_had_a_permission(self):
        self.start()
        (self.folder / "authorization.json").unlink()
        view = json.loads(self.raw("status", self.key, "--json")[1])["records"][0]
        self.assertEqual(view["condition"], "interrupted")
        for lost in ("findings-event-000001.json", "findings-head.json"):
            with self.subTest(lost=lost):
                self.start(native({}))
                (self.folder / "authorization.json").unlink()
                (self.folder / lost).unlink()
                before = self.bytes()
                _, out, _ = self.raw("status", self.key, "--json")
                view = json.loads(out)["records"][0]
                self.assertEqual(view["condition"], "damaged")
                self.assertEqual(self.raw("recover", self.key)[0], 2)
                self.assertEqual(self.bytes(), before)

    def test_a_full_disk_after_the_change_does_not_report_a_failure(self):
        (item,) = self.start(native({}))
        commit = findings_store.commit

        def full(folder, name, data, partial):
            if name == findings_store.HEAD:
                raise OSError(errno.ENOSPC, "full")
            commit(folder, name, data, partial)

        with patch("blackscope.findings_store.commit", side_effect=full):
            self.act("confirm", item, evidence=["a"])
        self.assertEqual(self.state(item), "confirmed")
        self.act("claim-fixed", item)

        def broken(folder, name, data, partial):
            commit(folder, name, data, partial)
            raise OSError(errno.EIO, "broken")

        with patch("blackscope.findings_store.commit", side_effect=broken):
            code, out, err = self.raw(
                "findings", "reopen", self.key, item, "--by", "A", "--reason", "x"
            )
        self.assertEqual((code, out), (2, ""))
        self.assertIn("The change was saved", err)
        self.assertIn("Saved before it stopped: findings-event-", err)
        self.assertIn("Do not repeat the command", err)
        self.assertNotIn("Nothing in the record was changed", err)
        self.assertEqual(self.state(item), "confirmed")


class Overlap(Findings):
    """Another command changes the record after this one has looked at it."""

    def after(self, other, *args):
        execute = cli.execute

        def late(parsed):
            code = "import sys; from blackscope.cli import main; sys.exit(main())"
            command = [sys.executable, "-c", code, *map(str, other)]
            with patch("subprocess.Popen", POPEN):
                subprocess.run(command, check=True, capture_output=True)
            return execute(parsed)

        with patch("blackscope.cli.execute", late):
            return self.raw(*args)

    def test_a_refusal_does_not_claim_the_change_of_another_command(self):
        (item,) = self.start(native({}))
        note = "--by", "Bo", "--reason", "x"
        reject = "findings", "reject", self.key, item, *note
        code, _, err = self.after(
            reject, "findings", "claim-fixed", self.key, item, *note
        )
        self.assertEqual(code, 2)
        self.assertIn("Nothing in the record was changed.", err)
        self.assertNotIn("Saved before", err)
        self.assertEqual(self.state(item), "false-positive")

    def test_a_refused_start_does_not_claim_the_record_of_another_command(self):
        grant = self.private(self.grant, "permission")
        wrong = self.private({}, "wrong")
        code, _, err = self.after(
            ("findings", "init", "--authorization", grant),
            *("findings", "init", "--authorization", wrong),
        )
        self.assertEqual(code, 2)
        self.assertIn("No record was created.", err)

    def test_a_refusal_does_not_claim_the_deletion_of_another_command(self):
        (item,) = self.start(native({}))
        code, _, err = self.after(
            self.deletion(),
            *("findings", "reject", self.key, item, "--by", "Bo", "--reason", "x"),
        )
        self.assertEqual(code, 2)
        self.assertIn("Nothing in the record was changed.", err)

    def deletion(self):
        found = json.loads(self.raw("retention", self.key)[1])["inventory_sha256"]
        return (
            *("delete", self.key, "--confirm-delete", self.key),
            *("--inventory-sha256", found),
        )

    def test_a_stopped_deletion_names_what_it_removed(self):
        self.start(native({}))
        command, unlink, gone = self.deletion(), os.unlink, []

        def second(name, **options):
            if gone:
                raise OSError(errno.EIO, "broken")
            unlink(name, **options)
            gone.append(name)

        with patch("blackscope.retention.os.unlink", second):
            code, _, err = self.raw(*command)
        self.assertEqual(code, 2)
        self.assertIn("Saved before it stopped: .retired.", err)
        self.assertIn(f"Removed before it stopped: {gone[0]}.", err)

    def test_a_stopped_recovery_names_what_it_removed(self):
        key = self.raw("init", "--demo")[1].split()[0]
        for command in ("assess", "report"):
            self.assertEqual(self.raw(command, key)[0], 0)
        (self.home / ".blackscope" / key / "report.json").unlink()
        code = self.raw("recover", key)[1].rpartition("--confirm ")[2].split()[0]
        with patch("blackscope.recovery.os.fsync", side_effect=OSError(errno.EIO, "x")):
            status, _, err = self.raw("recover", key, "--confirm", code)
        self.assertEqual(status, 2)
        self.assertIn("Removed before it stopped: report.md.", err)

    def test_a_file_that_was_already_there_is_not_noted(self):
        self.start()
        storage.WRITTEN.clear()
        with self.assertRaises(FileExistsError):
            storage.save(self.folder / "authorization.json", {})
        self.assertEqual(storage.WRITTEN, set())

    def test_a_stopped_command_names_only_its_own_change(self):
        (item,) = self.start(native({}))
        note = "--by", "Bo", "--reason", "x"
        with patch("blackscope.findings_store._head", side_effect=KeyboardInterrupt):
            code, _, err = self.after(
                ("findings", "needs-evidence", self.key, item, *note),
                *("findings", "reject", self.key, item, *note),
            )
        self.assertEqual(code, 130)
        self.assertIn("Saved before it stopped: findings-event-000003.json.", err)


class Export(Findings):
    def exported(self):
        code, out, err = self.raw(
            "findings", "export", self.key, "--format", "sarif", "--stdout"
        )
        self.assertEqual((code, err), (0, ""))
        return json.loads(out)["runs"]

    def test_every_finding_keeps_its_own_title(self):
        texts = {
            "A": {"title": "Alpha", "description": "first"},
            "B": {"title": "Beta", "description": "second"},
            "C": {"title": "Gamma"},
        }
        self.start(native(*({"source_id": k} | v for k, v in texts.items())))
        (run,) = self.exported()
        self.assertEqual(run["tool"]["driver"]["rules"], [{"id": "access-control"}])
        found = {
            entry["properties"]["source/title"]: entry["message"]["text"]
            for entry in run["results"]
        }
        self.assertEqual(
            found,
            {"Alpha": "Alpha\n\nfirst", "Beta": "Beta\n\nsecond", "Gamma": "Gamma"},
        )

    def test_a_rule_described_in_two_ways_gets_no_description(self):
        def described(line, title):
            document = sarif([result(line=line)])
            rule = {"id": "rule-a", "shortDescription": {"text": title}}
            document["runs"][0]["tool"]["driver"]["rules"] = [rule]
            return document

        self.start(described(1, "Old words"))
        (run,) = self.exported()
        rule = {"id": "rule-a", "shortDescription": {"text": "Old words"}}
        self.assertEqual(run["tool"]["driver"]["rules"], [rule])
        self.start(described(1, "Old words"), described(2, "New words"))
        (run,) = self.exported()
        self.assertEqual(run["tool"]["driver"]["rules"], [{"id": "rule-a"}])

    def test_kind_and_version_are_those_of_the_source(self):
        passed = result(kind="pass")
        self.start(
            *(sarif([result(line=n)], version="1.0") for n in range(1, 5)),
            sarif([passed | {"ruleId": "rule-b"}], version="2.0"),
        )
        (run,) = self.exported()
        self.assertEqual(run["tool"]["driver"]["version"], "2.0")
        kinds = {entry["ruleId"]: entry.get("kind") for entry in run["results"]}
        self.assertEqual(kinds, {"rule-a": None, "rule-b": "pass"})
        versions = [entry["properties"]["source/version"] for entry in run["results"]]
        self.assertEqual(sorted(versions), ["1.0"] * 4 + ["2.0"])


if __name__ == "__main__":
    unittest.main()
