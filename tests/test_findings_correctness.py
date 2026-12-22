import errno
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from blackscope import cli, findings_store, storage
from blackscope.findings_dedup import suspected
from blackscope.findings_import import IGNORED, read, remote
from blackscope.policy import Denied
from tests.test_findings import Findings
from tests.test_findings_matching import Imported, native, result, sarif

# The fixture blocks new processes. Only the second command may start one.
POPEN = subprocess.Popen


def prints(value):
    return {"fingerprints": {"k": value}}


def words(text="Weak key {0}", **extra):
    return {"ruleId": "rule-a", "message": {"text": text, **extra}}


# Every property the OASIS SARIF 2.1.0 schema allows in a result, by object. After
# the name comes its type: s text, i and n numbers, b true or false, p a property
# bag, or another object. * marks a list and % free names.
SARIF = {
    "result": "ruleId:s ruleIndex:i rule:reportingDescriptorReference kind:s level:s message:message analysisTarget:artifactLocation locations:location* guid:s correlationGuid:s occurrenceCount:i partialFingerprints:s% fingerprints:s% stacks:stack* codeFlows:codeFlow* graphs:graph* graphTraversals:graphTraversal* relatedLocations:location* suppressions:suppression* baselineState:s rank:n attachments:attachment* hostedViewerUri:s workItemUris:s* provenance:resultProvenance fixes:fix* taxa:reportingDescriptorReference* webRequest:webRequest webResponse:webResponse properties:p",
    "reportingDescriptorReference": "id:s index:i guid:s toolComponent:toolComponentReference properties:p",
    "toolComponentReference": "name:s index:i guid:s properties:p",
    "message": "text:s markdown:s id:s arguments:s* properties:p",
    "artifactLocation": "uri:s uriBaseId:s index:i description:message properties:p",
    "location": "id:i physicalLocation:physicalLocation logicalLocations:logicalLocation* message:message annotations:region* relationships:locationRelationship* properties:p",
    "physicalLocation": "address:address artifactLocation:artifactLocation region:region contextRegion:region properties:p",
    "address": "absoluteAddress:i relativeAddress:i length:i kind:s name:s fullyQualifiedName:s offsetFromParent:i index:i parentIndex:i properties:p",
    "region": "startLine:i startColumn:i endLine:i endColumn:i charOffset:i charLength:i byteOffset:i byteLength:i snippet:artifactContent message:message sourceLanguage:s properties:p",
    "artifactContent": "text:s binary:s rendered:multiformatMessageString properties:p",
    "multiformatMessageString": "text:s markdown:s properties:p",
    "logicalLocation": "name:s index:i fullyQualifiedName:s decoratedName:s parentIndex:i kind:s properties:p",
    "locationRelationship": "target:i kinds:s* description:message properties:p",
    "stack": "message:message frames:stackFrame* properties:p",
    "stackFrame": "location:location module:s threadId:i parameters:s* properties:p",
    "codeFlow": "message:message threadFlows:threadFlow* properties:p",
    "threadFlow": "id:s message:message initialState:multiformatMessageString% immutableState:multiformatMessageString% locations:threadFlowLocation* properties:p",
    "threadFlowLocation": "index:i location:location stack:stack kinds:s* taxa:reportingDescriptorReference* module:s state:multiformatMessageString% nestingLevel:i executionOrder:i executionTimeUtc:s importance:s webRequest:webRequest webResponse:webResponse properties:p",
    "webRequest": "index:i protocol:s version:s target:s method:s headers:s% parameters:s% body:artifactContent properties:p",
    "webResponse": "index:i protocol:s version:s statusCode:i reasonPhrase:s headers:s% body:artifactContent noResponseReceived:b properties:p",
    "graph": "description:message nodes:node* edges:edge* properties:p",
    "node": "id:s label:message location:location children:node* properties:p",
    "edge": "id:s label:message sourceNodeId:s targetNodeId:s properties:p",
    "graphTraversal": "runGraphIndex:i resultGraphIndex:i description:message initialState:multiformatMessageString% immutableState:multiformatMessageString% edgeTraversals:edgeTraversal* properties:p",
    "edgeTraversal": "edgeId:s message:message finalState:multiformatMessageString% stepOverEdgeCount:i properties:p",
    "suppression": "guid:s kind:s status:s justification:s location:location properties:p",
    "attachment": "description:message artifactLocation:artifactLocation regions:region* rectangles:rectangle* properties:p",
    "rectangle": "top:n left:n bottom:n right:n message:message properties:p",
    "resultProvenance": "firstDetectionTimeUtc:s lastDetectionTimeUtc:s firstDetectionRunGuid:s lastDetectionRunGuid:s invocationIndex:i conversionSources:physicalLocation* properties:p",
    "fix": "description:message artifactChanges:artifactChange* properties:p",
    "artifactChange": "artifactLocation:artifactLocation replacements:replacement* properties:p",
    "replacement": "deletedRegion:region insertedContent:artifactContent properties:p",
}
SARIF = {
    name: dict(entry.split(":") for entry in text.split())
    for name, text in SARIF.items()
}
LEAVES = {
    "s": ("a", "b"),
    "i": (1, 2),
    "n": (1.5, 2.5),
    "b": (False, True),
    "p": ({"x": 1}, {"x": 2}),
}
# Only these texts are accepted there.
CHOICES = {
    ("level",): ("error", "note"),
    ("kind",): ("pass", "open"),
    ("baselineState",): ("new", "unchanged"),
    ("suppressions", "status"): ("accepted", "rejected"),
}
FULL_NAME = "locations", "logicalLocations", "fullyQualifiedName"
STORED_FILE = "locations", "physicalLocation", "artifactLocation", "uri"


def sarif_values(kind, path=(), seen=()):
    """Yield each property as a path and two results that differ only there."""
    for name, inner in SARIF[kind].items():
        here, plain = (*path, name), inner.rstrip("*%")
        if plain in LEAVES:
            found = [(here, *CHOICES.get(here, LEAVES[plain]))]
        elif plain in (*seen, kind):
            continue
        else:
            found = sarif_values(plain, here, (*seen, kind))
        for where, *values in found:
            if inner.endswith("*"):
                values = [[value] for value in values]
            elif inner.endswith("%"):
                values = [{"x": value} for value in values]
            yield (where, *({name: value} for value in values))


def rescanned(n):
    """One result as scan number n reports it. Only bookkeeping differs."""
    name = {"fullyQualifiedName": "f", "index": n, "parentIndex": n}
    place = {"id": n, "logicalLocations": [name], "properties": {"n": n}}
    return {
        "ruleId": "rule-a",
        "ruleIndex": n,
        "rule": {"id": "rule-a", "index": n},
        "message": {"text": "Same", "arguments": ["a"], "properties": {"n": n}},
        "locations": [place],
        "guid": f"g-{n}",
        "correlationGuid": f"c-{n}",
        "occurrenceCount": n,
        "provenance": {"lastDetectionRunGuid": f"r-{n}"},
        "hostedViewerUri": f"https://viewer.example/{n}",
        "workItemUris": [f"https://work.example/{n}"],
        "rank": n + 0.5,
        "properties": {"time": n + 0.5},
    }


def lists(names):
    """Lists of one run in which position n stands for the n-th name."""
    return {
        "artifacts": [{"location": {"uri": f"src/{n}.c"}} for n in names],
        "logicalLocations": [{"fullyQualifiedName": n} for n in names],
        "addresses": [{"name": n} for n in names],
        "webRequests": [{"target": f"/{n}"} for n in names],
        "webResponses": [{"reasonPhrase": n} for n in names],
        "threadFlowLocations": [{"module": n} for n in names],
        "graphs": [{"description": {"text": n}} for n in names],
    }


def scan(*parts):
    """One run for each pair of a result and the names in the lists of its run."""
    document = sarif(*([entry] for entry, _ in parts))
    for run, (_, names) in zip(document["runs"], parts):
        run |= lists(names)
        run["tool"]["driver"]["taxa"] = [{"id": n} for n in names]
        run["tool"]["extensions"] = [{"name": f"pack-{n}"} for n in names]
    return document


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
        def physical(**fields):
            return {"locations": [{"physicalLocation": fields}]}

        def logical(*names):
            return {"locations": [{"logicalLocations": list(names)}]}

        def line(number, **fields):
            return {"region": {"startLine": number}} | fields

        def both(*results):
            document = sarif(list(results))
            document["runs"][0] |= lists("ab")
            return document

        file, other = ({"artifactLocation": {"index": n}} for n in (0, 1))
        for name, one, two in (
            ("file index", physical(**line(3, **file)), physical(**line(3, **other))),
            ("line", physical(**line(3, **file)), physical(**line(90, **file))),
            (
                "column",
                physical(**file, region={"startLine": 3, "startColumn": 1}),
                physical(**file, region={"startLine": 3, "startColumn": 50}),
            ),
            ("logical index", logical({"index": 0}), logical({"index": 1})),
            (
                "decorated name",
                logical({"decoratedName": "?f@@"}),
                logical({"decoratedName": "?g@@"}),
            ),
            ("logical name", logical({"name": "f"}), logical({"name": "g"})),
            (
                "parent index",
                logical({"name": "run", "parentIndex": 0}),
                logical({"name": "run", "parentIndex": 1}),
            ),
            (
                "address",
                physical(address={"absoluteAddress": 4096}),
                physical(address={"absoluteAddress": 8192}),
            ),
            ("region alone", physical(**line(3)), physical(**line(90))),
            (
                "request",
                {"webRequest": {"target": "/login"}},
                {"webRequest": {"target": "/admin"}},
            ),
            (
                "header called properties",
                {"webRequest": {"headers": {"properties": "a"}}},
                {"webRequest": {"headers": {"properties": "b"}}},
            ),
            (
                "analysis target",
                {"analysisTarget": {"uri": "a.c"}},
                {"analysisTarget": {"uri": "b.c"}},
            ),
            (
                "second full name",
                logical({"fullyQualifiedName": "a"}, {"fullyQualifiedName": "b"}),
                logical({"fullyQualifiedName": "a"}, {"fullyQualifiedName": "c"}),
            ),
            ("arguments", words(arguments=["alpha"]), words(arguments=["beta"])),
            ("message id", words(id="a"), words(id="b")),
            ("markdown", words(markdown="in a"), words(markdown="in b")),
            ("markdown or none", words(markdown="a"), words()),
            (
                "graph child",
                {"graphs": [{"nodes": [{"children": [{"id": "a"}]}]}]},
                {"graphs": [{"nodes": [{"children": [{"id": "b"}]}]}]},
            ),
            ("unknown field", {"later": 1.25}, {"later": 1.5}),
        ):
            with self.subTest(name):
                self.setUp()
                one, two = words() | one, words() | two
                first, second = self.load(both(one, two))
                self.assert_pair(first, second, "same-message-without-location")
                self.assertEqual(self.load(both(one, two, one)), [first, second, first])
        self.setUp()
        one, two = (words(arguments=[f"{n}@mail.example"]) for n in ("a", "b"))
        first, second = self.load(sarif([one, two]))
        self.assert_pair(first, second, "redacted-match")
        self.assertNotIn("mail.example", json.dumps(self.record.items))

    def test_no_sarif_property_outside_the_list_merges_results(self):
        """Walk every property SARIF 2.1.0 allows in a result, at any depth."""
        same = {
            ("ruleIndex",),
            ("level",),
            ("kind",),
            ("baselineState",),
            ("rule", "index"),
        }
        starts = {"suppressions"} | IGNORED
        apart = {("ruleId",), ("message", "text"), FULL_NAME}
        base = {"ruleId": "rule-a", "message": {"text": "Same"}}
        walked, objects = 0, set()
        for path, one, two in sarif_values("result"):
            if path == STORED_FILE:
                continue
            walked += 1
            objects.update(path)
            merged = path in same or path[0] in starts or "properties" in path
            merged = merged or path == ("locations", "id")
            pairs = [(one, two)]
            if path[0] != "fingerprints" and path not in apart:
                pairs.append((one, {}))
            for left, right in pairs:
                with self.subTest(".".join(path), alone=not right):
                    self.setUp()
                    results = []
                    for part in (left, right):
                        entry = base | part
                        if "message" in part:
                            entry["message"] = base["message"] | part["message"]
                        results.append(entry)
                    first, second = self.load(sarif(results))
                    self.assertEqual(first == second, merged)
                    if not merged and path not in apart:
                        self.assertEqual(
                            list(self.pairs()), [tuple(sorted((first, second)))]
                        )
        # A node's children are nodes. The list of cases above has one.
        every = {name for kind in SARIF.values() for name in kind}
        self.assertEqual(objects, every - {"children"})
        self.assertGreater(walked, 1000)

    def test_a_position_counts_as_what_its_run_lists_there(self):
        """Try every position a result can hold, across scans and across runs."""
        positions = {"index", "parentIndex", "runGraphIndex"}
        apart = {"suppressions", "provenance"}
        tried, base = 0, words("Same")
        for path, one, two in sarif_values("result"):
            if (
                path[-1] not in positions
                or path[0] in apart
                or path == ("rule", "index")
            ):
                continue
            tried += 1
            one, two = base | one, base | two
            with self.subTest(".".join(path)):
                self.setUp()
                (first,) = self.load(scan((one, "xab")))
                self.assertEqual(self.load(scan((two, "xba"))), [first])
                (other,) = self.load(scan((one, "xba")))
                self.assert_pair(first, other, "same-message-without-location")
                self.setUp()
                first, same, other = self.load(
                    scan((one, "xab"), (two, "xba"), (one, "xba"))
                )
                self.assertEqual(first, same)
                self.assert_pair(first, other, "same-message-without-location")
            with self.subTest(".".join(path), listed=False):
                self.setUp()
                (first,) = self.load(scan((one, "x")))
                (second,) = self.load(scan((one, "x"), (one, "xab")))[:1]
                self.assert_pair(first, second, "same-message-without-location")
        self.assertGreater(tried, 40)

    def test_a_listed_entry_is_compared_with_the_entry_above_it(self):
        def load(above):
            document = scan((found, "ab"))
            document["runs"][0]["logicalLocations"] = [
                {"name": "run", "parentIndex": 1},
                {"name": above, "parentIndex": 0} if loop else {"name": above},
            ]
            return self.load(document)[0]

        found = words() | {"locations": [{"logicalLocations": [{"index": 0}]}]}
        for loop in (False, True):
            with self.subTest(loop=loop):
                self.setUp()
                first, second = load("One"), load("Two")
                self.assert_pair(first, second, "same-message-without-location")

    def test_a_message_named_by_id_counts_as_its_text(self):
        def load(text, place):
            document = sarif([found])
            driver = document["runs"][0]["tool"]["driver"]
            strings = {"m": {"text": text}}
            if place == "rule":
                driver["rules"] = [{"id": "rule-a", "messageStrings": strings}]
            else:
                driver["globalMessageStrings"] = strings
            return self.load(document)[0]

        found = {"ruleId": "rule-a", "message": {"id": "m"}}
        for place in ("rule", "tool"):
            with self.subTest(place):
                self.setUp()
                first = load("Weak key", place)
                self.assertEqual(load("Weak key", place), first)
                self.assertNotEqual(load("Open port", place), first)

    def test_a_message_id_is_looked_up_where_sarif_says(self):
        def load(rule=None, tool=None, packs=(), at=None):
            """Give the text of m in the rule, the tool and each extension."""

            def strings(text):
                return {"m": {"text": text}} if text else {}

            entry = {"ruleId": "rule-a", "message": {"id": "m"}}
            if at:
                entry["rule"] = {"toolComponent": {"name": at}}
            document = sarif([entry])
            part = document["runs"][0]["tool"]
            part["driver"]["globalMessageStrings"] = strings(tool)
            home = {"id": "rule-a", "messageStrings": strings(rule)}
            part["driver"]["rules"] = [] if at else [home]
            part["extensions"] = [
                {"name": name, "globalMessageStrings": strings(text)}
                | ({"rules": [home]} if name == at else {})
                for name, text in packs
            ]
            return self.load(document)[0]

        a, b, other = ("a", "In a"), ("b", "In b"), ("b", "Changed")
        for name, one, same, changed in (
            (
                "rule first",
                {"rule": "One", "tool": "Two", "packs": (a, b)},
                {"rule": "One", "tool": "Three", "packs": (other, a)},
                {"rule": "Four", "tool": "Two", "packs": (a, b)},
            ),
            (
                "then the tool",
                {"tool": "Two", "packs": (a, b)},
                {"tool": "Two", "packs": (other, a)},
                {"tool": "Three", "packs": (a, b)},
            ),
            (
                "or the extension it names",
                {"tool": "Two", "packs": (a, b), "at": "a"},
                {"tool": "Three", "packs": (other, a), "at": "a"},
                {"tool": "Two", "packs": (("a", "New"), b), "at": "a"},
            ),
        ):
            with self.subTest(name):
                self.setUp()
                first = load(**one)
                self.assertEqual(load(**same), first)
                second = load(**changed)
                self.assert_pair(first, second, "same-message-without-location")

    def test_a_message_below_a_result_counts_as_its_text(self):
        """Its text is in the extension or the tool, never in the rule."""

        def load(listed, **texts):
            step = {"location": {"message": {"id": "m"}}}
            flow = {"threadFlows": [{"locations": [{"index": 0} if listed else step]}]}
            entry = words() | {"codeFlows": [flow]}
            entry["rule"] = {"toolComponent": {"name": "pack"}}
            document = sarif([entry])
            document["runs"][0]["threadFlowLocations"] = [step]
            strings = {name: {"m": {"text": text}} for name, text in texts.items()}
            rule = {"id": "rule-a", "messageStrings": strings.get("rule", {})}
            pack = {"name": "pack", "rules": [rule]}
            pack["globalMessageStrings"] = strings.get("pack", {})
            tool = document["runs"][0]["tool"]
            tool["driver"]["globalMessageStrings"] = strings.get("tool", {})
            tool["extensions"] = [pack]
            return self.load(document)[0]

        for listed in (False, True):
            for place in ("pack", "tool"):
                with self.subTest(place, listed=listed):
                    self.setUp()
                    first = load(listed, **{place: "One"})
                    self.assertEqual(load(listed, rule="x", **{place: "One"}), first)
                    second = load(listed, **{place: "Two"})
                    self.assert_pair(first, second, "same-message-without-location")

    def test_a_malformed_value_is_refused_or_read(self):
        """Put a wrong value everywhere a result, its rule or a list can hold one."""
        wrong = (None, 7, "x", [None], {"x": None})

        def attempt(document):
            try:
                read(json.dumps(document).encode())
            except Denied as error:
                self.assertIn("Nothing imported", str(error))

        def replaced(value, wanted):
            """Yield copies of one nested value with each part replaced."""
            yield wanted
            if isinstance(value, dict):
                for name, part in value.items():
                    for copy in replaced(part, wanted):
                        yield value | {name: copy}
            elif isinstance(value, list) and value:
                for copy in replaced(value[0], wanted):
                    yield [copy, *value[1:]]

        tried = 0
        for path, one, _ in sarif_values("result"):
            if path[-1] in ("properties", "text", "markdown"):
                continue
            for value in wrong:
                for part in replaced(one, value):
                    if isinstance(part, dict):
                        tried += 1
                        with self.subTest(".".join(path), value=value):
                            attempt(scan((words() | part, "xab")))
        found = {"message": {"id": "m"}, "ruleIndex": 0, "taxa": [{"index": 0}]}
        found |= {"webRequest": {"index": 0}, "graphTraversals": [{"runGraphIndex": 0}]}
        found["locations"] = [
            {
                "physicalLocation": {
                    "artifactLocation": {"index": 0},
                    "address": {"index": 0},
                },
                "logicalLocations": [{"index": 0, "parentIndex": 0}],
            }
        ]
        document = scan((found, "ab"))
        driver = document["runs"][0]["tool"]["driver"]
        driver["globalMessageStrings"] = {"m": {"text": "x"}}
        driver["rules"] = [{"id": "r", "messageStrings": {"m": {"text": "x"}}}]
        found["taxa"].append({"index": 0, "toolComponent": {"name": "t"}})
        document["runs"][0]["taxonomies"] = [{"name": "t", "taxa": [{"id": "x"}]}]
        for value in wrong:
            for run in replaced(document["runs"][0], value):
                tried += 1
                with self.subTest(run=run):
                    attempt(document | {"runs": [run]})
        self.assertGreater(tried, 5000)

    def test_malformed_lists_and_unknown_places_are_no_fault(self):
        for value in ([None], [5], ["x"], [[]], [{"name": "t"}, None], 5, "x", {}):
            for change in (
                {},
                {"taxa": [{"index": 0, "toolComponent": {"name": "t"}}]},
            ):
                with self.subTest(taxonomies=value, taxa=bool(change)):
                    document = sarif([words() | change])
                    document["runs"][0]["taxonomies"] = value
                    with self.assertRaisesRegex(Denied, "Run 1: taxonom"):
                        self.load(document)
        for value in (
            None,
            5,
            "x",
            [],
            [5],
            {},
            {"uri": None},
            {"uri": 5},
            {"uri": "a"},
        ):
            with self.subTest(location=value):
                self.setUp()
                file = {"artifactLocation": {"location": value}}
                entry = words() | {"locations": [{"physicalLocation": file}]}
                (first,) = self.load(sarif([entry]))
                self.assertEqual(self.load(sarif([entry, entry])), [first, first])

    def test_a_result_that_does_not_say_which_rule_still_matches(self):
        def load(*rules, **change):
            document = sarif([words() | change])
            document["runs"][0]["tool"]["driver"]["rules"] = [
                {
                    "id": "rule-a",
                    "shortDescription": {"text": title},
                    "messageStrings": {"m": {"text": text}},
                }
                for title, text in rules
            ]
            return self.load(document)[0]

        one, two = ("One", "x"), ("Two", "y")
        named = {"message": {"id": "m"}}
        for name, change, other in (
            ("text", {}, ("Three", "y")),
            ("message id", named, ("Two", "z")),
            ("sub-rule", {"ruleId": "rule-a/b"}, ("Three", "y")),
        ):
            with self.subTest(name):
                self.setUp()
                first = load(one, two, **change)
                self.assertEqual(load(one, two, **change), first)
                self.assertEqual(load(two, one, **change), first)
                self.record.items[first]["state"] = "false-positive"
                second = load(one, other, **change)
                self.assert_pair(first, second, "same-message-without-location")
        self.setUp()
        first = load(one, two)
        self.assertEqual(load(one, ("Two", "z")), first)
        third = load(one, two, ruleIndex=7)
        self.assert_pair(first, third, "same-message-without-location")
        self.assertNotEqual(load(two, one, ruleIndex=7), third)

    def test_rules_that_share_an_id_are_told_apart(self):
        def load(index, *titles):
            document = sarif([words() | {"ruleIndex": index}])
            document["runs"][0]["tool"]["driver"]["rules"] = [
                {"id": "rule-a", "shortDescription": {"text": title}}
                if title
                else {"id": "rule-a"}
                for title in titles
            ]
            return self.load(document)[0]

        first = load(0, "One", "Two", "")
        self.assertEqual(load(1, "Two", "One", ""), first)
        second, third = load(1, "One", "Two", ""), load(2, "One", "Two", "")
        for one, two in ((first, second), (first, third), (second, third)):
            self.assert_pair(one, two, "same-message-without-location")

    def test_an_item_id_does_not_confirm_a_guess(self):
        def request(**fields):
            return words() | {"webRequest": fields}

        for name, change in (
            ("parameter", lambda s: request(parameters={"password": s})),
            ("header", lambda s: request(headers={"X-Api-Key": s})),
            ("body", lambda s: request(body={"text": f"user=bob&password={s}"})),
            ("argument", lambda s: words(arguments=["password", s])),
            ("partial", lambda s: words() | {"partialFingerprints": {"h": s}}),
            ("fingerprint", lambda s: words() | prints(s)),
            ("listed", lambda s: s),
        ):
            with self.subTest(name):
                seen = []
                for guess in ("tugboat0001", "tugboat0002"):
                    self.setUp()
                    if name == "listed":
                        document = scan((request(index=0), [guess]))
                    else:
                        document = sarif([change(guess)])
                    seen.append(self.load(document))
                self.assertEqual(*seen)

    def test_items_that_differ_only_in_compared_data_keep_their_ids(self):
        many = [words(arguments=[f"a{n}"]) for n in range(20)]
        items = self.load(sarif(many))
        self.assertEqual(len(set(items)), 20)
        self.assertEqual(self.load(sarif(many[::-1])), items[::-1])
        self.setUp()
        self.assertEqual(self.load(sarif(many)), items)

    def test_the_ignored_fields_are_documented(self):
        text = (Path(__file__).parent.parent / "docs/findings.md").read_text()
        for name in IGNORED | {"properties"}:
            self.assertIn(f"`{name}`", text)

    def test_a_free_name_is_not_read_as_a_field(self):
        def found(name, n, text="on"):
            state = {name: {"text": text, "properties": {"n": n}}}
            return words() | {"codeFlows": [{"threadFlows": [{"initialState": state}]}]}

        for name in ("state", "headers", "properties", "x"):
            with self.subTest(name):
                self.setUp()
                first, second = self.load(sarif([found(name, 1), found(name, 2)]))
                self.assertEqual(first, second)
                (third,) = self.load(sarif([found(name, 1, "off")]))
                self.assert_pair(first, third, "same-message-without-location")

    def test_a_remote_address_leaves_no_trace_in_what_is_compared(self):
        def at(host):
            file = {"uri": f"https://{host}.example/a", "index": 1}
            return words() | {
                "locations": [{"physicalLocation": {"artifactLocation": file}}]
            }

        first, second = self.load(sarif([at("one"), at("two")]))
        self.assert_pair(first, second, "redacted-match")
        details = {
            entry["detail"]
            for item in self.record.items.values()
            for entry in item["occurrences"]
        }
        self.assertEqual(len(details), 1)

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
        first, second = self.load(sarif([rescanned(1), rescanned(2)]))
        self.assertEqual(first, second)
        self.assertEqual(self.load(sarif([rescanned(3)])), [first])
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
    def test_a_closed_result_without_a_location_is_recognized_in_the_next_scan(self):
        (item,) = self.start(sarif([rescanned(1)]))
        self.act("confirm", item, evidence=["a"])
        self.act("claim-fixed", item, by="Bo Kim")
        self.act("close", item, by="Cy Fox", evidence=["b"])
        self.ok("import", self.key, self.private(sarif([rescanned(2)])))
        (found,) = self.ok("list", self.key)["items"]
        self.assertEqual((found["id"], found["state"]), (item, "closed"))
        self.assertTrue(found["reported_after_closure"])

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


class Rejected(Findings):
    def test_a_rejected_item_does_not_hide_a_finding_in_another_file(self):
        place = {"physicalLocation": {"artifactLocation": {"index": 0}}}
        found = words("Missing license header") | {"locations": [place]}
        self.start(scan((found, "a")))
        (first,) = [item["id"] for item in self.ok("list", self.key)["items"]]
        self.ok("reject", self.key, first, "--by", "Ann", "--reason", "a.c is made")
        after = self.ok("import", self.key, self.private(scan((found, "b"))))
        self.assertEqual((after["new_items"], after["existing_items"]), (1, 0))
        (second,) = after["items"]
        states = {i["id"]: i["state"] for i in self.ok("list", self.key)["items"]}
        self.assertEqual(states, {first: "false-positive", second: "external-report"})
        (pair,) = self.ok("duplicates", self.key)["suspected"]
        self.assertEqual(set(pair["items"]), {first, second})
