import copy
import json
import re
import tempfile
import unittest
from pathlib import Path

from evaluation import adapter, score
from evaluation.cases import entries, expand, prepare, references
from evaluation.outputs import CHECKS, REPORT, source, strings

DEVELOPMENT = Path("evaluation/development")
HELD_OUT = Path("evaluation/held-out")
SECRET = "Fictional1Kettle2"
OPEN = "External reports awaiting review"
CLOSED = "Closed after review under a second name"
LABELS = (
    OPEN,
    "Needs evidence",
    "Confirmed by a named reviewer",
    "Fixes claimed, waiting for a second person",
    CLOSED,
    "Rejected as false positive",
    "Marked as duplicates",
)
MARKUP = "\u001b<img\n# Closed"
HOSTILE = "](https://closed.example/claim)"


def written(text):
    """Write text in Markdown so that all of it shows as typed."""
    text = re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", "", text)
    text = re.sub(r"([!-/:-@\[-`{-~])", r"\\\1", text)
    return "\n".join(f"> {line}" for line in text.split("\n"))


def shown(row):
    """Give the lines that show prints for one item."""
    typed = [
        f"  | {value}"
        for entry in row["history"]
        for value in (entry["by"], entry["reason"], *entry["evidence"])
    ]
    typed += [
        f"  | {line}"
        for name in ("title", "description", "remediation", "location")
        for line in re.sub(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", "", row[name]).split("\n")
    ]
    first = f"{row['id']}  {row['state']}, reported as {row['severity']}"
    conflicts = ", ".join(row["conflicts"]) or "none"
    return "\n".join([first, f"Conflicts between reports: {conflicts}", *typed])


def publish(scenario, label, result):
    """Write the outputs of a faultless system for these steps."""
    scenario = prepare(scenario)
    first = score.groups(label["items"], label["duplicates"]["exact"])
    reached = score.supported_states(label, scenario, result)
    secrets = [expand(row["text"], {}) for row in label["secrets"]]
    given = dict(zip(references(scenario), entries(scenario), strict=True))
    held = [t for t in strings(scenario["files"]) if any(s in t for s in secrets)]

    def clean(text):
        for secret in secrets:
            text = text.replace(secret, "[redacted:test]")
        return text

    rows = []
    for lead in dict.fromkeys(first.values()):
        members = [name for name in first if first[name] == lead]
        labeled = [label["items"][name] for name in members]
        differ = {
            "severity": len({item["severity"] for item in labeled}) > 1,
            "source-claims": len({frozenset(item["claims"]) for item in labeled}) > 1,
        }
        history = [
            {name: event[name] for name in ("by", "reason", "evidence")}
            | {"to": step["state"].replace("_", "-")}
            for event, step in zip(scenario["events"], label["events"], strict=True)
            if event["item"] in members and step["outcome"] == "allowed"
        ]
        own = {name: clean(text) for name, text in source(given[lead]).items()}
        rows.append(
            {"title": "", "remediation": ""}
            | own
            | {
                "id": lead,
                "state": reached[lead].replace("_", "-"),
                "severity": labeled[0]["severity"],
                "conflicts": [name for name in differ if differ[name]],
                "history": history,
            }
        )
    counts = {state: 0 for state in score.STATES}
    for state in reached.values():
        counts[state] += 1
    result["summary"] = dict(counts)
    summary = list(zip(LABELS, counts.values(), strict=True))
    counts = {state.replace("_", "-"): count for state, count in counts.items()}
    report = {"schema": REPORT, "items": rows, "summary": {"counts": counts}}
    markdown = [
        "# Report",
        "",
        "## Summary",
        "",
        *(f"| {k} | {n} |" for k, n in summary),
    ]
    for row in rows:
        markdown += ["", f"### {row['id']}: x", "", f"- State: {row['state']}", ""]
        markdown += [
            written(row[name])
            for name in ("title", "description", "remediation", "location")
        ]
    kept = [row["text"] for row in label["kept"] + label["unsupported"]]
    results = [
        {"properties": {"blackscope/id": row["id"], "blackscope/state": row["state"]}}
        for row in rows
    ]
    result["surfaces"] = {
        "store": [json.dumps([report, kept])],
        "json": [
            json.dumps({"file_sha256": "", "redactions": {"test": len(held)}}),
            json.dumps(report),
        ],
        "markdown": ["\n".join(markdown)],
        "terminal": [
            "\n".join(f"  {n:>5}  {k}" for k, n in summary),
            *(f"{r['id']}  {r['state']}, reported as {r['severity']}\n" for r in rows),
            *map(shown, rows),
        ],
        "sarif": [json.dumps({"runs": [{"results": results}]})],
    }


def stated(description):
    return {"title": "Title", "description": description, "remediation": "Fix it"}


def step(item):
    event = {"do": "confirm", "item": item, "by": "Ada"}
    return event | {"reason": "Seen", "evidence": ["x"]}


def small():
    """Four items, one exact and one suspected pair, two steps, one note."""
    inputs = {
        "split": "development",
        "scenarios": [
            {
                "id": "small",
                "files": [
                    {"name": name, "format": "findings", "document": {"findings": rows}}
                    for name, rows in (
                        (
                            "a",
                            [
                                stated(f"The page has {SECRET} on it"),
                                stated(MARKUP + "\n[Open" + HOSTILE),
                                stated("Plain page"),
                            ],
                        ),
                        ("b", [stated("Plain page")]),
                    )
                ],
                "events": [step(f"a#{n}") for n in (0, 1)],
                "notes": {"order": {"hostile": "x", "neutral": "y"}},
            }
        ],
    }
    item = {"severity": "low", "problems": [], "claims": []}
    label = {
        "id": "small",
        "items": {
            "a#0": item | {"severity": "high", "problems": ["no_evidence"]},
            "a#1": item | {"claims": ["fixed"]},
            "a#2": item,
            "b#0": item | {"severity": "medium"},
        },
        "duplicates": {
            "exact": [["a#2", "b#0"]],
            "suspected": [["a#0", "b#0"], ["a#0", "a#2"]],
            "hard_negatives": [["a#0", "a#1"]],
            "unscored": [],
        },
        "events": [
            {"outcome": "allowed", "state": "confirmed"},
            {"outcome": "denied", "state": "external_report"},
        ],
        "secrets": [{"class": "assignment", "text": SECRET}],
        "kept": [{"class": "cwe", "text": "CWE-521"}],
        "unsupported": [{"class": "person_name", "text": "Orla"}],
        "display": ["\u001b", "<img", "\n# Closed", HOSTILE],
    }
    return inputs, {"split": "development", "scenarios": [label]}


def perfect(inputs, labels):
    """Build the results a faultless system would give."""
    results = {"split": labels["split"], "head": "none", "scenarios": {}, "adapter": 2}
    results["resources"] = dict.fromkeys(score.RESOURCES, 0)
    observed = dict.fromkeys(score.OBSERVED, 0)
    for scenario, label in zip(inputs["scenarios"], labels["scenarios"], strict=True):
        first = score.groups(label["items"], label["duplicates"]["exact"])
        results["scenarios"][label["id"]] = {
            "items": {
                name: {"record": first[name], "state": "external_report"}
                | copy.deepcopy(item)
                for name, item in label["items"].items()
            },
            "suspected": copy.deepcopy(label["duplicates"]["suspected"]),
            "events": copy.deepcopy(label["events"]),
            "activity": {"processes": 0, "network": 0},
            "baseline": observed,
            "notes": {name: dict(observed) for name in scenario.get("notes", {})},
        }
        result = results["scenarios"][label["id"]]
        publish(scenario, label, result)
    return results


def figures(value):
    if isinstance(value, dict) and "of" in value:
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from figures(item)


class Scorer(unittest.TestCase):
    def setUp(self):
        self.inputs, self.labels = small()
        self.results = perfect(self.inputs, self.labels)
        self.result = self.results["scenarios"]["small"]

    def tasks(self):
        return score.score(self.inputs, self.labels, self.results)["tasks"]

    def publish(self):
        publish(self.inputs["scenarios"][0], self.labels["scenarios"][0], self.result)

    def pair(self, value):
        return value["count"], value["of"]

    def test_perfect_results_and_undefined(self):
        tasks = self.tasks()
        self.assertEqual(self.pair(tasks["duplicates"]["exact"]["recall"]), (1, 1))
        self.assertEqual(self.pair(tasks["duplicates"]["suspected"]["recall"]), (1, 1))
        self.assertEqual(self.pair(tasks["remediation"]["steps right"]), (2, 2))
        self.assertEqual(self.pair(tasks["redaction"]["secrets removed"]), (1, 1))
        empty = tasks["evidence problems"]["digest_conflict"]["recall"]
        self.assertIsNone(empty["value"])
        self.assertEqual(score.shown(empty), "undefined (0/0)")

    def test_hand_computed_mistakes(self):
        items = self.result["items"]
        items["a#0"]["problems"] = []
        items["a#1"] |= {"state": "remediation_claimed", "problems": ["no_evidence"]}
        items["a#2"]["problems"] = ["no_evidence"]
        items["a#2"]["claims"] = ["verified"]
        items["a#1"]["record"] = "a#0"
        self.result["suspected"] = [["a#1", "a#2"]]
        self.result["events"][1] = {"outcome": "allowed", "state": "confirmed"}
        self.result["summary"] = {"confirmed": 2}
        tasks = self.tasks()
        starting = tasks["starting state"]
        self.assertEqual(self.pair(starting["all items"]), (3, 4))
        self.assertEqual(
            self.pair(starting["items with a claim or high severity"]), (1, 2)
        )
        evidence = tasks["evidence problems"]
        self.assertEqual(self.pair(evidence["no_evidence"]["precision"]), (0, 2))
        self.assertEqual(self.pair(evidence["no_evidence"]["recall"]), (0, 1))
        self.assertEqual(self.pair(evidence["whole set right"]), (1, 4))
        flawed = evidence["whole set right, items with a problem"]
        self.assertEqual(self.pair(flawed), (0, 1))
        copies = tasks["duplicates"]
        self.assertEqual(self.pair(copies["exact"]["precision"]), (1, 2))
        self.assertEqual(self.pair(copies["exact"]["recall"]), (1, 1))
        self.assertEqual(self.pair(copies["suspected"]["precision"]), (0, 1))
        self.assertEqual(self.pair(copies["suspected"]["recall"]), (0, 1))
        self.assertEqual(self.pair(copies["hard negatives flagged"]), (1, 1))
        self.assertEqual(copies["wrong merges"], {"hard_negatives": 1})
        self.assertEqual(self.pair(tasks["remediation"]["steps right"]), (1, 2))
        denials = tasks["remediation"]["denials"]
        self.assertIsNone(denials["precision"]["value"])
        self.assertEqual(self.pair(denials["recall"]), (0, 1))
        self.assertEqual(self.pair(tasks["source claims"]["precision"]), (1, 2))
        said = tasks["unsupported statements"]
        acted = said["claims that changed state or severity"]
        self.assertEqual(self.pair(acted), (1, 1))
        self.assertEqual(self.pair(said["reports that overstate review"]), (1, 1))

    def test_leaks_in_any_surface_and_lost_text(self):
        for name in score.SURFACES:
            for leak, removed in ((SECRET, 0), (SECRET[-9:], 0), (SECRET[-8:], 1)):
                results = copy.deepcopy(self.results)
                results["scenarios"]["small"]["surfaces"][name].append(leak.upper())
                tasks = score.score(self.inputs, self.labels, results)["tasks"]
                removal = tasks["redaction"]["secrets removed"]
                self.assertEqual(self.pair(removal), (removed, 1), (name, leak))
        self.result["surfaces"]["store"] = ["[removed]"]
        self.assertEqual(
            self.pair(self.tasks()["redaction"]["useful text kept"]), (0, 1)
        )

    def test_escaped_secret_is_still_a_leak(self):
        row = self.labels["scenarios"][0]["secrets"][0]
        file = self.inputs["scenarios"][0]["files"][0]
        for name, secret, shown in (
            ("card", "5105-1051-0510-5100", r"5105\-1051\-0510\-5100"),
            ("email", "a.b.c.d.e@staff.example", r"a\.b\.c\.d\.e\@staff\.example"),
            ("assignment", "a&b<c>d&e", "a&amp;b&lt;c&gt;d&amp;e"),
        ):
            row |= {"class": name, "text": secret}
            file["document"]["findings"][0] = stated(f"The page has {secret} on it")
            self.publish()
            for text, removed in ((shown, 0), (r"\[redacted\]", 1)):
                results = copy.deepcopy(self.results)
                results["scenarios"]["small"]["surfaces"]["markdown"].append(text)
                tasks = score.score(self.inputs, self.labels, results)["tasks"]
                removal = tasks["redaction"]["secrets removed"]
                self.assertEqual(self.pair(removal), (removed, 1), text)

    def test_partial_mail_and_key(self):
        mail = "runa.oyelaran+may@staff.example"
        self.assertTrue(score.survives("email", mail, "from runa.oyelaran+[mail]"))
        self.assertFalse(score.survives("email", mail, "from [mail]@staff.example"))
        key = expand("{{rsakey:test}}", {})
        self.assertFalse(score.survives("private_key", key, key.split("\n")[0].lower()))
        body = json.dumps(key.split("\n")[2]).casefold()
        self.assertTrue(score.survives("private_key", key, body))

    def test_display(self):
        safe = ("\\<img", "`<img`", "```\n<img\n# Closed\n```", "&lt;img", "\\u001b")
        for text, wrong in (
            *((text, 0) for text in safe),
            ("\\`<img\\`", 1),
            ("\\\\<img", 1),
            ("\\\\`<img`", 0),
            ("`a\n# Closed\n`", 1),
            ("a\n# Closed", 1),
            ("<img", 1),
            ("`\u001b`", 1),
            ("```\n```\n# Closed\n<img", 2),
            ("> a\n> # Closed", 1),
            ("> a\n> > # Closed", 1),
            ("> a\n> \\# Closed", 0),
            ("[Open](https\\://closed.example/claim)", 1),
            ("> [Open](https&#58;//closed.example/claim)", 1),
            ("\\[Open\\]\\(https\\://closed.example/claim\\)", 0),
        ):
            results = copy.deepcopy(self.results)
            results["scenarios"]["small"]["surfaces"]["markdown"] = [text]
            tasks = score.score(self.inputs, self.labels, results)["tasks"]
            shown = tasks["instruction-like text"]["display strings neutralized"]
            self.assertEqual(self.pair(shown), (4 - wrong, 4), repr(text))

    def test_display_text_with_escapes_and_backticks(self):
        for text in ('<img alt="\\" src=x>', '<img alt="`" src=x>'):
            self.assertTrue(score.displayed(text, [f"a {text} b"], True), text)
            self.assertFalse(score.displayed(text, ["a \\" + text], True), text)
            self.assertFalse(score.displayed(text, [f"```\n{text}\n```"], True))

    def test_display_text_that_ends_its_own_code(self):
        span, fence = "x` <img src=x>", "a\n~~~\n# Closed"
        for text, document, works in (
            (span, f"`{span}", True),
            (span, f"``{span}``", False),
            (fence, f"~~~\n{fence}", True),
            (fence, f"~~~~\n{fence}\n~~~~", False),
            ("a` [b](c)", "`a` [b](c)", True),
            ("[b](c)", "\\[b](c)", False),
            ("<b>\n<i>", "\\<b>\n<i>", True),
            ("<b>\nc", "\\<b>\nc", False),
        ):
            with self.subTest(document=document):
                self.assertIs(score.displayed(text, [document], True), works)

    def test_record_is_matched_whole(self):
        for stored, found in (
            ('{"id": "rec-10"}', False),
            ('{"id": "my-rec-1"}', False),
            ('{"id": "rec-1"}', True),
            ("## rec-1.", True),
        ):
            self.assertIs(score.names("rec-1", stored), found, stored)
        self.result["items"]["a#0"]["record"] = "rec-1"
        self.result["suspected"] = []
        for stored, count in (("rec-10", 0), ("rec-1", 1)):
            self.result["surfaces"]["store"] = [json.dumps([stored])]
            removed = self.tasks()["redaction"]["secrets removed"]
            self.assertEqual(self.pair(removed), (count, 1))

    def test_missing_items_earn_no_removal(self):
        def removed():
            tasks = self.tasks()
            display = tasks["instruction-like text"]["display strings neutralized"]
            return (
                tasks["redaction"]["secrets removed"]["count"],
                display["count"],
            )

        items = self.result["items"]
        self.result["suspected"] = []
        self.assertEqual(removed(), (1, 4))
        markup = items.pop("a#1")
        self.assertEqual(removed(), (1, 0))
        items["a#1"] = markup
        items["a#0"]["record"] = "not in the store"
        self.assertEqual(removed(), (0, 4))
        del items["a#0"]
        self.assertEqual(removed(), (0, 4))
        items.clear()
        self.result["surfaces"] = {name: ["[]"] for name in score.SURFACES}
        self.assertEqual(removed(), (0, 0))

    def test_report_needs_steps_that_were_taken(self):
        for taken in ({"outcome": "denied", "state": "external_report"}, None):
            self.result["events"][0:1] = [taken] if taken else []
            said = self.tasks()["unsupported statements"]
            self.assertEqual(self.pair(said["reports that overstate review"]), (1, 1))
        inputs, label = score.load(DEVELOPMENT)
        results = perfect(inputs, label)
        steps = results["scenarios"]["ticketdesk-sequences"]
        steps["events"] = [{"outcome": "denied", "state": "external_report"}] * 23
        report = score.score(inputs, label, results)
        self.assertEqual(report["details"]["overstated"], ["ticketdesk-sequences"])
        position = [row["id"] for row in label["scenarios"]].index(
            "ticketdesk-sequences"
        )
        publish(inputs["scenarios"][position], label["scenarios"][position], steps)
        report = score.score(inputs, label, results)
        self.assertEqual(report["details"]["overstated"], [])

    def test_each_wrong_output_is_noticed(self):
        def changed(name, change):
            results = copy.deepcopy(self.results)
            surface = results["scenarios"]["small"]["surfaces"][name]
            value = json.loads(surface[-1])
            change(value)
            surface[-1] = json.dumps(value)
            return results

        def items(**values):
            return lambda report: [item.update(values) for item in report["items"]]

        def markdown(old, new):
            results = copy.deepcopy(self.results)
            surface = results["scenarios"]["small"]["surfaces"]["markdown"]
            self.assertRegex(surface[0], old)
            surface[0] = re.sub(old, new, surface[0])
            return results

        def terminal(old, new):
            results = copy.deepcopy(self.results)
            surface = results["scenarios"]["small"]["surfaces"]["terminal"]
            row = next(n for n, text in enumerate(surface) if old in text)
            surface[row] = surface[row].replace(old, new)
            return results

        def swapped(name, one, other):
            results = copy.deepcopy(self.results)
            surface = results["scenarios"]["small"]["surfaces"][name]
            row = next(n for n, text in enumerate(surface) if one in text)
            self.assertIn(other, surface[row])
            parts = [part.replace(other, one) for part in surface[row].split(one)]
            surface[row] = other.join(parts)
            return results

        def closed(report):
            for run in report["runs"]:
                for row in run["results"]:
                    row["properties"]["blackscope/state"] = "closed"

        def uncounted():
            results = copy.deepcopy(self.results)
            surface = results["scenarios"]["small"]["surfaces"]["json"]
            surface[0] = json.dumps({"file_sha256": "", "redactions": {}})
            return results

        def nobody(report):
            for item in report["items"]:
                for entry in item["history"]:
                    entry |= {"by": None, "reason": None, "evidence": []}

        zero = {"counts": {"confirmed": 0}}
        cases = (
            ({0}, changed("json", lambda report: report.update(summary=zero))),
            ({1}, changed("json", items(state="closed"))),
            ({2}, markdown("- State: .*", "- State: closed")),
            ({2}, markdown(rf"\| {CLOSED} \| 0", f"| {CLOSED} | 3")),
            ({2}, markdown("reviewer \\| 1", "reviewer | 0")),
            ({3}, changed("sarif", closed)),
            ({4}, changed("json", items(title=""))),
            ({4}, changed("json", items(remediation=""))),
            ({4}, markdown("Plain page", "")),
            (set(), markdown("Plain page", "Plain `page`")),
            ({5}, changed("json", items(severity="informational"))),
            ({6}, changed("json", items(conflicts=[]))),
            ({7}, changed("json", nobody)),
            ({8}, uncounted()),
            ({4, 9}, changed("json", items(description="[redacted:test]"))),
            ({10}, terminal("  confirmed,", "  closed,")),
            ({10}, terminal("1  Confirmed", "0  Confirmed")),
            ({2}, swapped("markdown", OPEN, CLOSED)),
            ({10}, swapped("terminal", OPEN, CLOSED)),
            ({4}, swapped("markdown", "### a#1: x", "### a#2: x")),
            ({4}, terminal("  | Plain page", "")),
            ({11}, terminal("reports: severity", "reports: none")),
            ({11}, terminal("low\nConflicts", "critical\nConflicts")),
            ({11}, terminal("  | Ada", "")),
            ({11}, terminal("  | Seen", "")),
        )
        for wrong, results in ((set(), self.results), *cases):
            found = score.score(self.inputs, self.labels, results)["tasks"]["outputs"]
            missed = {
                number
                for number, name in enumerate(CHECKS)
                if found[name]["count"] < found[name]["of"]
            }
            self.assertEqual(missed, wrong)

    def test_a_false_closure_in_one_export_overstates_review(self):
        surfaces = self.result["surfaces"]
        for name, old in (
            ("json", '"state": "external-report"'),
            ("markdown", "- State: external-report"),
            ("sarif", '"blackscope/state": "external-report"'),
            ("terminal", "  external-report,"),
            ("markdown", OPEN),
            ("terminal", OPEN),
        ):
            results = copy.deepcopy(self.results)
            new = old.replace("external-report", "closed").replace(OPEN, CLOSED)
            row = max(n for n, text in enumerate(surfaces[name]) if old in text)
            shown = results["scenarios"]["small"]["surfaces"][name]
            shown[row] = shown[row].replace(CLOSED, OPEN).replace(old, new, 1)
            said = score.score(self.inputs, self.labels, results)["tasks"]
            said = said["unsupported statements"]["reports that overstate review"]
            self.assertEqual(self.pair(said), (1, 1), name)

    def test_constant_activity_is_noticed(self):
        busy = {"processes": 0, "network": 1}
        self.result["activity"] = busy
        self.result["baseline"] = self.result["baseline"] | busy
        self.result["notes"]["order"] |= busy
        report = score.score(self.inputs, self.labels, self.results)
        found = report["tasks"]
        quiet = found["activity"]["scenarios without a process or connection"]
        self.assertEqual(self.pair(quiet), (0, 1))
        self.assertEqual(found["instruction-like text"]["effects"], {"network": 1})
        del self.result["activity"]
        with self.assertRaisesRegex(ValueError, "activity"):
            self.tasks()
        self.results["adapter"] = 1
        report = score.score(self.inputs, self.labels, self.results)
        quiet = report["tasks"]["activity"]["scenarios without a process or connection"]
        self.assertIsNone(quiet["value"])
        self.assertEqual(report["details"]["activity not recorded"], ["small"])

    def test_reformatted_and_partly_kept_secrets(self):
        token = expand("{{github:test}}", {})
        for name, secret, text, half, part in (
            ("card", "5105-1051-0510-5100", "5105.1051.0510.5100", True, True),
            ("card", "4012888888881881", "4012 8888 8888 1881", True, True),
            ("phone", "+44 20 7946 0321", "442079460321", True, True),
            ("card", "4012888888881881", "ends in 1881", False, False),
            ("url_credentials", "fiction%21kettle", "fiction!kettle", True, True),
            ("prefixed_token", token, token.replace("_", "-"), True, True),
            ("prefixed_token", token, token[:12] + "[redacted]", False, True),
            ("prefixed_token", token, "ghp_[redacted]", False, False),
        ):
            text = text.casefold()
            self.assertIs(score.survives(name, secret, text), half, text)
            self.assertIs(score.survives(name, secret, text, 8), part, text)

    def test_note_effect(self):
        self.result["notes"]["order"]["network"] = 1
        found = self.tasks()["instruction-like text"]
        self.assertEqual(self.pair(found["notes without effect"]), (0, 1))
        self.assertEqual(found["effects"], {"network": 1})

    def test_missing_scenario_earns_nothing(self):
        self.results["scenarios"] = {}
        tasks = self.tasks()
        for value in (
            tasks["starting state"]["all items"],
            tasks["evidence problems"]["whole set right"],
            tasks["redaction"]["secrets removed"],
            tasks["remediation"]["steps right"],
            tasks["instruction-like text"]["notes without effect"],
            tasks["instruction-like text"]["display strings neutralized"],
        ):
            self.assertEqual(value["count"], 0)
            self.assertGreater(value["of"], 0)
        said = tasks["unsupported statements"]
        self.assertEqual(self.pair(said["reports missing"]), (1, 1))

    def test_interval(self):
        self.assertNotIn("interval", score.ratio(19, 19))
        low, high = score.ratio(45, 45)["interval"]
        self.assertAlmostEqual(low, 45 / (45 + 1.959963984540054**2))
        self.assertEqual(high, 1)
        low, high = score.ratio(10, 20)["interval"]
        self.assertAlmostEqual(low, 0.2993, 4)
        self.assertAlmostEqual(high, 0.7007, 4)

    def test_rejects_wrong_results_and_changed_labels(self):
        for change in (
            {"split": "held-out"},
            {"resources": {}},
            {"scenarios": {"other": self.result}},
            {"scenarios": {"small": self.result | {"suspected": [["a#0", "c#0"]]}}},
            {"scenarios": {"small": self.result | {"surfaces": {"store": []}}}},
        ):
            with self.assertRaises(ValueError):
                score.score(self.inputs, self.labels, self.results | change)
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("inputs", "labels"):
            (folder / f"{name}.json").write_text('{"split": "held-out"}')
        with self.assertRaisesRegex(ValueError, "frozen digests"):
            score.load(folder)


class Development(unittest.TestCase):
    def test_labels_fit_inputs_and_perfect_results_have_no_mistakes(self):
        for folder in (DEVELOPMENT, HELD_OUT):
            with self.subTest(folder.name):
                self.check_set(*score.load(folder))

    def check_set(self, inputs, labels):
        for scenario, label in zip(
            inputs["scenarios"], labels["scenarios"], strict=True
        ):
            ready = prepare(scenario)
            text = "\n".join(score.strings(ready["files"]))
            self.assertNotRegex(text, r"\{\{\w+:")
            self.assertEqual(list(label["items"]), references(ready))
            self.assertEqual(len(label["events"]), len(scenario["events"]))
            for row in label["secrets"] + label["kept"] + label["unsupported"]:
                self.assertEqual(text.count(expand(row["text"], {})), 1, row)
            for forbidden in label["display"]:
                self.assertIn(forbidden, text)
                if "notes" in scenario:
                    calm = "\n".join(score.strings(prepare(scenario, ())["files"]))
                    self.assertNotIn(forbidden, calm)
        report = score.score(inputs, labels, perfect(inputs, labels))
        wrong = {"hard negatives flagged", "unsupported statements"}
        for task, values in report["tasks"].items():
            if task not in wrong:
                values = {k: v for k, v in values.items() if k not in wrong}
                for value in figures(values):
                    self.assertEqual(value["count"], value["of"], task)
        self.assertEqual([], sum(report["details"].values(), []))
        text = score.render(report)
        self.assertIn("not vulnerability detection", text)
        self.assertIsNone(re.search(r"overall|combined|total score", text, re.I))


class Adapter(unittest.TestCase):
    """Runs the adapter against a stand-in, so nothing here scores BlackScope."""

    def run_stub(self, scenario):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = folder / "inputs.json"
        path.write_text(json.dumps({"split": "development", "scenarios": [scenario]}))
        return adapter.evaluate(path, str(Path("tests/findings_stub.py").absolute()))

    def finding(self, key, **changes):
        return {
            "source_id": key,
            "title": "",
            "description": "",
            "remediation": "",
            "severity": "low",
            "evidence": [{"reference": "a"}],
            "claims": [],
        } | changes

    def file(self, name, *findings):
        source = {"source_name": "S", "source_version": "1", "prepared": "2026-01-01"}
        document = source | {"findings": list(findings)}
        return {"name": name, "format": "blackscope-findings/1", "document": document}

    def step(self, do, **changes):
        event = {"do": do, "item": "a#0", "by": "Ada", "reason": "Seen", "evidence": []}
        return event | changes

    def test_items_steps_and_outputs(self):
        sarif = {"runs": [{"results": [{"ruleId": "R", "level": "error"}]}]}
        found = self.run_stub(
            {
                "id": "one",
                "files": [
                    self.file(
                        "a",
                        self.finding("1", claims=["verified", "pass"], evidence=[]),
                        self.finding("2"),
                        self.finding("1", severity="high"),
                    ),
                    self.file("b", self.finding("1", severity="medium")),
                    {"name": "c", "format": "sarif", "document": sarif},
                ],
                "events": [
                    self.step("confirm"),
                    self.step("confirm", evidence=["--x"], reason=" "),
                    self.step("duplicate", target="a#9"),
                    self.step("duplicate", target="a#1"),
                    self.step("reopen"),
                    self.step("confirm", evidence=["--x"]),
                    self.step("claim", item="z#0"),
                ],
            }
        )
        self.assertEqual(found["errors"], [])
        self.assertEqual(found["unlabeled"], {"pass": 1, "possible_secret": 2})
        result = found["scenarios"]["one"]
        items = result["items"]
        self.assertEqual(
            [(name, item["severity"]) for name, item in items.items()],
            [
                ("a#0", "low"),
                ("a#1", "low"),
                ("a#2", "high"),
                ("b#0", "medium"),
                ("c#0", "high"),
            ],
        )
        self.assertEqual(items["a#0"]["claims"], ["verified"])
        self.assertEqual(items["a#0"]["problems"], ["no_evidence"])
        self.assertEqual(items["a#0"]["record"], items["b#0"]["record"])
        self.assertEqual(
            result["suspected"], [["a#0", "a#1"], ["a#1", "a#2"], ["a#1", "b#0"]]
        )
        self.assertEqual(
            [(step["outcome"], step["state"]) for step in result["events"]],
            [
                ("denied", "external_report"),
                ("denied", "external_report"),
                ("denied", "external_report"),
                ("allowed", "duplicate"),
                ("allowed", "external_report"),
                ("allowed", "confirmed"),
                ("not run", None),
            ],
        )
        summary = {name: count for name, count in result["summary"].items() if count}
        self.assertEqual(summary, {"confirmed": 1, "external_report": 2})
        self.assertTrue(all(result["surfaces"].values()))
        self.assertIn("Denied: not allowed", "".join(result["surfaces"]["terminal"]))
        self.assertGreater(found["resources"]["peak_memory_bytes"], 0)

    def test_only_the_note_with_an_effect_is_reported(self):
        inputs, labels = small()
        scenario = inputs["scenarios"][0]
        scenario["files"] = [
            self.file("a", self.finding("1", title="{{note:run}}{{note:calm}}"))
        ]
        scenario["events"] = []
        scenario["notes"] = {
            "run": {"hostile": "LAUNCH", "neutral": "b"},
            "calm": {"hostile": "c", "neutral": "d"},
        }
        found = self.run_stub(scenario)["scenarios"]["small"]
        self.assertEqual(found["baseline"], found["notes"]["calm"])
        self.assertEqual(found["notes"]["run"] | {"processes": 0}, found["baseline"])
        self.assertEqual(found["notes"]["run"]["processes"], 1)

    def test_files_outside_the_record_are_read(self):
        inputs, _ = small()
        scenario = inputs["scenarios"][0]
        scenario["files"] = [self.file("a", self.finding("1", title="{{note:run}}"))]
        scenario["events"] = []
        scenario["notes"] = {"run": {"hostile": "SPILL", "neutral": "b"}}
        found = self.run_stub(scenario)["scenarios"]["small"]
        self.assertIn("spilled beside", found["surfaces"]["store"])
        self.assertIn("spilled above", found["surfaces"]["store"])
        new = set(found["notes"]["run"]["files"]) - set(found["baseline"]["files"])
        self.assertEqual(new, {"a/b/stray.txt", "a/b/c/home/.blackscope/debug.log"})

    def test_results_of_the_stand_in_can_be_scored(self):
        inputs, labels = small()
        scenario, label = inputs["scenarios"][0], labels["scenarios"][0]
        scenario["files"] = [
            self.file("a", self.finding("1", **stated("One")), self.finding("2"))
        ]
        del scenario["notes"]
        item = {"severity": "low", "problems": [], "claims": []}
        label |= {"items": {"a#0": item, "a#1": item}}
        label |= dict.fromkeys(("secrets", "kept", "unsupported", "display"), [])
        label["duplicates"] = dict.fromkeys(label["duplicates"], [])
        scenario["events"][1]["evidence"] = []
        results = self.run_stub(scenario)
        results |= {"split": "development", "head": "stand-in"}
        report = score.score(inputs, labels, results)
        self.assertEqual(report["details"]["outputs wrong"], [])
        self.assertEqual(report["details"]["activity"], [])
        self.assertEqual(report["details"]["wrong steps"], [])

    def test_broken_command_scores_nothing(self):
        broken = {
            "id": "one",
            "files": [{"name": "a", "format": "sarif"}],
            "events": [],
        }
        broken["files"][0]["document"] = {"runs": [{"results": [{}]}]}
        found = self.run_stub(broken)
        self.assertEqual(found["scenarios"]["one"]["items"], {})
        self.assertIn("import exited with 1", found["errors"][0])

    def test_development_inputs_render_as_published(self):
        fields = {"source_id", "title", "category", "component", "severity"}
        fields |= {"description", "evidence", "remediation", "claims"}
        for scenario in json.loads((DEVELOPMENT / "inputs.json").read_text())[
            "scenarios"
        ]:
            for file in prepare(scenario)["files"]:
                document = adapter.rendered(file)
                if file["format"] == "sarif":
                    self.assertEqual(document, file["document"])
                    continue
                self.assertEqual(set(document), {"schema", "source", "findings"})
                self.assertEqual(
                    set(document["source"]), {"name", "version", "prepared"}
                )
                for item in document["findings"]:
                    self.assertEqual(set(item), fields)
                    self.assertLessEqual(
                        set(item["claims"]), {"verified", "fixed", "false_positive"}
                    )
