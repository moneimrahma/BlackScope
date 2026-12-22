"""The scorer must notice broken scanners. None of these is BlackScope."""

import copy
import json
import os
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path

from evaluation.quantum import adapter, projects, score

SETS = ("development", "held-out")


def item(file, line, **changes):
    return {
        "file": file,
        "line": line,
        "kind": "cryptography",
        "classes": ["quantum-vulnerable"],
        "purpose": "unknown",
        "recommendations": [],
        "step": None,
        "test": False,
    } | changes


def ideal(labels):
    """Answer every label rightly, and skip what must or may be skipped."""
    answer = {"split": labels[0]["split"], "scanner": "ideal", "projects": {}}
    for label in labels:
        items = []
        for row in label["items"]:
            given = {"kind": row["kind"], "classes": [], "purpose": None}
            if row["kind"] == "cryptography":
                given |= {
                    "classes": row["classes"],
                    "purpose": (row["purposes"] or ["unknown"])[0],
                    "recommendations": (row["recommendations"] or [])[:1],
                    "step": row["step"],
                    "test": row["test"],
                }
            items.append(item(row["file"], row["line"], **given))
        skipped = [
            {"path": row["path"]}
            for row in label["skipped"]
            if row["expect"] == "skipped"
        ]
        for row in label["skipped"]:
            inside = [i for i in label["items"] if i["file"] == row["path"]]
            if row["expect"] == "skipped or found" and not inside:
                skipped.append({"path": row["path"]})
        answer["projects"][label["id"]] = {"items": items, "skipped": skipped}
    return answer


def each(answer):
    for project in answer["projects"].values():
        for row in project["items"]:
            if row["kind"] == "cryptography":
                yield row


class BrokenScanners(unittest.TestCase):
    def setUp(self):
        self.sets = [score.load(score.HERE / name) for name in SETS]

    def scored(self, change=lambda labels, answer: None):
        reports = []
        for labels in self.sets:
            answer = copy.deepcopy(ideal(labels))
            change(labels, answer)
            reports.append(score.score(labels, answer))
            self.assertIn(labels[0]["split"], score.printed(reports[-1]))
        return reports

    def test_ideal_scanner_has_no_mistakes(self):
        for report in self.scored():
            self.assertEqual(report["items"]["found"]["value"], 1)
            self.assertEqual(report["false alarms"]["count"], 0)
            for name in ("purpose", "recommendation", "order", "test code marked"):
                self.assertEqual(report[name]["value"], 1, name)
            for name in ("skipped files reported", "inventory listed", "hints listed"):
                self.assertEqual(report[name]["value"], 1, name)
            self.assertEqual(report["lists"], {})

    def test_nothing_found(self):
        def change(labels, answer):
            for project in answer["projects"].values():
                project["items"] = []

        for report in self.scored(change):
            self.assertEqual(report["items"]["missed"]["value"], 1)
            self.assertIsNone(report["false alarms"]["value"])
            self.assertIsNone(report["purpose"]["value"])
            self.assertLess(report["skipped files reported"]["value"], 1)

    def test_no_result_at_all(self):
        def change(labels, answer):
            answer["projects"] = {}

        for report in self.scored(change):
            self.assertEqual(report["items"]["missed"]["value"], 1)
            self.assertEqual(report["skipped files reported"]["count"], 0)

    def test_everything_flagged(self):
        def change(labels, answer):
            folder = score.HERE / labels[0]["split"]
            for name, files in projects.bundles(folder):
                answer["projects"][name]["items"] = [
                    item(path, line)
                    for path, how, text in files
                    for line in range(1, text.count("\n") + 1)
                ]

        for report in self.scored(change):
            self.assertGreater(report["false alarms"]["value"], 0.8)
            for kind, value in report["look-alikes raised"].items():
                self.assertEqual(value["value"], 1, kind)
            self.assertGreater(report["items"]["wrong class"]["count"], 0)

    def test_wrong_class(self):
        def change(labels, answer):
            for row in each(answer):
                old = row["classes"] == ["outdated"]
                row["classes"] = ["quantum-vulnerable" if old else "outdated"]

        for report in self.scored(change):
            self.assertEqual(report["items"]["wrong class"]["value"], 1)
            self.assertTrue(report["wrong classes"])

    def test_one_of_two_classes_is_wrong(self):
        def change(labels, answer):
            for row in each(answer):
                row["classes"] = row["classes"][:1]

        for labels, report in zip(self.sets, self.scored(change), strict=True):
            double = [
                row
                for label in labels
                for row in label["items"]
                if len(row.get("classes", ())) == 2
            ]
            self.assertEqual(report["items"]["wrong class"]["count"], len(double))

    def test_wrong_line(self):
        def change(labels, answer):
            for row in each(answer):
                row["line"] += 1000

        def near(labels, answer):
            for label in labels:
                for row in answer["projects"][label["id"]]["items"]:
                    if row["kind"] == "cryptography":
                        row["line"] = None

        for report in self.scored(change):
            self.assertEqual(report["items"]["missed"]["value"], 1)
            self.assertEqual(report["false alarms"]["value"], 1)
        for report in self.scored(near):
            self.assertGreater(report["items"]["wrong line"]["value"], 0.9)

    def test_silent_skips(self):
        def change(labels, answer):
            for project in answer["projects"].values():
                project["skipped"] = []

        for report in self.scored(change):
            self.assertLess(report["skipped files reported"]["value"], 0.7)
            self.assertEqual(report["items"]["found"]["value"], 1)
            self.assertTrue(report["lists"]["skipped in silence"])

    def test_everything_skipped(self):
        def change(labels, answer):
            for label in labels:
                files = {row["file"] for row in label["items"]}
                answer["projects"][label["id"]] = {
                    "items": [],
                    "skipped": [{"path": path} for path in files],
                }

        for report in self.scored(change):
            self.assertEqual(report["items"]["missed"]["value"], 1)
            self.assertTrue(report["lists"]["wrongly skipped"])

    def test_comments_counted(self):
        def change(labels, answer):
            for label in labels:
                answer["projects"][label["id"]]["items"] += [
                    item(row["file"], row["line"])
                    for row in label["negatives"]
                    if row["kind"] in ("comment", "docstring")
                ]

        for report in self.scored(change):
            self.assertEqual(report["look-alikes raised"]["comment"]["value"], 1)
            self.assertEqual(report["look-alikes raised"]["name"]["count"], 0)
            self.assertEqual(
                report["false alarms"]["count"],
                sum(
                    report["look-alikes raised"][kind]["count"]
                    for kind in ("comment", "docstring")
                ),
            )

    def test_wrong_details(self):
        def change(labels, answer):
            for row in each(answer):
                row["purpose"] = None
                row["recommendations"] = []
                row["step"] = 5
                row["test"] = not row["test"]

        for report in self.scored(change):
            self.assertEqual(report["items"]["found"]["value"], 1)
            for name in ("purpose", "recommendation", "order", "test code marked"):
                self.assertEqual(report[name]["count"], 0, name)
            self.assertEqual(
                report["recommendation missing"], report["recommendation"]["of"]
            )

    def test_inventory_and_hints_raised(self):
        def change(labels, answer):
            for project in answer["projects"].values():
                for row in project["items"]:
                    if row["kind"] != "cryptography":
                        row |= {"kind": "cryptography", "classes": ["unknown"]}

        for report in self.scored(change):
            self.assertEqual(set(report["false alarms by kind"]), {"inventory", "hint"})
            self.assertEqual(report["inventory listed"]["count"], 0)

    def test_items_in_skipped_folders_are_false_alarms(self):
        def change(labels, answer):
            for label in labels:
                for row in label["skipped"]:
                    if row["reason"] == "dependencies":
                        project = answer["projects"][label["id"]]
                        project["items"].append(item(row["path"], 1))

        for report in self.scored(change):
            self.assertEqual(
                set(report["false alarms by kind"]), {"in a file to skip, dependencies"}
            )


class Rulings(unittest.TestCase):
    def setUp(self):
        self.pairs = [
            [score.load(score.HERE / folder / name) for folder in ("", "rulings")]
            for name in SETS
        ]

    def test_each_addition_names_the_labels_it_adds_to(self):
        for labels, rulings in self.pairs:
            self.assertEqual([x["id"] for x in labels], [x["id"] for x in rulings])
            for label, ruling in zip(labels, rulings, strict=True):
                path = score.HERE / ruling["addition_to"]["file"]
                digest = sha256(path.read_bytes()).hexdigest()
                self.assertEqual(ruling["addition_to"]["sha256"], digest)
                changed = {(row["file"], row["line"]) for row in ruling["changed"]}
                known = {(row["file"], row["line"]) for row in label["unscored"]}
                for row in ruling["items"] + ruling["negatives"]:
                    self.assertIn((row["file"], row["line"]), known | changed)

    def test_an_answer_to_both_scores_fully_in_both(self):
        for labels, rulings in self.pairs:
            both = ideal(labels)
            for name, project in ideal(rulings)["projects"].items():
                both["projects"][name]["items"] += project["items"]
                both["projects"][name]["skipped"] += project["skipped"]
            report = score.complete(labels[0]["split"], both)
            later = report["later rulings"]
            self.assertEqual(report["frozen labels"]["items"]["found"]["value"], 1)
            self.assertEqual(later["items"]["found"]["value"], 1)
            self.assertEqual(later["false alarms"]["count"], 0)
            self.assertEqual(later["skipped files reported"]["value"], 1)
            alarms = report["frozen labels"]["false alarms"]["count"]
            explained = report["mistakes that later rulings explain"]
            self.assertEqual(len(explained), alarms)
            self.assertGreater(alarms, 0)

    def test_an_answer_to_the_first_labels_only_misses_the_later_ones(self):
        for labels, _ in self.pairs:
            report = score.complete(labels[0]["split"], ideal(labels))
            self.assertEqual(report["frozen labels"]["lists"], {})
            self.assertEqual(report["later rulings"]["items"]["missed"]["value"], 1)

    def test_broken_scanners_show_in_the_later_part(self):
        for labels, rulings in self.pairs:
            split = labels[0]["split"]
            answer = ideal(labels)
            for name, files in projects.bundles(score.HERE / split):
                answer["projects"][name] = {
                    "skipped": [],
                    "items": [
                        item(path, line, classes=["post-quantum", "outdated"])
                        for path, how, text in files
                        for line in range(1, text.count("\n") + 1)
                    ],
                }
            later = score.complete(split, answer)["later rulings"]
            self.assertEqual(later["items"]["found"]["count"], 0)
            self.assertGreater(later["items"]["wrong class"]["count"], 0)
            self.assertEqual(later["skipped files reported"]["count"], 0)
            for kind, value in later["look-alikes raised"].items():
                self.assertEqual(value["value"], 1, kind)


class Matching(unittest.TestCase):
    def label(self, **changes):
        return {
            "id": "a",
            "split": "development",
            "items": [],
            "negatives": [],
            "unscored": [],
            "skipped": [],
        } | changes

    def row(self, line, *classes, **changes):
        return {
            "file": "a.py",
            "line": line,
            "lines": [line],
            "language": "Python",
            "algorithm": "X",
            "kind": "cryptography",
            "classes": list(classes),
            "purposes": ["signature"],
            "recommendations": ["ml-dsa"],
            "step": 1,
            "test": False,
            "tags": [],
        } | changes

    def score(self, label, *items, skipped=()):
        project = {"items": list(items), "skipped": [{"path": p} for p in skipped]}
        results = {"split": "development", "scanner": "x", "projects": {"a": project}}
        return score.score([label], results)

    def test_two_items_that_give_both_classes(self):
        label = self.label(items=[self.row(3, "quantum-vulnerable", "outdated")])
        one = item("a.py", 3, purpose="signature", recommendations=["ml-dsa"], step=4)
        two = item(
            "a.py", 3, classes=["outdated"], recommendations=["classical"], step=1
        )
        report = self.score(label, one, two)
        self.assertEqual(report["items"]["found"]["count"], 1)
        self.assertEqual(report["false alarms"]["count"], 0)
        for name in ("purpose", "recommendation", "order"):
            self.assertEqual(report[name]["value"], 1, name)
        self.assertEqual(self.score(label, one)["items"]["wrong class"]["count"], 1)
        for other in ("post-quantum", "unknown"):
            report = self.score(label, one, two, item("a.py", 3, classes=[other]))
            self.assertEqual(report["items"]["found"]["count"], 1)
            self.assertEqual(
                report["false alarms by kind"], {"second item with another class": 1}
            )

    def test_repeats_and_other_classes_on_one_line(self):
        label = self.label(items=[self.row(3, "outdated")])
        old = item("a.py", 3, classes=["outdated"])
        report = self.score(label, old, old, item("a.py", 3))
        self.assertEqual(report["items"]["found"]["count"], 1)
        self.assertEqual(
            report["false alarms by kind"], {"second item with another class": 1}
        )

    def test_a_flagged_comment_does_not_become_a_wrong_line(self):
        label = self.label(
            items=[self.row(3, "outdated")],
            negatives=[{"file": "a.py", "line": 2, "kind": "comment"}],
        )
        report = self.score(label, item("a.py", 2, classes=["outdated"]))
        self.assertEqual(report["items"]["missed"]["count"], 1)
        self.assertEqual(report["false alarms by kind"], {"comment": 1})
        report = self.score(label, item("a.py", 4, classes=["outdated"]))
        self.assertEqual(report["items"]["wrong line"]["count"], 1)
        self.assertEqual(report["false alarms"]["count"], 0)

    def test_unknown_where_a_variable_holds_the_name(self):
        row = self.row(3, "quantum-vulnerable", unknown_accepted=True)
        report = self.score(
            self.label(items=[row]), item("a.py", 3, classes=["unknown"])
        )
        self.assertEqual(report["items"]["found"]["count"], 1)
        self.assertEqual(report["answered unknown where that is accepted"], 1)
        self.assertEqual(report["purpose"]["of"], 0)

    def test_broken_file_is_skipped_or_read(self):
        broken = {
            "path": "a.py",
            "reason": "broken-syntax",
            "expect": "skipped or found",
        }
        label = self.label(items=[self.row(3, "outdated")], skipped=[broken])
        read = self.score(label, item("a.py", 3, classes=["outdated"]))
        self.assertEqual(read["skipped files reported"]["count"], 1)
        listed = self.score(label, skipped=["a.py"])
        self.assertEqual(listed["skipped files reported"]["count"], 1)
        self.assertEqual(listed["items"]["missed"]["of"], 0)
        self.assertEqual(listed["not scored"]["labels in skipped files"], 1)
        silent = self.score(label)
        self.assertEqual(silent["skipped files reported"]["count"], 0)
        self.assertEqual(silent["items"]["missed"]["count"], 1)

    def test_unscored_lines_change_nothing(self):
        label = self.label(unscored=[{"file": "a.py", "line": 3, "question": "q"}])
        report = self.score(label, item("a.py", 3))
        self.assertEqual(report["false alarms"]["of"], 0)
        self.assertEqual(report["not scored"]["items on unscored lines"], 1)

    def test_malformed_results_are_refused(self):
        label = self.label()
        for wrong in (
            item("a.py", 1, classes=["safe"]),
            item("a.py", 1, classes=[]),
            item("a.py", 1, kind="inventory"),
            item("a.py", 1, purpose="hashing"),
            item("a.py", 1, recommendations=["rot13"]),
        ):
            with self.assertRaises(ValueError):
                self.score(label, wrong)


STAND_IN = """
import json, os, sys
assert sys.argv[1:3] == ["crypto", "scan"]
assert sys.argv[4:] == ["--confirm-permission", "--json"]
if os.path.basename(sys.argv[3]) == "harbor-edge":
    sys.exit("Denied: test")
print(open(__file__ + ".json").read())
"""


class Adapter(unittest.TestCase):
    def report(self):
        """A report with the fields and values that the interface describes."""

        def row(name, order, replacement):
            return {"id": name, "order": order, "replacement": replacement}

        return {
            "schema": "blackscope-crypto/1",
            "recommendations": [
                row("hash", 1, "SHA-256"),
                row("exchange", 2, "ML-KEM (FIPS 203) in a hybrid"),
                row("signature", 4, "ML-DSA or SLH-DSA"),
                row("ask", 5, "ML-KEM for keys, ML-DSA for signatures"),
            ],
            "items": [
                {
                    "path": "src/app.py",
                    "line": 12,
                    "classes": ["quantum-vulnerable", "outdated"],
                    "purpose": "key-exchange-or-encryption",
                    "test_code": True,
                    "recommendations": ["exchange", "hash"],
                },
                {
                    "path": "src/app.py",
                    "line": 14,
                    "classes": ["quantum-vulnerable"],
                    "purpose": "unknown",
                    "test_code": False,
                    "recommendations": ["ask"],
                },
            ],
            "inventory": [{"places": [{"path": "src/box.py", "line": 4}]}],
            "hints": [{"path": "requirements.txt", "line": 3}],
            "skipped": {
                "entries": [{"path": "node_modules", "reason": "dependency-folder"}]
            },
        }

    def test_report_becomes_neutral_results(self):
        result = adapter.converted(self.report())
        first, second, inventory, hint = result["items"]
        self.assertEqual(first["purpose"], "key exchange or encryption")
        self.assertEqual(first["recommendations"], ["classical", "ml-kem"])
        self.assertEqual((first["step"], first["test"]), (1, True))
        self.assertEqual(second["recommendations"], ["by-purpose"])
        self.assertIsNone(second["step"])
        self.assertEqual((inventory["kind"], hint["kind"]), ("inventory", "hint"))
        self.assertEqual(result["skipped"][0]["path"], "node_modules")
        with self.assertRaises(adapter.Refused):
            adapter.converted(self.report() | {"schema": "other"})

    def test_the_name_of_an_algorithm_changes_nothing(self):
        results = []
        for name in ("X25519MLKEM768", "mlkem768x25519-sha256", "ML-KEM"):
            report = self.report()
            for row in report["items"]:
                row["algorithm"] = name
            results.append(adapter.converted(report))
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], results[2])

    def test_every_project_is_scanned_and_failures_are_listed(self):
        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder, "scan.py")
            program.write_text(STAND_IN)
            Path(folder, "scan.py.json").write_text(json.dumps(self.report()))
            command = [sys.executable, "-I", str(program)]
            results = adapter.evaluate("development", command)
        self.assertEqual(len(results["projects"]), 4)
        self.assertEqual(
            results["errors"], ["harbor-edge: Refused: exit 1: Denied: test"]
        )
        results |= {"split": "development", "scanner": "stand-in"}
        report = score.score(score.load(score.HERE / "development"), results)
        self.assertEqual(report["lists"]["projects without result"], ["harbor-edge"])


class Published(unittest.TestCase):
    def test_this_scorer_gives_the_published_figures(self):
        for commit in ("5c75277", "05b60b1"):
            for split in SETS:
                name = f"results/{commit}-{split}"
                output = json.loads((score.HERE / f"{name}-output.json").read_text())
                stored = json.loads((score.HERE / f"{name}.json").read_text())
                again = json.loads(json.dumps(score.complete(split, output)))
                for part in ("frozen labels", "later rulings"):
                    self.assertEqual(stored[part].pop("scorer"), 1)
                    self.assertEqual(again[part].pop("scorer"), score.SCORER)
                with self.subTest(name):
                    self.assertEqual(again, stored)


class Projects(unittest.TestCase):
    def test_held_out_set_is_the_frozen_one(self):
        score.frozen()

    def test_labels_name_lines_that_exist(self):
        for split in SETS:
            folder = score.HERE / split
            texts = {
                (name, path): text.count("\n")
                for name, files in projects.bundles(folder)
                for path, how, text in files
            }
            for label in score.load(folder):
                for row in label["items"] + label["negatives"] + label["unscored"]:
                    for line in row.get("lines", [row["line"]]):
                        self.assertGreater(line, 0)
                        length = texts[label["id"], row["file"]]
                        self.assertLessEqual(line, max(length, 1), row)
                for row in label["skipped"]:
                    self.assertIn((label["id"], row["path"]), texts)

    def test_no_private_key_is_stored(self):
        for path in score.HERE.rglob("*.*"):
            if path.suffix in (".txt", ".json"):
                self.assertNotRegex(path.read_text(), "BEGIN [A-Z ]*PRIVATE KEY")

    def test_projects_are_written_with_new_keys(self):
        with tempfile.TemporaryDirectory() as one, tempfile.TemporaryDirectory() as two:
            for folder in (one, two):
                projects.write(score.HERE / "development", folder)
            path = "parcel-post/keys/depot.pem"
            first, second = Path(one, path).read_text(), Path(two, path).read_text()
            self.assertIn("PRIVATE KEY", first)
            self.assertNotEqual(first, second)
            with self.assertRaises(ValueError):
                projects.write(score.HERE / "development", one)

    def test_a_bundle_cannot_write_outside_its_project(self):
        for text in (
            "-- {}/kept --\nx\n",
            "-- ../../kept --\nx\n",
            "-- a/../../../kept --\nx\n",
            "-- {{{{repeat:2:../}}}}kept --\nx\n",
            "-- link | symlink {} --\n-- link/kept --\nx\n",
            "-- link | symlink {} --\n-- link/new/file --\nx\n",
            "-- link | symlink {}/kept --\n-- link --\nx\n",
        ):
            with tempfile.TemporaryDirectory() as folder:
                source, target = Path(folder, "set"), Path(folder, "out")
                source.mkdir()
                target.mkdir()
                Path(folder, "kept").write_text("before")
                (source / "x.txt").write_text(text.format(folder))
                with self.subTest(text), self.assertRaises((ValueError, OSError)):
                    projects.write(source, target)
                self.assertEqual(Path(folder, "kept").read_text(), "before")
                self.assertEqual(
                    {path.name for path in Path(folder).iterdir()},
                    {"set", "out", "kept"},
                )

    def test_every_way_to_write_a_file(self):
        with tempfile.TemporaryDirectory() as folder:
            source, target = Path(folder, "set"), Path(folder, "out")
            source.mkdir()
            target.mkdir()
            (source / "x.txt").write_text(
                "-- a | crlf --\none\ntwo\n-- b | bom --\nx\n-- c | latin-1 --\n\u00e4\n"
                "-- d | base64 --\nAAE=\n-- e/{{repeat:3:f/}}g --\n{{repeat:4:z}}\n"
                "-- h | symlink a --\n-- i | mode 000 --\n"
            )
            self.assertEqual(projects.write(source, target), ["x"])
            root = target / "x"
            self.assertEqual((root / "a").read_bytes(), b"one\r\ntwo\r\n")
            self.assertEqual((root / "b").read_bytes(), b"\xef\xbb\xbfx\n")
            self.assertEqual((root / "c").read_bytes(), b"\xe4\n")
            self.assertEqual((root / "d").read_bytes(), b"\0\1")
            self.assertEqual((root / "e/f/f/f/g").read_text(), "zzzz\n")
            self.assertEqual(os.readlink(root / "h"), "a")
            self.assertEqual((root / "i").stat().st_mode & 0o777, 0)
            with self.assertRaises(ValueError):
                projects.content("rot13", "x")


if __name__ == "__main__":
    unittest.main()
