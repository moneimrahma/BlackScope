"""check from end to end, on fictional code in temporary folders."""

import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
import unittest
from array import array
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from blackscope import (
    check,
    check_brief,
    check_report,
    cli,
    code_scan,
    crypto_registry,
    crypto_scan,
    crypto_store,
    crypto_walk,
    dependency_advisories,
    dependency_check,
    weakness_registry,
    weakness_scan,
    weakness_settings,
    weakness_unsafe,
    workers,
)
from blackscope.weakness import CHECK, Step, Weakness
from blackscope.weakness_registry import DETECTORS
from tests.systems import gone
from tests.test_crypto_check import WEAK, Code
from tests.test_dependencies import copy
from tests.test_repository import ROOT


class Lines:
    """A detector that makes one result for each line such as: found xss Text."""

    def __init__(self, name="lines", ending=".fictional", **members):
        self.NAME, self.ending = name, ending
        vars(self).update(members)

    def wants(self, path, head):
        return path.endswith(self.ending)

    def read(self, file):
        return file.text().splitlines()

    def connect(self, project):
        for path, lines in project.facts(self.NAME).items():
            for number, line in enumerate(lines, 1):
                line, _, ask = line.partition("? ")
                certainty, rule, subject = (line + "  ").split(" ", 2)
                strong, certainty = certainty.endswith("+"), certainty.rstrip("+")
                yield Weakness(
                    rule,
                    path,
                    number,
                    certainty,
                    "Input reaches the fictional place",
                    steps=(
                        Step("in.fictional", 3, "Input: a field of the form"),
                        Step(path, number, "Input reaches the fictional place"),
                    ),
                    question=(ask or "Is that so on purpose?")
                    if certainty == CHECK
                    else None,
                    subject=subject.strip() or None,
                    facts=("others-ask",) if strong else (),
                    key=str(number),
                )


class Checked(Code):
    def setUp(self):
        super().setUp()
        self.detect(Lines())

    def detect(self, *detectors):
        self.enterContext(patch.object(weakness_registry, "DETECTORS", detectors))

    def scan(self, *args, command=("check",)):
        return super().scan(*args, command=command)

    def show(self, report, *args):
        return self.call("show", report["record_id"], *args)

    def brief(self, report):
        return (self.root / report["record_id"] / "brief.txt").read_text()

    def title(self, report, name):
        (found,) = (r for r in report["recommendations"] if r["class"] == name)
        return found["title"]

    def text(self, report):
        return (self.root / report["record_id"] / crypto_store.CHECK_TEXT).read_text()


class Records(Checked):
    def test_one_private_record_holds_every_form(self):
        self.write("a.fictional", "found secret-in-code\ncheck missing-sign-in-check\n")
        report = self.scan()
        folder = self.root / report["record_id"]
        for path in folder.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        stored = (folder / crypto_store.CHECK_REPORT).read_text()
        self.assertEqual(json.loads(stored), report)
        self.assertEqual(self.show(report, "--json"), stored)
        self.assertEqual(self.call("crypto", "show", folder.name, "--json"), stored)
        self.assertEqual(sum(report["summary"]["found"].values()), 1)
        self.assertEqual(sum(report["summary"]["to_check"].values()), 1)
        self.assertEqual(report["summary"]["cryptography"], 1)
        (view,) = json.loads(self.call("status", folder.name, "--json"))["records"]
        self.assertEqual(view["condition"], "normal")
        self.assertEqual(view["scan"]["findings"], 2)
        self.assertEqual(view["scan"]["unknown"], 1)

    def test_withdrawal_blocks_and_deletion_removes(self):
        key = self.scan()["record_id"]
        self.call("review", key, code=2)
        self.assertIn("does not apply to a code scan", self.errors)
        self.call("revoke", key)
        self.call("show", key, code=2)
        held = json.loads(self.call("retention", key))
        self.assertTrue(held["verified"])
        self.call(
            *("delete", key, "--confirm-delete", key),
            *("--inventory-sha256", held["inventory_sha256"]),
        )
        self.assertEqual(os.listdir(self.root / key), [".retired"])

    def test_a_changed_file_is_noticed(self):
        for name in (
            crypto_store.CHECK_REPORT,
            crypto_store.CHECK_TEXT,
            crypto_store.CHECK_FINDINGS,
        ):
            key = self.scan()["record_id"]
            path = self.root / key / name
            path.write_bytes(path.read_bytes().replace(b"MD5", b"MD6"))
            self.call("show", key, code=2)
            self.assertIn("The saved code scan was changed", self.errors)

    def test_refusals_leave_nothing_behind(self):
        for args, reason in (
            ((self.home / "none",), "The directory is missing or cannot be read"),
            ((self.code, "--jobs", "0"), "The number of processes is not accepted"),
            ((self.code, "--jobs", "many"), "The number of processes is not accepted"),
            ((self.code, "--track", "older"), ""),
            ((self.code, "--track", "0" * 32), ""),
            ((self.code, "--json", "--sarif"), "cannot be combined"),
        ):
            with self.subTest(args=args[1:]):
                self.call("check", *args, "--confirm-permission", code=2)
                self.assertIn(reason, self.errors)
                self.assertFalse(self.root.exists() and os.listdir(self.root))

    def test_the_folder_for_the_work_goes_away_after_a_stop(self):
        made = []

        def stopped(*_, **__):
            made.extend(self.home.glob(f"{check.recovery.PREFIX}*"))
            raise KeyboardInterrupt

        with (
            patch.object(check.tempfile, "tempdir", str(self.home)),
            patch.object(code_scan, "scan", stopped),
        ):
            self.call("check", self.code, "--confirm-permission", code=130)
        self.assertEqual(len(made), 1)
        self.assertFalse(made[0].exists())
        self.assertFalse(self.root.exists())


class Reading(Checked):
    """What a person sees."""

    def test_two_hundred_results_stay_readable_in_a_minute(self):
        for number in range(100):
            self.write(f"many/{number:03}.fictional", "found sql-injection\n")
            self.write(f"ask/{number:03}.fictional", "check missing-owner-check\n" * 2)
        for rule in ("xss", "ssrf", "weak-random", "open-redirect", "unsafe-upload"):
            self.write(f"{rule}.fictional", f"found {rule}\n")
        report = self.scan()
        text = self.show(report)
        self.assertLess(len(text.splitlines()), 75)
        self.assertLess(max(map(len, text.splitlines())), 160)
        self.assertIn("and 98 more places", text)
        self.assertEqual(text.count(self.title(report, "sql-injection")), 1)
        self.assertIn("and 198 more places", text)
        readable = self.text(report)
        for number in range(100):
            self.assertIn(f"many/{number:03}.fictional", readable)

    def test_the_most_serious_comes_first_and_questions_stay_apart(self):
        self.write(
            "a.fictional",
            "check missing-sign-in-check\nfound open-redirect\n"
            "found command-injection\n",
        )
        report = self.scan()
        for text in (self.show(report), self.text(report)):
            places = [
                text.index(self.title(report, "command-injection")),
                text.index(self.title(report, "open-redirect")),
                text.index("Only a person can answer these"),
                text.index("Is that so on purpose?"),
                text.index("Replace MD5"),
            ]
            self.assertEqual(places, sorted(places))
        shown = self.show(report)
        self.assertIn("in.fictional:3  Input: a field of the form", shown)
        self.assertIn("a.fictional:3  Input reaches the fictional place", shown)

    def test_the_strongest_question_comes_first(self):
        self.write(
            "a.fictional",
            "check missing-owner-check? May everybody?\n"
            "check missing-sign-in-check? Is it open?\n"
            "check+ missing-owner-check? Whose is it?\n"
            "check+ missing-sign-in-check? Who may come?\n",
        )
        report = self.scan()
        shown = self.show(report)
        expected = (
            "1. HIGH: Who may come?",
            "2. MEDIUM: Whose is it?",
            "3. MEDIUM: Is it open?",
            "4. LOW: May everybody?",
        )
        places = [shown.index(line) for line in expected]
        self.assertEqual(places, sorted(places))
        self.assertIn("Severity high: Other routes ask before", self.text(report))

    def test_a_question_of_several_causes_shows_its_strongest_place(self):
        self.write(
            "a.fictional",
            "check+ missing-owner-check? Whose is it?\n"
            "check missing-owner-check? Is it open?\n"
            "check missing-sign-in-check? Is it open?\n",
        )
        shown = self.show(self.scan())
        self.assertIn(
            "2. MEDIUM: Is it open?\n     a.fictional:3, a.fictional:2", shown
        )

    def test_many_packages_are_one_line(self):
        rule = "known-vulnerable-dependency"
        lines = [f"found {rule} package-{number} 1.0" for number in range(90)]
        self.write("package.fictional", "\n".join(lines))
        report = self.scan()
        self.assertEqual(len(report["recommendations"]), 90)
        shown = self.show(report)
        self.assertEqual(shown.count("Update "), 1)
        self.assertIn("Update 90 packages", shown)
        self.assertIn("and 84 more", shown)
        self.assertIn("package-89", self.text(report))
        plan = (self.root / report["record_id"] / "brief.txt").read_text()
        self.assertEqual(plan.partition("CRYPTOGRAPHY,")[0].count("HOW TO TEST"), 5)
        self.assertIn("package-89", plan)

    def test_the_worst_of_many_packages_stands_for_them(self):
        def connect(project):
            for name, rated in (("a", "moderate"), ("b", "critical"), ("c", "low")):
                yield Weakness(
                    "known-vulnerable-dependency",
                    "package-lock.json",
                    1,
                    "found",
                    f"This version of the package has a published advisory, rated {rated}",
                    subject=f"package-{name} 1.0",
                    facts=(f"advisory-{rated}", "development-only"),
                )

        self.write("a.fictional", "x")
        self.detect(Lines(connect=connect))
        shown = " ".join(self.show(self.scan()).split())
        self.assertIn("Which: package-b 1.0, package-a 1.0, package-c 1.0", shown)
        self.assertIn(
            "Worst: package-b 1.0. This version of the package has a published "
            "advisory, rated critical",
            shown,
        )
        self.assertNotIn("rated moderate", shown)

    def test_a_version_for_developers_does_not_stand_for_the_app(self):
        def connect(project):
            for line, facts in (
                (1, ("advisory-critical", "development-only")),
                (2, ("advisory-high",)),
            ):
                yield Weakness(
                    "known-vulnerable-dependency",
                    "package-lock.json",
                    line,
                    "found",
                    f"This version has a published advisory, {facts[0]}",
                    subject=f"package-a {line}.0",
                    facts=facts,
                )

        self.write("a.fictional", "x")
        self.detect(Lines(connect=connect))
        shown = self.show(self.scan())
        self.assertIn("1. MEDIUM  Update a package with a published advisory", shown)
        self.assertIn("This version has a published advisory, advisory-high", shown)

    def test_results_in_test_code_are_apart(self):
        self.write("tests/a.fictional", "found sql-injection\n")
        report = self.scan()
        self.assertEqual(sum(report["summary"]["found"].values()), 0)
        self.assertIn("1 more in test code", self.show(report))
        self.assertIn("## Weaknesses in test code", self.text(report))
        self.assertIn("Test code is searched for some kinds", self.text(report))

    def test_names_from_the_code_stay_data(self):
        self.write("<img src=x>.fictional", "found xss \x1b[31m](https:evil.example)\n")
        report = self.scan()
        text = self.text(report)
        self.assertNotIn("<img", text)
        self.assertNotIn("](", text)
        for shown in (text, self.show(report)):
            self.assertTrue(shown.replace("\n", "").replace("·", "").isprintable())

    def test_what_did_not_work_is_never_silence(self):
        def broken(project):
            raise KeyError("fictional")

        def late(project):
            project.partial("a.fictional", "too-complex")
            return []

        self.write("a.fictional", "found secret-in-code\n")
        self.write("Main.java", "class Main {}\n")
        self.detect(
            Lines(),
            Lines("other", connect=broken),
            Lines("late", connect=late),
        )
        report = self.scan()
        self.assertFalse(report["complete"])
        self.assertEqual(report["summary"]["failed"], ["other"])
        self.assertEqual(report["read_in_part"], {"too-complex": 1})
        self.assertEqual(len(report["items"]), 1)
        text = self.show(report)
        self.assertIn("Not judged: other. This part did not finish", text)
        self.assertIn("to fix: 1 high.\n1 part of the check did not finish.", text)
        self.assertIn("1 Java file read for cryptography and secrets only", text)
        self.assertIn("read only in part", text)
        self.assertIn("Not all code and settings were read", text)

    def test_files_count_for_the_limit_when_they_are_handed_out(self):
        folder = self.code
        for _ in range(6):
            folder = folder / "d"
            folder.mkdir()
            (folder / "a.fictional").write_text("found xss\n")
        with patch.object(crypto_walk, "MAX_FILES", 3):
            report = self.scan()
        self.assertLessEqual(report["summary"]["files"]["examined"], 3)
        self.assertIn("file-limit", report["skipped"]["counts"])
        self.assertFalse(report["complete"])

    def test_every_part_has_plain_words(self):
        for detector in DETECTORS:
            self.assertIn(detector.NAME, check_report.PARTS)

    def test_what_was_left_out_on_purpose_does_not_look_unread(self):
        for number in range(30):
            self.write(f"picture{number}.png", "x")
        self.write("a.fictional", "found xss\n")
        text = self.show(self.scan())
        line = "Examined all 2 files of code and settings. 30 other files left out on purpose"
        self.assertIn(line, text)

    def test_the_plan_names_the_version_of_every_package(self):
        self.detect(dependency_check)
        dependency_advisories.keep("npm", copy("npm"))
        packages = {
            f"node_modules/{'x/node_modules/' * n}weak-parser": {"version": f"1.0.{n}"}
            for n in range(3)
        }
        lock = {"lockfileVersion": 3, "packages": packages}
        self.write("package-lock.json", json.dumps(lock))
        with patch.object(check_brief, "UPDATES", 0):
            plan = self.brief(self.scan())
        self.assertIn("Work as in the steps for other packages.", plan)
        self.assertIn('"weak-parser 1.0.0"', plan)
        self.assertIn("The lowest version without a known advisory is 2.0.1.", plan)
        self.assertIn("(high), brief-update-package-weak-parser.txt", plan)

    def test_a_comment_cannot_hide_a_file(self):
        self.write("a.fictional", "# Generated by a tool. Do not edit\n")
        self.detect(Lines(read=lambda file: ["found xss"]))
        self.assertEqual(len(self.scan()["items"]), 1)

    def test_the_report_says_how_new_the_advisories_are(self):
        self.detect(dependency_check)
        for name in ("npm", "Go"):
            dependency_advisories.keep(name, copy(name))
        lock = {
            "lockfileVersion": 3,
            "packages": {"node_modules/taken-over": {"version": "4.4.2"}},
        }
        self.write("package-lock.json", json.dumps(lock))
        report = self.scan("--jobs", "2")
        self.assertEqual(report["advisories"], {"npm": "2026-12-01"})
        self.assertEqual(len(report["items"]), 1)
        text = "Packages compared with advisories published until 2026-12-01 (npm)."
        self.assertIn(text, self.show(report))
        self.assertIn(text, self.text(report))

    def test_packages_that_were_not_checked_never_look_safe(self):
        def connect(project):
            project.partial("a.fictional", "no-lock-file")
            return []

        self.write("a.fictional", "nothing\n")
        self.detect(Lines(connect=connect))
        report = self.scan()
        self.assertFalse(report["complete"])
        text = self.show(report)
        self.assertIn("Packages not checked for known weaknesses in 1 file", text)
        self.assertIn("nothing says which exact versions are used", text)


class Guide(Checked):
    def test_every_file_option_and_field_of_the_guide_is_real(self):
        page = (ROOT / "docs/check.md").read_text()
        self.write("a.fictional", "found xss\n")
        report = self.scan()
        listed = re.findall(r"`((?:check|brief)[\w-]*\.\w+)`", page)
        saved = os.listdir(self.root / report["record_id"])
        for name in listed:
            self.assertTrue(name in saved or name == "brief-NAME.txt", name)
        for name in re.findall(r"`summary\.(\w+)`", page):
            self.assertIn(name, report["summary"])
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit):
            cli.parse(["check", "--help"])
        for option in re.findall(r"--[a-z][a-z-]+", page):
            self.assertIn(option, out.getvalue())
        for text in ("20 seconds", "200,000 files", "32 MiB", "at most 8"):
            self.assertIn(text, page)
        limits = (
            crypto_registry.SECONDS,
            crypto_walk.MAX_FILES,
            weakness_registry.MAX_DATA >> 20,
            workers.USUAL,
            weakness_scan.CONNECT_SECONDS,
            crypto_walk.MAX_SECONDS,
        )
        self.assertEqual(limits, (20, 200_000, 32, 8, 60, 900))


class Tracking(Checked):
    def test_results_are_tracked_over_several_checks(self):
        self.write("a.fictional", "found xss\nfound sql-injection some-name\n")
        report = self.scan("--track", "new")
        key = report["tracked_in"]
        self.assertIn(key, self.show(report))
        listed = json.loads(self.call("findings", "list", key, "--json"))["items"]
        self.assertEqual(len(listed), 3)
        self.write("a.fictional", "found xss\n")
        self.assertEqual(self.scan("--track", key)["tracked_in"], key)
        again = json.loads(self.call("findings", "list", key, "--json"))["items"]
        self.assertEqual({i["id"] for i in again}, {i["id"] for i in listed})

    def test_a_record_learns_that_nothing_is_left(self):
        self.write("a.fictional", "found xss\n")
        key = self.scan("--track", "new")["tracked_in"]
        for path in self.code.iterdir():
            path.unlink()
        self.write("a.fictional", "")
        report = self.scan("--track", key)
        self.assertEqual(report["tracked_in"], key)
        items = json.loads(self.call("findings", "list", key, "--json"))["items"]
        self.assertTrue(items)
        for item in items:
            shown = json.loads(self.call("findings", "show", key, item["id"], "--json"))
            self.assertFalse(shown["present_in_latest_import"])
        self.assertIsNone(self.scan("--track", "new")["tracked_in"])

    def test_an_answered_question_is_not_asked_again(self):
        self.write("a.fictional", "check xss\nfound secret-in-code\n")
        key = self.scan("--track", "new")["tracked_in"]

        def items():
            return json.loads(self.call("findings", "list", key, "--json"))["items"]

        def reject(name):
            (item,) = (i for i in items() if i["category"] == name)
            words = ("--by", "Fictional Owner", "--reason", "It is meant to be so")
            self.call("findings", "reject", key, item["id"], *words)

        reject("xss")
        reject("secret-in-code")
        report = self.scan("--track", key)
        text = self.show(report)
        self.assertEqual(report["summary"]["answered"], 1)
        self.assertEqual(sum(report["summary"]["to_check"].values()), 0)
        self.assertEqual(sum(report["summary"]["found"].values()), 1)
        self.assertIn("1 question was answered before", text)
        self.assertNotIn("Is that so on purpose?", text)
        self.assertIn("## Answered before", self.text(report))
        self.assertNotIn("Is that so", self.brief(report))
        (run,) = json.loads(self.show(report, "--sarif"))["runs"]
        self.assertEqual(sum("suppressions" in r for r in run["results"]), 1)
        self.assertEqual(len(items()), 3)
        self.assertEqual(self.scan("--track", key)["summary"]["answered"], 1)
        self.write("a.fictional", "check xss\ncheck xss\nfound secret-in-code\n")
        report = self.scan("--track", key)
        self.assertEqual(report["summary"]["answered"], 0)
        self.assertEqual(sum(report["summary"]["to_check"].values()), 2)
        self.write("a.fictional", "check xss\n")
        self.assertEqual(self.scan("--track", key)["summary"]["answered"], 0)

    def test_an_answer_counts_only_for_the_question_that_was_asked(self):
        self.write("a.fictional", "check xss\n")
        key = self.scan("--track", "new")["tracked_in"]
        (item,) = (
            i
            for i in json.loads(self.call("findings", "list", key, "--json"))["items"]
            if i["category"] == "xss"
        )
        words = ("--by", "Fictional Owner", "--reason", "It is meant to be so")
        self.call("findings", "reject", key, item["id"], *words)
        self.assertEqual(self.scan("--track", key)["summary"]["answered"], 1)
        self.write("a.fictional", "check xss? Is this the same code?\n")
        for _ in range(3):
            report = self.scan("--track", key)
            self.assertEqual(report["summary"]["answered"], 0)
            self.assertIn("Is this the same code?", self.show(report))
        self.call("findings", "reopen", key, item["id"], *words)
        self.assertEqual(self.scan("--track", key)["summary"]["answered"], 0)
        self.call("findings", "reject", key, item["id"], *words)
        self.assertEqual(self.scan("--track", key)["summary"]["answered"], 1)

    def test_a_record_from_before_answers_were_counted_is_still_shown(self):
        self.write("a.fictional", "check xss\nfound sql-injection\n")
        old = self.scan()
        del old["summary"]["answered"]
        for item in old["items"]:
            del item["answered"]
        with patch.object(crypto_store, "report", return_value=old):
            self.assertIn("Is that so on purpose?", self.show(old))
            (run,) = json.loads(self.show(old, "--sarif"))["runs"]
        self.assertFalse(any("suppressions" in r for r in run["results"]))

    def test_the_words_of_the_report_are_not_taken_for_secrets(self):
        self.write("a.fictional", "found xss\ncheck missing-owner-check\n")
        key = self.scan("--track", "new")["tracked_in"]
        listed = json.loads(self.call("findings", "status", key, "--json"))
        self.assertEqual(listed["possible_secrets"], [])
        self.assertNotIn("[removed", self.call("findings", "list", key, "--json"))

    def test_sarif_names_every_result(self):
        self.write("a b.fictional", "found secret-in-code\ncheck missing-owner-check\n")
        report = self.scan()
        (run,) = json.loads(self.show(report, "--sarif"))["runs"]
        self.assertEqual(
            [(r["ruleId"], r["level"]) for r in run["results"]],
            [
                ("secret-in-code/found", "error"),
                ("missing-owner-check/check", "note"),
                ("cryptography/outdated", "warning"),
            ],
        )
        named = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        self.assertEqual(named, {r["ruleId"] for r in run["results"]})
        first = run["results"][0]
        place = first["locations"][0]["physicalLocation"]
        self.assertEqual(place["artifactLocation"]["uri"], "a%20b.fictional")
        way = first["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(way), 2)
        scan = super().scan(command=("crypto", "scan"))
        self.call("show", scan["record_id"], "--sarif", code=2)
        self.assertIn("This record has no SARIF form", self.errors)


class Together(Checked):
    """Several processes give what one gives, and none of them outlives the check."""

    def fill(self):
        for number in range(60):
            self.write(f"p{number % 7}/{number}.py", WEAK * (number % 5 + 1))
            self.write(f"p{number % 7}/{number}.fictional", "found xss\n")
        self.write("broken.py", "def (:\n")
        self.write("nginx.conf", "http { include more.conf; }\n")
        self.write("more.conf", "ssl_protocols TLSv1;\n")

    def test_the_number_of_processes_changes_nothing(self):
        self.fill()
        results = [code_scan.scan(self.code, jobs=jobs) for jobs in (1, 2, 5)]
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], results[2])
        alone = crypto_scan.scan(self.code)
        self.assertEqual(results[0]["entries"], alone["entries"])
        self.assertEqual(results[0]["hints"], alone["hints"])
        apart = weakness_scan.scan(self.code)
        self.assertEqual(results[0]["weaknesses"], apart["entries"])

    def test_two_runs_give_the_same_result(self):
        self.write("models.py", MODELS)
        self.write("views.py", VIEWS)
        self.write("urls.py", URLS)
        run = (
            "import json, sys; from pathlib import Path; from blackscope import code_scan; "
            "print(json.dumps(code_scan.scan(Path(sys.argv[1]))['weaknesses']))"
        )
        results = {
            subprocess.run(
                [sys.executable, "-c", run, self.code],
                env=os.environ | {"PYTHONHASHSEED": str(seed)},
                capture_output=True,
                check=True,
                text=True,
            ).stdout
            for seed in range(6)
        }
        (result,) = results
        self.assertIn("missing-owner-check", result)

    def test_a_process_that_dies_loses_one_file(self):
        self.fill()

        def read(file):
            if file.path == "p1/1.fictional":
                os.kill(os.getpid(), signal.SIGKILL)
            return file.text().splitlines()

        self.detect(Lines(read=read))
        result = code_scan.scan(self.code, jobs=3)
        lost = [e for e in result["skipped"]["entries"] if "fictional" in e["path"]]
        self.assertEqual(
            lost,
            [{"path": "p1/1.fictional", "reason": "examination-failed", "files": 1}],
        )
        self.assertEqual(len(result["weaknesses"]), 59)

    def test_a_judgement_that_dies_takes_no_other_with_it(self):
        self.fill()

        def connect(project):
            os.kill(os.getpid(), signal.SIGKILL)

        self.detect(Lines(), Lines("other", connect=connect))
        result = code_scan.scan(self.code, jobs=2)
        self.assertEqual(result["failed"], ["other"])
        self.assertEqual(len(result["weaknesses"]), 60)

    def test_only_plain_data_comes_back(self):
        self.assertEqual(workers.plain(workers._answer(set, [[1]])), (True, {1}))
        numbers = array("I", [1, 70000])
        answer = workers._answer(lambda: numbers, ())
        self.assertEqual(workers.plain(answer), (True, numbers))
        for thing in (os.system, workers.usual, Path("x")):
            with self.assertRaises(workers.pickle.UnpicklingError):
                workers.plain(workers.pickle.dumps(thing))

    def test_an_answer_cannot_reach_what_a_module_only_imported(self):
        for module, name in (
            ("programs", "subprocess.Popen"),
            ("check", "Path"),
            ("crypto_settings", "__builtins__.get"),
            ("crypto_settings", "re.compile"),
        ):
            words = (f"blackscope.{module}", name)
            data = b"".join(b"\x8c" + bytes([len(w)]) + w.encode() for w in words)
            with self.assertRaises(workers.pickle.UnpicklingError, msg=name):
                workers.plain(b"\x80\x04" + data + b"\x93.")

    def test_languages_without_rules_are_not_called_examined(self):
        self.detect(weakness_settings, weakness_unsafe)
        self.write("a.go", "package a\n")
        self.write("a.kt", "fun a() {}\n")
        self.write("b.PY", "import os\n")
        self.write("settings.gradle", "include 'app'\n")
        report = self.scan()
        self.assertFalse(report["complete"])
        self.assertEqual(report["summary"]["cryptography_only"]["go"], 1)
        self.assertEqual(report["skipped"]["counts"]["unsupported-language"], 2)
        text = self.show(report)
        self.assertIn("1 Go file read for cryptography and secrets only", text)
        self.assertIn("2 files read for secrets at most", text)

    def test_a_missing_part_stands_in_the_first_line(self):
        def broken(project):
            raise KeyError("fictional")

        self.detect(Lines(connect=broken))
        self.write("a.fictional", "\n")
        report = self.scan()
        line = "No problem was found, but 1 part of the check did not finish."
        self.assertIn(line, self.show(report))
        self.assertEqual(self.text(report).count(line), 2)
        self.assertNotIn("that the code itself shows", self.text(report))

    def test_no_problem_never_stands_without_what_can_be_missed(self):
        self.write("a.fictional", "")
        report = self.scan()
        line = "No problem was found that the code itself shows."
        self.assertIn("\n".join([line, *check_report.PARTLY]), self.show(report))
        both = " ".join([line, *check_report.PARTLY])
        self.assertEqual(self.text(report).count(both), 2)
        self.assertEqual(self.text(report).count(line), 2)

    def test_open_points_are_never_called_no_problem(self):
        for lines, wanted in (
            ("check private-data-exposed\n" * 2, "2 points need an answer"),
            (
                "check sql-injection\n",
                "Found 1 probable weakness, please check it: 1 h",
            ),
        ):
            self.write("a.fictional", lines)
            report = self.scan()
            shown = self.show(report)
            self.assertIn(wanted, shown.splitlines()[2])
            for text in (shown, self.text(report)):
                self.assertNotIn("No problem", text)
                self.assertEqual(check_report.PARTLY[2] in text, "points" in wanted)
        self.assertIn("PROBABLY A WEAKNESS", self.brief(report))
        (run,) = json.loads(self.show(report, "--sarif"))["runs"]
        (result,) = (r for r in run["results"] if r["ruleId"] == "sql-injection/check")
        self.assertEqual(result["level"], "warning")

    def test_an_app_with_nothing_but_open_points_names_the_worst(self):
        self.write(
            "a.fictional",
            "found sql-injection\nfound sql-injection\nfound open-redirect\n"
            "found private-data-exposed\n",
        )
        report = self.scan()
        self.assertEqual(sum(report["summary"]["found"].values()), 0)
        first, second = self.show(report).splitlines()[2:4]
        self.assertEqual(
            first, "Found 3 probable weaknesses, please check them: 2 high, 1 medium."
        )
        self.assertEqual(
            second,
            "1 more point needs an answer from a person. The most serious is high.",
        )

    def test_a_low_point_hides_nothing_serious(self):
        self.enterContext(patch.object(weakness_scan, "ONE_PLACE", False))
        self.write(
            "a.fictional", "check sql-injection\nfound missing-frame-or-content-rule\n"
        )
        report = self.scan()
        self.assertEqual(sum(report["summary"]["probable"].values()), 1)
        self.assertEqual(sum(report["summary"]["to_check"].values()), 1)
        frame = self.title(report, "missing-frame-or-content-rule")
        for text in (self.show(report), self.text(report)):
            places = [
                text.index("Probably a weakness, please check"),
                text.index(self.title(report, "sql-injection")),
                text.index("Fix, the most serious first"),
                text.index(frame),
            ]
            self.assertEqual(places, sorted(places))
        asked = "".join(f"check+ missing-role-check? Is it {n}?\n" for n in range(9))
        self.write("b.fictional", asked)
        shown = self.show(self.scan())
        self.assertNotIn(frame, shown)
        self.assertIn("1 cause with 1 place, in the report.", shown)
        self.assertIn(self.title(report, "sql-injection"), shown)

    def test_names_from_the_code_are_written_out_once(self):
        self.detect(Lines(read=lambda file: [r"found xss App\Order"]))
        self.write("a.fictional", "\n")
        report = self.scan()
        once = r"App\\Order"
        (item,) = report["items"]
        self.assertEqual(item["subject"], once)
        results = json.loads(self.show(report, "--sarif"))["runs"][0]["results"]
        texts = [result["message"]["text"] for result in results]
        self.assertTrue(any(text.startswith(f"{once}: ") for text in texts))
        found = (
            self.root / report["record_id"] / crypto_store.CHECK_FINDINGS
        ).read_text()
        self.assertIn(f"({once})", json.loads(found)["findings"][0]["title"])
        self.assertIn(f"{once} in ", self.show(report))

    def test_names_from_the_code_cannot_act_on_a_terminal(self):
        name = "p\x1b[31m\u202eq"
        self.detect(Lines(read=lambda file: [f"found xss {name}"]))
        self.write("a.fictional", "\n")
        (item,) = self.scan()["items"]
        self.assertTrue(item["subject"].isprintable())


MODELS = """
from django.db import models
class Order(models.Model):
    owner = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    text = models.TextField()
"""
VIEWS = """
from rest_framework.permissions import IsAuthenticated
from rest_framework.viewsets import ModelViewSet
from models import Order
class OrderViewSet(ModelViewSet):
    queryset = Order.objects.all()
    permission_classes = [IsAuthenticated]
"""
URLS = """
from rest_framework import routers
from views import OrderViewSet
router = routers.DefaultRouter()
router.register("orders", OrderViewSet)
urlpatterns = router.urls
"""
STARTED = """
import os, sys, time
from contextlib import redirect_stdout
from pathlib import Path
from blackscope import cli, crypto_registry
def analyze(analyzer, path, content):
    Path(sys.argv[1], str(os.getpid())).touch()
    while True:
        time.sleep(0.01)
crypto_registry.analyze = analyze
sys.exit(cli.main(sys.argv[2:]))
"""


class Ending(Code):
    def test_every_process_ends_with_blackscope(self):
        for number in range(80):
            self.write(f"{number}.py", WEAK)
        for name in ("SIGINT", "SIGTERM", "SIGKILL"):
            with self.subTest(name):
                running = self.home / name
                running.mkdir()
                words = ("check", self.code, "--confirm-permission", "--jobs", "3")
                child = subprocess.Popen(
                    [sys.executable, "-B", "-c", STARTED, str(running)]
                    + list(map(str, words)),
                    env=os.environ | {"PYTHONPATH": str(ROOT)},
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )
                with child:
                    try:
                        deadline = time.monotonic() + 20
                        while len(os.listdir(running)) < 3:
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(0.02)
                        # A terminal sends Ctrl-C to all of them.
                        os.killpg(child.pid, signal.SIGINT) if name == "SIGINT" else (
                            child.send_signal(getattr(signal, name))
                        )
                        out, err = child.communicate(timeout=20)
                    finally:
                        child.kill()
                self.assertEqual(out, b"")
                self.assertNotIn(b"Traceback", err)
                if name != "SIGKILL":
                    self.assertEqual(child.returncode, 128 + getattr(signal, name), err)
                    self.assertIn(b"No record was created", err)
                numbers = [int(number) for number in os.listdir(running)]
                deadline = time.monotonic() + 5
                while not all(map(gone, numbers)) and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual([n for n in numbers if not gone(n)], [])


class Checkout(Checked):
    commit = "0123456789abcdef" * 2 + "01234567"

    def test_the_commit_is_read_without_git(self):
        self.write(".git/HEAD", "ref: refs/heads/feature/one\n")
        self.write(".git/refs/heads/feature/one", self.commit + "\n")
        source = self.scan()["source"]
        self.assertEqual(
            source,
            {"repository": None, "commit": self.commit, "branch": "feature/one"},
        )
        (self.code / ".git/refs/heads/feature/one").unlink()
        self.write(".git/packed-refs", f"{self.commit} refs/heads/feature/one\n")
        self.assertEqual(self.scan()["source"], source)
        self.write(".git/HEAD", self.commit)
        self.assertIsNone(self.scan()["source"]["branch"])

    def test_a_hostile_git_folder_says_nothing(self):
        secret = self.home / "secret"
        secret.write_text("private words\n")
        for head in ("ref: refs/heads/../../../secret", "x" * 9000, "\x1b[31m", ""):
            self.write(".git/HEAD", head)
            self.assertIsNone(self.scan()["source"])
        (self.code / ".git/HEAD").unlink()
        os.mkfifo(self.code / ".git/HEAD")
        self.assertIsNone(self.scan()["source"])

    def test_a_link_inside_the_git_folder_leads_nowhere(self):
        token = "ab" * 20
        outside = self.home / "private"
        outside.mkdir()
        (outside / "token").write_text(token)
        (outside / "HEAD").write_text(token)
        git = self.code / ".git"
        self.write(".git/HEAD", "ref: refs/heads/token\n")
        (git / "refs").mkdir()
        (git / "refs/heads").symlink_to(outside)
        self.assertNotIn(token, self.call("check", self.code, "--confirm-permission"))
        self.assertIsNone(self.scan()["source"])
        shutil.rmtree(git)
        git.symlink_to(outside)
        self.assertIsNone(self.scan()["source"])


if __name__ == "__main__":
    unittest.main()
