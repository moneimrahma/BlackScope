import tempfile
import unittest
from pathlib import Path
from unittest import mock

from blackscope import weakness_scan
from blackscope.weakness import CHECK, FOUND, RULES, Weakness
from blackscope.weakness_recommend import severity

SURE = {
    "secret-in-code",
    "open-database-rules",
    "unsafe-transport",
    "unsafe-cookie-or-cors",
    "debug-in-production",
    "unsafe-container",
    "unsafe-workflow",
    "known-vulnerable-dependency",
}
UNVERIFIED = "unverified-token-or-webhook"
APP = """from flask import Flask, request
import os
app = Flask(__name__)
@app.route("/x")
def x():
    os.system("ls " + request.args["q"])
"""
SERVICE = "services:\n  app:\n    build: .\n    user: root\n"


def certain(rule, api=None):
    return Weakness(rule, "app.py", 1, FOUND, "Seen", api=api)


class Certainty(unittest.TestCase):
    def test_nothing_outside_the_list_is_found(self):
        for rule in RULES:
            with self.subTest(rule=rule):
                (entry,) = weakness_scan.entries([certain(rule)])
                sure = rule in SURE
                self.assertEqual(entry["certainty"], FOUND if sure else CHECK)
                self.assertEqual(bool(entry["question"]), not sure)

    def test_only_a_check_of_a_token_that_the_code_switches_off(self):
        for api, expected in (
            ("jsonwebtoken.token-check-switched-off", FOUND),
            ("token-algorithm-none", FOUND),
            ("jose.token-not-verified", CHECK),
            ("webhook-not-verified", CHECK),
            (None, CHECK),
        ):
            with self.subTest(api=api):
                (entry,) = weakness_scan.entries([certain(UNVERIFIED, api)])
                self.assertEqual(entry["certainty"], expected)

    def test_a_question_of_a_detector_stays(self):
        asked = Weakness("xss", "a.py", 1, CHECK, "Seen", question="Is it so?")
        (entry,) = weakness_scan.entries([asked])
        self.assertEqual(entry["question"], "Is it so?")

    def test_the_severity_stays(self):
        for rule in RULES:
            api = "check-without-effect" if rule.startswith("missing-") else None
            with self.subTest(rule=rule):
                (now,) = weakness_scan.entries([certain(rule, api)])
                with mock.patch.object(weakness_scan, "ONE_PLACE", False):
                    (before,) = weakness_scan.entries([certain(rule, api)])
                self.assertEqual(before["certainty"], FOUND)
                self.assertEqual(before["id"], now["id"])
                self.assertEqual(severity(before), severity(now))

    def test_many_of_one_kind_leave_room_for_the_others(self):
        many = [
            Weakness("secret-in-code", "a.yml", n, FOUND, "Seen") for n in range(1, 9)
        ]
        few = [Weakness("command-injection", "z.py", n, FOUND, "Seen") for n in (1, 2)]
        test = [Weakness("xss", "tests/a.py", 1, FOUND, "Seen")]
        results = weakness_scan.entries([*many, *few, *test])
        self.assertEqual(weakness_scan.most(results), results)
        with mock.patch.object(weakness_scan, "MAX_RESULTS", 5):
            kept = weakness_scan.most(results)
        self.assertEqual(kept, [entry for entry in results if entry in kept])
        self.assertEqual(
            [(e["class"], e["line"]) for e in kept],
            [("secret-in-code", n) for n in (1, 2, 3)]
            + [("command-injection", n) for n in (1, 2)],
        )

    def test_a_whole_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "app.py").write_text(APP)
            Path(folder, "docker-compose.yml").write_text(SERVICE)
            entries = weakness_scan.scan(folder)["entries"]
        got = {e["class"]: e["certainty"] for e in entries}
        self.assertEqual(got["command-injection"], CHECK)
        self.assertEqual(got["unsafe-container"], FOUND)
        question = [e["question"] for e in entries if e["class"] == "command-injection"]
        self.assertEqual(question, [weakness_scan.INPUT])
