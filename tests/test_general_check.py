"""The optional general check, with a stand-in for Opengrep that scans nothing."""

import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from blackscope import cli, errors, findings_import, findings_store, programs
from blackscope import general_check as general
from blackscope.policy import Denied
from tests.test_repository import gone

ROOT = Path(__file__).resolve().parents[1]
STAND_IN = Path(__file__).with_name("scanner_stand_in.py")
SOURCE = "query('fictional ' + secret_value_7731)"
STOPPED = 128 + signal.SIGINT


class Scanner(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.code, self.rules, self.tools, self.home, self.workspace = (
            self.base / name for name in ("app", "rules", "tools", "home", "work")
        )
        for folder in (self.code, self.rules, self.tools, self.home, self.workspace):
            folder.mkdir(mode=0o700)
        (self.code / "app.py").write_text(SOURCE + "\n")
        (self.rules / "one.yml").write_text("rules: []\n")
        self.program = self.tools / "opengrep"
        self.program.write_text(f"#!{sys.executable} -I\n{STAND_IN.read_text()}")
        self.program.chmod(0o700)
        path = f"{self.tools}:/usr/bin:/bin"
        self.enterContext(
            patch.dict(os.environ, HOME=str(self.home), PATH=path, GH_TOKEN="x")
        )
        self.plan()

    def result(self, path="app.py", rule="sql", line=1, **more):
        """One result as Opengrep 2.2.0 writes it, with pieces of the code in it."""
        place = {
            "artifactLocation": {
                "uri": f"{self.code}/{path}",
                "uriBaseId": "%SRCROOT%",
            },
            "region": {
                "startLine": line,
                "startColumn": 1,
                "endLine": line,
                "endColumn": 9,
                "snippet": {"text": SOURCE},
            },
        }
        return {
            "ruleId": rule,
            "message": {"text": f"Text of the user in {SOURCE}"},
            "locations": [{"physicalLocation": place}],
            "fingerprints": {"matchBasedId/v1": "0" * 128 + "_0"},
            "properties": {},
        } | more

    def rule(self, name="sql", level="error", title="SQL injection", text=None):
        return {
            "id": name,
            "name": name,
            "defaultConfiguration": {"level": level},
            "shortDescription": {"text": title},
            "fullDescription": {
                "text": text or "Text of the user in $X.\nUse parameters."
            },
        }

    def plan(self, results=(), rules=None, scanned=("app.py",), **more):
        values = {"version": "2.2.0", "code": 0, "skipped": [], "errors": []} | more
        driver = {"name": values.pop("name", "Opengrep"), "semanticVersion": "2.2.0"}
        driver["rules"] = [self.rule()] if rules is None else rules
        run = {"tool": {"driver": driver}, "results": list(results)}
        run["invocations"] = [{"executionSuccessful": True}]
        report = {
            "version": values.pop("reported", values["version"]),
            "errors": values.pop("errors"),
            "paths": {
                "scanned": [f"{self.code}/{path}" for path in scanned],
                "skipped": [
                    {"path": f"{self.code}/{path}", "reason": reason}
                    for path, reason in values.pop("skipped")
                ],
            },
        }
        document = {"version": "2.1.0", "runs": [run]}
        (self.tools / "sarif").write_text(json.dumps(document))
        (self.tools / "json").write_text(json.dumps(report))
        (self.tools / "plan.json").write_text(json.dumps(values))
        (self.tools / "started.json").unlink(missing_ok=True)

    def run_check(self, **options):
        options = {"rules": str(self.rules)} | options
        result = general.run(self.code, self.workspace, **options)
        self.assertEqual(list(self.workspace.iterdir()), [])
        text = "\n".join(general.text(result))
        self.assertNotIn("Traceback", text)
        self.assertNotIn(str(self.base), text)
        self.assertNotIn("\u2014", text)
        return result, text

    def started(self):
        path = self.tools / "started.json"
        return json.loads(path.read_text()) if path.exists() else None

    def unfinished(self, status, *words, **options):
        """Other weaknesses were not checked, and the text says so."""
        result, text = self.run_check(**options)
        self.assertEqual(result["status"], status)
        self.assertEqual((result["findings"], result["sarif"]), (0, None))
        self.assertIn("were not checked", text)
        self.assertNotIn("reported nothing", text)
        for word in words:
            self.assertIn(word, text)

    def call(self, *options):
        out, err = io.StringIO(), io.StringIO()
        words = ["check", str(self.code), "--confirm-permission", *options]
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(words)
        return code, out.getvalue(), err.getvalue()


class Starting(Scanner):
    def test_it_is_started_with_fixed_arguments_and_little_else(self):
        with patch.dict(os.environ, https_proxy="http://x", SEMGREP_RULES="auto"):
            self.run_check()
        started = self.started()
        arguments = started["arguments"]
        self.assertEqual(arguments[0], "scan")
        self.assertEqual(arguments[-1], str(self.code))
        for option in (
            f"--config={self.rules}",
            f"--project-root={self.code}",
            "--no-git-ignore",
            "--x-ignore-semgrepignore-files",
            "--no-autofix",
            "--exclude=node_modules",
        ):
            self.assertIn(option, arguments)
        self.assertTrue(all(word.startswith("--") for word in arguments[1:-1]))
        environment = started["environment"]
        private = f"{self.workspace}/general/"
        for name in ("HOME", "TMPDIR", "PATH"):
            self.assertTrue(environment.pop(name).startswith(private), name)
        self.assertTrue(started["folder"].startswith(private))
        environment.pop("LC_CTYPE", None)
        self.assertEqual(
            environment,
            {
                "LC_ALL": "C",
                "SEMGREP_SEND_METRICS": "off",
                "SEMGREP_ENABLE_VERSION_CHECK": "0",
            },
        )

    def test_without_the_program_or_rules_it_says_what_to_do(self):
        self.unfinished("no-rules", "--general-rules FOLDER", rules=None)
        self.assertIsNone(self.started())
        with patch.dict(os.environ, PATH="/usr/bin:/bin"):
            if programs.find("opengrep"):
                self.skipTest("Opengrep is installed on this system")
            self.unfinished("not-installed", general.INSTALL, rules=None)
            self.unfinished("not-installed", general.INSTALL)
            result, _ = self.run_check(scanner=str(self.program))
            self.assertEqual(result["status"], "done")

    def test_only_tested_versions_run_unless_the_user_names_the_program(self):
        for version in ("1.33.1", "2.2.1"):
            self.plan([self.result()], version=version)
            self.unfinished("untested-version", version, "2.2.0", "--scanner PATH")
            self.assertIsNone(self.started())
            result, text = self.run_check(scanner=str(self.program))
            self.assertEqual((result["status"], result["findings"]), ("done", 1))
            self.assertIn(f"Version {version} was not tested", text)
        for version in ("\x1b[31m2.2.0", "", "2.2"):
            self.plan(version=version)
            self.unfinished("failed", "could not be started")

    def test_wrong_paths_are_refused(self):
        plain = self.base / "plain"
        plain.write_text("rules: []\n")
        empty = self.base / "empty"
        empty.mkdir()
        inside = self.code / "opengrep"
        inside.symlink_to(self.program)
        copy, outside = self.code / "copy", self.base / "outside"
        copy.write_bytes(self.program.read_bytes())
        copy.chmod(0o700)
        outside.symlink_to(copy)
        for reason, options in (
            ("The scanner is not a program", {"scanner": str(plain)}),
            ("The scanner is not a program", {"scanner": str(self.tools)}),
            ("The scanner is inside the code to be checked", {"scanner": str(inside)}),
            ("The scanner is inside the code to be checked", {"scanner": str(outside)}),
            ("The rules folder is not a folder", {"rules": str(plain)}),
            ("The rules folder holds no rules", {"rules": str(empty)}),
        ):
            with self.assertRaises(Denied) as caught:
                self.run_check(**options)
            self.assertEqual(str(caught.exception), reason)
            self.assertIn(reason, errors.REASONS)
        for name, value in (("RULE_FILES", 0), ("RULE_BYTES", 1)):
            with (
                patch.object(general, name, value),
                self.assertRaises(Denied) as caught,
            ):
                self.run_check()
            self.assertIn(str(caught.exception), errors.REASONS)
        with patch.dict(os.environ, PATH=str(self.code)):
            with self.assertRaises(Denied):
                self.run_check()
        self.assertIsNone(self.started())

    def test_the_hash_of_the_rules_follows_names_and_content(self):
        seen = {self.run_check()[0]["rules"]["sha256"]}
        self.assertEqual({self.run_check()[0]["rules"]["sha256"]}, seen)
        (self.rules / "one.yml").write_text("rules: [] # changed\n")
        seen.add(self.run_check()[0]["rules"]["sha256"])
        (self.rules / "one.yml").rename(self.rules / "two.yml")
        seen.add(self.run_check()[0]["rules"]["sha256"])
        self.assertEqual(len(seen), 3)


class Results(Scanner):
    def test_results_keep_the_place_and_the_words_of_the_rule_only(self):
        rules = [
            self.rule(),
            self.rule("log", "note", "Opengrep Finding: log", "Logs $X.\nMore."),
            self.rule("unused"),
        ]
        marked = {"suppressions": [{"kind": "inSource"}]}
        self.plan(
            [
                self.result("b.py", "log", 7),
                self.result("a\x1b.py", line=3, **marked),
                self.result(line=2),
            ],
            rules,
            ("app.py", "b.py", "a\x1b.py"),
        )
        result, text = self.run_check()
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["severities"], {"high": 2, "low": 1})
        self.assertIn(
            "3 results in 3 files, with 3 rules you chose: 2 high, 1 low", text
        )
        self.assertIn("not from BlackScope. Nobody has confirmed them", text)
        self.assertIn("1 result marked in the code", text)
        sarif = result["sarif"]
        for private in (b"secret_value", b"matchBasedId", str(self.base).encode()):
            self.assertNotIn(private, sarif)
        found = findings_import.read(sarif)["findings"]
        self.assertEqual(
            [
                (f["location"]["uri"], f["location"]["line"], f["rule"], f["title"])
                for f in found
            ],
            [
                ("a\\x1b.py", 3, "sql", "SQL injection"),
                ("app.py", 2, "sql", "SQL injection"),
                ("b.py", 7, "log", "Logs $X."),
            ],
        )
        self.assertEqual([f["claims"] for f in found], [{"suppressed": True}, {}, {}])
        self.assertEqual(found[2]["remediation"], "Logs $X.\nMore.")

    def test_check_imports_them_as_external_reports(self):
        self.plan([self.result()])
        code, out, err = self.call("--general-rules", str(self.rules), "--json")
        self.assertEqual(code, 0, err)
        part = json.loads(out)["general"]
        self.assertEqual((part["status"], part["version"]), ("done", "2.2.0"))
        with findings_store.opened(part["record_id"]) as (record, _):
            (item,) = (
                item
                for item in record.items.values()
                if item["occurrences"][0]["source"] == "Opengrep"
            )
            self.assertEqual(item["state"], "external-report")
        stored = b"".join(
            path.read_bytes()
            for path in (self.home / ".blackscope").rglob("*")
            if path.is_file()
        )
        self.assertNotIn(b"secret_value", stored)

    def test_check_still_works_without_the_program(self):
        with patch.object(programs, "find", return_value=None):
            code, out, err = self.call()
        self.assertEqual(code, 0, err)
        self.assertIn("were not checked", out)
        self.assertIn(general.INSTALL, out)

    def test_no_result_is_never_all_clear(self):
        result, text = self.run_check()
        self.assertEqual((result["status"], result["sarif"]), ("done", None))
        self.assertIn("reported nothing in 1 file", text)
        self.assertIn("does not mean that nothing is there", text)
        self.plan(scanned=())
        result, text = self.run_check()
        self.assertIn("were not checked: your rules cover no file", text)

    def test_what_was_left_out_is_counted(self):
        self.plan(
            [self.result()],
            scanned=("app.py", "odd.py", "slow.py"),
            skipped=(
                ("odd.py", general.BROKEN),
                ("big.js", "exceeded_size_limit"),
                ("node_modules", general.EXCLUDED),
            ),
            errors=[
                {"path": f"{self.code}/slow.py", "type": "Timeout", "rule_id": "sql"},
                {"type": "Rule parse error", "rule_id": "bad"},
            ],
            code=2,
            messages="[00.1][WARNING]: skipping invalid rule config /x/ci.yml: x",
        )
        result, text = self.run_check()
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["files"], {"read": 1, "partly_read": 2, "not_read": 1})
        rules = result["rules"]
        self.assertEqual((rules["not_usable"], rules["files_not_usable"]), (1, 1))
        for line in (
            "The run was not complete",
            "2 files could be read only in part",
            "1 file not read",
            "1 rule problem",
            "1 file in the rules folder",
        ):
            self.assertIn(line, text)

    def test_an_unusable_rule_file_alone_makes_the_run_incomplete(self):
        self.plan(messages="[00.1][WARNING]: skipping invalid rule config /x: x")
        result, text = self.run_check()
        self.assertEqual(result["status"], "incomplete")
        self.assertIn("The run was not complete", text)

    def test_private_records_and_the_workspace_are_left_out(self):
        store = self.home / ".blackscope"
        store.mkdir(mode=0o700)

        def left_out(directory):
            folder = self.workspace / "general"
            words = general._command("opengrep", directory, self.rules, folder)
            return [word for word in words if word.startswith("--exclude=/")]

        self.assertEqual(left_out(self.code), [])
        self.assertEqual(left_out(self.home), ["--exclude=/.blackscope"])
        self.assertEqual(
            left_out(self.base), ["--exclude=/home/.blackscope", "--exclude=/work"]
        )
        self.assertEqual(
            general._inside(Path("/a/b [1]*/c"), Path("/a")),
            ["--exclude=/b\\ \\[1\\]\\*/c"],
        )

    def test_what_the_import_would_refuse_is_made_smaller(self):
        long = "d/" * 1500 + "app.py"
        self.plan(
            [
                self.result(long),
                *(self.result(line=n + 1, rule="wide") for n in range(1500)),
            ],
            [self.rule(), self.rule("wide", text="\u00e9" * 5000)],
            ("app.py", long, long + "x"),
            skipped=((long, general.BROKEN), (long + "x", "exceeded_size_limit")),
        )
        result, _ = self.run_check()
        self.assertEqual(result["files"], {"read": 2, "partly_read": 1, "not_read": 1})
        sarif = result["sarif"]
        found = findings_import.read(sarif)["findings"]
        wide = [f for f in found if f["rule"] == "wide"]
        self.assertEqual({len(f["remediation"]) for f in wide}, {general.SHORT})
        self.assertEqual({len(f["location"]["uri"]) for f in found}, {6, 1003})

    def test_too_many_results_are_cut_and_counted(self):
        most = findings_import.MAX_FINDINGS
        rules = [
            self.rule("a", "note", text="x" * 9000),
            *(self.rule(f"r{n}", text="y" * 9000) for n in range(1500)),
        ]
        self.plan(
            [
                *(self.result(rule="a", line=n + 1) for n in range(most)),
                *(self.result(rule=f"r{n}") for n in range(1500)),
            ],
            rules,
        )
        result, text = self.run_check()
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual((result["findings"], result["not_kept"]), (most, 1500))
        self.assertEqual(result["severities"], {"high": 1500, "low": most - 1500})
        self.assertIn("1500 more results left out", text)
        found = findings_import.read(result["sarif"])["findings"]
        self.assertEqual(len(found), most)


class Failing(Scanner):
    def test_a_failed_run_is_never_no_result(self):
        for change, words in (
            ({"code": 7, "rules": []}, "reported an error"),
            ({"code": 2, "scanned": ()}, "reported an error"),
            ({"code": 9}, "reported an error"),
            ({"signal": True}, "ended before it was done"),
            ({"reported": "2.1.0"}, "could not be read"),
            ({"name": "Other"}, "could not be read"),
        ):
            with self.subTest(change=change):
                self.plan(**{"results": [self.result()]} | change)
                self.unfinished("failed", words)

    def test_missing_cut_or_strange_files_fail(self):
        self.plan([self.result()])
        whole = {name: (self.tools / name).read_bytes() for name in ("sarif", "json")}
        for name, data in whole.items():
            path = self.tools / name
            path.unlink()
            self.unfinished("failed", "reported an error")
            for changed in (
                b"",
                data[:-1],
                b"[]",
                b'{"runs": [1], "version": "2.2.0"}',
                b"[" * 200_000,
                data.replace(str(self.code).encode(), b"/elsewhere"),
                data.replace(str(self.code).encode(), str(self.code).encode() + b"x"),
            ):
                path.write_bytes(changed)
                self.unfinished("failed", "could not be read")
            path.write_bytes(data)
        sarif = whole["sarif"]
        for old, new in (
            (b'"ruleId": "sql"', b'"ruleId": "other"'),
            (b'"ruleId": "sql"', b'"level": "error", "ruleId": "other"'),
            (b'"id": "sql"', b'"id": 7'),
            (b'"id": "sql"', b'"id": "\\u200b"'),
            (b'"startLine": 1', b'"startLine": "1"'),
            (b'"level": "error"', b'"level": "worst"'),
            (b'"locations": [', b'"places": ['),
        ):
            self.assertIn(old, sarif)
            (self.tools / "sarif").write_bytes(sarif.replace(old, new))
            self.unfinished("failed", "could not be read")

    def test_too_much_output_or_time(self):
        self.plan([self.result(line=n + 1) for n in range(50)])
        size = (self.tools / "sarif").stat().st_size
        with patch.object(general, "FILE", size):
            self.unfinished("failed", "more than BlackScope reads")
        self.plan(
            code=2, rules=[], scanned=(), errors=[{"message": "x: File too large"}]
        )
        self.unfinished("failed", "more than BlackScope reads")
        self.plan(hang=True)
        with patch.object(general, "SECONDS", 2):
            self.unfinished("failed", "15 minutes")
        self.assert_nothing_left()

    def running(self):
        path = self.tools / "running"
        deadline = time.monotonic() + 20
        while not path.exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)
        numbers = [int(word) for word in path.read_text().split()]
        path.unlink()
        return numbers

    def assert_nothing_left(self, numbers=None):
        numbers = numbers or self.running()
        deadline = time.monotonic() + 5
        while not all(map(gone, numbers)) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual([n for n in numbers if not gone(n)], [])

    def test_a_stop_ends_it_and_leaves_nothing_behind(self):
        script = """
import sys
from pathlib import Path
from blackscope import cli, programs
from tests.crash import lose
running = Path(sys.argv.pop(1))
if running.name:
    exited = programs._exited
    def lost(child):
        if running.exists():
            lose()
        return exited(child)
    programs._exited = lost
sys.exit(cli.main())
"""
        self.plan(hang=True)
        temporary = self.base / "temporary"
        temporary.mkdir()
        command = ["check", self.code, "--confirm-permission", "--general-rules"]
        for number, lost in (
            (signal.SIGINT, ""),
            (signal.SIGTERM, ""),
            (signal.SIGHUP, ""),
            (None, self.tools / "running"),
        ):
            with self.subTest(number=number):
                with subprocess.Popen(
                    [sys.executable, "-B", "-c", script, lost, *command, self.rules],
                    env=os.environ
                    | {"PYTHONPATH": str(ROOT), "TMPDIR": str(temporary)},
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                ) as child:
                    if number:
                        numbers = self.running()
                        child.send_signal(number)
                    out, err = child.communicate(timeout=30)
                    if not number:
                        numbers = self.running()
                expected = 128 + number if number else STOPPED
                self.assertEqual(child.returncode, expected, err)
                self.assertIn(b"No record was created", err)
                self.assertEqual(out, b"")
                self.assert_nothing_left(numbers)
                self.assertEqual(list(temporary.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
