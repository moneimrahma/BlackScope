"""check and crypto scan from end to end, on fictional code in temporary folders."""

import io
import itertools
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from blackscope import (
    check,
    cli,
    crypto_registry,
    crypto_scan,
    crypto_store,
    crypto_walk,
    general_check,
)
from blackscope.crypto_analysis import Analysis, Hint, Use

CRASH = Path(__file__).with_name("crash.py")
WEAK = "import hashlib\nhashlib.md5(b'fictional')\n"
SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {"driver": {"name": "Fictional scanner", "version": "1"}},
            "results": [
                {
                    "ruleId": "fictional-rule",
                    "level": "warning",
                    "message": {"text": "A fictional weakness"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app.py"},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                }
            ],
        }
    ],
}


class Code(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, HOME=str(self.home)))
        self.root = self.home / ".blackscope"
        self.code = self.home / "app"
        self.code.mkdir()
        self.write("app.py", WEAK)

    def write(self, name, text=""):
        path = self.code / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
        return path

    def call(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            actual = cli.main(list(map(str, args)))
        self.assertEqual(actual, code, err.getvalue())
        self.errors = err.getvalue()
        return out.getvalue()

    def scan(self, *args, command=("check",)):
        text = self.call(*command, self.code, "--confirm-permission", "--json", *args)
        return json.loads(text)

    def places(self, report):
        return [(i["path"], i["line"], i["algorithm"]) for i in report["items"]]

    def reasons(self, report):
        return {e["path"]: e["reason"] for e in report["skipped"]["entries"]}


class Records(Code):
    def test_both_commands_save_one_private_record(self):
        for command in (("check",), ("crypto", "scan")):
            report = self.scan(command=command)
            key = report["record_id"]
            folder = self.root / key
            self.assertEqual(self.places(report), [("app.py", 2, "MD5")])
            self.assertEqual(report["general"] is None, command[0] == "crypto")
            for path in folder.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            stored = (folder / crypto_store.REPORT).read_text()
            self.assertEqual(json.loads(stored), report)
            self.assertEqual(self.call("crypto", "show", key, "--json"), stored)
            self.assertIn("1 outdated", self.call("crypto", "show", key))
            view = json.loads(self.call("status", key, "--json"))["records"][0]
            self.assertEqual(view["condition"], "normal")
            self.assertEqual(view["scan"]["findings"], 1)

    def test_the_steps_have_the_same_numbers_everywhere(self):
        self.write(
            "keys.py",
            "from cryptography.hazmat.primitives.asymmetric import rsa, x25519\n"
            "x25519.X25519PrivateKey.generate()\n"
            "rsa.generate_private_key(65537, 1024)\n",
        )
        report = self.scan()
        folder = self.root / report["record_id"]
        terminal = self.call("crypto", "show", report["record_id"])
        readable = (folder / "crypto-report.md").read_text()
        brief = (folder / "brief.txt").read_text()
        steps = report["recommendations"]
        self.assertGreater(len(steps), 2)
        for number, entry in enumerate(steps, 1):
            self.assertIn(f"  {number}. {entry['title']}\n", terminal)
            self.assertIn(f"### Step {number}: ", readable)
            self.assertIn(f"STEP {number}: {entry['title']} ", brief)
        self.assertIn("Equal rank with step", readable)

    def test_permission_must_be_stated(self):
        self.assertEqual(self.call("check", self.code, code=2), "")
        self.assertIn("--confirm-permission", self.errors)
        self.assertFalse(self.root.exists())

    def test_refusals_leave_nothing_behind(self):
        for args, reason in (
            ((self.home / "none",), "The directory is missing or cannot be read"),
            ((self.code / "app.py",), "That is not a directory you can read"),
            (("",), "Name the directory to read"),
            ((self.code, "--delete-by", "soon"), "The deletion time is not accepted"),
            (
                (self.code, "--delete-by", "2020-01-01T00:00:00Z"),
                "The deletion time is not accepted",
            ),
        ):
            for command in (("check",), ("crypto", "scan")):
                out = self.call(*command, *args, "--confirm-permission", code=2)
                self.assertEqual(out, "")
                self.assertIn(f"Denied: {reason}", self.errors)
                self.assertFalse(self.root.exists())

    def test_private_records_are_not_scanned(self):
        key = self.scan()["record_id"]
        for path in (self.root, self.root / key):
            self.call("check", path, "--confirm-permission", code=2)
            self.assertIn("Private records are not scanned", self.errors)
        self.code = self.home
        self.assertEqual(self.reasons(self.scan())[".blackscope"], "private-records")

    def test_other_commands_refuse_a_scan_record(self):
        key = self.scan()["record_id"]
        for args in (("review", key), ("report", key), ("assess", key)):
            self.call(*args, code=2)
            self.assertIn("does not apply to a code scan", self.errors)
        demo = self.call("init", "--demo").strip()
        self.call("crypto", "show", demo, code=2)
        self.assertIn("This record is not a code scan", self.errors)

    def test_withdrawal_blocks_and_deletion_removes(self):
        key = self.scan()["record_id"]
        self.call("revoke", key)
        self.call("crypto", "show", key, code=2)
        held = json.loads(self.call("retention", key))
        self.assertTrue(held["verified"])
        self.call(
            *("delete", key, "--confirm-delete", key),
            *("--inventory-sha256", held["inventory_sha256"]),
        )
        self.assertEqual(os.listdir(self.root / key), [".retired"])

    def test_a_changed_file_is_noticed(self):
        for name in (crypto_store.REPORT, crypto_store.TEXT, crypto_store.FINDINGS):
            key = self.scan()["record_id"]
            path = self.root / key / name
            path.write_bytes(path.read_bytes().replace(b"MD5", b"MD6"))
            self.call("crypto", "show", key, code=2)
            self.assertIn("The saved code scan was changed", self.errors)
            view = json.loads(self.call("status", key, "--json"))["records"][0]
            self.assertEqual(view["condition"], "damaged")
            self.call("retention", key, code=2)
            held = json.loads(self.call("retention", key, "--unverified"))
            self.assertTrue(held["identified"])

    def test_a_killed_scan_can_always_be_settled(self):
        for stop in range(1, 80):
            for path in sorted(self.root.rglob("*"), reverse=True):
                path.unlink() if path.is_file() else path.rmdir()
            done = subprocess.run(
                [sys.executable, "-B", CRASH, str(stop), "crypto", "scan"]
                + [str(self.code), "--confirm-permission"],
                capture_output=True,
                timeout=60,
            )
            self.assertIn(done.returncode, (0, -signal.SIGKILL), done.stderr)
            for key in os.listdir(self.root) if self.root.exists() else ():
                view = json.loads(self.call("status", key, "--json"))["records"][0]
                if view["condition"] == "interrupted":
                    plan = self.call("recover", key)
                    code = plan.rpartition("--confirm ")[2].strip()
                    self.call("recover", key, "--confirm", code)
                    if (self.root / key).exists():
                        self.call("crypto", "show", key)
                else:
                    self.assertEqual(view["condition"], "normal")
            if done.returncode == 0:
                break
        self.assertEqual(done.returncode, 0)
        self.assertGreater(stop, 5)

    def import_findings(self, key):
        """Import the file of a scan into a new findings record, as a person would."""
        grant = self.home / "grant.json"
        example = Path(__file__).parents[1] / "examples/findings/permission.json"
        permission = json.loads(example.read_text())
        at = check.now()
        permission["starts"] = check.stamp(at)
        permission["expires"] = json.loads(self.call("retention", key))["delete_by"]
        grant.write_text(json.dumps(permission))
        grant.chmod(0o600)
        held = self.call("findings", "init", "--authorization", grant).strip()
        path = self.root / key / crypto_store.FINDINGS
        result = json.loads(self.call("findings", "import", held, path, "--json"))
        self.assertEqual(result["redactions"], {})
        self.assertEqual(result["possible_secrets"], [])
        return held, result

    def test_findings_can_be_imported(self):
        self.write("b.py", WEAK * 3)
        self.write("/".join(["long-folder-name"] * 50) + "/c.py", WEAK)
        _, result = self.import_findings(self.scan()["record_id"])
        self.assertEqual((result["new_items"], result["exact_duplicates"]), (5, 0))

    def test_imported_findings_keep_the_note_the_key_size_and_the_curve(self):
        self.write(
            "keys.py",
            """
            from cryptography.hazmat.primitives.asymmetric import ec, rsa

            key = rsa.generate_private_key(65537, 1024)
            other = ec.generate_private_key(ec.SECP192R1())
            """.replace("\n            ", "\n"),
        )
        self.write(
            "Digest.java",
            """
            class Digest {
                static String kind = "MD5";

                static byte[] of(byte[] data, boolean strong) throws Exception {
                    if (strong) {
                        kind = "SHA-256";
                    }
                    return java.security.MessageDigest.getInstance(kind).digest(data);
                }
            }
            """,
        )
        report = self.scan()
        held, _ = self.import_findings(report["record_id"])
        listed = json.loads(self.call("findings", "list", held, "--json"))["items"]
        found = {(i["component"], i["category"]): i["description"] for i in listed}
        self.assertEqual(len(found), 4)
        for item in report["items"]:
            text = found[item["path"], f"Cryptography {item['algorithm']}"]
            self.assertIn("not a confirmed vulnerability.", text)
            self.assertTrue(text.endswith(item["note"] or "."), text)
        self.assertIn("possible value", found["Digest.java", "Cryptography MD5"])
        self.assertIn("Key size: 1024 bits.", found["keys.py", "Cryptography RSA"])
        texts = " ".join(found.values())
        self.assertEqual(texts.count("Key size:"), 1)
        self.assertEqual(texts.count("Curve: P-192."), 1)


class General(Code):
    def test_results_of_a_scanner_are_tracked_with_ours(self):
        def fake(directory, workspace, **_):
            self.workspace = workspace
            self.assertEqual(workspace.stat().st_mode & 0o777, 0o700)
            return {
                "status": "done",
                "findings": 1,
                "sarif": json.dumps(SARIF).encode(),
            }

        with (
            patch.object(general_check, "run", fake),
            patch.object(general_check, "text", lambda result: ["1 result."]),
        ):
            report = self.scan()
        self.assertFalse(self.workspace.exists())
        tracked = report["general"]["record_id"]
        listed = json.loads(self.call("findings", "list", tracked, "--json"))
        self.assertEqual(len(listed["items"]), 2)
        self.assertNotIn("sarif", report["general"])

    def test_the_workspace_goes_away_after_a_failure(self):
        def fail(directory, workspace, **_):
            self.workspace = workspace
            (workspace / "copy").mkdir()
            raise KeyboardInterrupt

        with patch.object(general_check, "run", fail):
            self.call("check", self.code, "--confirm-permission", code=130)
        self.assertFalse(self.workspace.exists())
        self.assertFalse(self.root.exists() and os.listdir(self.root))


class Checkout(Code):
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


class Fictional:
    """An analyzer that does what a test needs."""

    def __init__(self, **members):
        vars(self).update(members)


class Failures(Code):
    """One file, or an analyzer that fails, never ends a scan and never looks clean."""

    def test_files_that_no_rule_expects(self):
        self.write("old.py", b'import hashlib\nprint(f"caf\xe9 {hashlib.md5()}")\n')
        self.write(
            "curve.py",
            "import hashlib\n"
            "from cryptography.hazmat.primitives.asymmetric import ec\n"
            "hashlib.new(ec.SECP256R1())\n",
        )
        self.write(
            "number.py",
            f"from Crypto.PublicKey import RSA\nRSA.generate(0x{'f' * 5000})\n",
        )
        report = self.scan()
        self.assertEqual(
            self.places(report),
            [
                ("app.py", 2, "MD5"),
                ("curve.py", 3, "unknown"),
                ("number.py", 2, "RSA"),
                ("old.py", 2, "MD5"),
            ],
        )
        self.assertEqual(self.reasons(report), {"old.py": "broken-syntax"})

    def test_an_error_in_any_analyzer_is_listed(self):
        failed = {"zz.fictional": "examination-failed"}
        self.write("zz.fictional", "x")
        for method, error in (
            ("wants", KeyError),
            ("analyze", KeyError),
            ("analyze", AssertionError),
        ):
            with self.subTest(method=method, error=error):
                analyzer = Fictional(
                    LANGUAGE="python",
                    wants=lambda path, head: path in failed,
                    analyze=lambda path, content: Analysis("python"),
                )

                def broken(*args, error=error):
                    if args[0] in failed:
                        raise error("fictional")
                    return False

                setattr(analyzer, method, broken)
                if method == "wants":
                    analyzer.analyze = broken
                known = (analyzer, *crypto_registry.ANALYZERS)
                with patch.object(crypto_registry, "ANALYZERS", known):
                    report = self.scan()
                self.assertEqual(self.reasons(report), failed)
                self.assertEqual(self.places(report), [("app.py", 2, "MD5")])

    def test_what_cannot_be_written_down_is_listed(self):
        self.write("zz.fictional", "x")
        for use in (
            Use("fictional", "no such algorithm"),
            Use("fictional \ud800", "RSA"),
            Use("fictional", "RSA", parameters={"key_bits": 1 << 20_000}),
        ):
            analyzer = Fictional(
                LANGUAGE="python",
                wants=lambda path, head: path.endswith(".fictional"),
                analyze=lambda path, content, use=use: Analysis("python", [use]),
            )
            known = (analyzer, *crypto_registry.ANALYZERS)
            with patch.object(crypto_registry, "ANALYZERS", known):
                report = self.scan()
            self.assertEqual(
                self.reasons(report), {"zz.fictional": "examination-failed"}
            )

    def test_an_error_while_files_are_joined_keeps_what_was_found(self):
        self.write("zz.fictional", "x")

        def connect(analyses):
            raise KeyError("fictional")

        analyzer = Fictional(
            LANGUAGE="python",
            wants=lambda path, head: path.endswith(".fictional"),
            analyze=lambda path, content: Analysis("python", [Use("fictional", "RSA")]),
            connect=connect,
        )
        known = (analyzer, *crypto_registry.ANALYZERS)
        with patch.object(crypto_registry, "ANALYZERS", known):
            report = self.scan()
        self.assertEqual(self.reasons(report), {"zz.fictional": "examination-failed"})
        self.assertEqual(report["summary"]["files"]["partly_examined"], 1)
        self.assertEqual(
            self.places(report), [("app.py", 2, "MD5"), ("zz.fictional", 1, "RSA")]
        )

    def test_what_waits_to_be_joined_is_limited(self):
        for number in range(9):
            self.write(f"{number}.fictional", "x")
        uses = [Use("fictional", "RSA")] * 3
        hints = [Hint("fictional", "import")] * 3
        analyzer = Fictional(
            LANGUAGE="python",
            wants=lambda path, head: path.endswith(".fictional"),
            analyze=lambda path, content: Analysis("python", uses, hints),
            connect=lambda analyses: None,
        )
        known = (analyzer, *crypto_registry.ANALYZERS)
        with (
            patch.object(crypto_registry, "ANALYZERS", known),
            patch.object(crypto_scan, "MAX_USES", 10),
            patch.object(crypto_scan, "MAX_HINTS", 5),
        ):
            report = self.scan()
        self.assertFalse(report["complete"])
        self.assertEqual(report["skipped"]["counts"], {"result-limit": 8})
        self.assertEqual((len(report["hints"]), report["summary"]["hints"]), (5, 6))


class Walk(Code):
    def test_many_packages_are_all_counted(self):
        for number in range(600):
            self.write(f"node_modules/p{number}/lib/a.js")
            self.write(f"node_modules/p{number}/b.js")
        counts = self.scan()["skipped"]["counts"]
        self.assertEqual(counts, {"dependency-folder": 1200})
        with patch.object(crypto_walk, "MAX_LEVELS", 2):
            self.assertFalse(self.scan()["complete"])

    def test_links_and_special_files_are_not_opened(self):
        outside = self.home / "outside"
        outside.mkdir()
        (outside / "b.py").write_text(WEAK)
        (self.code / "folder").symlink_to(outside)
        (self.code / "file.py").symlink_to(outside / "b.py")
        os.mkfifo(self.code / "pipe.py")
        report = self.scan()
        self.assertEqual(self.places(report), [("app.py", 2, "MD5")])
        self.assertEqual(
            self.reasons(report),
            {
                "folder": "symbolic-link",
                "file.py": "symbolic-link",
                "pipe.py": "special-file",
            },
        )

    def test_every_file_is_counted_once(self):
        self.write("node_modules/a/b.js", "x")
        self.write("node_modules/c.js", "x")
        self.write("env/pyvenv.cfg", "x")
        self.write("env/lib/x.py", WEAK)
        self.write("big.py", b"#" * (crypto_walk.MAX_SOURCE + 1))
        self.write("made.py", "# Generated by a tool. DO NOT EDIT.\n" + WEAK)
        self.write("zero.py", b"\0" + WEAK.encode())
        self.write("broken.py", WEAK + "def (:\n")
        self.write("worse.py", "def (:\n")
        self.write("query.sql", "select 1")
        self.write("logo.png", b"\x89PNG")
        report = self.scan()
        files = report["summary"]["files"]
        self.assertEqual(files["found"], 12)
        self.assertEqual(
            files["examined"] + files["partly_examined"] + files["skipped"], 12
        )
        self.assertEqual((files["examined"], files["partly_examined"]), (1, 1))
        self.assertEqual(
            report["skipped"]["counts"],
            {
                "binary": 1,
                "broken-syntax": 1,
                "dependency-folder": 4,
                "generated": 1,
                "not-code-or-settings": 1,
                "too-large": 1,
                "unsupported-language": 1,
            },
        )

    def test_names_cannot_act_on_a_terminal_or_in_markdown(self):
        names = [
            "a\x1b[31m.py",
            "b\nDenied.py",
            "c\u202egnp.py",
            "[x](https:evil.example).py",
            "<img src=x>.py",
            "back\\slash.py",
        ]
        for name in names:
            self.write(name, WEAK)
        (self.code / os.fsdecode(b"bad\x80.py")).write_text(WEAK)
        key = self.scan()["record_id"]
        text = self.call("crypto", "show", key)
        report = (self.root / key / crypto_store.TEXT).read_text()
        for shown in (text, report):
            self.assertTrue(shown.replace("\n", "").replace("·", "").isprintable())
            self.assertFalse(
                any(line.startswith("Denied") for line in shown.split("\n"))
            )
        self.assertNotIn("<img", report)
        self.assertNotIn("](", report)

    def test_a_file_that_changes_is_said_to_have_changed(self):
        real = os.fstat
        target, times = (self.code / "app.py").stat().st_ino, itertools.count(1)

        def moving(fd):
            info = real(fd)
            if info.st_ino == target:
                os.utime(self.code / "app.py", ns=(0, next(times)))
            return info

        with patch.object(crypto_walk.os, "fstat", moving):
            report = self.scan()
        self.assertEqual(self.reasons(report), {"app.py": "changed-during-scan"})

    def test_complete_means_that_all_code_was_read(self):
        self.write("README.md", "# Fictional")
        self.write("logo.png", b"\x89PNG\x00")
        self.write("node_modules/a/index.js", "x")
        self.write("build.min.js", "a;" * 5000)
        (self.code / "link.py").symlink_to("app.py")
        report = self.scan()
        self.assertEqual(report["summary"]["files"]["skipped"], 5)
        self.assertTrue(report["complete"])
        self.assertNotIn(
            "Not all code", self.call("crypto", "show", report["record_id"])
        )
        for name, content, reason in (
            ("broken.py", "def (", "broken-syntax"),
            ("large.py", "#" * (1 << 20) + "#", "too-large"),
            ("page.php", "<?php md5('a');", "unsupported-language"),
        ):
            with self.subTest(reason=reason):
                path = self.write(name, content)
                report = self.scan()
                self.assertEqual(self.reasons(report)[name], reason)
                self.assertFalse(report["complete"])
                shown = self.call("crypto", "show", report["record_id"])
                self.assertIn("Not all code and settings were read", shown)
                folder = self.root / report["record_id"]
                self.assertIn(
                    "Not all code and settings were read",
                    (folder / "crypto-report.md").read_text(),
                )
                path.unlink()
        with patch.object(
            crypto_registry,
            "analyze",
            lambda *_: Analysis("python", problem="too-complex"),
        ):
            self.assertFalse(self.scan()["complete"])

    def test_a_file_read_only_in_part_is_not_complete(self):
        self.write("part.py", "import hashlib\nhashlib.md5(b'a')\n")
        real = crypto_registry.analyze

        def analyze(analyzer, path, content):
            analysis = real(analyzer, path, content)
            if path == "part.py":
                analysis.problem = "too-complex"
            return analysis

        with patch.object(crypto_registry, "analyze", analyze):
            report = self.scan()
        self.assertEqual(report["summary"]["files"]["partly_examined"], 1)
        self.assertEqual(report["skipped"]["counts"], {})
        self.assertFalse(report["complete"])

    def test_limits_stop_the_scan_and_are_said(self):
        for number in range(5):
            self.write(f"{number}.py", WEAK)
        with patch.object(crypto_walk, "MAX_FILES", 3):
            report = self.scan()
        self.assertFalse(report["complete"])
        self.assertIn("file-limit", report["skipped"]["counts"])
        with patch.object(crypto_walk, "MAX_SECONDS", -1):
            report = self.scan()
        self.assertEqual(report["skipped"]["counts"], {"time-limit": 6})
        self.assertFalse(report["complete"])

    def test_a_deep_tree_and_many_uses_stay_bounded(self):
        folder = self.code
        for _ in range(70):
            folder = folder / "d"
            folder.mkdir()
        (folder / "x.py").write_text(WEAK)
        self.write("many.py", "import hashlib\n" + "hashlib.md5()\n" * 30_000)
        report = self.scan()
        self.assertFalse(report["complete"])
        self.assertIn("too-deep", report["skipped"]["counts"])
        self.assertLessEqual(len(report["items"]), 20_000)
        self.assertGreater(report["findings_left_out"], 0)

    def test_deep_nesting_ends_with_a_reason(self):
        for number, text in enumerate(
            (
                "(" * 5000 + ")" * 5000,
                "-" * 200_000 + "1",
                "x = " + "a." * 100_000 + "b",
                "x = " + "1+" * 100_000 + "1",
                "[" * 90 + "]" * 90,
                "x" + "(1)" * 50_000,
                "".join(" " * n + "if x:\n" for n in range(99)) + " " * 99 + "pass",
            )
        ):
            self.write(f"{number}.py", text + "\n")
        report = self.scan()
        files = report["summary"]["files"]
        self.assertEqual(files["found"], 8)
        self.assertEqual(self.places(report), [("app.py", 2, "MD5")])


if __name__ == "__main__":
    unittest.main()
