import contextlib
import fcntl
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import guide_steps, install, offline_checks, run_tests

ROOT = Path(__file__).resolve().parent.parent


class Installer(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        base = self.home / ".local/share/blackscope"
        self.enterContext(
            patch.multiple(
                install,
                SOURCE=self.home / "checkout",
                BASE=base,
                BUILDS=base / "builds",
                CURRENT=base / "current",
                LAUNCHER=self.home / ".local/bin/blackscope",
                TARGET=base / "current/bin/blackscope",
            )
        )

    def git(self, *args, cwd=None):
        return subprocess.run(
            ["/usr/bin/git", "-c", "user.name=t", "-c", "user.email=t@demo.example"]
            + list(args),
            cwd=cwd or install.SOURCE,
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.home)},
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def history(self, *names):
        install.SOURCE.mkdir()
        self.git("init", "-q")
        (install.SOURCE / "file").write_text("reviewed")
        self.git("add", "file")
        commits = []
        for name in names:
            self.git("commit", "-q", "--allow-empty", "-m", name)
            commits.append(self.git("rev-parse", "HEAD"))
        return commits

    def marker(self, commit):
        return json.dumps({"commit": commit, "wheel_sha256": "a" * 64})

    def installed(self, commit):
        build = install.BUILDS / (commit[:12] + "-abcd_123")
        build.mkdir(parents=True)
        (build / "install.json").write_text(self.marker(commit))
        install.CURRENT.symlink_to(build)
        install.LAUNCHER.parent.mkdir(parents=True)
        install.LAUNCHER.symlink_to(install.TARGET)
        return build

    def test_only_a_later_commit_replaces_the_installed_one(self):
        old, new = self.history("old", "new")
        self.assertEqual(install.reviewed_commit(False), new)
        self.installed(old)
        self.assertEqual(install.reviewed_commit(False), new)
        self.git("checkout", "-q", old)
        (install.CURRENT / "install.json").write_text(self.marker(new))
        with self.assertRaisesRegex(install.Stop, "does not follow"):
            install.reviewed_commit(False)
        self.assertEqual(install.reviewed_commit(True), old)

    def test_damaged_marker_is_refused_and_can_be_removed(self):
        (commit,) = self.history("only")
        self.installed(commit)
        marker = install.CURRENT / "install.json"
        whole = marker.read_bytes()
        record = json.loads(whole)

        def tree():
            return {
                path: path.is_file() and path.read_bytes()
                for path in self.home.rglob("*")
                if path.parent != install.SOURCE / ".git"
            }

        for name, data in (
            ("empty", b""),
            ("cut short", whole[:-5]),
            ("not text", b"\xff\xfe"),
            ("nested too deeply", b"[" * 200_000),
            ("null", b"null"),
            ("list", b'["commit", "wheel_sha256"]'),
            ("text", b'"commit"'),
            ("no fields", b"{}"),
            ("no commit", json.dumps(record | {"commit": None}).encode()),
            ("short commit", json.dumps(record | {"commit": commit[:12]}).encode()),
            ("option as commit", json.dumps(record | {"commit": "--all"}).encode()),
            ("no wheel hash", json.dumps({"commit": commit}).encode()),
        ):
            marker.write_bytes(data)
            before = tree()
            for allow_downgrade in (False, True):
                with self.subTest(name=name, allow_downgrade=allow_downgrade):
                    with self.assertRaisesRegex(install.Stop, "damaged.*--uninstall"):
                        install.reviewed_commit(allow_downgrade)
                    self.assertEqual(tree(), before)
        marker.unlink()
        marker.mkdir()
        for allow_downgrade in (False, True):
            with self.assertRaisesRegex(install.Stop, "damaged.*--uninstall"):
                install.reviewed_commit(allow_downgrade)
        with install.locked():
            install.uninstall()
        self.assertFalse(install.BASE.exists())
        self.assertEqual(install.reviewed_commit(False), commit)

    def test_missing_history_is_not_called_a_downgrade(self):
        old, new = self.history("old", "new")
        self.installed(old)
        full = install.SOURCE
        shallow = self.home / "shallow"
        self.git("clone", "-q", "--depth=1", full.as_uri(), str(shallow))
        with patch.object(install, "SOURCE", shallow):
            with self.assertRaisesRegex(install.Stop, "lacks that part") as caught:
                install.reviewed_commit(False)
            self.assertNotIn("downgrade", str(caught.exception))
            self.git("fetch", "-q", "--unshallow", cwd=shallow)
            self.assertEqual(install.reviewed_commit(False), new)

    def test_edits_are_refused_even_when_git_cannot_see_them(self):
        self.history("only")
        (install.SOURCE / "file").write_text("edited")
        with self.assertRaisesRegex(install.Stop, "local edits"):
            install.reviewed_commit(False)
        (install.SOURCE / ".git/index").write_text("garbage")
        with self.assertRaisesRegex(install.Stop, "cannot read"):
            install.reviewed_commit(False)

    def test_removal_keeps_files_it_did_not_create(self):
        build = self.installed("0" * 40)
        foreign = [
            install.BASE / "notes.txt",
            install.BUILDS / "mine",
            install.BUILDS / "0123456789ab-notes.txt",
        ]
        for path in foreign:
            path.write_text("keep")
        outside = self.home / "outside"
        outside.mkdir()
        link = install.BUILDS / "0123456789ab-linked12"
        link.symlink_to(outside)
        with install.locked():
            install.uninstall()
        self.assertFalse(build.exists())
        self.assertFalse(install.LAUNCHER.is_symlink())
        self.assertFalse(install.CURRENT.is_symlink())
        self.assertEqual([path.read_text() for path in foreign], ["keep"] * 3)
        self.assertTrue(link.is_symlink() and outside.is_dir())

    def test_removal_leaves_nothing_when_all_is_its_own(self):
        self.installed("0" * 40)
        with install.locked():
            install.uninstall()
        self.assertFalse(install.BASE.exists())

    def test_one_install_at_a_time(self):
        with install.locked():
            with self.assertRaisesRegex(install.Stop, "another install"):
                with install.locked():
                    self.fail()
            self.assertTrue(install.BASE.is_dir())
        lock = fcntl.flock

        def replaced(fd, mode):
            install.BASE.rename(self.home / "removed")
            install.BASE.mkdir()
            lock(fd, mode)

        with patch.object(fcntl, "flock", replaced):
            with self.assertRaisesRegex(install.Stop, "another install"):
                with install.locked():
                    self.fail()

    def test_root_is_refused(self):
        with patch.object(os, "geteuid", return_value=0):
            with self.assertRaisesRegex(install.Stop, "without sudo"):
                install.check_system()


class GuideSteps(unittest.TestCase):
    def test_guides_cannot_silently_become_empty(self):
        for name, required in guide_steps.REQUIRED.items():
            text = (ROOT / name).read_text()
            self.assertIn("scripts/install.py", guide_steps.steps(text, required))
            with self.assertRaisesRegex(SystemExit, "Mark this block"):
                guide_steps.steps(text.replace("```sh", "```bash"), required)
        for changed, reason in (
            (text.replace("```sh", "```console"), "no longer runs"),
            (text.replace("```sh", "    "), "Mark this block"),
            (text.replace("py --uninstall", "py --help"), "no longer runs"),
            (text + "\n```sh\nunfinished", "not closed"),
            (text + "\n```sh\ntrue\n~~~", "three backticks"),
            (text + "\n```sh\ntrue\n```sh", "three backticks"),
            ("", "no longer runs"),
        ):
            with self.assertRaisesRegex(SystemExit, reason):
                guide_steps.steps(changed, required)


class Scanners(unittest.TestCase):
    def scan(self, *, version="8.30.1 1.33.1", planted=(9, 14), tree=(0, 0)):
        """Run the helper with programs that only answer as told."""
        versions = dict(zip(offline_checks.PINS, version.split(), strict=True))
        codes = {"planted": planted, "tree": tree}

        def isolated(root, program, *args):
            name = Path(program).name
            if args == ("--version",):
                output = f"{name} version {versions[name]}\n".encode()
                return subprocess.CompletedProcess(args, 0, output)
            code = 0
            if args:
                folder = args[-1].split("/")[0]
                code = codes[folder][list(offline_checks.PINS).index(name)]
            return subprocess.CompletedProcess(args, code, b"")

        def snapshot(target):
            target.mkdir()
            inventory = ROOT / "dependencies.cdx.json"
            (target / inventory.name).write_bytes(inventory.read_bytes())

        with (
            patch.multiple(
                offline_checks,
                isolated=isolated,
                snapshot=snapshot,
                install=lambda archives, root: None,
            ),
            open(os.devnull, "w") as quiet,
            contextlib.redirect_stdout(quiet),
        ):
            offline_checks.main(None)

    def test_scanners_must_match_the_inventory_and_find_planted_problems(self):
        self.scan()
        for changed, reason in (
            ({"version": "8.30.1 1.27.0"}, "zizmor reports 1.27.0"),
            ({"version": "8.29.0 1.33.1"}, "gitleaks reports 8.29.0"),
            ({"planted": (0, 14)}, "missed a planted"),
            ({"planted": (9, 0)}, "missed a planted"),
            ({"planted": (1, 1)}, "missed a planted"),
            ({"tree": (9, 0)}, "Finding or scanner failure"),
        ):
            with self.assertRaisesRegex(SystemExit, reason):
                self.scan(**changed)


class Parts(unittest.TestCase):
    def test_ci_runs_every_module_once(self):
        workflow = run_tests.WORKFLOW.read_text()
        names = run_tests.modules()
        self.assertEqual(names, sorted(map(str, Path("tests").glob("test_*.py"))))
        with contextlib.redirect_stdout(io.StringIO()):
            run_tests.check(workflow)
        for count in (1, 2, 3, 80):
            parts = run_tests.split([*names, "tests/test_new.py"], count)
            self.assertEqual(
                sorted(sum(parts, [])), sorted([*names, "tests/test_new.py"])
            )
        for old, new in (
            ("part: [1, 2]", "part: [1]"),
            ("part: [1, 2]", "part: [2, 2]"),
            ("part: [1, 2]", "piece: [1, 2]"),
            ("$PART/2", "$PART/3"),
            ("run_tests.py --part", "other.py --part"),
        ):
            self.assertIn(old, workflow)
            with self.subTest(new=new), self.assertRaises(SystemExit):
                run_tests.check(workflow.replace(old, new, 1))
        with patch.object(run_tests, "split", return_value=[names[1:]]):
            with self.assertRaisesRegex(SystemExit, "no part"):
                run_tests.check(workflow)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(contextlib.chdir(root))
        Path("tests").mkdir()
        for name, body, tests in (
            ("good", "def test_a(self): pass", 1),
            ("bad", "def test_a(self): self.fail()", None),
            ("none", "pass", None),
        ):
            path = Path(f"tests/test_{name}.py")
            path.write_text(
                f"import unittest\nclass A(unittest.TestCase):\n    {body}\n"
            )
            self.assertEqual(run_tests.run(str(path))[1], tests, name)
