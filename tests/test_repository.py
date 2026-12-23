"""Copying a GitHub repository. No network: a stand-in replaces git's network part."""

import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha1
from pathlib import Path
from unittest.mock import patch

from blackscope import cli, errors, programs, repository
from blackscope.policy import Denied

ROOT = Path(__file__).resolve().parents[1]
STAND_IN = Path(__file__).with_name("remote_stand_in.sh")
ADDRESS = "https://github.com/example-owner/example-app"
STOPPED = 128 + signal.SIGINT


def gone(number):
    """True if the process ended. One that waits to be collected (Z), or is just being
    collected (X), has ended too."""
    try:
        text = Path(f"/proc/{number}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return True
    return text.rpartition(")")[2].split()[0] in ("Z", "X")


class Served(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.home, self.served, self.workspace = (
            self.base / name for name in ("home", "served", "workspace")
        )
        for folder in (self.home, self.workspace):
            folder.mkdir(mode=0o700)
        real = subprocess.run(
            ["git", "--exec-path"], capture_output=True, text=True, check=True
        ).stdout.strip()
        tools = self.base / "exec"
        tools.mkdir()
        for path in Path(real).iterdir():
            if path.name != "git-remote-https":
                (tools / path.name).symlink_to(path)
        shutil.copy(STAND_IN, tools / "git-remote-https")
        (tools / "git-remote-https").chmod(0o700)
        self.enterContext(
            patch.dict(
                os.environ,
                HOME=str(self.home),
                GIT_EXEC_PATH=str(tools),
                GIT_CONFIG_NOSYSTEM="1",
                STAND_IN=str(self.base),
            )
        )
        names = "GIT_EXEC_PATH", "GIT_CONFIG_NOSYSTEM", "STAND_IN"
        self.enterContext(
            patch.object(repository, "LOGIN", (*repository.LOGIN, *names))
        )
        self.git("init", "--quiet", "--bare", "--initial-branch=main", self.served)
        self.git("config", "uploadpack.allowFilter", "true")
        self.git("config", "uploadpack.allowAnySHA1InWant", "true")

    def git(self, *words, data=None):
        where = [] if words[0] == "init" else [f"--git-dir={self.served}"]
        done = subprocess.run(
            ["git", *where, *map(str, words)],
            input=data,
            capture_output=True,
            check=True,
        )
        return done.stdout.decode().strip()

    def blob(self, data):
        return self.git("hash-object", "-w", "--stdin", data=data)

    def tree(self, *entries):
        """Write a tree as raw bytes, so that names git would refuse are possible."""
        raw = b"".join(
            mode.encode() + b" " + name + b"\0" + bytes.fromhex(value)
            for mode, name, value in entries
        )
        value = sha1(b"tree %d\0" % len(raw) + raw).hexdigest()
        made = self.git(
            "hash-object", "-t", "tree", "-w", "--literally", "--stdin", data=raw
        )
        self.assertEqual(made, value)
        return made

    def commit(self, tree, branch="main"):
        identity = ("-c", "user.name=Example", "-c", "user.email=dev@demo.example")
        made = self.git(*identity, "commit-tree", tree, "-m", "Example")
        self.git("update-ref", f"refs/heads/{branch}", made)
        return made

    def simple(self, text=b"print('hello')\n", branch="main"):
        return self.commit(self.tree(("100644", b"app.py", self.blob(text))), branch)

    def fetch(self, address=ADDRESS, **options):
        values = {"confirm_download": address, "branch": None, "commit": None}
        self.steps = []
        return repository.fetch(
            repository.parse(address),
            self.workspace,
            Namespace(**values | options),
            self.steps.append,
        )

    def denied(self, reason, **options):
        with self.assertRaises(Denied) as caught:
            self.fetch(**options)
        self.assertEqual(str(caught.exception), reason)
        self.assertIn(reason, errors.REASONS)
        self.assertEqual(list(self.workspace.iterdir()), [])

    def asked(self):
        path = self.base / "asked"
        return path.read_text().splitlines() if path.exists() else []

    def files(self, result):
        """Every path of the copy, which must hold ordinary private files only."""
        found = {}
        for path, folders, names in os.walk(os.fsencode(result["directory"])):
            for name in folders:
                info = os.lstat(os.path.join(path, name))
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
                self.assertTrue(stat.S_ISDIR(info.st_mode))
            for name in names:
                full = os.path.join(path, name)
                info = os.lstat(full)
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
                relative = os.path.relpath(full, os.fsencode(result["directory"]))
                found[relative] = Path(os.fsdecode(full)).read_bytes()
        return found


class Copies(Served):
    def test_a_copy_names_its_commit_and_leaves_only_the_files(self):
        script = self.blob(b"#!/bin/sh\n")
        inner = self.tree(
            ("100755", b"run.sh", script), ("100644", b"empty", self.blob(b""))
        )
        made = self.commit(
            self.tree(
                ("100644", b"app.py", self.blob(b"x = 1\n")), ("40000", b"src", inner)
            )
        )
        result = self.fetch()
        self.assertEqual(result["repository"], ADDRESS)
        self.assertEqual((result["ref"], result["commit"]), (None, made))
        self.assertEqual(result["directory"].name, "example-app")
        self.assertEqual(
            self.files(result),
            {b"app.py": b"x = 1\n", b"src/run.sh": b"#!/bin/sh\n", b"src/empty": b""},
        )
        self.assertEqual(
            result["left_out"], {"counts": {}, "entries": [], "not_listed": 0}
        )
        self.assertEqual(self.asked(), [ADDRESS])
        self.assertEqual(
            [path.name for path in self.workspace.iterdir()], ["repository"]
        )

    def test_a_branch_or_a_commit_can_be_named(self):
        first = self.simple(b"one\n")
        second = self.simple(b"two\n", branch="feature/two")
        result = self.fetch(branch="feature/two")
        self.assertEqual((result["ref"], result["commit"]), ("feature/two", second))
        self.assertEqual(self.files(result), {b"app.py": b"two\n"})
        shutil.rmtree(self.workspace / "repository")
        self.simple(b"three\n")
        result = self.fetch(commit=first)
        self.assertEqual((result["ref"], result["commit"]), (None, first))
        self.assertEqual(self.files(result), {b"app.py": b"one\n"})

    def test_missing_things_are_named(self):
        self.denied("The repository is empty")
        self.simple()
        self.denied("That branch is not in the repository", branch="other")
        self.denied("That commit is not in the repository", commit="1" * 40)
        tag = f"object {self.git('rev-parse', 'main')}\ntype commit\ntag v1\n"
        tag += "tagger Example <dev@demo.example> 0 +0000\n\nExample\n"
        tag = self.git("mktag", data=tag.encode())
        self.denied("That commit is not in the repository", commit=tag)
        tree = self.git("rev-parse", "main^{tree}")
        self.denied("The downloaded copy cannot be read", commit=tree)

    def test_messages_of_git_become_fixed_reasons(self):
        """The first five texts are from git 2.56.1 against a local web server."""
        for text, reason in (
            ("The requested URL returned error: 301", "The repository has moved"),
            (
                "could not read Username for 'https://github.com': terminal prompts disabled",
                "The repository was not found, or needs a login",
            ),
            (
                "repository 'x' not found",
                "The repository was not found, or needs a login",
            ),
            ("The requested URL returned error: 403", "GitHub refused the login"),
            ("Could not resolve host: github.com", "GitHub could not be reached"),
            ("\x1b[31msomething private", "The download did not succeed"),
        ):
            (self.base / "answer").write_text(f"fatal: {text}\n")
            self.denied(reason)


class Command(Served):
    def check(self, *options):
        out, err = io.StringIO(), io.StringIO()
        words = ["check", ADDRESS, "--confirm-permission", *options]
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(words)
        return code, out.getvalue(), err.getvalue()

    def test_check_names_the_commit_and_counts_what_was_left_out(self):
        weak = self.blob(b"import hashlib\nhashlib.md5(b'fictional')\n")
        link = self.blob(b"/etc")
        entries = ("100644", b"app.py", weak), ("120000", b"link", link)
        made = self.commit(self.tree(*entries))
        code, _, err = self.check()
        self.assertEqual(code, 2)
        self.assertIn("The download needs its own confirmation", err)
        self.assertEqual(self.asked(), [])
        temporary = self.base / "temporary"
        temporary.mkdir()
        with patch.object(tempfile, "tempdir", str(temporary)):
            code, out, err = self.check("--confirm-download", ADDRESS, "--json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(
            report["source"], {"repository": ADDRESS, "commit": made, "branch": None}
        )
        self.assertEqual(
            [i["path"] for i in report["cryptography"]["items"]], ["app.py"]
        )
        self.assertEqual(report["skipped"]["counts"], {"symbolic-link": 1})
        self.assertEqual(list(temporary.iterdir()), [])


class Hostile(Served):
    def test_nothing_in_the_repository_acts_or_leaves_the_folder(self):
        mark = self.base / "mark"
        run = f"touch {mark}".encode()
        text = self.blob(b"text\n")
        link = self.blob(os.fsencode(self.home))
        hook = self.blob(b"#!/bin/sh\n" + run)
        pointer = repository.POINTER + b"v1\noid sha256:0\nsize 9\n"
        inside = self.tree(("100755", b"post-checkout", hook))
        settings = self.tree(
            ("100644", b"config", self.blob(b"[core]\n\tfsmonitor = " + run)),
            ("40000", b"hooks", inside),
        )
        below = self.tree(("100644", b"escaped", text))
        deep = below
        for _ in range(repository.DEEP):
            deep = self.tree(("40000", b"d", deep))
        self.commit(
            self.tree(
                ("100644", b"--upload-pack=x", text),
                ("40000", b"..", below),
                ("40000", b".GIT", settings),
                ("40000", b".git", settings),
                (
                    "100644",
                    b".gitattributes",
                    self.blob(b"* filter=evil text eol=crlf\n"),
                ),
                (
                    "100644",
                    b".gitconfig",
                    self.blob(b'[filter "evil"]\n\tsmudge = ' + run),
                ),
                (
                    "100644",
                    b".gitmodules",
                    self.blob(b'[submodule "m"]\n\tpath = m\n\turl = ext::' + run),
                ),
                (
                    "100644",
                    b".lfsconfig",
                    self.blob(b"[lfs]\n\turl = http://127.0.0.1/\n"),
                ),
                ("40000", b"deep", deep),
                ("100644", b"large", self.blob(b"x" * (repository.FILE + 1))),
                ("100644", b"largest", self.blob(b"x" * repository.FILE)),
                ("120000", b"link", link),
                ("40000", b"link", below),
                ("160000", b"m", "1" * 40),
                ("100644", b"model.bin", self.blob(pointer)),
                ("100644", b"new\nline\x1b\\", text),
                ("100644", b"twice", text),
                ("40000", b"twice", below),
                ("100644", b"\xff", text),
                ("120000", b"\xff\x1b", link),
            )
        )
        before = sorted(self.home.rglob("*"))
        result = self.fetch()
        files = self.files(result)
        self.assertEqual(
            files.keys(),
            {
                b"--upload-pack=x",
                b".gitattributes",
                b".gitconfig",
                b".gitmodules",
                b".lfsconfig",
                b"largest",
                b"link/escaped",
                b"new\nline\x1b\\",
                b"twice",
                b"\xff",
            },
        )
        self.assertEqual(files[b"twice"], b"text\n")
        left = {(e["path"], e["reason"]) for e in result["left_out"]["entries"]}
        self.assertEqual(
            left,
            {
                ("../escaped", "unusable-name"),
                (".GIT/config", "unusable-name"),
                (".GIT/hooks/post-checkout", "unusable-name"),
                (".git/config", "unusable-name"),
                (".git/hooks/post-checkout", "unusable-name"),
                ("deep/" + "d/" * repository.DEEP + "escaped", "unusable-name"),
                ("large", "too-large"),
                ("link", "symbolic-link"),
                ("m", "submodule"),
                ("model.bin", "large-file-pointer"),
                ("twice/escaped", "unusable-name"),
                ("\\udcff\\x1b", "symbolic-link"),
            },
        )
        self.assertEqual(sum(result["left_out"]["counts"].values()), len(left))
        self.assertFalse(mark.exists())
        self.assertEqual(sorted(self.home.rglob("*")), before)
        self.assertFalse((self.workspace / "escaped").exists())

    def test_room_on_the_disk_is_checked_before_each_file(self):
        """Each file here needs a folder of its own, which its size does not show."""
        below = self.tree(("100644", b"f", self.blob(b"x")))
        self.commit(self.tree(*(("40000", b"%03d" % n, below) for n in range(100))))
        written = self.workspace / "repository" / "example-app"
        most = 0

        def usage(_):
            nonlocal most
            files = len(list(written.iterdir())) if written.exists() else 0
            most = max(most, files)
            taken = files * 2 * repository.BLOCK
            return Namespace(free=repository.SPARE + 150 * repository.BLOCK - taken)

        with patch.object(repository.shutil, "disk_usage", usage):
            self.denied("The repository is too big")
        self.assertEqual(most, 76)

    def test_large_files_are_not_downloaded(self):
        self.commit(self.tree(("100644", b"large", self.blob(os.urandom(8 << 20)))))
        with patch.object(repository, "DOWNLOAD", 1 << 20):
            result = self.fetch()
        self.assertEqual(result["left_out"]["counts"], {"too-large": 1})

    def test_a_large_list_of_packages_is_downloaded_by_its_hash(self):
        lists = Namespace(LARGEST=2 << 20, wants=lambda path, head: "lock" in path)
        text = os.urandom(3 << 19)
        entries = [
            ("100644", b"large", self.blob(os.urandom(3 << 19))),
            ("100644", b"lock", self.blob(text)),
            ("100644", b"lock.largest", self.blob(os.urandom(5 << 19))),
        ]
        self.commit(self.tree(*entries))
        with patch.object(repository.weakness_registry, "DETECTORS", (lists,)):
            result = self.fetch()
            self.assertEqual(result["left_out"]["counts"], {"too-large": 2})
            self.assertEqual((result["directory"] / "lock").read_bytes(), text)
            self.assertEqual(set(self.asked()), {ADDRESS})
            shutil.rmtree(self.workspace / "repository")
            self.git("config", "uploadpack.allowAnySHA1InWant", "false")
            result = self.fetch()
            self.assertEqual(result["left_out"]["counts"], {"too-large": 3})

    def test_a_server_that_ignores_the_limits_is_stopped(self):
        self.git("config", "uploadpack.allowFilter", "false")
        self.commit(self.tree(("100644", b"large", self.blob(os.urandom(8 << 20)))))
        self.assertEqual(self.fetch()["left_out"]["counts"], {"too-large": 1})
        shutil.rmtree(self.workspace / "repository")
        with patch.object(repository, "DOWNLOAD", 1 << 20):
            with self.assertRaises(Denied):
                self.fetch()
        with patch.object(repository, "SPARE", 1 << 60):
            self.denied("The repository is too big")

    def test_a_small_repository_that_unpacks_to_a_huge_one_is_refused(self):
        text = self.blob(b"x" * 1000)
        tree = self.tree(*(("100644", b"%d" % n, text) for n in range(10)))
        for _ in range(9):
            tree = self.tree(*(("40000", b"%d" % n, tree) for n in range(10)))
        self.commit(tree)
        start = time.monotonic()
        self.denied("The repository is too big")
        self.assertLess(time.monotonic() - start, 30)
        self.commit(self.tree(*(("100644", b"%d" % n, text) for n in range(10))))
        with patch.object(repository, "UNPACKED", 9999):
            self.denied("The repository is too big")
        with patch.object(repository, "FILES", 9):
            self.denied("The repository is too big")
        with patch.object(repository, "LISTING", 99):
            self.denied("The repository is too big")

    def test_reading_the_copy_never_downloads_more(self):
        self.commit(self.tree(("100644", b"large", self.blob(b"x" * (1 << 21)))))
        with patch.object(repository, "FILE", 1 << 20):
            self.fetch()
        self.assertEqual(len(self.asked()), 1)


class Settings(Served):
    def test_settings_of_the_user_cannot_run_or_redirect(self):
        self.simple()
        mark = self.base / "mark"
        hooks = self.home / "template" / "hooks"
        hooks.mkdir(parents=True)
        for name in ("reference-transaction", "post-checkout"):
            (hooks / name).write_text(f"#!/bin/sh\ntouch {mark}\n")
            (hooks / name).chmod(0o700)
        (self.home / ".gitconfig").write_text(
            f"[core]\n\thooksPath = {hooks}\n[init]\n\ttemplateDir = {hooks.parent}\n"
            '[url "https://other.example/"]\n\tinsteadOf = https://github.com/\n'
            '[url "ssh://git@github.com/"]\n\tinsteadOf = https://github.com/example-owner/\n'
        )
        self.fetch()
        self.assertEqual(self.asked(), [ADDRESS])
        self.assertFalse(mark.exists())

    def test_a_setting_for_exactly_this_address_is_refused(self):
        self.simple()
        (self.home / ".gitconfig").write_text(
            f'[url "https://other.example/x"]\n\tinsteadOf = {ADDRESS}\n'
        )
        self.denied("Your git settings send this address elsewhere")
        self.assertEqual(self.asked(), [])

    def test_login_values_reach_only_the_download(self):
        with patch.dict(os.environ, GH_TOKEN="fictional", GIT_SSL_NO_VERIFY="1"):
            git = repository._Git(self.workspace)
            self.assertNotIn("GH_TOKEN", git.options()["env"])
            online = git.options(online=True)["env"]
        self.assertEqual(online["GH_TOKEN"], "fictional")
        self.assertNotIn("GIT_SSL_NO_VERIFY", online)
        self.assertEqual(online["GIT_ALLOW_PROTOCOL"], "https")

    def test_missing_old_or_broken_git(self):
        self.simple()
        tools = self.base / "bin"
        tools.mkdir()
        with patch.dict(os.environ, PATH=str(tools)):
            self.denied("Git is not installed")
            for text, reason in (
                ("echo git version 2.33.8", "Git is too old"),
                ("echo hello", "Git does not work"),
                ("exit 1", "Git does not work"),
            ):
                (tools / "git").write_text(f"#!/bin/sh\n{text}\n")
                (tools / "git").chmod(0o700)
                self.denied(reason)
            (tools / "git").write_bytes(b"\x7fELF broken")
            self.denied("Git does not work")


class Addresses(Served):
    def test_only_one_form_is_an_address(self):
        for text in (ADDRESS, ADDRESS + "/", ADDRESS + ".git"):
            self.assertEqual(repository.parse(text), ADDRESS)
        for text in ("https://github.com/o/.github", "https://github.com/o/-x"):
            self.assertEqual(repository.parse(text), text)
        for text in (
            ".",
            "/srv/app",
            "app",
            "-u",
            "a/b@c:d",
            "./https://github.com/o/r",
        ):
            self.assertIsNone(repository.parse(text), text)
        for text in (
            "http://github.com/o/r",
            "https://github.com/o",
            "https://github.com/o/r/tree/main",
            "https://github.com/o/r?x",
            "https://github.com/o/r#x",
            "https://github.com/o/r\n",
            "https://github.com/o/r --upload-pack=x",
            "https://github.com/--upload-pack=x/r",
            "https://github.com/o/..",
            "https://github.com/../r",
            "https://github.com/o/.git",
            "https://github.com/o/r%2f..",
            "https://github.com:443/o/r",
            "https://github.com@other.example/o/r",
            "https://user:word@github.com/o/r",
            "https://GitHub.com/o/r",
            "https://github.com.other.example/o/r",
            "https://gitlab.com/o/r",
            "https:/github.com/o/r",
            "git@github.com:o/r",
            "ssh://git@github.com/o/r",
            "git://github.com/o/r",
            "file:///srv/app",
            "ext::sh -c x",
        ):
            with self.assertRaises(Denied, msg=text) as caught:
                repository.parse(text)
            self.assertIn(str(caught.exception), errors.REASONS)

    def test_nothing_is_contacted_without_the_same_address_twice(self):
        self.simple()
        self.denied("The download needs its own confirmation", confirm_download=None)
        for other in ("https://github.com/example-owner/other", "app"):
            self.denied(
                "The confirmed address is a different one", confirm_download=other
            )
        self.denied("That address is not accepted", confirm_download="https://x/")
        for branch in (
            "-x",
            "--upload-pack=x",
            "a..b",
            "a:b",
            "+a",
            "a b",
            "",
            "a/",
            "a.lock",
        ):
            self.denied("That branch name is not accepted", branch=branch)
        for commit in ("abc1234", "--all", "A" * 40, "HEAD"):
            self.denied("The commit must be a full hash", commit=commit)
        self.denied(
            "Give a branch or a commit, not both", branch="main", commit="1" * 40
        )
        self.assertEqual(self.asked(), [])
        self.assertEqual(list(self.workspace.iterdir()), [])

    def test_a_local_directory_takes_no_download_options(self):
        values = {"confirm_download": None, "branch": None, "commit": None}
        repository.require_none(Namespace(**values))
        for name in values:
            with self.assertRaises(Denied) as caught:
                repository.require_none(Namespace(**values | {name: "x"}))
            self.assertIn(str(caught.exception), errors.REASONS)


class Stops(Served):
    SCRIPT = """
import signal, sys, threading, time
from argparse import Namespace
from pathlib import Path
from blackscope import repository, stopping
from tests.crash import lose
base, address, how = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
repository.LOGIN += ("GIT_EXEC_PATH", "GIT_CONFIG_NOSYSTEM", "STAND_IN")
ready = lambda: (base / "running").exists()
def watch(self, original=repository._Git._space):
    if how == "lost" and ready():
        lose()
    original(self)
repository._Git._space = watch
args = Namespace(confirm_download=address, branch=None, commit=None)
with stopping.stoppable() as stop:
    try:
        stop.open()
        repository.fetch(address, base / "workspace", args, lambda text: None)
    except KeyboardInterrupt:
        sys.exit(130)
"""

    def running(self):
        path = self.base / "running"
        deadline = time.monotonic() + 20
        while not path.exists():
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.02)
        return [int(line) for line in path.read_text().split()]

    def assert_nothing_left(self, numbers):
        self.assertEqual(len(numbers), 2)
        deadline = time.monotonic() + 5
        while not all(map(gone, numbers)) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual([n for n in numbers if not gone(n)], [])
        self.assertEqual(list(self.workspace.iterdir()), [])

    def test_a_stop_ends_git_and_everything_it_started(self):
        (self.base / "hang").touch()
        for how, number in (
            ("signal", signal.SIGINT),
            ("signal", signal.SIGTERM),
            ("lost", None),
        ):
            with self.subTest(how=how, number=number):
                (self.base / "running").unlink(missing_ok=True)
                command = [sys.executable, "-B", "-c", self.SCRIPT]
                with subprocess.Popen(
                    [*command, str(self.base), ADDRESS, how],
                    env=os.environ | {"PYTHONPATH": str(ROOT)},
                    stderr=subprocess.PIPE,
                ) as child:
                    numbers = self.running()
                    if number:
                        child.send_signal(number)
                    _, text = child.communicate(timeout=20)
                self.assertEqual(child.returncode, STOPPED, text)
                self.assert_nothing_left(numbers)

    def test_a_download_that_takes_too_long_is_ended(self):
        (self.base / "hang").touch()
        with patch.object(repository, "FETCH_SECONDS", 1):
            self.denied("The download took too long")
        self.assert_nothing_left(self.running())


class Programs(unittest.TestCase):
    def options(self, **more):
        return {"env": programs.environment(), "cwd": "/", "file_size": 1024} | more

    def shell(self, text, *, seconds=20, output=1000, **more):
        return programs.run(
            ["/bin/sh", "-c", text],
            seconds=seconds,
            output=output,
            **self.options(**more),
        )

    def test_output_messages_and_code_are_returned(self):
        self.assertEqual(
            self.shell("echo out; echo problem >&2; exit 3"),
            (3, b"out\n", b"problem\n"),
        )
        with patch.object(programs, "ERRORS", 4):
            self.assertEqual(self.shell("echo problem >&2")[2], b"prob")

    def test_limits(self):
        for text, kind in (
            ("yes", "output"),
            ("sleep 60", "time"),
            ("exec 1>&- 2>&-; sleep 60", "time"),
        ):
            with self.assertRaises(programs.Failed) as caught:
                self.shell(text, seconds=1)
            self.assertEqual(caught.exception.kind, kind)
        with tempfile.TemporaryDirectory() as folder:
            self.shell("yes > big", cwd=folder)
            self.assertEqual((Path(folder) / "big").stat().st_size, 1024)

    def test_what_it_leaves_behind_is_ended(self):
        _, out, _ = self.shell("sleep 1000 & echo $!")
        deadline = time.monotonic() + 5
        while not gone(int(out)) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(gone(int(out)))

    def test_it_has_no_terminal_and_a_small_environment(self):
        _, out, _ = self.shell('cut -d " " -f 1,6 "/proc/$$/stat"')
        number, session = out.split()
        self.assertEqual(number, session)
        with patch.dict(os.environ, SECRET_NAME="x"):
            _, out, _ = self.shell("env")
        names = {line.partition(b"=")[0].decode() for line in out.splitlines()}
        self.assertLessEqual(
            names, {*programs.ENVIRONMENT, "LC_ALL", "PWD", "SHLVL", "OLDPWD", "_"}
        )

    def test_a_program_on_a_relative_path_is_not_used(self):
        with tempfile.TemporaryDirectory() as folder:
            tool = Path(folder) / "tool"
            tool.write_text("#!/bin/sh\n")
            tool.chmod(0o700)
            before = os.getcwd()
            self.addCleanup(os.chdir, before)
            os.chdir(folder)
            with patch.dict(os.environ, PATH="."):
                self.assertIsNone(programs.find("tool"))
            with patch.dict(os.environ, PATH=folder):
                self.assertEqual(programs.find("tool"), str(tool))


if __name__ == "__main__":
    unittest.main()
