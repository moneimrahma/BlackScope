"""What differs between Linux and macOS, on the system that runs the test."""

import errno
import fcntl
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from blackscope import (
    dependency_data,
    policy,
    programs,
    repository,
    storage,
    system,
    workflow,
)
from tests import test_check_again, test_repository

CODE = "import hashlib\nhashlib.md5(b'fictional')\n"
OTHER = ("linux", "aarch64")


class Offers(unittest.TestCase):
    def test_memory_follows_what_the_process_uses(self):
        size = 200 << 20
        before = system.memory()
        self.assertGreater(before, 1 << 20)
        held = bytearray(os.urandom(1 << 20) * 200)
        during = system.memory()
        del held
        self.assertGreater(during - before, size * 0.9)
        self.assertLess(system.memory() - before, size * 0.5)

    def test_unknown_memory_is_no_fault(self):
        with (
            patch.object(system, "_library", side_effect=OSError),
            patch("builtins.open", side_effect=OSError),
        ):
            self.assertEqual(system.memory(), 0)

    def test_open_files_are_listed(self):
        with open(os.devnull) as stream:
            self.assertIn(str(stream.fileno()), os.listdir(system.OPEN))
        self.assertGreaterEqual(system.processors(), 1)

    def test_saving_reaches_the_disk_and_not_only_its_memory(self):
        asked = []
        with (
            tempfile.TemporaryFile() as stream,
            patch.object(system, "MAC", True),
            patch.object(fcntl, "F_FULLFSYNC", 51, create=True),
            patch.object(fcntl, "fcntl", lambda *args: asked.append(args)),
        ):
            system.flush(stream.fileno())
            self.assertEqual(asked, [(stream.fileno(), 51)])
            with patch.object(fcntl, "fcntl", side_effect=OSError(errno.ENOTSUP, "x")):
                system.flush(stream.fileno())
            with (
                patch.object(fcntl, "fcntl", side_effect=OSError(errno.EIO, "x")),
                self.assertRaises(OSError),
            ):
                system.flush(stream.fileno())
        with tempfile.TemporaryDirectory() as folder:
            with open(Path(folder) / "file", "wb") as stream:
                stream.write(b"text")
                stream.flush()
                system.flush(stream.fileno())
            fd = os.open(folder, os.O_DIRECTORY)
            try:
                system.flush(fd)
                if system.MAC:
                    fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            finally:
                os.close(fd)

    def test_python_without_certificates_uses_those_of_macos(self):
        known = system.ROOTS if system.MAC else "/etc/ssl/certs/ca-certificates.crt"
        nothing = {"SSL_CERT_FILE": "/nonexistent", "SSL_CERT_DIR": "/nonexistent"}
        with patch.dict(os.environ, nothing), patch.object(system, "ROOTS", known):
            for mac in (True, False):
                with patch.object(system, "MAC", mac):
                    context = dependency_data._connection()._context
                counted = context.cert_store_stats()["x509_ca"]
                self.assertEqual(counted > 50, mac)
                self.assertTrue(context.check_hostname)
                self.assertEqual(context.verify_mode.name, "CERT_REQUIRED")


class Groups(unittest.TestCase):
    def test_a_program_that_takes_too_much_memory_is_ended(self):
        grow = (
            "import os, time\n"
            "if not os.fork(): held = bytearray(b'x') * (300 << 20)\n"
            "time.sleep(20)"
        )
        command = [sys.executable, "-I", "-c", grow]
        options = {"env": {}, "cwd": "/", "file_size": 1, "seconds": 20, "output": 9}
        with patch.object(programs, "MEMORY", 200 << 20):
            if system.MAC:
                with self.assertRaises(programs.Failed) as caught:
                    programs.run(command, **options)
                self.assertEqual(caught.exception.kind, "space")
        with (
            patch.object(system, "group_memory", return_value=programs.MEMORY + 1),
            self.assertRaises(programs.Failed) as caught,
        ):
            programs.run(command, **options)
        self.assertEqual(caught.exception.kind, "space")
        if system.MAC:
            self.assertGreater(system.group_memory(os.getpgrp()), 1 << 20)


class Refused(test_check_again.Loop):
    def test_rehearse_and_collect_use_nothing_up_elsewhere(self):
        grant = workflow.demo(policy.now()) | {
            "activities": ["public-https-metadata"],
            "resource": "https://demo.example/",
        }
        key = workflow.begin(grant, "https", policy.now())
        before = set(storage.store().iterdir())
        with (
            patch.object(system, "name", lambda: OTHER),
            patch.object(workflow, "collect", side_effect=AssertionError),
        ):
            for words in (("collect", key, "--confirm-https"), ("rehearse",)):
                self.call(*words, code=2)
                self.assertIn("work only on Linux with x86-64", self.errors)
        self.assertEqual(set(storage.store().iterdir()), before)
        self.assertFalse((storage.workspace(key) / "attempt.json").exists())


class Nothing(test_check_again.Loop):
    """A check that read nothing must not look like one that found nothing."""

    def test_unreadable_code_is_a_failure_in_every_command(self):
        self.write("app.py", CODE)
        self.call("check", self.code, "--confirm-permission")
        (self.code / "app.py").write_bytes(b"#" * (32 << 20))
        for words in (
            ("check", self.code, "--confirm-permission"),
            ("check", self.code, "--confirm-permission", "--jobs", "1"),
            ("check", self.code, "--confirm-permission", "--json"),
            ("again", self.code, "--confirm-permission"),
            ("crypto", "scan", self.code, "--confirm-permission"),
        ):
            with self.subTest(words=words):
                self.call(*words, code=1)
                self.assertIn("not one file", self.errors)
        self.write("other.py", CODE)
        self.call("check", self.code, "--confirm-permission")

    def test_code_that_was_left_out_on_purpose_is_not_no_code(self):
        (self.code / "app.py").unlink(missing_ok=True)
        elsewhere = self.home / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "app.py").write_text(CODE)
        link = self.code / "src"
        link.symlink_to(elsewhere)
        self.call("check", self.code, "--confirm-permission", code=1)
        said = self.call("check", self.code, "--confirm-permission", code=1)
        self.assertIn("No file of code or settings was read. Left out:", said)
        self.assertIn("link", said)
        self.assertNotIn("other file", said)
        link.unlink()
        for name, content in (("a.py", b"x = 1\0\n"), ("b.js", b"a;" * 5000)):
            path = self.write(name, content)
            self.call("check", self.code, "--confirm-permission", code=1)
            path.unlink()

    def test_a_folder_without_code_is_none(self):
        (self.code / "app.py").unlink(missing_ok=True)
        for name in ("logo.png", "node_modules/a/index.js"):
            self.write(name, "x")
        self.call("check", self.code, "--confirm-permission")


class Paths(test_check_again.Loop):
    def test_a_pipe_is_refused_at_once(self):
        pipe = self.home / "pipe"
        os.mkfifo(pipe)
        with (
            patch.object(system, "MAC", True),
            patch.object(fcntl, "F_GETPATH", 50, create=True),
        ):
            self.call("check", pipe, "--confirm-permission", code=2)
        self.assertIn("not a directory", self.errors)

    def test_a_project_may_be_named_through_a_link(self):
        """On macOS, /tmp is a link."""
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:  # noqa: S108
            place = Path(folder) / "shop"
            place.mkdir()
            (place / "app.py").write_text(CODE)
            link = Path(folder) / "link"
            link.symlink_to(place)
            for path in (place, link):
                said = self.call("check", path, "--confirm-permission")
                self.assertIn("1 outdated", said)
                said = self.call("again", path, "--confirm-permission")
                self.assertIn("1  still there", said)
            if system.MAC:  # The disk finds the folder by this name too.
                self.call("check", Path(folder) / "SHOP", "--confirm-permission")
            self.addCleanup(os.chdir, os.getcwd())
            os.chdir(link)
            self.assertIn("hashlib", self.call("paste"))
            self.assertIn("1  still there", self.call("again", "--confirm-permission"))


class Names(test_repository.Served):
    def test_a_second_name_of_a_folder_hides_no_code(self):
        """On macOS, both names below are one folder. The scan leaves out the first."""
        code = self.blob(CODE.encode())
        names = (b"node_modules", "node_module\u017f".encode())
        folders = [
            ("40000", n, self.tree(("100644", b"%d.py" % len(n), code))) for n in names
        ]
        self.commit(self.tree(*folders, ("100644", b"z.py", code)))
        result = self.fetch()
        counts = {"unusable-name": 1} if system.MAC else {}
        self.assertEqual(result["left_out"]["counts"], counts)
        shutil.rmtree(self.workspace / "repository")
        real = os.lstat

        def one(path, *args, **options):
            """What a disk says for which the two names are one."""
            if os.path.basename(os.fsencode(path)) == names[1]:
                path = os.path.join(os.path.dirname(os.fsencode(path)), names[0])
            return real(path, *args, **options)

        with patch.object(repository.os, "lstat", one):
            self.assertEqual(self.fetch()["left_out"]["counts"], {"unusable-name": 1})

    def test_a_name_that_the_disk_refuses_is_left_out(self):
        text = self.blob(b"text\n")
        long = self.tree(("100644", b"n" * 250, text))
        for _ in range(5):
            long = self.tree(("40000", b"d" * 250, long))
        self.commit(
            self.tree(
                ("100644", b"app.py", text),
                ("40000", b"long", long),
            )
        )
        result = self.fetch()
        self.assertTrue((Path(result["directory"]) / "app.py").is_file())
        counts = {"unusable-name": 1} if system.MAC else {}
        self.assertEqual(result["left_out"]["counts"], counts)

    def test_only_a_refused_name_is_left_out(self):
        self.commit(self.tree(("100644", b"app.py", self.blob(b"text\n"))))
        for number in (errno.EILSEQ, errno.ENAMETOOLONG):
            with patch.object(repository, "_write", side_effect=OSError(number, "x")):
                counts = self.fetch()["left_out"]["counts"]
            shutil.rmtree(self.workspace / "repository")
            self.assertEqual(counts, {"unusable-name": 1})
        with patch.object(repository, "_write", side_effect=OSError(errno.EIO, "x")):
            with self.assertRaises(OSError):
                self.fetch()


if __name__ == "__main__":
    unittest.main()
