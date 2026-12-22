import io
import os
import stat
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import chdir
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from blackscope import assessment, policy, storage, workflow
from build_support import backend
from scripts import audit


class Preflight(unittest.TestCase):
    def test_renamed_comparison(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, HOME=str(home)))
        grant = home / "grant"
        clock = self.enterContext(
            patch("blackscope.workflow.now", return_value=policy.now())
        )
        storage.save(grant, assessment.demo(clock.return_value))
        keys = []
        for value in (False, True):
            clock.return_value += timedelta(seconds=1)
            key = workflow.initialize(grant)
            snapshot = home / key
            storage.save(
                snapshot, {"asset": "demo.example", "controls": {"hsts": value}}
            )
            workflow.assess(key, snapshot)
            keys.append(key)
        data = policy.encode(workflow.compare(*keys))
        for path in ("comparison.json", "notes.txt", "no-extension"):
            with self.assertRaisesRegex(SystemExit, "private JSON"):
                audit.check_file(Path(path), data)
        audit.check_file(Path("notes.txt"), b'{"before":1,"after":2,"controls":[]}')

    def test_untracked_and_staged_even_after_worktree_edit(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(chdir(root))
        audit.git("init", "-q")
        folder = Path(".github/workflows")
        folder.mkdir(parents=True)
        (folder / "checks.yml").write_text(
            "permissions: {}\nruns-on: ubuntu-24.04\ntimeout-minutes: 5\n"
        )
        Path("pyproject.toml").touch()
        audit.git("add", ".")
        audit.files()
        path = Path("notes")
        path.write_bytes(b'{"before_evidence":"fiction","after_evidence":"demo"}')
        with self.assertRaisesRegex(SystemExit, "private JSON"):
            audit.files()
        audit.git("add", "notes")
        path.write_bytes(b"{}")
        with self.assertRaisesRegex(SystemExit, "private JSON"):
            audit.files()

    def test_only_the_guide_may_take_longer(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(chdir(root))
        audit.git("init", "-q")
        folder = Path(".github/workflows")
        folder.mkdir(parents=True)
        Path("pyproject.toml").touch()
        other = "    name: Tests\n    runs-on: ubuntu-24.04\n    timeout-minutes: {}\n"
        for guide, tests, fine in ((10, 5, True), (5, 10, False), (11, 5, False)):
            (folder / "checks.yml").write_text(
                f"permissions: {{}}\n{audit.GUIDE}{guide}\n{other.format(tests)}"
            )
            audit.git("add", ".")
            with self.subTest(guide=guide, tests=tests):
                if fine:
                    audit.files()
                else:
                    with self.assertRaisesRegex(SystemExit, "workflow restriction"):
                        audit.files()


class Packaging(unittest.TestCase):
    def setUp(self):
        inputs = backend.sources()
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(chdir(root))
        for name, data in inputs.items():
            path = Path(name)
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
        self.output = root / "out"
        self.output.mkdir()

    def deny_builds(self):
        for build in (backend.build_wheel, backend.build_sdist):
            with self.assertRaises(ValueError):
                build(self.output)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_ignored_or_renamed_export(self):
        for name in ("report.json", "renamed.py"):
            path = Path("blackscope") / name
            path.write_bytes(b"fiction")
            self.deny_builds()
            path.unlink()

    def test_reviewed_build_uses_only_requested_commit(self):
        inputs = backend.sources()
        entries = b"".join(
            f"100644 blob {i}\t{name}\0".encode() for i, name in enumerate(inputs)
        )
        contents = list(inputs.values())
        commit = "a" * 40

        def git(*args):
            if args == ("rev-parse", "--verify", "HEAD"):
                return commit.encode()
            if args == ("ls-tree", "-rz", "--full-tree", commit):
                return entries
            self.assertEqual(args[:2], ("cat-file", "blob"))
            return contents[int(args[2])]

        self.enterContext(patch.object(audit, "git", git))
        Path("blackscope/report.json").write_bytes(b"fiction")
        Path("blackscope/cli.py").write_bytes(b"local edit")
        target = self.output / "packages"
        with self.assertRaises(SystemExit):
            audit.build(commit[:8], target)
        self.assertFalse(target.exists())
        audit.build(commit, target)
        with zipfile.ZipFile(next(target.glob("*.whl"))) as archive:
            self.assertEqual(
                archive.read("blackscope/cli.py"), inputs["blackscope/cli.py"]
            )
            self.assertNotIn("blackscope/report.json", archive.namelist())
        with tarfile.open(next(target.glob("*.tar.gz"))) as archive:
            self.assertFalse(
                any(n.endswith("/report.json") for n in archive.getnames())
            )
        entries += b"120000 blob 0\tlink\0"
        with self.assertRaisesRegex(SystemExit, "file type"):
            audit.build(commit, self.output / "rejected")

    def test_source_links(self):
        path = Path("blackscope/cli.py")
        path.rename("other")
        path.symlink_to("../other")
        self.deny_builds()
        path.unlink()
        path.hardlink_to("other")
        self.deny_builds()
        path.unlink()
        Path("other").rename(path)
        Path("blackscope").rename("directory")
        Path("blackscope").symlink_to("directory")
        self.deny_builds()

    def test_both_formats_exclude_unrelated_files(self):
        Path("report.json").write_bytes(b"fiction")
        cache = Path("blackscope/__pycache__")
        cache.mkdir()
        (cache / "receipt.json").write_bytes(b"fiction")
        wheel = self.output / backend.build_wheel(self.output)
        sdist = self.output / backend.build_sdist(self.output)
        with zipfile.ZipFile(wheel) as archive:
            self.assertEqual(
                {n for n in archive.namelist() if n.startswith("blackscope/")},
                backend.MODULES,
            )
            for name in backend.MODULES:
                self.assertEqual(archive.read(name), Path(name).read_bytes())
        with tarfile.open(sdist) as archive:
            self.assertEqual(
                {n.split("/", 1)[1] for n in archive.getnames()},
                backend.SOURCES | {"PKG-INFO"},
            )

    def test_reject_archive_links_extras_and_changed_bytes(self):
        for name, linked, data in (
            ("file", True, b"a"),
            ("extra", False, b"a"),
            ("file", False, b"b"),
        ):
            member = tarfile.TarInfo(f"pkg/{name}")
            if linked:
                member.type = tarfile.SYMTYPE
                member.linkname = "other"
            else:
                member.size = len(data)
            with tarfile.open("test.tar.gz", "w:gz") as archive:
                archive.addfile(member, io.BytesIO(data))
            with self.assertRaises(ValueError):
                backend.verify_sdist(Path("test.tar.gz"), "pkg", {"file": b"a"})
            entry = zipfile.ZipInfo(name)
            if linked:
                entry.external_attr = stat.S_IFLNK << 16
            with zipfile.ZipFile("test.whl", "w") as archive:
                archive.writestr(entry, data)
                archive.writestr(
                    "info/RECORD",
                    b"file,sha256=ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs,1\ninfo/RECORD,,\n",
                )
            with self.assertRaises(ValueError):
                backend.verify_wheel(Path("test.whl"), "info", {"file": b"a"})
