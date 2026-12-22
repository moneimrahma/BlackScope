import io
import json
import os
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import chdir, redirect_stdout
from copy import deepcopy
from importlib.util import find_spec
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from build_support import backend
from scripts import upgrade_check


class Reproducible(unittest.TestCase):
    def build(self, inputs, name, *, umask, modified):
        self.addCleanup(os.umask, os.umask(umask))
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix=name)))
        for path, data in inputs.items():
            (root / path).parent.mkdir(exist_ok=True)
            (root / path).write_bytes(data)
            os.utime(root / path, (modified, modified))
        with chdir(root):
            wheel = root / backend.build_wheel(root)
            return wheel, root / backend.build_sdist(root)

    def test_same_bytes_from_other_place_date_and_permissions(self):
        inputs = backend.sources()
        first = self.build(inputs, "a", umask=0o022, modified=1_000_000_000)
        second = self.build(inputs, "longer-name", umask=0o077, modified=1_700_000_001)
        for one, two in zip(first, second, strict=True):
            self.assertEqual(one.name, two.name)
            self.assertEqual(one.read_bytes(), two.read_bytes())
        wheel, sdist = first
        with zipfile.ZipFile(wheel) as archive:
            for member in archive.infolist():
                self.assertEqual(member.compress_type, zipfile.ZIP_STORED)
                self.assertEqual(member.date_time, (1980, 1, 1, 0, 0, 0))
        with tarfile.open(sdist) as archive:
            self.assertEqual({m.mtime for m in archive}, {backend.TIMESTAMP})


class Upgrade(unittest.TestCase):
    def wheel(self, folder, text):
        """A build that differs from the next one only in content."""
        info = "blackscope-1.dist-info/"
        files = {
            "blackscope.py": text,
            info + "METADATA": "Metadata-Version: 2.1\nName: blackscope\nVersion: 1\n",
            info
            + "WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        }
        folder.mkdir()
        path = folder / "blackscope-1-py3-none-any.whl"
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in files.items():
                archive.writestr(name, data)
            archive.writestr(
                info + "RECORD",
                "".join(f"{name},,\n" for name in (*files, info + "RECORD")),
            )
        return path

    @unittest.skipUnless(find_spec("pip"), "pip is missing")
    def test_a_build_with_the_same_version_replaces_the_old_one(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        store = upgrade_check.Store(root / "store")
        for text in ("old", "new"):
            store.install(self.wheel(root / text, f"print('{text}')"))
            done = upgrade_check.run(store.python, "-I", "-m", "blackscope")
            self.assertEqual(done.stdout, text + "\n")

    def test_downgrade_compares_an_older_build_that_writes_the_same_schema(self):
        added = dict.fromkeys(upgrade_check.ADDED, "x")
        saved = added | {"schema": upgrade_check.SCHEMA, "findings": [], "a": 1}

        class Store:
            start = report = refused = install = contents = lambda *_: None

            def __init__(self, _):
                self.result = saved

            def ok(self, *_):
                return json.dumps(saved)

            def call(self, *_):
                return SimpleNamespace(returncode=0, stdout=json.dumps(older))

        with (
            patch.object(upgrade_check, "Store", Store),
            patch.object(upgrade_check, "create", lambda *_: {"key": "assessed"}),
            patch.object(upgrade_check, "retire", lambda *_: None),
            redirect_stdout(io.StringIO()) as out,
        ):
            older = saved
            upgrade_check.downgrade(None, "1234567", None, None)
            self.assertIn("1 of 1 reviews the same", out.getvalue())
            older = saved | {"a": 2}
            with self.assertRaisesRegex(SystemExit, "misread a record"):
                upgrade_check.downgrade(None, "1234567", None, None)

    def test_check_ignores_only_the_named_added_fields(self):
        old = {
            "summary": "One",
            "observations": {"hsts": False},
            "findings": [{"id": "1", "rule": "hsts", "remediation": "Advice"}],
        }

        def new():
            return deepcopy(old) | {
                **dict.fromkeys(upgrade_check.ADDED, "x"),
                "schema": upgrade_check.SCHEMA,
                "findings": [
                    old["findings"][0]
                    | dict.fromkeys(upgrade_check.ADDED_TO_FINDINGS, "x")
                ],
            }

        same = upgrade_check.unversioned
        self.assertEqual(same(old), old)
        self.assertEqual(same(new()), old)
        for change in (
            lambda r: r.update(summary="Two"),
            lambda r: r["observations"].update(hsts=True),
            lambda r: r["findings"][0].update(remediation="Other advice"),
            lambda r: r["findings"][0].update(unexpected="x"),
            lambda r: r.update(unexpected="x"),
            lambda r: r["findings"].clear(),
        ):
            result = new()
            change(result)
            self.assertNotEqual(same(result), old)
        for change in (
            lambda r: r.update(schema="blackscope-report/3"),
            lambda r: r.pop("recheck"),
            lambda r: r["findings"][0].pop("verify_change"),
        ):
            result = new()
            change(result)
            with self.assertRaises(SystemExit):
                same(result)
