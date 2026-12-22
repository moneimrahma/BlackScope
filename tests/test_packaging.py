import os
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import chdir
from copy import deepcopy
from pathlib import Path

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
