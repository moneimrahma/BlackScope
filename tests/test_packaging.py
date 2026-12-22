import os
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import chdir
from pathlib import Path

from build_support import backend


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
