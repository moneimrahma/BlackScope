"""The code scan on fictional Python files."""

import textwrap
import unittest

from blackscope import crypto_scan


def scan(code, path="src/app.py"):
    entries, hints, problem = crypto_scan.examine(path, textwrap.dedent(code).encode())
    found = [
        (e["line"], e["algorithm"], e["classes"], e["purpose"])
        for e in entries
        if e["classes"]
    ]
    return found, entries, hints, problem


class EndToEnd(unittest.TestCase):
    def test_one_call_is_found_and_text_is_not(self):
        found, entries, hints, problem = scan(
            """
            import hashlib
            # hashlib.sha1(b"in a comment")
            TEXT = "hashlib.sha1(b'in a string')"
            print(hashlib.md5(b"fictional").hexdigest())
            """
        )
        self.assertEqual(found, [(5, "MD5", ["outdated"], "unknown")])
        self.assertEqual((entries[0]["api"], entries[0]["column"]), ("hashlib.md5", 7))
        self.assertEqual((hints, problem), ([], None))

    def test_an_import_alone_is_a_hint(self):
        _, entries, hints, _ = scan("import paramiko\n")
        self.assertEqual(entries, [])
        self.assertEqual(
            [(h["name"], h["kind"]) for h in hints], [("paramiko", "import")]
        )


if __name__ == "__main__":
    unittest.main()
