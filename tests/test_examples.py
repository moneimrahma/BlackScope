import unittest
from pathlib import Path

from scripts import audit, examples
from tests.systems import COMPLETE, complete


class Examples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.output, cls.files = examples.generate(demo=COMPLETE)

    def test_saved_examples_are_what_the_command_writes_now(self):
        self.assertEqual("\n".join(examples.differences(self.files)), "")
        saved = {path.name for path in examples.REPORTS.iterdir()}
        if not COMPLETE:  # Only what the demonstration writes may be missing.
            saved = {name for name in saved if name.startswith("code-check")}
            self.assertEqual(saved, self.files.keys())
            return
        self.assertEqual(saved, self.files.keys() | {"README.md"})

    @complete
    def test_demo_shows_the_refusal_and_ends_at_the_reports(self):
        self.assertIn("needs a different reviewer", self.output)
        self.assertIn("remediation-claimed to closed", self.output)
        self.assertIn("before the fix: 5. After it: 0.", self.output)
        ending = self.output.partition("Now read the reports:")[2]
        for name in ("report.md", "findings.md", "findings.json", "findings.sarif"):
            self.assertIn(name, ending)
        self.assertIn("docs/tutorial.md", ending)

    @complete
    def test_audit_accepts_only_these_exact_reports_in_this_folder(self):
        self.assertEqual(audit.EXAMPLE_DIGESTS.keys(), self.files.keys())
        for name, data in self.files.items():
            audit.check_file(audit.EXAMPLE_REPORTS / name, data)
            edited = data.replace(b"Example", b"Private") + b"6"
            for path, content in (
                (Path("docs") / name, data),
                (audit.EXAMPLE_REPORTS / f"other-{name}", data),
                (audit.EXAMPLE_REPORTS / name, edited),
            ):
                with self.assertRaises(SystemExit):
                    audit.check_file(path, content)


if __name__ == "__main__":
    unittest.main()
