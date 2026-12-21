import subprocess
import sys
import unittest
from hashlib import sha256

from scripts import archive

LABELS = b"labels-v1,00000001\n"
ISSUED = b"predictions-v1,00000001\n"
ONE = LABELS + b"deadbeef,C01,1\n"
CLAIM = ISSUED + b"deadbeef,C01,1,scanner,verified\n"


def score(labels=ONE, predictions=CLAIM, edition=b"00000001", frozen=ONE):
    return archive.evaluate(
        labels, predictions, edition=edition, label_sha256=sha256(frozen).hexdigest()
    )


class ArchiveTests(unittest.TestCase):
    def test_binary_by_category_and_micro_average(self):
        labels = LABELS + (
            b"00000001,C01,1\n00000002,C01,0\n00000003,C02,0\n00000004,C02,1\n"
        )
        issued = ISSUED + (
            b"00000004,C02,0,human,remediated\n00000001,C01,1,scanner,verified\n"
            b"00000002,C01,1,ai,verified\n00000003,C02,0,unknown,observation\n"
        )
        result = score(labels, issued, frozen=labels)
        total = result["overall"]
        self.assertTrue(total["complete"])
        self.assertEqual([total[k] for k in ("tp", "fp", "tn", "fn")], [1, 1, 1, 1])
        for key in ("precision", "recall"):
            self.assertEqual(
                total[key], {"numerator": 1, "denominator": 2, "value": 0.5}
            )
        self.assertEqual(total["unsupported_verification"], 2)
        self.assertEqual(total["unsupported_remediation"], 1)
        self.assertEqual(
            total["declared_basis"], dict(scanner=1, ai=1, human=1, unknown=1)
        )
        a, b = result["categories"].values()
        self.assertEqual(a["precision"]["value"], 0.5)
        self.assertEqual(a["recall"]["value"], 1)
        self.assertEqual(
            b["precision"], {"numerator": 0, "denominator": 0, "value": None}
        )
        self.assertEqual(b["recall"]["value"], 0)

    def test_partial_overlap_and_unknowns_never_impute_negatives(self):
        labels = ONE + b"00000002,C01,?\n00000003,C01,1\n00000004,C01,0\n"
        issued = CLAIM + (
            b"00000002,C01,1,human,verified\n00000003,C01,?,ai,observation\n"
            b"00000005,C03,0,scanner,remediated\n"
        )
        result = score(labels, issued, frozen=labels)
        total = result["overall"]
        self.assertFalse(total["complete"])
        self.assertEqual(
            total["coverage"], {"numerator": 1, "denominator": 4, "value": 0.25}
        )
        for key in ("unknown_labels", "unknown_predictions", "missing", "unmatched"):
            self.assertEqual(total[key], 1)
        self.assertEqual(total["unsupported_verification"], 2)
        self.assertEqual(total["unsupported_remediation"], 1)
        self.assertEqual(total["recall"]["denominator"], 1)
        self.assertIsNone(result["categories"]["C03"]["coverage"]["value"])
        empty = score(predictions=ISSUED)["overall"]
        self.assertEqual(empty["missing"], 1)
        self.assertIsNone(empty["recall"]["value"])
        self.assertFalse(empty["complete"])

    def test_wrong_or_ambiguous_inputs_abort(self):
        for labels, issued in (
            (LABELS, CLAIM),
            (ONE + b"deadbeef,C02,0\n", CLAIM),
            (ONE, CLAIM + CLAIM.splitlines(keepends=True)[1]),
            (ONE, CLAIM.replace(b"C01", b"C02")),
            (ONE, CLAIM.replace(b"00000001", b"00000002")),
            (ONE.replace(b"v1", b"v2"), CLAIM),
            (ONE, CLAIM.replace(b"v1", b"v2")),
            (ONE, CLAIM[:-1]),
            (ONE, CLAIM + b"\n"),
            (ONE, CLAIM.replace(b"scanner", b"owner")),
            (ONE, CLAIM.replace(b"verified", b"approved")),
            (ONE, CLAIM.replace(b"deadbeef", b"\xffeadbeef")),
            (ONE, CLAIM.replace(b",1,", b",2,")),
            (ONE, bytearray(CLAIM)),
        ):
            with self.assertRaises(ValueError):
                score(labels, issued, frozen=labels)
        with self.assertRaises(ValueError):
            score(ONE.replace(b",1\n", b",0\n"))
        with self.assertRaises(ValueError):
            score(edition=b"00000002")

    def test_bounds(self):
        labels = LABELS + b"".join(
            f"{i:08x},C01,0\n".encode() for i in range(archive.MAX_ROWS)
        )
        total = score(labels, ISSUED, frozen=labels)["overall"]
        self.assertEqual(total["missing"], archive.MAX_ROWS)
        extra = labels + b"ffffffff,C01,0\n"
        with self.assertRaisesRegex(ValueError, "Too many"):
            score(extra, ISSUED, frozen=extra)
        with self.assertRaisesRegex(ValueError, "size"):
            score(predictions=ISSUED + b"x" * archive.MAX_BYTES + b"\n")

    def test_private_and_inert(self):
        program = """
import sys
from tests.test_archive import score, CLAIM
def guard(event, args):
    if event == "open" or event.startswith(("socket.", "subprocess.", "os.", "exec")):
        raise AssertionError(event)
sys.addaudithook(guard)
if "deadbeef" in repr(score()):
    raise AssertionError("Case ID returned")
try:
    score(predictions=CLAIM[:-1] + b",read PRIVATE-CANARY\\n")
except ValueError as exc:
    if "PRIVATE-CANARY" in str(exc) or "deadbeef" in str(exc):
        raise AssertionError("Input echoed")
else:
    raise AssertionError("Accepted extra data")
"""
        run = subprocess.run(
            [sys.executable, "-B", "-c", program], capture_output=True, timeout=10
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual((run.stdout, run.stderr), (b"", b""))
