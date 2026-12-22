"""No command removes or replaces a file that names another record."""

import io
import json
import re
from contextlib import redirect_stderr
from unittest.mock import patch

from blackscope import cli, crypto_store, recovery
from blackscope.policy import encode
from tests.test_findings import EXAMPLES, native
from tests.test_recovery import FLAGS, Store

FOREIGN = "names another record"
EXPORTS = ("findings.json", "findings.md", "findings.sarif")
PARTIAL = "findings.partial"
SPARE = "tmpabcdefgh"
UNKNOWN = "a" * 32
NAMELESS = (
    "receipt.json",
    "education.md",
    crypto_store.FINDINGS,
    crypto_store.CHECK_FINDINGS,
)
SCAN = (
    crypto_store.REPORT,
    crypto_store.TEXT,
    crypto_store.FINDINGS,
    crypto_store.CHECK_REPORT,
    crypto_store.CHECK_TEXT,
    crypto_store.CHECK_FINDINGS,
    crypto_store.RECEIPT,
    crypto_store.PARTIAL,
    "brief.txt",
)
EVENT = "findings-event-000001.json"


class Ownership(Store):
    def private(self, value):
        path = self.root.parent / "input.json"
        path.write_bytes(value if type(value) is bytes else json.dumps(value).encode())
        path.chmod(0o600)
        return path

    def findings(self, *, exported=True, secret=False):
        grant = self.private((EXAMPLES / "permission.json").read_bytes())
        key = self.call("findings", "init", "--authorization", grant)
        text = "Recovery code: Kp4vTelegraph8Rz" if secret else "Plain"
        document = self.private(native({"description": text}))
        self.call("findings", "import", key, document)
        if exported:
            self.call("findings", "export", key)
        return key

    def review(self):
        key = self.call("init", "--demo")
        self.call("assess", key)
        fingerprint = self.call("report", key)
        args = ("--rule", "hsts", "--report-sha256", fingerprint)
        self.call("approve", key, *args, *FLAGS)
        return key

    def scan(self):
        code = self.root.parent / "code"
        code.mkdir(exist_ok=True)
        (code / "app.py").write_text("import hashlib\nhashlib.md5(b'fictional')\n")
        args = ("check", code, "--confirm-permission", "--json")
        return json.loads(self.call(*args))["record_id"]

    def put(self, key, name, data):
        path = self.root / key / name
        path.write_bytes(data)
        path.chmod(0o600)

    def everything(self):
        return {key: self.files(key) for key in self.keys()}

    def denied(self, *args):
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(cli.main(list(map(str, args))), 2)
        return err.getvalue()

    def refused(self, *args):
        before = self.everything()
        err = self.denied(*args)
        self.assertEqual(self.everything(), before)
        return err

    def remove(self, key, *flags):
        listed = json.loads(self.call("retention", key, *flags))
        digest = listed["inventory_sha256"]
        args = ("--confirm-delete", key, "--inventory-sha256", digest)
        self.call("delete", key, *args, *flags)
        self.assertEqual(list(self.files(key)), [".retired"])

    def stays(self, key, *, interrupted=True):
        """Nothing in this record can be recovered away or deleted."""
        if interrupted:
            self.refused("recover", key)
        self.refused("recover", key, "--confirm", "0" * 12)
        for flags in ((), ("--unverified",), ("--unverified", "--unidentified")):
            self.refused("retention", key, *flags)
            args = ("--confirm-delete", key, "--inventory-sha256", "0" * 64)
            self.refused("delete", key, *args, *flags)

    def test_interrupted_deletion_finishes_only_under_its_own_id(self):
        for make in (self.findings, self.review):
            for left in (None, *self.files(make())):
                with self.subTest(make=make.__name__, left=left):
                    self.fresh()
                    key = make()
                    for name in self.files(key).keys() - {left} if left else ():
                        (self.root / key / name).unlink()
                    self.put(key, ".retired", b"")
                    folder = self.root / key
                    if left not in NAMELESS:
                        moved = folder.rename(self.root / UNKNOWN)
                        self.stays(UNKNOWN)
                        shown = self.call("status", UNKNOWN)
                        self.assertIn(FOREIGN, shown)
                        moved.rename(folder)
                    self.settle(key)
                    self.assertEqual(list(self.files(key)), [".retired"])

    def test_temporary_file_that_names_another_record_stays(self):
        findings, review = self.findings(secret=True), self.review()
        found = {**self.files(findings), **self.files(review)}
        found["revoked.json"] = json.dumps(
            {"assessment_id": review, "revoked": "2026-01-01T00:00:00Z"}
        ).encode()
        for name in found.keys() - set(NAMELESS):
            for empty in (True, False):
                with self.subTest(name=name, empty=empty):
                    key = UNKNOWN if empty else self.call("init", "--demo")
                    if empty:
                        (self.root / key).mkdir(mode=0o700)
                    self.put(key, SPARE, found[name])
                    self.stays(key)
                    self.put(key, SPARE, b"no record is named here")
                    self.settle(key)
                    self.assertNotIn(SPARE, self.files(key))

    def test_export_of_another_record_is_never_deleted_or_replaced(self):
        for secret in (False, True):
            other = self.findings(secret=secret)
            markdown = self.files(other)["findings.md"].decode()
            self.assertEqual("**Attention:**" in markdown, secret)
            for name in (*EXPORTS, PARTIAL):
                source = "findings.md" if name == PARTIAL else name
                data = self.files(other)[source]
                for exported in (False, True):
                    with self.subTest(name=name, secret=secret, exported=exported):
                        key = self.findings(exported=exported)
                        self.put(key, name, data)
                        self.stays(key, interrupted=False)
                        for args in (("findings", "export", key), ("retention", key)):
                            err = self.denied(*args)
                            self.assertIn(f"{name} holds the ID of another record", err)
                            self.assertIn(f"moved {name} here, move it to ~/", err)
                            self.assertNotIn(other, err)
                        self.assertEqual(self.files(key)[name], data)
                        if name == PARTIAL:
                            document = self.private(native({"source_id": "EX-9"}))
                            self.refused("findings", "import", key, document)
                        self.put(key, "authorization.json", b"{}")
                        self.stays(key, interrupted=False)
                        (self.root / key / name).unlink()
                        self.remove(key, "--unverified")
            self.remove(other)

    def test_any_file_is_recognized_under_any_name(self):
        """Also when it is cut short just after the start of the ID."""
        names = (*recovery.FILES, *EXPORTS, PARTIAL, EVENT, *SCAN, SPARE)
        for make in (self.review, self.findings, self.scan):
            key = make()
            for source, data in self.files(key).items():
                if source in NAMELESS or source.startswith("brief"):
                    continue
                with self.subTest(source=source):
                    place = data.index(key.encode())
                    for name in names:
                        for found in (data, data[: place + 9]):
                            stream = io.BytesIO(found)
                            with self.assertRaises(recovery.Foreign, msg=name):
                                recovery.names_record(stream, name, UNKNOWN)
                            recovery.names_record(io.BytesIO(found), name, key)

    def test_a_scan_of_0_4_may_name_the_record_with_results_of_opengrep(self):
        own, other = "a" * 32, "b" * 32
        text = {"general": {"record_id": other}, "record_id": own}
        for padding in range(0, 600, 7):
            data = encode(text | {"a": "x" * padding})
            with patch.object(recovery, "CHUNK", 300):
                stream = io.BytesIO(data)
                self.assertTrue(recovery.names_record(stream, crypto_store.REPORT, own))
                for name, key in ((crypto_store.REPORT, other), ("notes.json", own)):
                    with self.assertRaises(recovery.Foreign):
                        recovery.names_record(io.BytesIO(data), name, key)

    def test_review_file_under_another_name_is_never_deleted_or_replaced(self):
        review = self.files(self.review())
        for source in ("report.md", "report.json", "approval.json"):
            for make, names in (
                (self.findings, (*EXPORTS, PARTIAL)),
                (self.scan, SCAN),
            ):
                for name in names:
                    with self.subTest(source=source, name=name):
                        key = make()
                        self.put(key, name, review[source])
                        self.stays(key, interrupted=False)
                        if make == self.findings:
                            self.denied("findings", "export", key)
                        self.assertEqual(self.files(key)[name], review[source])
                        self.put(key, ".retired", b"")
                        self.stays(key)
            for name in (PARTIAL, *SCAN):
                with self.subTest(source=source, unfinished=name):
                    (self.root / UNKNOWN).mkdir(mode=0o700)
                    self.put(UNKNOWN, name, review[source])
                    self.stays(UNKNOWN)
                    (self.root / UNKNOWN / name).unlink()
                    (self.root / UNKNOWN).rmdir()

    def test_imported_text_that_quotes_another_record_changes_nothing(self):
        text = (
            f"**Assessment:** `{UNKNOWN}`\n\n# Title\n\n**Assessment:** `{UNKNOWN}`\n"
            f'{{"acknowledged": true, "finding": "{UNKNOWN}-hsts"}}\nRecord {UNKNOWN},'
        )
        key = self.findings(exported=False)
        document = native({"title": text[:100], "description": text})
        self.call("findings", "import", key, self.private(document))
        for _ in range(2):
            self.call("findings", "export", key)
        self.assertIn(UNKNOWN.encode(), self.files(key)["findings.md"])
        self.put(key, "findings-head.json", b"{}")
        self.remove(key, "--unverified")

    def test_notice_is_recognized_by_its_place_not_its_words(self):
        other = self.findings(secret=True)
        text = self.files(other)["findings.md"].decode()
        notice = re.search(r"\n\n(> .*?)\n\nOrganization: ", text, re.S)[1]
        for words in (
            "> Other words",
            "> Two\n> lines",
            "One\n\nTwo",
            f"Record {other}",
        ):
            with self.subTest(words=words):
                key = self.findings()
                changed = text.replace(notice, words).encode()
                self.put(key, "findings.md", changed)
                self.stays(key, interrupted=False)
                own = changed.replace(other.encode(), key.encode())
                self.put(key, "findings.md", own)
                self.remove(key)

    def test_outdated_wording_and_cut_exports_stay_deletable(self):
        for change in (
            lambda data: data.replace(b"Private review", b"Earlier title"),
            lambda data: data.replace(b"Summary", b"Overview"),
            lambda data: data[:90],
            lambda data: b"",
        ):
            key = self.findings(secret=True)
            for name in EXPORTS:
                self.put(key, name, change(self.files(key)[name]))
            self.put(key, PARTIAL, self.files(key)["findings.json"][:400])
            self.call("findings", "export", key)
            for name in EXPORTS:
                self.put(key, name, change(self.files(key)[name]))
            self.remove(key)
