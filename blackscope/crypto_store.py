"""Keep one code scan as a private record. Its files are complete or absent.

The files are written before the permission, which makes the folder a record. A receipt
holds their hashes, so a later version can still check a report it would word otherwise.
"""

import json
import re
from contextlib import contextmanager
from datetime import timedelta
from hashlib import file_digest, sha256

from . import workflow
from .policy import Denied, encode, exact, now, require, stamp, timestamp
from .storage import commit, load, locked, regular, store

SOURCE = "scan"
REPORT = "crypto-report.json"
TEXT = "crypto-report.md"
FINDINGS = "crypto-findings.json"
# A check has names of its own, so that older versions do not take it for a scan.
CHECK = "check"
CHECK_REPORT = "check-report.json"
CHECK_TEXT = "check-report.md"
CHECK_FINDINGS = "check-findings.json"
# What the next check needs to compare with this one.
CHECK_STATE = "check-state.json"
PLAN = "brief.txt"
REPORTS = {SOURCE: REPORT, CHECK: CHECK_REPORT}
RECEIPT = "scan-receipt.json"
PARTIAL = "scan.partial"
FILES = re.compile(
    r"(?:crypto|check)-(?:report\.(?:json|md)|findings\.json)|check-state\.json|scan-receipt\.json|"
    r"scan\.partial|brief(?:-[a-z0-9-]{1,100})?\.txt"
)
MAX_FILE = 128 * 1024 * 1024
DAYS = 30
CHANGED = "The saved code scan was changed"


def grant(subject, start, delete_by=None, *, copied=False):
    """What the user stated on the command line, for one directory or repository."""
    expires = stamp(start + timedelta(days=DAYS)) if delete_by is None else delete_by
    return {
        "activities": [*(["repository-copy"] if copied else []), "local-code-scan"],
        "statement": "own-or-may-review",
        "subject": subject,
        "starts": stamp(start),
        "expires": expires,
        "disclosure": "private",
    }


def deadline(text, start):
    """Refuse a bad --delete-by before a long scan, not after it."""
    if text is None:
        return
    try:
        fits = start < timestamp(text) <= start + timedelta(days=366)
    except (Denied, ValueError):
        fits = False
    require(fits, "The deletion time is not accepted")


def create(permission, start, build, source=SOURCE):
    """Save a finished scan. build(record ID) returns the content of each file."""

    def prepare(folder, key):
        receipt = {}
        with locked(folder, exclusive=True):
            for name, data in build(key).items():
                require(FILES.fullmatch(name) and name not in (RECEIPT, PARTIAL))
                require(len(data) <= MAX_FILE, "The scan report is too large")
                commit(folder, name, data, PARTIAL)
                receipt[name] = sha256(data).hexdigest()
            commit(
                folder, RECEIPT, encode({"record_id": key, "files": receipt}), PARTIAL
            )
        require(
            now() < timestamp(permission["expires"]),
            "The deletion time passed during the scan",
        )

    return workflow.begin(permission, source, start, prepare)


def verify(folder, context):
    """Check every file against the receipt and return the names that belong here."""
    try:
        receipt = load(folder / RECEIPT)
        exact(receipt, ("record_id", "files"))
        require(receipt["record_id"] == context["assessment_id"], CHANGED)
        for name, expected in receipt["files"].items():
            require(FILES.fullmatch(name), CHANGED)
            with regular(folder / name, private=True, limit=MAX_FILE) as stream:
                require(file_digest(stream, "sha256").hexdigest() == expected, CHANGED)
    except (Denied, FileNotFoundError, ValueError, AttributeError, TypeError):
        raise Denied(CHANGED) from None
    return {RECEIPT, *receipt["files"]}


def report(folder, source=SOURCE):
    with regular(folder / REPORTS[source], private=True, limit=MAX_FILE) as stream:
        return json.loads(stream.read(MAX_FILE + 1))


def _one(folder, name, names):
    if name not in names:
        return None
    with regular(folder / name, private=True, limit=MAX_FILE) as stream:
        return stream.read(MAX_FILE + 1)


@contextmanager
def opened(key, *more):
    """Read a checked report, and check permission again before output leaves.

    more: names of other files of the record. Then this gives (report, *their bytes),
    with None for a file that an older version did not write.
    """
    folder, context = _valid(key)
    try:
        with locked(folder):
            names = verify(folder, context)
            found = report(folder, context["source"])
            yield (found, *(_one(folder, n, names) for n in more)) if more else found
            require(_valid(key)[1] == context, "Authorization changed")
    except BlockingIOError:
        raise Denied("Record is in use") from None


def _valid(key):
    folder, context = workflow.validate(key)
    require(context["source"] in REPORTS, "This record is not a code scan")
    return folder, context


def folders():
    """The folders of all records."""
    try:
        root = store()
    except FileNotFoundError:
        return []
    return [path for path in root.iterdir() if re.fullmatch("[0-9a-f]{32}", path.name)]


def place(key, name=""):
    return f"~/.blackscope/{key}/{name}"
