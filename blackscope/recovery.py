"""Find and settle what an interrupted command left in one private record.

A save writes a temporary file, links it to its final name, then removes the
temporary name. Records are written in pairs. A killed process can therefore
leave a temporary file, half a pair, an empty folder or an unfinished deletion.
Nothing here restores a spent attempt, reverses a withdrawal or approves sharing.
"""

import fcntl
import json
import os
import re
import stat
import tempfile
import time
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from . import crypto_store, stopping, system, workflow
from .guidance import recorded
from .policy import Denied, digest, encode, now, require, timestamp
from .reporting import markdown
from .storage import (
    LIMIT,
    RETIRED,
    TEMPORARY,
    WRITTEN,
    load,
    regular,
    save,
    store,
    workspace,
)

# Temporary folders of check. A running check holds a lock on its folder.
PREFIX = "blackscope-"
LEFT = re.compile(PREFIX + "[a-z0-9_]{8}")
YOUNG = 60
PAIRS = (
    ("evidence.json", "receipt.json"),
    ("report.json", "report.md"),
    ("approval.json", "education.md"),
)
FILES = {
    "authorization.json",
    "attempt.json",
    "revoked.json",
    *(name for pair in PAIRS for name in pair),
}
# File names used by other command groups, as compiled patterns.
OTHER_FILES = [
    re.compile(r"findings(-event-[0-9]{6}|-head)?\.(json|md|sarif|partial)"),
    crypto_store.FILES,
]
BUSY = "Another BlackScope command is running"
CHUNK = 1024 * 1024
# Where BlackScope writes a record's own ID. A file cut short may end inside it.
# Quotes in free text are escaped in JSON but not in Markdown, so each has its own form.
_VALUE = rb"\s{0,64}:\s{0,64}\"([0-9a-f]{0,32})"
_JSON_ID = rb'"(?:assessment_id|record_id|blackscope/recordId)"' + _VALUE + rb'("|\Z)'
_APPROVAL_ID = rb'"finding"' + _VALUE + rb"(-|\Z)"
# A scan of 0.4 with results of Opengrep also names the record that holds them, one
# level deeper than its own ID. No other key is written there at that depth.
_TRACKED_ID = re.compile(rb'\n    "record_id": "[0-9a-f]{0,32}(?:"|\Z)')
_REPORT_ID = rb"\*\*Assessment:\*\* `([0-9a-f]{0,32})(`|\Z)"
# A notice may stand between the title and the organization, whatever it says.
_EXPORT_ID = (
    rb"\A# [^\n]*\n(?:(?!Organization: )[^\n]*\n){1,20}"
    rb"Organization: [^\n]*\n\nRecord ([0-9a-f]{0,32})(,|\Z)"
)
_SCAN_ID = rb"\A# [^\n]*\n\nRecord ([0-9a-f]{0,32})(,|\Z)"
# Review files under any other name. Only the start counts, because the files that
# belong there hold text from elsewhere, which may quote another record.
_REVIEW_ID = (
    rb"\A# [^\n]*\n(?:(?!Organization: |Record |\*\*Assessment:)[^\n]*\n){1,60}"
    + _REPORT_ID
)
_DECISION_ID = (
    rb'\A\{\s{0,64}"acknowledged"\s{0,64}:\s{0,64}true,\s{0,64}' + _APPROVAL_ID
)


class Foreign(Denied):
    """A file states the ID of another record. name is the file."""

    def __init__(self, name):
        super().__init__("A file here names another record")
        self.name = name


@contextmanager
def activity(*, alone=False, create=False):
    """Mark a running command. The kernel clears the mark if the process dies."""
    created = False
    try:
        if create:
            created = not os.path.lexists(os.path.expanduser("~/.blackscope"))
        root = store(create=create)
        fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    except (Denied, OSError):
        if alone:
            raise
        yield
        return
    try:
        mode = fcntl.LOCK_EX if alone else fcntl.LOCK_SH
        deadline = time.monotonic() + (1 if alone else 5)
        while True:
            try:
                fcntl.flock(fd, mode | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(time.monotonic() < deadline, BUSY)
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)
        if created:
            try:
                root.rmdir()
            except OSError:
                created = False


def busy():
    try:
        with activity(alone=True):
            return False
    except Denied as error:
        return str(error) == BUSY
    except OSError:
        return False


def hold(folder):
    """Mark a temporary folder as in use, until this process ends or closes the result."""
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    # Where a folder cannot be locked, leftovers names none either.
    with suppress(OSError):
        fcntl.flock(fd, fcntl.LOCK_SH)
    return fd


def _unused(path, running):
    """True for a folder of this account that no running check holds."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            return False
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # A check that has just made its folder holds it a moment later.
        return not (running and time.time() - info.st_mtime < YOUNG)
    except OSError:
        return False
    finally:
        os.close(fd)


def leftovers():
    """Temporary folders of checks that were killed. Looks only, and removes nothing."""
    running, found = busy(), set()
    for place in {tempfile.gettempdir(), "/tmp", "/var/tmp"}:  # noqa: S108
        try:
            place = Path(place).resolve()
            names = os.listdir(place)
        except OSError:
            continue
        found.update(place / name for name in names if LEFT.fullmatch(name))
    return sorted(str(path) for path in found if _unused(path, running))


def recognized(name):
    return name in FILES or any(p.fullmatch(name) for p in (TEMPORARY, *OTHER_FILES))


def names_record(stream, name, key):
    """Whether a file states this record's ID. Refuse if it states another one.

    This reads damaged files too, so it looks for the ID without parsing. A small
    file that can be parsed is also read that way, whatever its spacing or escapes.
    """
    ours = name in FILES or TEMPORARY.fullmatch(name)
    found, first, tail = False, True, b""
    while chunk := stream.read(CHUNK):
        data = tail + chunk
        if name == crypto_store.REPORT:
            data = _TRACKED_ID.sub(b"", data)
        if first:
            if data.startswith(b"#") or (
                name.endswith(".md") and not data.startswith(b"{")
            ):
                review = _REPORT_ID if ours else _REVIEW_ID
                pattern = b"|".join((_EXPORT_ID, _SCAN_ID, review))
            else:
                pattern = _JSON_ID + b"|" + (_APPROVAL_ID if ours else _DECISION_ID)
            if len(data) <= LIMIT:
                found = _parsed_id(data, name, key)
            first = False
        for match in re.finditer(pattern, data):
            value, end = [part for part in match.groups() if part is not None]
            whole = len(value) == 32 and end
            if whole or not end:
                if not key.encode().startswith(value):
                    raise Foreign(name)
            found = found or bool(whole)
        tail = data[-256:]
    return found


def _parsed_id(data, name, key):
    try:
        record = json.loads(data)
    except (ValueError, RecursionError):
        return False
    if type(record) is not dict:
        return False
    stated = record.get("assessment_id")
    if stated is None and type(finding := record.get("finding")) is str:
        stated = finding.partition("-")[0]
    if type(stated) is not str or not re.fullmatch("[0-9a-f]{32}", stated):
        return False
    if stated != key:
        raise Foreign(name)
    return True


@dataclass(frozen=True)
class Plan:
    happened: str
    effect: str
    code: str
    withdraw: bool = False
    remove: tuple = ()
    finish: str | None = None
    drop_folder: bool = False
    irreversible: tuple = ()
    spare: tuple = ()


def _facts(folder, name):
    info = (folder / name).lstat()
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.geteuid()
        and stat.S_IMODE(info.st_mode) == 0o600,
        "Unrecognized file in record",
    )
    return info


def _survey(folder):
    names = set(os.listdir(folder))
    strays = {name for name in names if TEMPORARY.fullmatch(name)}
    require(
        all(name == RETIRED or recognized(name) for name in names),
        "Unrecognized file in record",
    )
    infos = {name: _facts(folder, name) for name in names}
    for name, info in infos.items():
        twins = [
            other
            for other, twin in infos.items()
            if other != name and os.path.samestat(info, twin)
        ]
        require(
            info.st_nlink == 1 + len(twins)
            and len(twins) <= 1
            and (not twins or (name in strays) != (twins[0] in strays)),
            "Unrecognized file in record",
        )
    return infos, strays


def _ended(folder, key, names):
    context = workflow._stored_context(folder, key)
    return "revoked.json" in names or now() >= timestamp(
        context["authorization"]["expires"]
    )


def _half(names):
    halves = [i for i, pair in enumerate(PAIRS) if len(names & set(pair)) == 1]
    if not halves:
        return None
    index = halves[0]
    later = {name for pair in PAIRS[index + 1 :] for name in pair}
    require(len(halves) == 1 and not names & later, "Record files are missing")
    return PAIRS[index]


def _pair_step(folder, key, names):
    """Return what happened, the effect, files to remove and a file to finish."""
    pair = _half(names)
    if pair is None:
        return None
    first, second = pair
    if second in names:
        return (
            f"{second} was left without {first}.",
            f"Removes {second}, which cannot be used on its own.",
            (second,),
            None,
        )
    if first == "approval.json":
        return (
            "Approval stopped before the draft was saved.",
            "Removes the unfinished approval. Nothing was shared. Approve again only if consent still stands.",
            (first,),
            None,
        )
    if _ended(folder, key, names):
        return (
            f"{first} was saved without {second}, and permission has since ended.",
            f"Removes {first} for good, so the rest can be inspected and deleted normally. It cannot be completed without permission.",
            (first,),
            None,
        )
    if first == "evidence.json":
        return (
            "Evidence was saved, but its integrity receipt was not.",
            "Checks the evidence against its permission, then writes the missing receipt. The receipt will show changes made after this recovery, not before it.",
            (),
            second,
        )
    return (
        "report.json was saved, but report.md was not.",
        "Checks report.json against the evidence, then writes the matching report.md.",
        (),
        second,
    )


def _unopened(folder, names):
    """True if only what a findings record gets before its permission is there."""
    if names - {"findings-head.json", "findings.partial"}:
        return False
    if "findings-head.json" not in names:
        return True
    first = {"record_id": folder.name, "events": 0, "sha256": None}
    with regular(folder / "findings-head.json", private=True) as stream:
        return stream.read() == encode(first)


def _unsaved_scan(names):
    """True if a code scan was stopped while its files were written."""
    return bool(names) and all(map(crypto_store.FILES.fullmatch, names))


def plan(key):
    """Describe the one safe way to settle a record, or None. Changes nothing."""
    folder = workspace(key)
    infos, strays = _survey(folder)
    names = infos.keys() - strays
    happened, effects = [], []
    remove = tuple(sorted(strays))
    fields = {"spare": remove}
    if RETIRED in names:
        remove = tuple(sorted(infos.keys() - {RETIRED}))
        if not remove:
            return None
        happened.append("Deletion was confirmed but stopped before it finished.")
        effects.append(
            "Removes the remaining files for good. The retired ID stays reserved. This is not secure erasure."
        )
        fields["irreversible"] = tuple(sorted(names - {RETIRED}))
    elif "authorization.json" not in names and _unsaved_scan(names):
        remove = tuple(sorted(infos))
        happened.append("A code scan was stopped before its record was complete.")
        effects.append("Removes the unfinished report. Run the scan again.")
        fields["irreversible"] = tuple(sorted(names))
        fields["drop_folder"] = True
    elif "authorization.json" not in names:
        require(_unopened(folder, names), "Record files are missing")
        remove = tuple(sorted(infos))
        happened.append("The record was started but its permission was never saved.")
        effects.append(
            "Removes the empty record. No evidence or request can exist without a saved permission."
        )
        fields["drop_folder"] = True
    else:
        loose = [name for name in strays if infos[name].st_nlink == 1]
        withdraw = "revoked.json" not in names and any(
            workflow.is_withdrawal(folder, name, key) for name in loose
        )
        if withdraw:
            happened.append("A withdrawal was started but not recorded.")
            effects.append("Records the withdrawal now. This cannot be undone.")
            fields["withdraw"] = True
        elif loose:
            happened.append("A save stopped before the file was complete.")
            effects.append(
                "Removes the unfinished temporary file."
                + (
                    ""
                    if "revoked.json" in names
                    else " If you were withdrawing permission, run revoke again."
                )
            )
        if len(loose) < len(strays):
            happened.append("A file was saved, but its temporary name was not removed.")
            effects.append("Removes the spare name. The saved file is kept.")
        names = names | {"revoked.json"} if withdraw else names
        step = _pair_step(folder, key, names)
        if step:
            happened.append(step[0])
            effects.append(step[1])
            remove += step[2]
            fields.update(finish=step[3], irreversible=step[2])
        if not happened:
            return None
    # A renamed folder or a misplaced file must not cost another record its files.
    for name in sorted(infos) if remove else ():
        with (folder / name).open("rb") as stream:
            names_record(stream, name, key)
    seen = {name: [str(i.st_ino), str(i.st_ctime_ns)] for name, i in infos.items()}
    fields.update(happened=" ".join(happened), effect=" ".join(effects), remove=remove)
    code = digest({"id": key, "plan": fields, "files": seen})[:12]
    return Plan(code=code, **fields)


def _remove(folder, chosen):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(os.fstat(fd), folder.lstat()))
        WRITTEN.update((folder.name, name) for name in chosen.remove)
        for name in chosen.remove:
            os.unlink(name, dir_fd=fd)
        system.flush(fd)
    finally:
        os.close(fd)


def _finish(key, name):
    folder, context = workflow.validate(key)
    if name == "receipt.json":
        receipt = {"sha256": digest(load(folder / "evidence.json"))}
        workflow._checked_result(folder, context, receipt=receipt)
        value = receipt
    else:
        result = workflow.review(key)[2]
        value = markdown(recorded(result, load(folder / "report.json")))
    workflow.revalidate(context)
    save(folder / name, value)
    workflow.revalidate(context)


def recover(key, code):
    """Carry out the plan the operator just read. Safe to repeat if interrupted."""
    with activity(alone=True):
        chosen = plan(key)
        require(chosen is not None, "Nothing to recover")
        require(code == chosen.code, "Recovery code does not match this record")
        folder = workspace(key)
        stopping.check()
        if chosen.withdraw:
            workflow.revoke(key)
            stopping.check()
        _remove(folder, chosen)
        if chosen.drop_folder:
            folder.rmdir()
        if chosen.finish:
            _finish(key, chosen.finish)
        return chosen
