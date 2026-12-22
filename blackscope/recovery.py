"""Find and settle what an interrupted command left in one private record.

A save writes a temporary file, links it to its final name, then removes the
temporary name. Records are written in pairs. A killed process can therefore
leave a temporary file, half a pair, an empty folder or an unfinished deletion.
Nothing here restores a spent attempt, reverses a withdrawal or approves sharing.
"""

import fcntl
import os
import re
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass

from . import workflow
from .guidance import recorded
from .policy import Denied, digest, now, require, timestamp
from .reporting import markdown
from .storage import RETIRED, load, save, store, workspace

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
TEMPORARY = re.compile("tmp[a-z0-9_]{8}")
# File names used by other command groups, as compiled patterns.
OTHER_FILES = [re.compile(r"findings(-event-[0-9]{6}|-head)?\.(json|md|sarif|partial)")]
BUSY = "Another BlackScope command is running"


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


def recognized(name):
    return name in FILES or any(p.fullmatch(name) for p in (TEMPORARY, *OTHER_FILES))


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


def _withdrawal(folder, name, key):
    """A complete withdrawal that was never linked into place."""
    try:
        record = load(folder / name)
        return record.keys() == {"assessment_id", "revoked"} and (
            record["assessment_id"] == key
        )
    except (Denied, OSError, ValueError, RecursionError, AttributeError):
        return False


def require_no_pending_withdrawal(key):
    """An interrupted withdrawal still blocks use until the operator settles it."""
    folder = workspace(key)
    names = os.listdir(folder)
    require(
        "revoked.json" in names
        or not any(
            TEMPORARY.fullmatch(name) and _withdrawal(folder, name, key)
            for name in names
        ),
        "Withdrawal was started but not finished",
    )


def _ended(folder, key, names):
    if "revoked.json" in names:
        return True
    context = workflow._stored_context(folder, key)
    return now() >= timestamp(context["authorization"]["expires"])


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


def plan(key):
    """Describe the one safe way to settle a record, or None. Changes nothing."""
    folder = workspace(key)
    infos, strays = _survey(folder)
    names = infos.keys() - strays
    happened, effects = [], []
    remove = tuple(sorted(strays))
    fields = {}
    if RETIRED in names:
        remove = tuple(sorted(infos.keys() - {RETIRED}))
        if not remove:
            return None
        happened.append("Deletion was confirmed but stopped before it finished.")
        effects.append(
            "Removes the remaining files for good. The retired ID stays reserved. This is not secure erasure."
        )
        fields["irreversible"] = tuple(sorted(names - {RETIRED}))
    elif "authorization.json" not in names:
        require(not names, "Record files are missing")
        happened.append("The record was started but its permission was never saved.")
        effects.append(
            "Removes the empty record. No evidence or request can exist without a saved permission."
        )
        fields["drop_folder"] = True
    else:
        loose = [name for name in strays if infos[name].st_nlink == 1]
        withdraw = "revoked.json" not in names and any(
            _withdrawal(folder, name, key) for name in loose
        )
        if withdraw:
            happened.append("A withdrawal was started but not recorded.")
            effects.append("Records the withdrawal now. This cannot be undone.")
            fields["withdraw"] = True
        elif loose:
            happened.append("A save stopped before the file was complete.")
            effects.append(
                "Removes the unfinished temporary file. It was never part of the record."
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
    seen = {name: [str(i.st_ino), str(i.st_ctime_ns)] for name, i in infos.items()}
    fields.update(happened=" ".join(happened), effect=" ".join(effects), remove=remove)
    code = digest({"id": key, "plan": fields, "files": seen})[:12]
    return Plan(code=code, **fields)


def _remove(folder, chosen):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(os.path.samestat(os.fstat(fd), folder.lstat()))
        for name in chosen.remove:
            os.unlink(name, dir_fd=fd)
        os.fsync(fd)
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
        if chosen.withdraw:
            workflow.revoke(key)
        _remove(folder, chosen)
        if chosen.drop_folder:
            folder.rmdir()
        if chosen.finish:
            _finish(key, chosen.finish)
        return chosen
