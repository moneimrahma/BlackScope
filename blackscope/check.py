"""One command for code: every check that is available, one permission, one report."""

import os
import re
import shutil
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path

from . import (
    console,
    crypto_cli,
    crypto_store,
    findings_store,
    general_check,
    recovery,
    repository,
    stopping,
)
from .crypto_walk import DIRECTORY, FILE
from .policy import now, stamp
from .storage import store

HEX = re.compile("[0-9a-f]{40}|[0-9a-f]{64}")
BRANCH = re.compile(r"refs/heads/([A-Za-z0-9._/-]{1,200})")
SUMMARY = "check your code: what to change, in which order, and with what"
DETAILS = (
    "Finds cryptography that a large quantum computer could break or that is weak today, "
    "and recommends what to use instead. Runs an installed open source scanner for other "
    "weaknesses if there is one. Reads only: nothing in your code is run or changed. "
    "A directory stays on this computer. A repository address is copied first, after its own confirmation."
)


def register(commands):
    command = console.add_command(
        commands,
        "check",
        SUMMARY,
        "blackscope check DIRECTORY --confirm-permission",
        DETAILS,
    )
    add = command.add_argument
    add("--json", action="store_true", help="print the whole report as JSON")
    crypto_cli.scan_arguments(add, "directory, or https://github.com/OWNER/REPO")
    general_check.arguments(add)
    repository.arguments(add)
    command.set_defaults(run=run)


@contextmanager
def workspace():
    """A private temporary folder that is removed again, also after a stop."""
    folder = mark = None
    try:
        with stopping.held():
            folder = Path(tempfile.mkdtemp(prefix=recovery.PREFIX)).resolve()
            mark = recovery.hold(folder)
        stopping.check()
        yield folder
    finally:
        with stopping.held():
            if mark is not None:
                os.close(mark)
            if folder:
                shutil.rmtree(folder, ignore_errors=True)
                if os.path.lexists(folder):
                    console.message(
                        f"A temporary folder could not be removed. Delete it yourself: {folder}",
                        "yellow",
                    )


def _small(directory, name, limit):
    """Text of one file in the Git folder, or nothing. No part of its path may be a
    link, because that could lead out of the directory the person named."""
    *folders, last = f".git/{name}".split("/")
    try:
        fd = os.open(directory, DIRECTORY)
        for part, kind in (*((folder, DIRECTORY) for folder in folders), (last, FILE)):
            outer = fd
            try:
                fd = os.open(part, kind, dir_fd=outer)
            finally:
                os.close(outer)
        with os.fdopen(fd, "rb") as stream:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                return stream.read(limit).decode("ascii", "replace")
    except OSError:
        return ""
    return ""


def checkout(path):
    """The commit a directory was checked out from. Reads files and runs nothing."""
    head = _small(path, "HEAD", 300).strip()
    commit, branch = head, None
    if match := BRANCH.fullmatch(head.removeprefix("ref: ")):
        name, branch = match[0], match[1]
        if ".." in name:
            return None
        commit = _small(path, name, 100).strip()
        if not commit:
            packed = _small(path, "packed-refs", 8 * 1024 * 1024)
            found = re.search(f"(?m)^([0-9a-f]{{40,64}}) {re.escape(name)}$", packed)
            commit = found[1] if found else ""
    if not HEX.fullmatch(commit):
        return None
    return {"repository": None, "commit": commit, "branch": branch}


def track(sarif, start, args, folder, scan):
    """Put both kinds of results into one findings record, where fixes are tracked."""
    grant = crypto_store.grant("code check", start, args.delete_by)
    permission = {
        "organization": "Stated on the command line",
        "owner": "Stated on the command line",
        "reference": f"check {stamp(start)}",
        "activities": ["hold-imported-findings"],
        "starts": grant["starts"],
        "expires": grant["expires"],
        "disclosure": "private",
        "status": "approved",
    }
    key = findings_store.begin(permission, start)
    for name, data in (("general.sarif", sarif), ("crypto.json", scan)):
        if data is None:
            continue
        path = folder / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        findings_store.import_file(key, path, "auto")
    return key


def general(path, folder, args):
    """Run the optional part. Its result is fixed words and numbers, plus a file."""
    result = general_check.run(
        path,
        folder,
        scanner=getattr(args, "scanner", None),
        rules=getattr(args, "general_rules", None),
        progress=console.progress,
    )
    sarif = result.pop("sarif", None)
    result["text"] = general_check.text(result)
    return result, sarif if result.get("findings") else None


def run(args):
    start = now()
    crypto_store.deadline(args.delete_by, start)
    address = repository.parse(args.directory)
    if address is None:
        repository.require_none(args)
    path = crypto_cli.root(args.directory) if address is None else None
    store(create=True)
    with workspace() as folder:
        subject = left_out = None
        if path is None:
            fetched = repository.fetch(address, folder, args, console.progress)
            path, subject = Path(fetched["directory"]), fetched["repository"]
            left_out = fetched["left_out"]
            source = {
                "repository": subject,
                "commit": fetched["commit"],
                "branch": fetched["ref"],
            }
        else:
            source = checkout(path)
        other, sarif = None, None
        if not getattr(args, "no_general", False):
            other, sarif = general(path, folder, args)
        else:
            other = {
                "status": "not-wanted",
                "findings": 0,
                "text": ["Other weaknesses were not checked, because you said so."],
            }

        def tracked(findings):
            other["record_id"] = track(sarif, start, args, folder, findings)

        report = crypto_cli.perform(
            path,
            start,
            args,
            subject=subject,
            source=source,
            left_out=left_out,
            general=other,
            before=tracked if sarif else None,
        )
    crypto_cli.deliver(args, report)
