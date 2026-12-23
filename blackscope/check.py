"""One command for code: one scan, one permission, one report, and a way to show it."""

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
    recovery,
    repository,
    stopping,
    workers,
)
from .crypto_walk import DIRECTORY, FILE, shown
from .policy import encode, now, require, stamp
from .storage import store

HEX = re.compile("[0-9a-f]{40}|[0-9a-f]{64}")
BRANCH = re.compile(r"refs/heads/([A-Za-z0-9._/-]{1,200})")
SUMMARY = "check your code: what is unsafe, how to fix it, and what to do first"
DETAILS = (
    "Looks for common weaknesses of web applications and for cryptography that is weak "
    "today or that a large quantum computer could break. Reads only: nothing in your code "
    "is run or changed. A directory stays on this computer. A repository address is copied "
    "first, after its own confirmation."
)
NEW = "new"


def register(commands):
    command = console.add_command(
        commands,
        "check",
        SUMMARY,
        "blackscope check DIRECTORY --confirm-permission",
        DETAILS,
    )
    add = command.add_argument
    forms(command)
    crypto_cli.scan_arguments(add, "directory, or https://github.com/OWNER/REPO")
    add(
        "--track",
        metavar="ID",
        help='put the results into this findings record, or into a new one with "new"',
    )
    add(
        "--jobs",
        metavar="NUMBER",
        help="how many processes read files (default: the free processors, at most 8)",
    )
    repository.arguments(add)
    command.set_defaults(run=run)


def register_show(commands):
    command = console.add_command(
        commands,
        "show",
        "show the summary of a saved check again",
        "blackscope show ID",
        "Changes nothing. Also shows what crypto scan saved.",
    )
    forms(command)
    command.add_argument("id", help="record ID from check or status")
    command.set_defaults(run=run_show)


def forms(command):
    form = command.add_mutually_exclusive_group()
    form.add_argument(
        "--json", action="store_true", help="print the whole report as JSON"
    )
    form.add_argument(
        "--sarif",
        action="store_true",
        help="print the results as SARIF 2.1.0, for code scanning in CI",
    )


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


def track(document, start, args, folder):
    """Put the results into a findings record, where fixes are tracked."""
    key = args.track
    if key == NEW:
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
    path = folder / "results.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(document)
    findings_store.import_file(key, path, "auto")
    return key


def _source(args, address, folder):
    """The directory to read, and where it came from."""
    if address is None:
        path = crypto_cli.root(args.directory)
        return path, checkout(path), None
    fetched = repository.fetch(address, folder, args, console.progress)
    source = {
        "repository": fetched["repository"],
        "commit": fetched["commit"],
        "branch": fetched["ref"],
    }
    return Path(fetched["directory"]), source, fetched["left_out"]


def save(report, start, args, *, subject, copied):
    """Write one record with the report in all its forms."""
    from . import check_brief, check_report

    document = encode(report.pop("findings_file"))

    def build(key):
        report["record_id"] = key
        briefs = {
            name: text.encode() for name, text in check_brief.briefs(report).items()
        }
        report["briefs"] = sorted(briefs)
        return briefs | {
            crypto_store.CHECK_REPORT: encode(report),
            crypto_store.CHECK_TEXT: check_report.markdown(report).encode(),
            crypto_store.CHECK_FINDINGS: document,
        }

    grant = crypto_store.grant(subject, start, args.delete_by, copied=copied)
    args.created = crypto_store.create(grant, start, build, crypto_store.CHECK)


def run(args):
    from . import check_report, code_scan

    start = now()
    crypto_store.deadline(args.delete_by, start)
    jobs = workers.number(args.jobs)
    address = repository.parse(args.directory)
    if address is None:
        repository.require_none(args)
        crypto_cli.root(args.directory)
    if args.track not in (None, NEW):
        findings_store.usable(args.track)
    store(create=True)
    with workspace() as folder:
        path, source, left_out = _source(args, address, folder)
        result = code_scan.scan(
            path,
            private=crypto_cli.private_store(),
            left_out=left_out,
            jobs=jobs,
            progress=console.progress,
        )
        tracked = ()
        if args.track not in (None, NEW):
            tracked = findings_store.results(args.track, check_report.SOURCE)
        report = check_report.report(
            start, path, result, source=source, tracked=tracked
        )
        findings, report["findings_left_out"] = check_report.findings(report)
        report["tracked_in"] = None
        # A known record also learns that nothing is left. A new one would stay empty.
        if args.track and (args.track != NEW or findings["findings"]):
            report["tracked_in"] = track(encode(findings), start, args, folder)
    report["findings_file"] = findings
    save(
        report,
        start,
        args,
        subject=address or shown(str(path)),
        copied=address is not None,
    )
    deliver(args, report)


def _files(report):
    key = report["record_id"]
    yield ""
    yield "Private files, for you only:", "bold"
    yield f"  Report:       {crypto_store.place(key, crypto_store.CHECK_TEXT)}"
    if "brief.txt" in report["briefs"]:
        yield f"  Fix brief:    {crypto_store.place(key, 'brief.txt')}"
        yield "                Give it to your developer or paste it into your coding assistant."
    if report["tracked_in"]:
        yield f"  Track fixes:  blackscope findings list {report['tracked_in']}"
    if report["findings_left_out"]:
        yield f"                {report['findings_left_out']} results did not fit into the findings file"
    yield f"  Delete later: blackscope retention {key}"


def deliver(args, report):
    """Print the form that was asked for. Records of crypto scan have their own."""
    from . import check_report

    if "cryptography" not in report:
        require(not args.sarif, "This record has no SARIF form")
        crypto_cli.deliver(args, report)
    elif args.json:
        console.result(encode(report).decode())
    elif args.sarif:
        console.result(encode(check_report.sarif(report)).decode())
    else:
        console.styled(
            [*check_report.terminal(report), *_files(report), *check_report.closing()]
        )


def run_show(args):
    with crypto_store.opened(args.id) as report:
        saved = report
    deliver(args, saved)
