"""One command for code: one scan, one permission, one report, and a way to show it."""

import os
import re
import shlex
import shutil
import stat
import sys
import tempfile
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

from . import (
    console,
    crypto_cli,
    crypto_store,
    findings_store,
    recovery,
    repository,
    stopping,
    system,
    workers,
    workflow,
)
from .crypto_walk import DIRECTORY, FILE, shown
from .policy import Denied, encode, now, require, stamp, timestamp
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
AGAIN = "blackscope again --confirm-permission"
COPY = (
    ("wl-copy", "WAYLAND_DISPLAY", " | wl-copy"),
    ("xclip", "DISPLAY", " | xclip -selection clipboard"),
    ("clip.exe", "WSL_DISTRO_NAME", " | clip.exe"),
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


def register_again(commands):
    command = console.add_command(
        commands,
        "again",
        "check the same project again and compare: what is new, still there or gone",
        AGAIN,
        "Reads the same project as the last check. If you are in the folder of a project "
        "that was checked before, it takes that one. Everything else is as in check.",
    )
    add = command.add_argument
    add("directory", nargs="?", help="another project that you checked before")
    add("--json", action="store_true", help="print the whole report as JSON")
    add(
        "--confirm-permission",
        action="store_true",
        required=True,
        help="state that you own this code or may review it",
    )
    add(
        "--confirm-download",
        metavar="ADDRESS",
        help="for a GitHub address: repeat it to allow this one download",
    )
    command.set_defaults(
        run=run_again,
        sarif=False,
        track=None,
        jobs=None,
        delete_by=None,
        branch=None,
        commit=None,
    )


def register_paste(commands):
    command = console.add_command(
        commands,
        "paste",
        "print only the text that tells a coding assistant to fix everything",
        "blackscope paste",
        "It is the text of the last check of the folder you are in. To copy it, add "
        "| wl-copy or | xclip -selection clipboard, | pbcopy on macOS or | clip.exe on "
        "Windows. "
        "Nothing is sent anywhere.",
    )
    command.add_argument(
        "id", nargs="?", help="the text of this check, also of another project"
    )
    command.set_defaults(run=run_paste)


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


def save(report, state, start, args, *, subject, copied):
    """Write one record with the report in all its forms."""
    from . import check_again, check_brief, check_report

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
            crypto_store.CHECK_STATE: check_again.written(key, state),
        }

    grant = crypto_store.grant(subject, start, args.delete_by, copied=copied)
    args.created = crypto_store.create(grant, start, build, crypto_store.CHECK)


def _earlier(args):
    """The last check of the project that a person named, or of the one it is about.

    Sets what the new check has in common with it and returns its record ID.
    """
    from . import check_again

    path = address = None
    if args.directory is not None:
        address = repository.parse(args.directory)
        path = None if address else shown(str(crypto_cli.root(args.directory)))
    found = check_again.last(path, address)
    require(found, "There is no check to compare with")
    key, subject = found
    if args.directory is None:
        # A path with unusual characters is stored in another form.
        require("\\" not in subject, "Name the directory to check again")
        args.directory = subject
    allowed = workflow.validate(key)[1]["authorization"]
    ends, starts = allowed["expires"], allowed["starts"]
    if timestamp(ends) - timestamp(starts) != timedelta(days=crypto_store.DAYS):
        # Somebody set this end of the use. Another check does not move it.
        args.delete_by = ends
    with crypto_store.opened(key) as report:
        saved = report
    if repository.parse(subject):
        args.branch = saved["source"]["branch"]
    args.track = _still_used(saved["tracked_in"])
    console.message(f"Checking {subject} again")
    return key


def _still_used(key):
    """The findings record of the last check, unless its use has ended."""
    if key is None:
        return None
    try:
        findings_store.usable(key)
    except (Denied, OSError):
        return None
    return key


def run_again(args):
    return run(args, _earlier(args))


def run_paste(args):
    from . import check_again

    key = args.id
    if key is None:
        # The text of another project must not reach the wrong assistant unnoticed.
        found = check_again.last(inside=True)
        require(found, "There is no check of this folder")
        key, _ = found
    subject = workflow.validate(key)[1]["authorization"]["subject"]
    with crypto_store.opened(key, crypto_store.PLAN) as (report, text):
        require(text is not None, "This record has no text to paste")
        saved, date = text.decode(), report["date"]
    console.message(f"The text for {subject}, checked {date[:10]} {date[11:16]} UTC")
    console.result(saved)


def run(args, earlier=None):
    from . import check_again, check_report, code_scan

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
        state = check_again.state(result)
        report["comparison"] = None
        if earlier:
            report["comparison"], more = check_again.after(earlier, report, state)
            state |= more
        findings, report["findings_left_out"] = check_report.findings(report)
        report["tracked_in"] = None
        # A known record also learns that nothing is left. A new one would stay empty.
        if args.track and (args.track != NEW or findings["findings"]):
            report["tracked_in"] = track(encode(findings), start, args, folder)
    report["findings_file"] = findings
    save(
        report,
        state,
        start,
        args,
        subject=address or shown(str(path)),
        copied=address is not None,
    )
    deliver(args, report)
    return check_report.nothing_read(report)


def _files(report):
    key = report["record_id"]
    yield ""
    yield "Private files, for you only:", "bold"
    yield f"  Report:       {crypto_store.place(key, crypto_store.CHECK_TEXT)}"
    if report["tracked_in"]:
        yield f"  Track fixes:  blackscope findings list {report['tracked_in']}"
    if report["findings_left_out"]:
        yield f"                {report['findings_left_out']} results did not fit into the findings file"
    yield f"  Delete later: blackscope retention {key}"


def _copy():
    """How to put text on the clipboard of this computer, for a person at a terminal."""
    if console.terminal(sys.stdout):
        if system.MAC:
            return " | pbcopy"
        for program, sign, pipe in COPY:
            if os.environ.get(sign) and shutil.which(program):
                return pipe
    return ""


def _next(report):
    """The one thing to do now: paste the text, then check again."""
    from . import check_again, check_compared

    key = report["record_id"]
    compared = report.get("comparison")
    quiet = check_compared.nothing_left(report) if compared else []
    if quiet:
        yield ""
        first, *rest = quiet
        yield first, "bold"
        yield from rest
    waits = compared and compared["counts"][check_again.OPEN]
    if not waits and not check_again.items(report):
        return
    found, inside = check_again.last(), check_again.last(inside=True)
    pipe, address = _copy(), (report["source"] or {}).get("repository")
    name = "" if inside and inside[0] == key else f" {key}"
    project = ""
    if found is None or found[0] != key:
        subject = workflow.validate(key)[1]["authorization"]["subject"]
        # Such a path is stored in another form, so it cannot be used as it is.
        project = "DIRECTORY" if "\\" in subject else shlex.quote(subject)
        project = f" {project}"
    if address:
        project += f" --confirm-download {address}"
    if compared and check_compared.stuck(report):
        path = crypto_store.place(key, crypto_store.CHECK_TEXT)
        yield from check_compared.end_of_loop(report, name, project, path)
        return
    if quiet and check_compared.unmoved(report):
        return
    yield ""
    yield "Next step:" if not quiet else "If you want to go on:", "bold"
    yield f"  1. Open your project in Claude Code, Cursor or another assistant and paste in what this {'copies' if pipe else 'prints'}:"
    yield f"       blackscope paste{name}{pipe}", "bold"
    yield f"     It asks to fix everything. Also in {crypto_store.place(key, crypto_store.PLAN)}"
    yield "  2. When your assistant is done, answer its questions first. Then see what is gone or new:"
    if address:
        yield "     Bring its changes to GitHub before that."
    yield f"       blackscope again{project} --confirm-permission", "bold"
    if compared and check_compared.asks(report):
        yield from (f"  {line}" for line in check_compared.ANSWERS)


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
            [
                *check_report.terminal(report),
                *_files(report),
                *check_report.closing(),
                *_next(report),
            ]
        )


def run_show(args):
    with crypto_store.opened(args.id) as report:
        saved = report
    deliver(args, saved)
