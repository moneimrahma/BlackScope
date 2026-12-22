"""The crypto command group: scan one directory, and show a saved scan."""

import os
from pathlib import Path

from . import console, crypto_store
from .crypto_walk import shown
from .policy import Denied, encode, now, require
from .storage import store

PERMISSION = "Confirm only if you own this code or may review it."
COMMANDS = {
    "scan": (
        "find cryptography in a directory that needs a change",
        "DIRECTORY --confirm-permission",
        "Reads only, offline. Nothing in the directory is run or changed. Saves a private report and prints a summary.",
    ),
    "show": (
        "show the summary of a saved scan again",
        "ID",
        "Changes nothing. --json prints the whole report.",
    ),
}
FOOTER = """This looks at the use of cryptography only: what a large quantum computer could
break, what is weak today, and what to use instead. It does not find other
weaknesses. revoke, retention, delete and recover work as for other records.
"""


def register(commands):
    group = commands.add_parser("crypto", help="find cryptography that needs a change")
    group.set_defaults(
        run=run,
        summary="find weak and quantum-vulnerable cryptography in your code, offline",
        example="blackscope crypto scan DIRECTORY --confirm-permission",
    )
    actions = group.add_subparsers(dest="action", required=True)
    for name, (summary, usage, details) in COMMANDS.items():
        command = console.add_command(
            actions, name, summary, f"blackscope crypto {name} {usage}", details
        )
        add = command.add_argument
        add("--json", action="store_true", help="print the whole report as JSON")
        if name == "scan":
            scan_arguments(add)
        else:
            add("id", help="record ID from crypto scan or status")
    group.overview = console.Overview(
        "BlackScope crypto: find cryptography that needs a change",
        [("Commands", tuple(COMMANDS))],
        actions.choices,
        FOOTER,
    )


def scan_arguments(add, target="directory of the code to read"):
    add("directory", help=target)
    add(
        "--confirm-permission",
        action="store_true",
        required=True,
        help="state that you own this code or may review it",
    )
    add(
        "--delete-by",
        metavar="TIME",
        help="end of use, UTC YYYY-MM-DDTHH:MM:SSZ, within a year (default: 30 days)",
    )


def root(text):
    """The real directory a person named. Links in what they typed are fine."""
    require(text, "Name the directory to read")
    try:
        path = Path(text).resolve(strict=True)
    except (OSError, RuntimeError, ValueError):
        raise Denied("The directory is missing or cannot be read") from None
    require(
        path.is_dir() and os.access(path, os.R_OK | os.X_OK),
        "That is not a directory you can read",
    )
    private = private_store()
    require(
        private is None
        or not any(os.path.samestat(p.stat(), private) for p in (path, *path.parents)),
        "Private records are not scanned",
    )
    return path


def private_store():
    try:
        return (Path.home() / ".blackscope").stat()
    except OSError:
        return None


def perform(
    path,
    start,
    args,
    *,
    subject=None,
    source=None,
    left_out=None,
    general=None,
    before=None,
):
    """Scan, save one record and return its report. before gets the findings file."""
    from . import crypto_brief, crypto_report, crypto_scan

    store(create=True)
    result = crypto_scan.scan(
        path, private=private_store(), left_out=left_out, progress=console.progress
    )
    report = crypto_scan.report(start, path, result, source=source, general=general)
    findings, report["findings_left_out"] = crypto_report.findings(report)
    document = encode(findings)
    if before:
        before(document if findings["findings"] else None)

    def build(key):
        report["record_id"] = key
        briefs = {
            name: text.encode() for name, text in crypto_brief.briefs(report).items()
        }
        report["briefs"] = sorted(briefs)
        return briefs | {
            crypto_store.REPORT: encode(report),
            crypto_store.TEXT: crypto_report.markdown(report).encode(),
            crypto_store.FINDINGS: document,
        }

    grant = crypto_store.grant(
        subject or shown(str(path)), start, args.delete_by, copied=subject is not None
    )
    args.created = crypto_store.create(grant, start, build)
    return report


def _files(report):
    key = report["record_id"]
    yield ""
    yield "Private files, for you only:", "bold"
    yield f"  Report:       {crypto_store.place(key, crypto_store.TEXT)}"
    if "brief.txt" in report["briefs"]:
        yield f"  Fix brief:    {crypto_store.place(key, 'brief.txt')}"
        yield "                Give it to your developer or paste it into your coding assistant."
    tracked = (report["general"] or {}).get("record_id")
    if tracked:
        yield f"  Track fixes:  blackscope findings list {tracked}"
    elif report["summary"]["findings"]:
        yield f"  Track fixes:  blackscope findings import ID {crypto_store.place(key, crypto_store.FINDINGS)}"
    if report["findings_left_out"]:
        yield f"                {report['findings_left_out']} results did not fit into that file"
    yield f"  Delete later: blackscope retention {key}"


def deliver(args, report):
    from . import crypto_report

    if args.json:
        console.result(encode(report).decode())
        return
    lines = [*crypto_report.terminal(report), *_files(report)]
    console.styled([*lines, *crypto_report.closing(report)])


def run(args):
    if args.action == "show":
        with crypto_store.opened(args.id) as report:
            saved = report
    else:
        start = now()
        crypto_store.deadline(args.delete_by, start)
        saved = perform(root(args.directory), start, args)
    deliver(args, saved)
