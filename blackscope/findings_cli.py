"""The findings command group: argument parsing and terminal output only."""

import sys

from . import findings_export, findings_store, findings_suggest
from .findings_checks import view
from .findings_state import STATES, item_id
from .policy import Denied, encode, require

HELP = {
    "init": "open a private record under a permission to hold imported findings",
    "import": "import one sanitized SARIF or BlackScope findings file, all or nothing",
    "status": "count items by state, evidence gaps and pending decisions",
    "list": "list items, optionally in one state",
    "show": "show one item with its evidence, checks and history",
    "duplicates": "list exact duplicates and pairs awaiting a decision",
    "export": "write private JSON, Markdown and SARIF copies in the record folder",
}
ACTIONS = {
    "confirm": "confirm reported items as real issues",
    "reject": "reject reported items as false positives",
    "needs-evidence": "mark items that need more evidence",
    "duplicate": "mark items as duplicates of another item",
    "distinct": "record that suspected duplicates are separate items",
    "claim-fixed": "record a claim that confirmed issues were fixed; never closes them",
    "close": "close a remediation claim as a different reviewer with new evidence",
    "reopen": "reopen a claimed, closed or rejected item",
    "split": "turn a marked duplicate back into its own item",
}
EVIDENCE = ("confirm", "reject", "claim-fixed", "close", "reopen")


def register(commands):
    group = commands.add_parser(
        "findings",
        help="review findings that somebody else prepared",
        description="Import, review, track and export sanitized findings. Offline only.",
        allow_abbrev=False,
    )
    actions = group.add_subparsers(dest="findings_command", required=True)

    def add(name, text):
        command = actions.add_parser(
            name, help=text, description=text, allow_abbrev=False
        )
        command.add_argument(
            "--json", action="store_true", help="print one JSON document"
        )
        if name != "init":
            command.add_argument("record", help="record ID from findings init")
        return command

    for name, text in HELP.items():
        command = add(name, text)
        if name == "init":
            command.add_argument(
                "--authorization",
                metavar="FILE",
                required=True,
                help="private 0600 permission JSON",
            )
        elif name == "import":
            command.add_argument("file", help="private 0600 input, up to 5 MiB")
            command.add_argument(
                "--format", choices=("auto", "sarif", "blackscope"), default="auto"
            )
        elif name == "list":
            command.add_argument("--state", choices=STATES)
        elif name == "show":
            command.add_argument("item", help="item ID, F- and 16 characters")
        elif name == "export":
            command.add_argument("--format", choices=tuple(findings_store.EXPORTS))
            command.add_argument(
                "--stdout",
                action="store_true",
                help="print one format instead of writing files",
            )
    findings_suggest.register(add)
    for name, text in ACTIONS.items():
        command = add(name, text)
        command.add_argument(
            "items",
            metavar="ITEM",
            nargs="+",
            help="item IDs; all change together or none do",
        )
        command.add_argument(
            "--by", required=True, metavar="NAME", help="your name, a local attestation"
        )
        command.add_argument("--reason", required=True, metavar="TEXT")
        if name in EVIDENCE:
            command.add_argument(
                "--evidence",
                action="append",
                default=[],
                metavar="REFERENCE",
                required=name in ("confirm", "close"),
                help="where the evidence is kept; repeat for more",
            )
        if name == "duplicate":
            command.add_argument("--of", required=True, metavar="ITEM")


def _counts(values):
    shown = [f"{name} {count}" for name, count in values.items() if count]
    return ", ".join(shown) or "none"


def _import_text(result):
    if result["already_imported"]:
        return ["This exact file is already the latest import. Nothing was changed."]
    lines = [
        f"Imported {result['findings']} findings: {result['new_items']} new items, "
        f"{result['existing_items']} already known, "
        f"{result['exact_duplicates']} exact duplicates collapsed.",
        f"Redacted before storage: {_counts(result['redactions'])}.",
        f"Ignored input: {_counts(result['ignored']).replace('_', ' ')}.",
    ]
    if result["not_present_in_this_file"]:
        lines.append(
            f"Not present in this file: {result['not_present_in_this_file']} earlier items. "
            "That does not mean they are fixed."
        )
    return [*lines, f"Next: blackscope findings status {result['record_id']}"]


def _status_text(result):
    lines = [f"Record {result['record_id']}, permission ends {result['expires']}"]
    for state, label in findings_export.LABELS.items():
        lines.append(f"  {result['counts'][state]:>5}  {label}")
    more = "+" if result["suspected_truncated"] else ""
    return [
        *lines,
        f"Evidence gaps: {_counts(result['checks'])}",
        f"Source claims, not verified: {_counts(result['source_claims'])}",
        f"Suspected duplicates awaiting a decision: {result['suspected_duplicates']}{more}",
        "Names are local attestations. Imported findings were not tested by BlackScope.",
    ]


def _row(item):
    flags = f"  [{', '.join(item['checks'])}]" if item["checks"] else ""
    return f"{item['id']}  {item['state']:<19}  {item['severity']:<13}  {item['title']}{flags}"


def _show_text(item):
    lines = [
        _row(item),
        f"Component: {item['component'] or 'not stated'}",
        f"Location: {item['location'] or 'not stated'}",
        f"Severity reported: {', '.join(item['severities'])}",
        f"Source claims, not verified: {', '.join(item['source_claims']) or 'none'}",
        f"Conflicts between reports: {', '.join(item['conflicts']) or 'none'}",
        f"Times reported: {len(item['occurrences'])}",
        "Description:",
        *(f"  {line}" for line in item["description"].split("\n")),
        "Suggested fix:",
        *(f"  {line}" for line in item["remediation"].split("\n")),
        "Evidence listed by the source:",
        *(f"  {p['reference'] or '(blank)'} ({p['kind']})" for p in item["evidence"]),
        "History:",
    ]
    for entry in item["history"]:
        who = f" by {entry['by']}" if entry["by"] else ""
        lines.append(f"  {entry['at']}  {entry['action']}{who}: {entry['to']}")
        if entry["reason"]:
            lines.append("    " + " ".join(entry["reason"].split()))
        lines += [f"    evidence: {value}" for value in entry["evidence"]]
    return lines


def _duplicates_text(result):
    lines = [f"Exact duplicates collapsed on import: {len(result['exact'])}"]
    lines += [
        f"  {e['id']}  reported {e['occurrences']} times" for e in result["exact"]
    ]
    lines.append(f"Suspected, awaiting a decision: {len(result['suspected'])}")
    lines += [
        f"  {' and '.join(pair['items'])}: {', '.join(pair['reasons'])}"
        for pair in result["suspected"]
    ]
    if result["suspected_truncated"]:
        lines.append("  More pairs exist than are listed. Resolve these first.")
    lines.append(f"Marked as duplicates: {len(result['decided'])}")
    return lines + [f"  {e['id']} of {e['duplicate_of']}" for e in result["decided"]]


def _execute(args):
    command = args.findings_command
    if command == "suggest":
        return findings_suggest.run(args), None
    if command == "init":
        key = findings_store.initialize(args.authorization)
        return {"record_id": key}, [key]
    if command == "import":
        result = findings_store.import_file(args.record, args.file, args.format)
        return result, _import_text(result)
    if command in ACTIONS:
        result = findings_store.act(
            args.record,
            command,
            args.items,
            by=args.by,
            reason=args.reason,
            evidence=getattr(args, "evidence", ()),
            target=getattr(args, "of", None),
        )
        lines = [f"{e['id']}: {e['from']} to {e['to']}" for e in result["items"]]
        if command == "distinct":
            lines = [f"{e['id']}: recorded as distinct" for e in result["items"]]
        if result["redactions"]:
            lines.append(f"Redacted before storage: {_counts(result['redactions'])}.")
        return result, lines
    if command == "export" and not args.stdout:
        formats = [args.format] if args.format else list(findings_store.EXPORTS)
        result = findings_store.write_exports(
            args.record, findings_export.render, formats
        )
        return result, [
            "Private files written. Delete them with the record.",
            *(f"  {entry['file']}" for entry in result["files"]),
        ]
    with findings_store.opened(args.record) as (record, context):
        if command == "export":
            require(args.format is not None, "--stdout needs one --format")
            return findings_export.render(record, context, args.format), None
        if command == "status":
            result = findings_export.status(record, context)
            return result, _status_text(result)
        if command == "duplicates":
            result = findings_export.duplicates(record)
            return result, _duplicates_text(result)
        if command == "show":
            require(
                item_id(args.item) in record.items,
                "That item is not in this record. See: list",
            )
            result = view(record, args.item)
            return result, _show_text(result)
        items = [
            item
            for item in findings_export.views(record)
            if args.state in (None, item["state"])
        ]
        result = {"record_id": args.record, "items": items}
        return result, [_row(item) for item in items] or ["No items."]


def run(args):
    try:
        result, lines = _execute(args)
    except KeyboardInterrupt:
        raise Denied(
            "Interrupted. Each change is saved whole or not at all; "
            "run findings status to see which"
        ) from None
    if lines is None:
        sys.stdout.write(result)
    elif args.json:
        sys.stdout.write(encode(result).decode())
    else:
        print("\n".join(lines))
