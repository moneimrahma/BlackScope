"""The findings command group: arguments and text for people. JSON is unchanged."""

import shutil
import sys
import textwrap
import unicodedata

from . import console, findings_export, findings_store, findings_suggest
from .findings_checks import view
from .findings_state import STATES, item_id
from .guidance import many
from .policy import encode, require

ACT = '--by NAME --reason "TEXT"'
ORDER = f"""usual order:
  1. blackscope findings init --authorization FILE   prints the record ID
  2. blackscope findings import ID FILE
  3. blackscope findings duplicates ID               settle with duplicate or distinct
  4. blackscope findings confirm ID ITEM {ACT} --evidence REFERENCE
  5. blackscope findings claim-fixed ID ITEM {ACT}
  6. blackscope findings close ID ITEM --by ANOTHER_NAME --reason "TEXT" --evidence NEW_REFERENCE
  7. blackscope findings export ID

ID is the record ID that findings init prints. ITEM is an F- ID from findings list.
Input files must be yours and private: install -m 600 SOURCE PRIVATE_COPY
Fictional example and file formats: docs/findings.md in the source checkout.
Everything is offline. revoke, retention, delete and recover work as for other records.
"""
PERMISSION = (
    "The file needs: organization, owner, reference, activities, starts, expires, "
    'disclosure, status. activities must be ["hold-imported-findings"]. '
    "Example: examples/findings/permission.json in the source checkout."
)
TOGETHER = "Several items change together or not at all."
# name: (one-line summary, arguments after the name, more help)
COMMANDS = {
    "init": (
        "start a private record for imported findings and print its ID",
        "--authorization FILE",
        PERMISSION,
    ),
    "import": (
        "import one sanitized SARIF or BlackScope findings file",
        "ID FILE",
        "All of the file or nothing. BlackScope does not test or contact anything.",
    ),
    "status": (
        "count items by state, missing evidence and open decisions",
        "ID",
        "Changes nothing.",
    ),
    "list": (
        "list items, the most severe open ones first",
        "ID --state external-report",
        "--json lists them by item ID.",
    ),
    "show": (
        "show one item with its evidence, checks and history",
        "ID ITEM",
        "Changes nothing.",
    ),
    "duplicates": (
        "list exact duplicates and pairs awaiting a decision",
        "ID",
        "Settle a pair with duplicate or distinct. BlackScope never merges a suspected pair itself.",
    ),
    "suggest": (
        "suggest what to look at next, by fixed rules",
        "ID order",
        "Changes nothing. order lists items to review, duplicates compares suspected pairs, claims lists what lacks support. The local model option is experimental, off by default, and did worse than the fixed rules in the one test made.",
    ),
    "confirm": (
        "confirm reported items as real issues",
        f"ID ITEM {ACT} --evidence REFERENCE",
        f"Name what you looked at. BlackScope does not open it. {TOGETHER}",
    ),
    "reject": (
        "reject reported items as false positives",
        f"ID ITEM {ACT}",
        TOGETHER,
    ),
    "needs-evidence": (
        "mark items that need more evidence",
        f"ID ITEM {ACT}",
        TOGETHER,
    ),
    "duplicate": (
        "mark items as duplicates of another item",
        f"ID ITEM --of ITEM {ACT}",
        f"split takes it back. {TOGETHER}",
    ),
    "distinct": (
        "record that suspected duplicates are separate items",
        f"ID ITEM ITEM {ACT}",
        "Changes no state. The pair is no longer listed.",
    ),
    "split": (
        "turn a marked duplicate back into its own item",
        f"ID ITEM {ACT}",
        TOGETHER,
    ),
    "claim-fixed": (
        "record a claim that confirmed issues were fixed",
        f"ID ITEM {ACT}",
        f"This never closes them. {TOGETHER}",
    ),
    "close": (
        "close a claimed fix under a second name, with new evidence",
        f"ID ITEM {ACT} --evidence NEW_REFERENCE",
        f"Refused for a name that confirmed the item or claimed the fix, on this item or one marked as its duplicate. Names are not verified. {TOGETHER}",
    ),
    "reopen": (
        "reopen a claimed, closed or rejected item",
        f"ID ITEM {ACT}",
        TOGETHER,
    ),
    "export": (
        "write private JSON, Markdown and SARIF copies in the record folder",
        "ID",
        "Replaces earlier copies. They stay private and are deleted with the record.",
    ),
}
GROUPS = (
    ("Start a record", ("init", "import")),
    ("See where it stands", ("status", "list", "show", "duplicates", "suggest")),
    (
        "Decide what each item is",
        ("confirm", "reject", "needs-evidence", "duplicate", "distinct", "split"),
    ),
    ("Track the fix", ("claim-fixed", "close", "reopen")),
    ("Take private copies", ("export",)),
)
ACTIONS = {name for _, names in GROUPS[2:4] for name in names}
EVIDENCE = ("confirm", "reject", "claim-fixed", "close", "reopen")
NO_HINT = ("list", "show", "duplicates", "suggest", "export")


def register(commands):
    group = commands.add_parser(
        "findings", help="review findings that somebody else prepared"
    )
    group.set_defaults(
        run=run,
        summary="import, review, track and export sanitized findings, offline",
        example="blackscope findings --help",
    )
    actions = group.add_subparsers(dest="action", required=True)
    for name, (summary, usage, details) in COMMANDS.items():
        command = console.add_command(
            actions, name, summary, f"blackscope findings {name} {usage}", details
        )
        _arguments(name, command.add_argument)
    group.overview = console.Overview(
        "BlackScope findings: review findings that somebody else prepared",
        GROUPS,
        actions.choices,
        ORDER,
    )


def _arguments(name, add):
    add("--json", action="store_true", help="print JSON for scripts")
    if name != "init":
        add("id", help="record ID from findings init or status")
    match name:
        case "init":
            add(
                "--authorization",
                metavar="FILE",
                required=True,
                help="private 0600 JSON permission to hold imported findings",
            )
        case "import":
            add("file", help="private 0600 input, up to 5 MiB")
            add("--format", choices=("auto", "sarif", "blackscope"), default="auto")
        case "list":
            add("--state", choices=STATES, help="show only items in this state")
        case "show":
            add("item", help="item ID, F- and 16 characters")
        case "suggest":
            findings_suggest.arguments(add)
        case "export":
            add("--format", choices=tuple(findings_store.EXPORTS))
            add(
                "--stdout",
                action="store_true",
                help="print one format instead of writing files",
            )
    if name not in ACTIONS:
        return
    add("items", nargs="+", help="item IDs from findings list")
    add("--by", required=True, metavar="NAME", help="your name; it is not verified")
    add("--reason", required=True, metavar="TEXT", help="why, in your own words")
    if name in EVIDENCE:
        add(
            "--evidence",
            action="append",
            default=[],
            metavar="REFERENCE",
            required=name in ("confirm", "close"),
            help="where the evidence is kept; repeat for more. It is not opened",
        )
    if name == "duplicate":
        add("--of", required=True, metavar="ITEM", help="the item that is repeated")


def _counts(values):
    shown = [f"{name} {count}" for name, count in values.items() if count]
    return ", ".join(shown) or "none"


def _gaps(checks):
    gaps = findings_export.GAPS
    return {gaps[name]: count for name, count in checks.items() if name in gaps}


def _attention(keys):
    """The one warning that must not be missed, in lines that fit the terminal."""
    columns = max(40, min(shutil.get_terminal_size().columns, 100)) - 1
    return textwrap.wrap(findings_export.attention(keys), columns)


def _import_text(result):
    attention = _attention(result["possible_secrets"])
    if result["already_imported"]:
        return [
            "This exact file is already the latest import. Nothing was changed.",
            *attention,
        ]
    lines = [
        f"Imported {many(result['findings'], 'finding')}: "
        f"{many(result['new_items'], 'new item')}, "
        f"{result['existing_items']} already known, "
        f"{many(result['exact_duplicates'], 'exact duplicate')} collapsed.",
        f"Redacted before storage: {_counts(result['redactions'])}.",
        *attention,
        f"Ignored input: {_counts(result['ignored']).replace('_', ' ')}.",
    ]
    if result["not_present_in_this_file"]:
        lines.append(
            f"Not present in this file: {many(result['not_present_in_this_file'], 'earlier item')}. "
            "That does not mean anything was fixed."
        )
    return lines


def _status_text(result):
    lines = [
        (f"{result['record_id']}  {many(result['items'], 'item')}", "bold"),
        f"Permission ends {result['expires']}",
    ]
    for state, label in findings_export.LABELS.items():
        lines.append(f"  {result['counts'][state]:>5}  {label}")
    more = "+" if result["suspected_truncated"] else ""
    return [
        *lines,
        *_attention(result["possible_secrets"]),
        f"Missing information: {_counts(_gaps(result['checks']))}",
        f"Source claims, not verified: {_counts(result['source_claims'])}",
        f"Suspected duplicates awaiting a decision: {result['suspected_duplicates']}{more}",
        "Names were typed, not verified. BlackScope did not test the findings or open the evidence.",
    ]


def _wide(text):
    """Columns on a terminal, where some letters take two."""
    return sum(1 + (unicodedata.east_asian_width(c) in "WF") for c in text)


def _line(text):
    """Imported text on one marked line, shortened if the terminal is too narrow."""
    text = "  | " + " ".join(text.split())
    columns = max(40, shutil.get_terminal_size().columns) - 1
    if _wide(text) <= columns:
        return text
    while _wide(text) > columns - 3:
        text = text[:-1]
    return text.rstrip() + "..."


def _block(text):
    """Imported text on marked lines, so that none can pass for BlackScope's own."""
    columns = max(40, min(shutil.get_terminal_size().columns, 100)) - 1
    result = []
    for paragraph in text.split("\n"):
        paragraph = " ".join(paragraph.split())
        width = columns if _wide(paragraph) == len(paragraph) else columns // 2
        result += textwrap.wrap(
            paragraph, width, initial_indent="  | ", subsequent_indent="  | "
        )
    return result or ["  none given"]


def _field(label, text):
    lines = _block(text)
    if len(lines) == 1 and len(label) < 20:
        return [f"{label}: {lines[0].removeprefix('  | ').strip()}"]
    return [f"{label}:", *lines]


def _heading(item):
    return f"{item['id']}  {item['state']}, reported as {item['severity']}", "bold"


def _gaps_text(item):
    gaps = findings_export.GAPS
    return ", ".join(gaps[name] for name in item["checks"] if name in gaps)


COLUMNS = (
    ("Item                State, severity its source reported", "bold"),
    "  | Title, as the source wrote it",
)


def _list_text(item):
    yield _heading(item)
    if console.terminal(sys.stdout):
        yield _line(item["title"])
    else:
        yield from _block(item["title"])
    if gaps := _gaps_text(item):
        yield f"    Missing: {gaps}"
    if "possible-secret" in item["checks"]:
        yield "    May still contain a secret"


def _show_text(item):
    lines = [_heading(item)]
    if "possible-secret" in item["checks"]:
        lines += _attention([item["id"]])
    if item["duplicate_of"]:
        lines.append(f"Duplicate of: {item['duplicate_of']}")
    if item["duplicates"]:
        lines.append(f"Marked as its duplicates: {', '.join(item['duplicates'])}")
    lines += [
        "Title:",
        *_block(item["title"]),
        *_field("Component", item["component"] or "not stated"),
        *_field("Location", item["location"] or "not stated"),
        f"Severity reported: {', '.join(item['severities'])}",
        f"Missing information: {_gaps_text(item) or findings_export.NO_GAPS}",
        f"Source claims, not verified: {', '.join(item['source_claims']) or 'none'}",
        f"Conflicts between reports: {', '.join(item['conflicts']) or 'none'}",
        f"Times reported: {len(item['occurrences'])}",
        "Description:",
        *_block(item["description"]),
        "Suggested fix:",
        *_block(item["remediation"]),
        "Evidence listed by the source, not opened by BlackScope:",
    ]
    for proof in item["evidence"]:
        lines += _block(f"{proof['reference'] or '(blank)'} ({proof['kind']})")
    if not item["evidence"]:
        lines.append("  none given")
    lines.append("History:")
    for entry in item["history"]:
        lines.append(f"  {entry['at']}  {entry['action']}: {entry['to']}")
        for label, text in (
            ("by", entry["by"]),
            ("reason", entry["reason"]),
            *(("evidence", value) for value in entry["evidence"]),
        ):
            if text:
                lines += _block(f"{label}: {text}")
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
    command = args.action
    if command == "suggest":
        return findings_suggest.run(args), None
    if command == "init":
        key = findings_store.initialize(args.authorization)
        return {"record_id": key}, [key]
    if command == "import":
        result = findings_store.import_file(args.id, args.file, args.format)
        return result, _import_text(result)
    if command in ACTIONS:
        result = findings_store.act(
            args.id,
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
        result = findings_store.write_exports(args.id, findings_export.render, formats)
        return result, [
            "Private files written. Delete them with the record.",
            *(f"  {entry['file']}" for entry in result["files"]),
        ]
    with findings_store.opened(args.id) as (record, context):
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
                "That item is not in this record",
            )
            result = view(record, args.item)
            return result, _show_text(result)
        items = [
            item
            for item in findings_export.views(record)
            if args.state in (None, item["state"])
        ]
        result = {"record_id": args.id, "items": items}
        rows = [
            row
            for item in sorted(items, key=findings_export.urgency)
            for row in _list_text(item)
        ]
        return result, rows or ["No items."]


def run(args):
    result, lines = _execute(args)
    if args.action == "init":
        args.created = result["record_id"]
    if lines is None:
        console.result(result)
    elif args.json:
        console.result(encode(result).decode())
    else:
        if args.action == "list" and result["items"] and console.terminal(sys.stdout):
            lines = [*COLUMNS, *lines]
        console.styled(lines)
