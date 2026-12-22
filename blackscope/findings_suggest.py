"""The findings suggest command. It prints suggestions and writes nothing."""

import unicodedata

from . import findings_store, findings_triage
from .findings_export import NO_GAPS
from .policy import encode

TASKS = {
    "order": "Items waiting for a review decision",
    "duplicates": "Suspected duplicates",
    "claims": "Claims and severities that need support",
}
SHOWN = 20
COLUMNS = 80
LIMITS = (
    "Suggestions change nothing. A person decides and runs the command.",
    "Fixed rules use what the sources reported. They do not verify it.",
)


def arguments(add):
    add("task", choices=tuple(TASKS))


def _describe(task, key, entry, position):
    if task == "duplicates":
        return {
            "items": [item["id"] for item in entry["items"]],
            "titles": [item["title"] for item in entry["items"]],
            "reasons": entry["reasons"],
            "rules": entry["decision"],
            "why": [entry["why"]],
            "commands": findings_triage.commands(key, entry),
        }
    shared = {
        "id": entry["id"],
        "title": entry["title"],
        "severity": entry["severities"][0],
        "state": entry["state"],
    }
    if task == "order":
        return shared | {
            "rules": position,
            "why": findings_triage.reasons(entry),
            "commands": [f"blackscope findings show {key} {entry['id']}"],
        }
    found = findings_triage.gaps(entry)
    command = f"show {key} {entry['id']}"
    if entry["state"] == "external-report" and found:
        command = f"needs-evidence {key} {entry['id']} {findings_triage.FILL_IN}"
    return shared | {
        "source_claims": entry["source_claims"],
        "rules": "unsupported" if found else NO_GAPS,
        "why": [findings_triage.GAPS[name] for name in found],
        "commands": [f"blackscope findings {command}"],
    }


def _result(task, record):
    truncated = False
    if task == "duplicates":
        entries, truncated = findings_triage.pairs(record)
    elif task == "claims":
        entries = findings_triage.claims(record)
    else:
        entries = findings_triage.order(record)
    return {
        "record_id": record.key,
        "task": task,
        "truncated": truncated,
        "items": [
            _describe(task, record.key, entry, number)
            for number, entry in enumerate(entries, 1)
        ],
        "limits": list(LIMITS),
    }


def _width(text):
    return sum(1 + (unicodedata.east_asian_width(c) in "WF") for c in text)


def _row(title):
    """Keep a title on one marked row, so it cannot pass for BlackScope's own."""
    title, room = " ".join(title.split()), COLUMNS - 5
    if _width(title) > room:
        while _width(title) > room - 3:
            title = title[:-1]
        title += "..."
    return f"  | {title}"


def _entry_text(task, entry):
    if task == "duplicates":
        lines = [
            line
            for first, title in zip(entry["items"], entry["titles"], strict=True)
            for line in (f"- {first}", _row(title))
        ]
        lines.append(f"  suspected because: {', '.join(entry['reasons'])}")
    else:
        mark = f"{entry['rules']:>3}." if task == "order" else "-"
        lines = [
            f"{mark} {entry['id']}  {entry['state']}, reported as {entry['severity']}",
            _row(entry["title"]),
        ]
    if task == "order":
        lines.append(f"     {'; '.join(entry['why'])}")
    else:
        why = f" ({'; '.join(entry['why'])})" if entry["why"] else ""
        lines.append(f"  fixed rules: {entry['rules']}{why}")
        lines += [f"  {command}" for command in entry["commands"]]
    return lines


def _text(result):
    task, items = result["task"], result["items"]
    lines = [f"{TASKS[task]}: {len(items)}. Sorted by fixed rules."]
    for entry in items[:SHOWN]:
        lines += _entry_text(task, entry)
    if len(items) > SHOWN:
        lines.append(f"{len(items) - SHOWN} more. Use --json to see all.")
    if result["truncated"]:
        lines.append("More pairs exist than are listed. Resolve these first.")
    if items and task == "order":
        lines.append(f"See the first one: {items[0]['commands'][0]}")
    elif any(findings_triage.FILL_IN in line for line in lines):
        lines.append(
            "Fill in the empty values before running a command. Empty ones are refused."
        )
    return [*lines, *LIMITS]


def run(args):
    """Return finished output. Permission is checked again after it is built."""
    with findings_store.opened(args.id) as (record, _):
        result = _result(args.task, record)
        if args.json:
            return encode(result).decode()
        return "\n".join(_text(result)) + "\n"
