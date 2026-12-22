"""The findings suggest command. It prints suggestions and writes nothing."""

import unicodedata

from . import findings_advice, findings_store, findings_triage, local_chat
from .findings_export import NO_GAPS
from .findings_redact import UNSUPPORTED
from .policy import encode, require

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
UNVERIFIED = (
    "The local model's choices are unverified and can be wrong or steered by "
    "text inside a finding."
)

MEASURED = {
    "order": "The one small model tested ordered items worse than the fixed rules.",
    "duplicates": "The one small model tested called every pair a duplicate.",
    "claims": "The one small model tested missed 7 of 12 unsupported claims.",
}


def arguments(add):
    add("task", choices=tuple(TASKS))
    add(
        "--provider",
        choices=("local",),
        help="experimental: also prepare a request for ~/.blackscope-inference/chat.sock; "
        "without --confirm-local it is only shown",
    )
    add(
        "--confirm-local",
        action="store_true",
        help="attest you have separate permission to send this request to the "
        "offline service you run",
    )
    add(
        "--include-text",
        action="store_true",
        help="also send sanitized titles and descriptions; redaction is not complete",
    )
    add(
        "--confirm-text",
        metavar="SHA256",
        help="the fingerprint printed with the request you reviewed",
    )


def _describe(task, key, entry, position, answer):
    if task == "duplicates":
        return {
            "items": [item["id"] for item in entry["items"]],
            "titles": [item["title"] for item in entry["items"]],
            "reasons": entry["reasons"],
            "rules": entry["decision"],
            "why": [entry["why"]],
            "local_model": answer,
            "commands": findings_triage.commands(
                key, entry, {entry["decision"], answer}
            ),
        }
    shared = {
        "id": entry["id"],
        "title": entry["title"],
        "severity": entry["severities"][0],
        "state": entry["state"],
        "local_model": answer,
    }
    if task == "order":
        return shared | {
            "rules": position,
            "why": findings_triage.reasons(entry),
            "commands": [f"blackscope findings show {key} {entry['id']}"],
        }
    found = findings_triage.gaps(entry)
    command = f"show {key} {entry['id']}"
    if entry["state"] == "external-report" and (found or answer == "unsupported"):
        command = f"needs-evidence {key} {entry['id']} {findings_triage.FILL_IN}"
    return shared | {
        "source_claims": entry["source_claims"],
        "rules": "unsupported" if found else NO_GAPS,
        "why": [findings_triage.GAPS[name] for name in found],
        "commands": [f"blackscope findings {command}"],
    }


def _result(args, record, current, delivery):
    """Build the whole answer from fixed rules first, then ask at most once."""
    task, truncated = args.task, False
    if task == "duplicates":
        entries, truncated = findings_triage.pairs(record)
    elif task == "claims":
        entries = findings_triage.claims(record)
    else:
        entries = findings_triage.order(record)
    model = {
        "status": "not used",
        "sent": False,
        "asked_about": 0,
        "included_text": False,
    }
    answers = {}
    if args.provider:
        chosen = findings_advice.candidates(task, entries)
        model["asked_about"] = len(chosen)
        model["included_text"] = args.include_text
        model["measured"] = MEASURED[task]
        request = _prepare(args, record, chosen)
        if not chosen:
            model["status"] = "nothing to ask"
        elif request is None:
            model["status"] = "too large to send"
        else:
            if not args.confirm_local or (args.include_text and not args.confirm_text):
                model |= {
                    "status": "shown, not sent",
                    "request": {
                        "instruction": request.instruction,
                        "data": request.data,
                        "sha256": request.sha256,
                    },
                }
            else:
                require(
                    args.confirm_text in (None, request.sha256),
                    "The request differs from the one you reviewed",
                )
                answers, reason = request.ask(current, delivery)
                model["sent"] = delivery.sent
                model["status"] = "no usable answer" if reason else "answered"
                if reason:
                    model["reason"] = reason
                answers = answers or {}
    return {
        "record_id": record.key,
        "task": task,
        "truncated": truncated,
        "local_model": model,
        "items": [
            _describe(
                task,
                record.key,
                entry,
                number,
                answers.get(findings_advice.identity(entry)),
            )
            for number, entry in enumerate(entries, 1)
        ],
        "limits": [*LIMITS, *([UNVERIFIED, MEASURED[task]] if answers else [])],
    }


def _prepare(args, record, chosen):
    """Return None when there is nothing to ask or it does not fit."""
    if not chosen:
        return None
    try:
        return findings_advice.Request(
            args.task, chosen, revision=record.previous, include_text=args.include_text
        )
    except local_chat.TooLarge:
        return None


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


def _quoted(text):
    """Show text exactly, with a mark on every row it takes."""
    rows = []
    for line in text.split("\n"):
        row = ""
        for char in line:
            if _width(row + char) > COLUMNS - 5:
                cut = row.rfind(" ") + 1 or len(row)
                rows.append(row[:cut])
                row = row[cut:]
            row += char
        rows.append(row)
    return [f"  | {row}" for row in rows]


def _model_text(model, task):
    status = model["status"]
    if status == "answered":
        kind = "facts and text" if model["included_text"] else "facts without text"
        return [
            f"Local model: one request sent, {kind} for {model['asked_about']} entries.",
            UNVERIFIED,
            MEASURED[task],
        ]
    if status == "no usable answer":
        return [
            f"Local model: no usable answer, {model['reason']}. "
            + (
                "The request was sent and the service may keep it. Not retried."
                if model["sent"]
                else "Nothing was sent. Not retried."
            ),
            "Everything below comes from fixed rules only.",
        ]
    if status == "nothing to ask":
        return [
            "Local model: nothing to ask. The fixed rules leave nothing open.",
            "Nothing was sent.",
        ]
    if status == "too large to send":
        return [
            "Local model: the titles and descriptions are too long to send together.",
            "Nothing was sent. Everything below comes from fixed rules only.",
        ]
    if status == "shown, not sent":
        request = model["request"]
        lines = [
            "Nothing was sent. The complete instruction and data would be:",
            "",
            *_quoted(request["instruction"]),
            *_quoted(request["data"]),
            "",
            MEASURED[task],
        ]
        if not model["included_text"]:
            return [
                *lines,
                "To send it, repeat the command with --confirm-local.",
                "That attests you have separate permission to send it to the offline",
                "service you run at ~/.blackscope-inference/chat.sock.",
                "",
            ]
        return [
            *lines,
            f"Read the titles and descriptions above first. {UNSUPPORTED}",
            "They can still contain private facts. To send exactly this request, add:",
            f"  --confirm-local --confirm-text {request['sha256']}",
            "",
        ]
    return []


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
    if entry["local_model"]:
        answer = entry["local_model"]
        if task == "order":
            answer = f"place {answer} among the entries it was asked about"
        lines.append(f"  local model, unverified: {answer}")
    if task != "order":
        lines += [f"  {command}" for command in entry["commands"]]
    return lines


def _text(result):
    task, items = result["task"], result["items"]
    lines = _model_text(result["local_model"], task)
    lines.append(f"{TASKS[task]}: {len(items)}. Sorted by fixed rules.")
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
    require(
        args.provider or not (args.confirm_local or args.include_text),
        "--confirm-local and --include-text need --provider local",
    )
    require(
        args.include_text or args.confirm_text is None,
        "--confirm-text needs --include-text",
    )
    require(
        not args.provider or args.include_text or args.task == "order",
        "For this task facts alone add nothing to the fixed rules",
    )
    delivery = local_chat.Delivery()
    with delivery.told(), findings_store.opened(args.id) as (record, context):

        def current():
            require(
                findings_store._valid(args.id)[1] == context, "Authorization changed"
            )

        result = _result(args, record, current, delivery)
        if args.json:
            return encode(result).decode()
        return "\n".join(_text(result)) + "\n"
