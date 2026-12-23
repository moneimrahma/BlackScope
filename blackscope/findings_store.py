"""Keep one findings record as numbered events plus a head that detects removal."""

import json
import os
import re
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path

from . import stopping, workflow
from .findings_checks import may_hold_secret
from .findings_dedup import Matcher
from .findings_import import MAX_BYTES, read
from .findings_state import INCONSISTENT, Record, attest
from .policy import Denied, decode, encode, exact, now, require, timestamp
from .recovery import names_record
from .storage import LIMIT, commit, locked, regular

HEAD = "findings-head.json"
PARTIAL = "findings.partial"
EXPORTS = {
    "json": "findings.json",
    "markdown": "findings.md",
    "sarif": "findings.sarif",
}
MAX_EVENT = 48 * 1024 * 1024
MAX_RECORD = 128 * 1024 * 1024
MAX_EXPORT = 256 * 1024 * 1024
MAX_EVENTS = 5000
MAX_IMPORTS = 64
MAX_OCCURRENCES = 20000
MALFORMED = (
    Denied,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    RecursionError,
)
SAVED = "The change was saved, but the disk then reported an error"
BUSY = "Record is in use"


def event_name(sequence):
    return f"findings-event-{sequence:06d}.json"


def is_event(name):
    return re.fullmatch(r"findings-event-[0-9]{6}\.json", name)


def limit(name):
    """The largest size this file may have. Other names keep the usual limit."""
    if name == PARTIAL or name in EXPORTS.values():
        return MAX_EXPORT
    return MAX_EVENT if is_event(name) else LIMIT


def initialize(path):
    raw = _input(path, LIMIT)
    try:
        grant = decode(raw)
    except (ValueError, RecursionError):
        raise Denied("The permission file is not valid JSON") from None
    return begin(grant, now())


def begin(grant, at):
    return workflow.begin(grant, "findings", at, _start)


def _start(folder, key):
    with locked(folder, exclusive=True):
        _head(folder, key, 0, None)


def _input(path, size):
    try:
        with regular(path, private=True, limit=size) as stream:
            raw = stream.read(size + 1)
    except Denied as error:
        if str(error).startswith("Input exceeds"):
            raise Denied(f"The input file is larger than {size // 1024} KiB") from None
        raise Denied("The input file is not a private regular file") from None
    except (OSError, RuntimeError, ValueError):
        raise Denied("The input file is missing or cannot be read") from None
    return raw


def _events(folder, key, names, *, unstarted=False):
    """Check that the history is complete and unedited, without judging content.

    Housekeeping relies on this alone, so later rule or wording changes cannot
    make a record impossible to delete. The head is written before the
    permission, so a record without one lost files, or is an empty one from an
    earlier build. Only housekeeping accepts that, and only without history.
    """
    events = sorted(name for name in names if is_event(name))
    require(
        len(events) <= MAX_EVENTS
        and events == [event_name(number + 1) for number in range(len(events))],
        INCONSISTENT,
    )
    history, previous = [], None
    try:
        for name in events:
            with regular(folder / name, private=True, limit=MAX_EVENT) as stream:
                raw = stream.read(MAX_EVENT + 1)
            event = json.loads(raw)
            require(
                encode(event) == raw
                and event["record_id"] == key
                and event["previous"] == previous,
                INCONSISTENT,
            )
            timestamp(event["at"])
            previous = sha256(raw).hexdigest()
            history.append((event, previous))
        if HEAD in names or not (unstarted and not events):
            with regular(folder / HEAD, private=True) as stream:
                raw = stream.read()
            head = json.loads(raw)
            exact(head, ("record_id", "events", "sha256"))
            require(encode(head) == raw and head["record_id"] == key, INCONSISTENT)
            count = head["events"]
            require(
                type(count) is int
                and count in (len(events), len(events) - 1)
                and count >= 0
                and head["sha256"] == (history[count - 1][1] if count else None),
                INCONSISTENT,
            )
        else:
            count = 0
    except (*MALFORMED, FileNotFoundError):
        raise Denied(INCONSISTENT) from None
    return history, count


def _load(folder, context):
    key = context["assessment_id"]
    history, head = _events(folder, key, set(os.listdir(folder)))
    record = Record(key)
    record.head = head
    try:
        for event, fingerprint in history:
            record.apply(event, fingerprint)
    except MALFORMED:
        raise Denied(INCONSISTENT) from None
    opened = timestamp(context["opened"])
    expires = timestamp(context["authorization"]["expires"])
    for entry in record.imports:
        require(opened <= timestamp(entry["at"]) < expires, INCONSISTENT)
    require(
        record.at is None or opened <= record.at < expires and record.at <= now(),
        INCONSISTENT,
    )
    return record


def _valid(key):
    folder, context = workflow.validate(key)
    require(
        context["source"] == "findings",
        "This record does not permit holding imported findings",
    )
    return folder, context


def usable(key):
    """Refuse a record that cannot take an import, before the work for it is done."""
    _valid(key)


@contextmanager
def _locked(key, *, exclusive=False):
    folder, context = _valid(key)
    try:
        with locked(folder, exclusive=exclusive):
            yield folder, context
    except BlockingIOError:
        raise Denied(BUSY) from None


@contextmanager
def opened(key):
    """Read under a shared lock and recheck permission before output leaves."""
    with _locked(key) as (folder, context):
        record = _load(folder, context)
        yield record, context
        require(_valid(key)[1] == context, "Authorization changed")


def results(key, source):
    """[(source ID, state, description)] of each item that one source reported.

    A later import can bring another description. Whoever rejected the item did not see
    it, so a rejected item has the description from before that decision.
    """
    found = []
    with opened(key) as (record, _):
        for item in record.items.values():
            seen = record.sequence
            if item["state"] == "false-positive":
                seen = max(
                    entry["sequence"]
                    for entry in item["history"]
                    if entry["action"] == "reject"
                )
            told = [
                finding
                for finding in item["occurrences"]
                if finding["source"] == source
                and finding["source_id"]
                and finding["sequence"] <= seen
            ]
            if told:
                last = told[-1]
                found.append((last["source_id"], item["state"], last["description"]))
    return found


def _commit(folder, key, name, data):
    """Replace a file, but never one that names another record."""
    for old in (PARTIAL, name):
        if os.path.lexists(folder / old):
            with regular(folder / old, private=True, limit=MAX_EXPORT) as stream:
                names_record(stream, old, key)
    commit(folder, name, data, PARTIAL)


def _head(folder, key, sequence, fingerprint):
    value = {"record_id": key, "events": sequence, "sha256": fingerprint}
    _commit(folder, key, HEAD, encode(value))


def _append(folder, context, record, event):
    """Validate against current state, then write. A refusal writes nothing."""
    data = encode(event)
    require(len(data) <= MAX_EVENT, "The result is too large to store")
    used = sum(
        entry.stat().st_size for entry in folder.iterdir() if is_event(entry.name)
    )
    require(
        record.sequence < MAX_EVENTS and used + len(data) <= MAX_RECORD,
        "This record has reached its history limit",
    )
    before = record.sequence, record.previous
    record.apply(event, sha256(data).hexdigest(), new=True)
    require(_valid(record.key)[1] == context, "Authorization changed")
    if record.head != before[0]:
        _head(folder, record.key, *before)
    name = event_name(record.sequence)
    try:
        _commit(folder, record.key, name, data)
    except OSError:
        if name in os.listdir(folder):
            raise Denied(SAVED) from None
        raise
    try:
        with stopping.held():
            _head(folder, record.key, record.sequence, record.previous)
    except OSError:
        # The change is saved and readable. The next change brings the head up to date.
        return


def import_file(key, path, expected):
    _valid(key)
    parsed = read(_input(path, MAX_BYTES), expected)
    with _locked(key, exclusive=True) as (folder, context):
        record = _load(folder, context)
        digest = parsed["file_sha256"]
        latest = record.imports[-1] if record.imports else None
        if latest and latest["file_sha256"] == digest:
            return summarize_import(record, latest) | {"already_imported": True}
        findings = parsed.pop("findings")
        require(
            len(record.imports) < MAX_IMPORTS
            and len(findings) + sum(entry["findings"] for entry in record.imports)
            <= MAX_OCCURRENCES,
            "This record has reached its import limit",
        )
        same = next(
            (entry for entry in record.imports if entry["file_sha256"] == digest), None
        )
        items = (
            same["items"]
            if same
            else Matcher(key, record.items, record.sequence + 1).assign(findings)
        )
        event = record.header("import", now()) | {
            "source": parsed,
            "findings": findings,
            "items": items,
        }
        _append(folder, context, record, event)
        return summarize_import(record, record.imports[-1])


def summarize_import(record, entry):
    items = entry["items"]
    unique = set(items)
    before = {
        key
        for other in record.imports
        if other["sequence"] < entry["sequence"]
        for key in other["items"]
    }
    origins = {(entry["format"], source) for source in entry["sources"]}
    missing = sum(
        any(
            (f["format"], f["source"]) in origins
            for f in record.items[key]["occurrences"]
        )
        for key in before - unique
    )
    return {
        "record_id": record.key,
        "sequence": entry["sequence"],
        "already_imported": False,
        "format": entry["format"],
        "file_sha256": entry["file_sha256"],
        "findings": len(items),
        "new_items": len(unique - before),
        "existing_items": len(unique & before),
        "exact_duplicates": len(items) - len(unique),
        "not_present_in_this_file": missing,
        "redactions": entry["redactions"],
        "possible_secrets": sorted(
            key for key in unique if may_hold_secret(record.items[key])
        ),
        "ignored": entry["ignored"],
        "items": items,
    }


def act(key, action, items, *, by, reason, evidence=(), target=None):
    with _locked(key, exclusive=True) as (folder, context):
        record = _load(folder, context)
        attested = attest(by, reason, list(evidence))
        event = record.header(action, now()) | attested
        event |= {"items": list(items), "target": target}
        _append(folder, context, record, event)
        return {
            "record_id": key,
            "action": action,
            "sequence": record.sequence,
            "redactions": attested["redactions"],
            "items": [
                {"id": item, "from": entry["from"], "to": entry["to"]}
                for item in items
                for entry in record.items[item]["history"][-1:]
            ],
        }


def write_exports(key, render, formats):
    """Each file is replaced whole. Its revision says which history it shows."""
    with _locked(key, exclusive=True) as (folder, context):
        record = _load(folder, context)
        written = []
        for form in formats:
            data = render(record, context, form).encode()
            require(len(data) <= MAX_EXPORT, "The export is too large")
            require(_valid(key)[1] == context, "Authorization changed")
            _commit(folder, key, EXPORTS[form], data)
            written.append(
                {
                    "format": form,
                    "file": str(Path("~/.blackscope") / key / EXPORTS[form]),
                    "sha256": sha256(data).hexdigest(),
                }
            )
        return {"record_id": key, "revision": record.sequence, "files": written}


def managed(folder, context, names, end):
    """List files housekeeping may delete. Refuse an inconsistent history."""
    history, _ = _events(folder, context["assessment_id"], names, unstarted=True)
    times = [timestamp(event["at"]) for event, _ in history]
    require(
        all(timestamp(context["opened"]) <= at <= end for at in times), INCONSISTENT
    )
    known = {HEAD, PARTIAL, *EXPORTS.values()}
    return {name for name in names if is_event(name) or name in known}
