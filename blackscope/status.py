"""Read-only view of where each private record stands and what can be done next."""

import os
import re
import shlex
import stat

from . import crypto_store, findings_store, recovery, retention, workflow
from .dependency_advisories import FOLDER
from .guidance import many, recorded
from .policy import Denied, digest, now, require, stamp, timestamp
from .reporting import markdown
from .storage import LIMIT, RETIRED, load, regular, store, workspace

SCHEMA = "blackscope-status/1"
KINDS = {
    "synthetic": "demo, fictional data",
    "lab": "rehearsal, fictional data",
    "operator": "offline snapshot",
    "https": "single HTTPS resource",
}
UNREADABLE = (Denied, OSError, ValueError, RecursionError, KeyError, TypeError)
OPEN_FINDINGS = (
    "external-report",
    "needs-evidence",
    "confirmed",
    "remediation-claimed",
)


def _blank(key):
    return {
        "assessment_id": key,
        "source": None,
        "opened": None,
        "condition": "damaged",
        "detail": None,
        "permission": {"state": "unknown", "expires": None},
        "attempt": "unknown",
        "evidence": "unknown",
        "report": "unknown",
        "report_sha256": None,
        "draft": "unknown",
        "retention": {"delete_by": None, "due": None},
        "next": [],
    }


def _step(command, why):
    return {"command": command, "why": why}


def _unverified_step(key):
    flags = removal(key)
    if flags is None:
        return KEEP
    return _step(
        f"blackscope retention {key} {flags}",
        "to delete it, although nothing in it says which record it is"
        if "--unidentified" in flags
        else "to delete it, although this version cannot check its content",
    )


KEEP = _step(
    "Keep the folder private and unchanged, and ask the person responsible for these records",
    "it was changed outside BlackScope or written by another version",
)


def _housekeeping(key):
    return _step(f"blackscope retention {key}", "check what is stored, then delete it")


CLOCK = _step("Check this computer's clock", "permission has not started yet")


def _permission(context, names, at):
    grant = context["authorization"]
    state = "active"
    if "revoked.json" in names:
        state = "withdrawn"
    elif at >= timestamp(grant["expires"]):
        state = "ended"
    elif at < timestamp(grant["starts"]):
        state = "not started"
    return {"state": state, "expires": grant["expires"]}


def _other_kind(folder, record):
    """Describe a record that this module does not manage, or return None."""
    try:
        context = load(folder / "authorization.json")
        source = context["source"]
        seal = context.pop("seal")
        require(seal == digest(context), "Authorization changed")
    except UNREADABLE:
        return None
    if type(source) is not str or source in KINDS:
        return None
    if source in OTHER_KINDS:
        try:
            return record | OTHER_KINDS[source](folder, record)
        except UNREADABLE as error:
            return _damaged(record, error)
    return record | {
        "condition": "other",
        "detail": "Another command group or version keeps this record. It was not checked here.",
    }


def _interrupted(key, plan):
    return {
        "condition": "interrupted",
        "detail": plan.happened,
        "next": [
            _step(
                f"blackscope recover {key}",
                "see what would be done, before anything changes",
            )
        ],
    }


def _findings(folder, record):
    """Describe a record of imported findings by counts only."""
    key = record["assessment_id"]
    plan = recovery.plan(key)
    context = workflow._stored_context(folder, key)
    permission = _permission(context, set(os.listdir(folder)), now())
    due = permission["state"] in ("withdrawn", "ended")
    record = {
        "source": "findings",
        "opened": context["opened"],
        "permission": permission,
        **dict.fromkeys(("attempt", "evidence", "report", "draft"), "not used"),
        "retention": {"delete_by": permission["expires"], "due": due},
    }
    if plan is not None:
        return record | _interrupted(key, plan)
    history = findings_store._load(folder, context)
    states = [item["state"] for item in history.items.values()]
    counts = {state: states.count(state) for state in OPEN_FINDINGS}
    record |= {
        "condition": "normal",
        "findings": {
            "imports": len(history.imports),
            "items": len(states),
            "open": sum(counts.values()),
        },
    }
    if due:
        steps = [_housekeeping(key)]
    elif permission["state"] == "not started":
        steps = [CLOCK]
    elif not history.imports:
        steps = [
            _step(
                f"blackscope findings import {key} FILE",
                "add findings that somebody else prepared",
            )
        ]
    else:
        steps = [
            _step(f"blackscope findings list {key} --state {state}", why)
            for state, why in (
                ("external-report", "decide what each reported item is"),
                ("confirmed", "record a fix with claim-fixed once it is made"),
                ("remediation-claimed", "a second person checks the fix, then close"),
                ("needs-evidence", "get the missing evidence"),
            )
            if counts[state]
        ][:2] or [
            _step(f"blackscope findings export {key}", "write private copies to keep")
        ]
    return record | {"next": steps}


def _counts(report):
    """Places to change and places to look at, from either kind of report."""
    summary = report["summary"]
    if "cryptography" not in report:
        return {
            "findings": summary["findings"],
            "unknown": summary["classes"]["unknown"],
        }
    unknown = report["cryptography"]["summary"]["classes"]["unknown"]
    return {
        "findings": sum(summary["found"].values()) + summary["cryptography"],
        "unknown": sum(summary["to_check"].values()) + unknown,
    }


def _scan(folder, record):
    """Describe a code scan by counts only."""
    key = record["assessment_id"]
    plan = recovery.plan(key)
    context = workflow._stored_context(folder, key)
    permission = _permission(context, set(os.listdir(folder)), now())
    due = permission["state"] in ("withdrawn", "ended")
    record = {
        "source": context["source"],
        "opened": context["opened"],
        "permission": permission,
        **dict.fromkeys(("attempt", "evidence", "report", "draft"), "not used"),
        "retention": {"delete_by": permission["expires"], "due": due},
    }
    if plan is not None:
        return record | _interrupted(key, plan)
    crypto_store.verify(folder, context)
    report = crypto_store.report(folder, context["source"])
    if due:
        steps = [_housekeeping(key)]
    elif permission["state"] == "not started":
        steps = [CLOCK]
    else:
        steps = [_step(f"blackscope show {key}", "see what to change, in order")]
    return record | {
        "condition": "normal",
        "scan": _counts(report) | {"complete": report["complete"]},
        "next": steps,
    }


# Records kept by other command groups, by source. Each function takes the
# folder and a blank record, and returns the fields it knows, read-only.
OTHER_KINDS = {"findings": _findings, **dict.fromkeys(crypto_store.REPORTS, _scan)}


def _pair_state(names, pair):
    count = len(names & set(pair))
    return ("none", "incomplete", "recorded")[count]


def _verify(folder, context, record):
    """Check stored evidence, report and draft as review and retention do."""
    if record["evidence"] != "recorded":
        return None
    result = workflow._checked_result(folder, context)
    if record["report"] == "recorded":
        try:
            document = recorded(result, load(folder / "report.json"))
            with regular(folder / "report.md", private=True) as stream:
                require(
                    stream.read(LIMIT + 1) == markdown(document).encode(),
                    "Report changed",
                )
        except UNREADABLE:
            record["report"] = "cannot be checked"
            record["detail"] = (
                "The saved report was changed, or another version wrote it. It cannot be approved."
            )
            return result
        record["report_sha256"] = digest(document)
        if record["draft"] == "recorded":
            try:
                end = now()
                if record["permission"]["state"] == "withdrawn":
                    end = timestamp(load(folder / "revoked.json")["revoked"])
                retention.check_draft(folder, context, document, end)
            except UNREADABLE:
                record["draft"] = "cannot be checked"
                record["detail"] = (
                    "The approval or education.md was changed, or another version wrote it. Do not share it."
                )
    return result


def _next(record, context, result):
    key, source = record["assessment_id"], record["source"]
    unchecked = "cannot be checked" in (record["report"], record["draft"])
    housekeeping = (
        _housekeeping(key)
        if "seal" in context and not unchecked
        else _unverified_step(key)
    )
    if record["permission"]["state"] in ("withdrawn", "ended"):
        return [housekeeping]
    if record["permission"]["state"] == "not started":
        return [CLOCK]
    if record["evidence"] == "none":
        if record["attempt"] == "spent":
            again = (
                _step("blackscope rehearse", "start a fresh exercise")
                if source == "lab"
                else _step(
                    "Ask the owner for new written permission with a new reference",
                    "the one permitted request is used and is never repeated",
                )
            )
            return [again, housekeeping]
        if source == "https":
            return [
                _step(
                    f"blackscope collect {key} --confirm-https",
                    "make the one permitted request, only if permission still stands",
                )
            ]
        if source == "lab":
            return [
                _step(
                    "blackscope rehearse",
                    "this exercise stopped early and cannot be continued",
                ),
                housekeeping,
            ]
        flag = " --snapshot FILE" if source == "operator" else ""
        return [_step(f"blackscope assess {key}{flag}", "record evidence once")]
    if unchecked:
        return [
            _step(f"blackscope review {key}", "read the observations again"),
            housekeeping,
        ]
    if record["report"] == "none":
        return [
            _step(f"blackscope review {key}", "read the observations"),
            _step(f"blackscope report {key}", "write the private report once"),
        ]
    read = _step(
        f"Read ~/.blackscope/{key}/report.md", "the private report is complete"
    )
    if (
        record["draft"] == "none"
        and context["authorization"]["disclosure"] == "separate-approval"
        and result["findings"]
    ):
        return [
            read,
            _step(
                "blackscope approve --help",
                "only with separate consent to share one lesson",
            ),
        ]
    return [read]


def describe(key, at=None):
    """Never raises for a damaged record. A missing one raises FileNotFoundError."""
    require(re.fullmatch("[0-9a-f]{32}", key), "Invalid record ID")
    at = now() if at is None else at
    record = _blank(key)
    try:
        folder = workspace(key)
        names = set(os.listdir(folder))
    except FileNotFoundError:
        raise
    except UNREADABLE as error:
        return _damaged(record, error)
    if names == {RETIRED}:
        return record | {
            "condition": "retired",
            "detail": "Files were deleted. The empty folder reserves the ID.",
            "permission": {"state": "retired", "expires": None},
            **dict.fromkeys(("attempt", "evidence", "report", "draft"), "deleted"),
            "retention": {"delete_by": None, "due": False},
        }
    if RETIRED not in names and (other := _other_kind(folder, record)):
        return other
    record.update(
        evidence=_pair_state(names, recovery.PAIRS[0]),
        report=_pair_state(names, recovery.PAIRS[1]),
        draft=_pair_state(names, recovery.PAIRS[2]),
    )
    try:
        plan = recovery.plan(key)
        if RETIRED not in names and "authorization.json" in names:
            try:
                context = workflow._stored_context(folder, key)
            except UNREADABLE:
                if plan is None:
                    raise
            else:
                record["source"] = context["source"]
                record["opened"] = context.get("opened")
                record["permission"] = _permission(context, names, at)
                record["attempt"] = (
                    "not used"
                    if context["source"] in ("synthetic", "operator")
                    else "spent"
                    if "attempt.json" in names
                    else "available"
                )
                record["retention"] = {
                    "delete_by": record["permission"]["expires"],
                    "due": record["permission"]["state"] in ("withdrawn", "ended"),
                }
        if plan is not None:
            return record | _interrupted(key, plan)
        result = _verify(folder, context, record)
        return record | {
            "condition": "normal",
            "next": _next(record, context, result),
        }
    except UNREADABLE as error:
        return _damaged(record, error)


def _damaged(record, error):
    reason = str(error) if isinstance(error, Denied) else "A file cannot be read"
    steps = [KEEP]
    step = _unverified_step(record["assessment_id"])
    if step is not KEEP:
        steps.append(step)
    return record | {
        "condition": "damaged",
        "detail": f"{reason}. BlackScope will not use this record.",
        "next": steps,
    }


def removal(key):
    """The options that let its owner delete a record that cannot be checked, or None."""
    try:
        folder = workspace(key)
        summary = retention.unverified(folder, key, set(os.listdir(folder)))
    except UNREADABLE:
        return None
    return "--unverified" + ("" if summary["identified"] else " --unidentified")


def survey(key=None):
    try:
        root = store()
        names = sorted(os.listdir(root))
    except FileNotFoundError:
        names = []
    records, other = [], 0
    if key is not None:
        records.append(describe(key))
    else:
        for name in names:
            if re.fullmatch("[0-9a-f]{32}", name) and stat.S_ISDIR(
                (root / name).lstat().st_mode
            ):
                try:
                    records.append(describe(name))
                except FileNotFoundError:
                    continue
            elif name != FOLDER:
                other += 1
        records.sort(key=lambda r: r["opened"] or "", reverse=True)
        records.sort(key=_order)
    return {
        "schema": SCHEMA,
        "checked_at": stamp(now()),
        "command_running": recovery.busy(),
        "records": records,
        "other_entries": other,
        "temporary_folders": recovery.leftovers() if key is None else [],
    }


def _order(record):
    if record["condition"] in ("interrupted", "damaged"):
        return 0
    if record["condition"] == "retired":
        return 3
    return 1 if record["retention"]["due"] else 2


def _clock(value):
    return f"{value[:10]} {value[11:16]} UTC" if value else "unknown"


def _span(value, at):
    minutes = int(abs((timestamp(value) - at).total_seconds())) // 60
    if minutes < 120:
        text = f"{minutes} min"
    elif minutes < 2880:
        text = f"{minutes // 60} h"
    else:
        text = f"{minutes // 1440} days"
    return f"{text} left" if timestamp(value) > at else f"{text} ago"


def headline(record):
    if record["condition"] == "interrupted":
        return "NEEDS RECOVERY", "yellow"
    if record["condition"] == "damaged":
        return "DO NOT USE", "red"
    if record["condition"] == "retired":
        return "deleted", "dim"
    if record["condition"] == "other":
        return "other kind of record", None
    if record["retention"]["due"]:
        return "DELETE DUE", "yellow"
    if record["source"] == "findings":
        held = record["findings"]
        if not held["imports"]:
            return "waiting for findings", "bold"
        if held["open"]:
            return many(held["open"], "open finding"), "bold"
        return "no open findings", "green"
    if record["source"] in crypto_store.REPORTS:
        held = record["scan"]
        if held["findings"]:
            return many(held["findings"], "place") + " to change", "bold"
        if held["unknown"]:
            return many(held["unknown"], "place") + " to look at", "bold"
        return "scan saved, nothing to change found", None
    if record["evidence"] == "none":
        if record["attempt"] == "spent":
            return "no result, attempt spent", "yellow"
        return "waiting for evidence", "bold"
    if record["report"] == "none":
        return "ready to report", "green"
    if record["report"] == "cannot be checked":
        return "report cannot be checked", "yellow"
    if record["draft"] == "cannot be checked":
        return "draft cannot be checked", "yellow"
    return "report written", "green"


def lines(record, at):
    """Text for one record as (text, style) pairs."""
    title, style = headline(record)
    kind = (
        KINDS
        | {"findings": "imported findings", "scan": "code scan", "check": "code check"}
    ).get(record["source"], "kind unknown")
    yield f"{record['assessment_id']}  {title}", style
    if record["condition"] == "retired":
        return
    if record["detail"]:
        label = "Note:   " if record["condition"] == "other" else "Problem:"
        yield f"  {label}    {record['detail']}", None
    permission = record["permission"]
    if permission["expires"]:
        yield f"  Record:     {kind}, opened {_clock(record['opened'])}", None
        window = f", window ends {_clock(permission['expires'])} ({_span(permission['expires'], at)})"
        if permission["state"] == "withdrawn":
            window = ""
        yield f"  Permission: {permission['state']}{window}", None
        if record["attempt"] != "not used":
            yield f"  Request:    one attempt, {record['attempt']}", None
        due = (
            "now"
            if record["retention"]["due"]
            else f"by {_clock(permission['expires'])}"
        )
        yield f"  Delete:     {due}, by hand. Nothing is deleted automatically.", None
    if "findings" in record:
        held = record["findings"]
        yield (
            f"  Findings:   {many(held['items'], 'item')} from {many(held['imports'], 'file')}, {held['open']} open",
            None,
        )
    elif "scan" in record:
        ended = "" if record["scan"]["complete"] else ", not all code was read"
        yield (
            f"  Scan:       {many(record['scan']['findings'], 'finding')}, {record['scan']['unknown']} to find out first{ended}",
            None,
        )
    elif record["evidence"] not in ("unknown", "not used"):
        yield (
            f"  Files:      evidence {record['evidence']}, report {record['report']}, draft {record['draft']}",
            None,
        )
    if record["report_sha256"]:
        yield f"  Fingerprint: {record['report_sha256']}", None
    for index, step in enumerate(record["next"]):
        label = "  Next:       " if not index else "  Then:       "
        yield label + step["command"], "bold"
        yield f"              ({step['why']})", None


def render(view):
    records, at = view["records"], timestamp(view["checked_at"])
    count = len(records)
    yield (
        f"{count} private record{'' if count == 1 else 's'} in ~/.blackscope at {_clock(view['checked_at'])}",
        "bold",
    )
    if view["command_running"]:
        yield (
            "Another BlackScope command is running. A record marked for recovery may just be in use. Wait, then check again.",
            "yellow",
        )
    if not records:
        yield "Start with: blackscope rehearse, or blackscope init --demo", None
    for record in records:
        yield "", None
        yield from lines(record, at)
    if view["other_entries"]:
        yield "", None
        yield (
            f"{view['other_entries']} other item(s) in ~/.blackscope are not records and were left alone.",
            None,
        )
    if view["temporary_folders"]:
        yield "", None
        yield (
            "Left behind by a check that was killed. Each may hold a copy of your code. Remove it with:",
            "yellow",
        )
        for path in view["temporary_folders"]:
            yield f"  rm -rf -- {shlex.quote(path)}", "bold"
