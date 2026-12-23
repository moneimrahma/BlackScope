"""One result from the whole scan: what to fix, what to ask, cryptography, what was not read.

The report holds BlackScope's own words. From the scanned code it holds names of files
and, in subject, names such as a package. Both are data and are written out inert.
"""

import json
import os
import textwrap
from collections import Counter

from . import check_compared, console, crypto_report, weakness_recommend
from .crypto_analysis import UNSUPPORTED
from .crypto_catalog import CLASSES, OUTDATED, PURPOSES, UNKNOWN, VULNERABLE
from .crypto_recommend import recommend
from .crypto_report import REASON_TEXT, where
from .crypto_scan import LIMITS as CRYPTO_LIMITS
from .crypto_scan import inventory, limits
from .crypto_walk import MAX_PATH, ON_PURPOSE, shown
from .doctor import version
from .findings_export import escape
from .guidance import many
from .policy import stamp
from .weakness import CHECK, FOUND, LOW, SEVERITIES
from .weakness_recommend import OTHERS_ASK, PROBABLE, group

SCHEMA = "blackscope-check/1"
LIMITS = (
    "Each result is an observation by BlackScope, not a confirmed vulnerability. A person has to decide.",
    "Nothing found does not mean that nothing is there. BlackScope knows certain frameworks and kinds of weaknesses, and it does not see how the program runs.",
    "Files that were skipped or read only in part can hold more.",
    "Test code is searched for some kinds of weaknesses only. In test files of Go and Java, for example, input that reaches a dangerous place is not looked for. The report does not list what is left out there.",
    "A result that is missing from a later scan is not present in that scan. That does not show that it was fixed.",
    *CRYPTO_LIMITS[2:3],
    *CRYPTO_LIMITS[5:7],
)
LANGUAGES = {
    "go": "Go",
    "java": "Java",
    "python": "Python",
    "javascript": "JavaScript or TypeScript",
}
PARTS = {
    "access": "routes and their sign-in and owner checks",
    "dependencies": "packages with published advisories",
    "fields": "fields that a visitor may not set or see, and uploads",
    "flow": "the way of input through the code",
    "java-access": "routes of Java applications and their checks",
    "java-settings": "settings of Java applications",
    "java-shapes": "Java code that is a problem by its shape",
    "names": "names across files",
    "routes": "the routes at which input comes in",
    "settings": "settings of containers, workflows and databases",
    "unsafe": "secrets and unsafe settings in the code",
    **{key: f"the way of input through {name} code" for key, name in LANGUAGES.items()},
}
# Lists of packages that say too little, or that nothing can be compared with.
PACKAGES = {
    "no-lock-file": "nothing says which exact versions are used",
    "unsupported-lock-file": "the exact versions are in a form that cannot be read",
    "package-not-compared": "some have no name or version that can be compared",
    "no-advisory-data": "no advisories are kept here, see blackscope advisories show",
}
# How much the terminal shows. The report has everything.
FULL, SHORT, QUESTIONS, REASONS, STEPS = 3, 7, 4, 5, 4
WIDTH = 88
MOST_PLACES = 100
UPDATE = "update-package"
RATINGS = tuple(weakness_recommend.ADVISORY)  # the worst first
REJECTED = "false-positive"
SOURCE = "BlackScope code check"
WAY = " Way: "
HEADINGS = {
    FOUND: "Fix, the most serious first",
    PROBABLE: "Probably a weakness, please check",
    CHECK: "Only a person can answer these",
}
PARTLY = (
    "BlackScope finds only a part of all weaknesses. It can miss, for example, a record",
    "that is not tied to its owner, in Supabase queries or in FastAPI with SQLAlchemy.",
    "Check yourself who may read and change each record.",
)
UNREAD = "Not all code and settings were read, so there may be more."


def report(at, directory, result, *, source=None, tracked=()):
    """The complete report, still without a record ID. The rest is written from it.

    tracked: (source ID, state, description) of results in a findings record.
    """
    items = []
    for entry in result["weaknesses"]:
        level, reason = weakness_recommend.severity(entry)
        items.append(_plain(entry) | {"severity": level, "severity_reason": reason})
    known = _answered(items, tracked)
    items = [
        item | {"group": group(item), "answered": item["id"] in known} for item in items
    ]
    steps, sources = weakness_recommend.recommend(
        [item for item in items if not item["answered"]]
    )
    crypto, more = _cryptography(result)
    wanted = {}
    for step in steps:
        for key in step["items"]:
            wanted.setdefault(key, []).append(step["id"])
    items = [item | {"recommendations": wanted.get(item["id"], [])} for item in items]
    known = {entry["id"] for entry in sources}
    return {
        "schema": SCHEMA,
        "date": stamp(at),
        "tool": {"name": "blackscope", "version": version()},
        "directory": shown(os.path.basename(directory))[:MAX_PATH] or "/",
        "source": source,
        "complete": result["complete"],
        "summary": {
            "files": result["files"],
            "found": _levels(items, FOUND),
            "to_check": _levels(items, PROBABLE, CHECK),
            "probable": _levels(items, PROBABLE),
            "answered": sum(item["answered"] for item in items),
            "in_test_code": sum(item["test_code"] for item in items),
            "cryptography": crypto["summary"]["findings"],
            "not_kept": result["not_kept"],
            "failed": result["failed"],
            "cryptography_only": result["cryptography_only"],
        },
        "recommendations": steps,
        "items": items,
        "cryptography": crypto,
        "read_in_part": result["read_in_part"],
        "advisories": result["advisories"],
        "skipped": result["skipped"],
        "sources": [*sources, *(e for e in more if e["id"] not in known)],
        "limits": limits(LIMITS, result["alone"]),
    }


def _plain(entry):
    """The sentences without their last period, because some detectors leave it out."""
    steps = [step | {"what": step["what"].rstrip(".")} for step in entry["steps"]]
    subject = entry["subject"] and shown(entry["subject"])
    return entry | {
        "what": entry["what"].rstrip("."),
        "steps": steps,
        "subject": subject,
    }


def _group(item):
    return item["path"], item["class"], item["subject"]


def _source_ids(items):
    """{result: its ID in a findings record}. It lasts while code moves in a file."""
    seen, result = Counter(), {}
    for item in items:
        seen[_group(item)] += 1
        path, name, subject = _group(item)
        # Counted like in crypto_report, because an ID looks like a key to the import.
        subject = f" ({subject})" if subject else ""
        result[item["id"]] = f"{path} / {name}{subject} / {seen[_group(item)]}"
    return result


def _described(item):
    ask = f" Question: {item['question']}" if item["question"] else ""
    kind = "Seen in the code" if item["certainty"] == FOUND else "To be checked"
    return (
        f"{item['what']}. {kind}{', in test code' if item['test_code'] else ''}. "
        f"Observed by a code scan, not a confirmed vulnerability.{ask}"
    )


def _answered(items, tracked):
    """Questions that a person answered with: this is meant to be so.

    Results of one kind in one file are only told apart by their number. So all of
    them must have that answer, or one could hide another.
    """
    known = {}
    for name, state, text in tracked:
        # The same text means that the same question was asked.
        known.setdefault(name, set()).add((state, text.partition(WAY)[0]))
    names, groups = _source_ids(items), {}
    for item in items:
        groups.setdefault(_group(item), []).append(item)
    result = set()
    for held in groups.values():
        first = names[held[0]["id"]].removesuffix(" 1")
        states = {
            state
            for name, told in known.items()
            if name.startswith(first)
            for state, _ in told
        }
        if states == {REJECTED} and all(
            item["certainty"] == CHECK
            and known.get(names[item["id"]]) == {(REJECTED, _described(item))}
            for item in held
        ):
            result |= {item["id"] for item in held}
    return result


def _levels(items, *groups):
    chosen = [
        item["severity"]
        for item in items
        if group(item) in groups and not item["test_code"] and not item.get("answered")
    ]
    return {level: chosen.count(level) for level in SEVERITIES}


def _cryptography(result):
    found = [entry for entry in result["entries"] if entry["classes"]]
    steps, sources = recommend(found)
    wanted = {}
    for step in steps:
        for key in step["items"]:
            wanted.setdefault(key, []).append(step["id"])
    classes = {name: sum(name in e["classes"] for e in found) for name in CLASSES}
    summary = {
        "findings": sum(bool({VULNERABLE, OUTDATED} & {*e["classes"]}) for e in found),
        "classes": classes,
        "purposes": {n: sum(n == e["purpose"] for e in found) for n in PURPOSES},
        "in_test_code": sum(entry["test_code"] for entry in found),
        "hints": result["hint_count"],
    }
    return {
        "summary": summary,
        "recommendations": steps,
        "items": [e | {"recommendations": wanted.get(e["id"], [])} for e in found],
        "inventory": inventory(result["entries"]),
        "hints": result["hints"],
    }, sources


def cryptography(report):
    """The part about cryptography, in the form of a report of `crypto scan`."""
    part = report["cryptography"]
    kept = ("record_id", "date", "tool", "directory", "source", "complete")
    return (
        {name: report[name] for name in (*kept, "skipped", "sources") if name in report}
        | part
        | {"summary": part["summary"] | {"files": report["summary"]["files"]}}
        | {"general": None, "limits": [], "part": True}
    )


def causes(report, name):
    """Each recommendation with its results of one group, outside test code."""
    items = {item["id"]: item for item in report["items"]}
    result = []
    for step in report["recommendations"]:
        held = [items[key] for key in step["items"]]
        held = [i for i in held if group(i) == name and not i["test_code"]]
        if held:
            result.append((step, held))
    for _, held in result:
        held.sort(key=lambda i: (*_rank(i), i["path"], i["line"]))
    # A cause can hold results of both kinds, so its rank is that of what is shown.
    result.sort(key=lambda entry: _rank(entry[1][0]))
    return _packages(result)


def _rank(item):
    """The most serious first, and among equal ones what other routes speak for."""
    return SEVERITIES.index(item["severity"]), OTHERS_ASK not in item["facts"]


def _rated(item):
    """The place of the rating by the advisories, the worst first."""
    known = (n for n, fact in enumerate(RATINGS) if fact in item["facts"])
    return next(known, len(RATINGS))


def _packages(causes):
    """Updates of the same severity as one cause. The same advice holds for all. The
    package with the worst rating stands first, because one stands for all in short."""
    result, together = [], {}
    for step, held in causes:
        if not step["id"].startswith(UPDATE):
            result.append((step, held))
            continue
        level = held[0]["severity"]
        if level not in together:
            together[level] = []
            result.append((None, together[level]))
        # What the app itself uses comes before what only developers use.
        held = sorted(held, key=lambda i: (SEVERITIES.index(i["severity"]), _rated(i)))
        together[level].append((step, held))
    return [(s, held) if s else _joined(held) for s, held in result]


def _joined(updates):
    updates.sort(key=lambda update: _rated(update[1][0]))
    names = [held[0]["subject"] or "a package" for _, held in updates]
    step = updates[0][0] | {"packages": names}
    if len(names) > 1:
        step["title"] = f"Update {len(names)} packages with published advisories"
    return step, [item for _, held in updates for item in held]


def questions(report):
    """Points for a person, with equal questions together: [(question, results)]."""
    result = {}
    for _, held in causes(report, CHECK):
        for item in held:
            result.setdefault(item["question"], []).append(item)
    for some in result.values():
        some.sort(key=_rank)
    return sorted(result.items(), key=lambda entry: _rank(entry[1][0]))


def _count(levels):
    parts = [f"{levels[name]} {name}" for name in SEVERITIES if levels[name]]
    return ", ".join(parts)


# Left out on purpose, but if nothing else was read, code may be in them.
MAYBE_CODE = {"binary", "generated", "minified", "symbolic-link"}


def nothing_read(report):
    """1 as exit code, with a message, if there was code but none of it was read."""
    files, counts = report["summary"]["files"], report["skipped"]["counts"]
    left = sum(n for name, n in counts.items() if name in ON_PURPOSE - MAYBE_CODE)
    if files["examined"] or files["partly_examined"] or files["found"] == left:
        return 0
    console.message(
        "Failed: not one file of code or settings was read, so this check says "
        "nothing about your code. The report names the reasons.",
        "red",
    )
    return 1


def coverage(report):
    files, counts = report["summary"]["files"], report["skipped"]["counts"]
    left = sum(count for name, count in counts.items() if name in ON_PURPOSE)
    partly, own = files["partly_examined"], files["found"] - left
    if not own:
        text = "No file of code or settings was found"
        named = [REASON_TEXT[name] for name in sorted(MAYBE_CODE) if counts.get(name)]
        if named:
            text = f"No file of code or settings was read. Left out: {', '.join(named)}"
            left -= sum(counts.get(name, 0) for name in MAYBE_CODE)
    elif files["examined"] == own:
        every = "the only file" if own == 1 else f"all {own} files"
        text = f"Examined {every} of code and settings"
    else:
        text = (
            f"Examined {files['examined']} of {many(own, 'file')} of code and settings"
        )
        text += f", and {partly} only in part" if partly else ""
    if left:
        have = "was" if left == 1 else "were"
        text += f". {many(left, 'other file')} {have} not read, for example packages or pictures"
    return f"{text}."


def _first_group(report):
    """Found and probable results. Those with the most serious one come first."""
    held = ((name, causes(report, name)) for name in (FOUND, PROBABLE))
    return sorted(
        ((name, entries) for name, entries in held if entries),
        key=lambda entry: SEVERITIES.index(entry[1][0][1][0]["severity"]),
    )


def headline(report):
    """What was found, in one or two sentences."""
    summary, items = report["summary"], report["items"]
    missing = f"{many(len(summary['failed']), 'part')} of the check did not finish."
    first = _first_group(report)
    for name, _ in first:
        levels = _levels(items, name)
        total = sum(levels.values())
        if name == FOUND:
            yield f"Found {many(total, 'problem')} to fix: {_count(levels)}."
        else:
            what = (
                "weakness, please check it"
                if total == 1
                else "weaknesses, please check them"
            )
            yield f"Found {total} probable {what}: {_count(levels)}."
    levels = _levels(items, CHECK)
    if total := sum(levels.values()):
        worst = next(name for name in SEVERITIES if levels[name])
        points = many(total, "more point" if first else "point")
        yield f"{points} {'needs' if total == 1 else 'need'} an answer from a person. The most serious is {worst}."
    if first or total:
        if summary["failed"]:
            yield missing
    elif summary["failed"]:
        yield f"No problem was found, but {missing}"
    else:
        yield "No problem was found that the code itself shows."
    if not first:
        yield from PARTLY
    if total := summary.get("answered"):  # Missing in older records.
        yield f"{many(total, 'question')} {'was' if total == 1 else 'were'} answered before in the findings record."


def _some(names, most, word="more"):
    text, more = ", ".join(names[:most]), len(names) - most
    return f"{text} and {more} {word}" if more > 0 else text


def _names(items, most):
    """The first places, each once, and how many more there are."""
    places = list(dict.fromkeys(map(where, items)))
    one = len(places) - most == 1
    return _some(places, most, "more place" if one else "more places")


def _way(item, most=None):
    """The steps from input to danger, without neighbors on the same line and text."""
    steps = [
        step
        for number, step in enumerate(item["steps"])
        if not number or step != item["steps"][number - 1]
    ]
    if most and len(steps) > most:
        left = len(steps) - most + 1
        return [*steps[:1], left, *steps[-(most - 2) :]]
    return steps


def _first(text, size=200):
    """Whole sentences from the start of a text, at least one."""
    result = ""
    for sentence in text.replace(". ", ".\n").split("\n"):
        if result and len(result) + len(sentence) >= size:
            break
        result = f"{result} {sentence}".strip()
    return result


def _wrapped(label, text):
    first = f"{'':<5}{label:<8}"
    return textwrap.wrap(
        text,
        WIDTH,
        initial_indent=first,
        subsequent_indent=" " * len(first),
        break_long_words=False,
        break_on_hyphens=False,
    ) or [first]


def _detailed(number, step, held):
    item = held[0]
    yield f"  {number}. {item['severity'].upper():<6}  {step['title']}", "bold"
    places = _names(held, 2)
    if len(step.get("packages", ())) > 1:
        yield from _wrapped("Which:", _some(step["packages"], 6))
    elif item["subject"]:
        places = f"{item['subject']} in {places}"
    yield from _wrapped("Where:", places)
    way = _way(item, STEPS)
    if len(way) > 1:
        yield f"{'':5}From input to danger:"
        for one in way:
            if isinstance(one, int):
                yield f"{'':7}... {many(one, 'more step')}"
            else:
                yield f"{'':7}{where(one)}  {one['what']}"
    elif len(step.get("packages", ())) > 1:
        yield from _wrapped("Worst:", f"{step['packages'][0]}. {item['what']}")
    else:
        yield from _wrapped("Seen:", item["what"])
    yield from _wrapped("Risk:", _first(step["could"]))
    if item["question"]:
        yield from _wrapped("Check:", item["question"])
    yield from _wrapped("Fix:", _first(step["replacement"]))


def _cut(report):
    """What the terminal shows: [(group, shown, left)]. Each entry has its results last.

    If something serious of any group does not fit, no low point of another is shown.
    """
    groups = [(name, SHORT, held) for name, held in _first_group(report)]
    if asked := questions(report):
        groups.append((CHECK, QUESTIONS, asked))
    serious = {
        name: [entry for entry in entries if entry[1][0]["severity"] != LOW]
        for name, _, entries in groups
    }
    full = any(len(serious[name]) > most for name, most, _ in groups)
    for name, most, entries in groups:
        shown = (serious[name] if full else entries)[:most]
        yield name, shown, entries[len(shown) :]


def _left(left, shown, one, word):
    """How many entries the terminal leaves out."""
    if left:
        count = many(len(left), f"more {one}" if shown else one)
        places = many(sum(len(held) for _, held in left), "place")
        yield f"  {'And ' if shown else ''}{count} {word} {places}, in the report."


def _to_fix(name, shown, left, full):
    yield ""
    yield f"{HEADINGS[name]}:", "bold"
    for number, (step, held) in enumerate(shown, 1):
        if number <= full:
            yield from _detailed(number, step, held)
            continue
        yield f"  {number}. {held[0]['severity'].upper():<6}  {step['title']}"
        named = step.get("packages") or ()
        yield f"{'':5}{_some(named, 4) if len(named) > 1 else _names(held, 2)}"
    yield from _left(left, shown, "cause", "with")


def _to_ask(shown, left):
    yield ""
    yield f"{HEADINGS[CHECK]}:", "bold"
    for number, (question, held) in enumerate(shown, 1):
        yield from textwrap.wrap(
            f"{number}. {held[0]['severity'].upper()}: {question}",
            WIDTH,
            initial_indent="  ",
            subsequent_indent="     ",
        )
        yield f"{'':5}{_names(held, 2)}"
    yield from _left(left, shown, "question", "about")


def _results(report):
    groups = list(_cut(report))
    # Two groups with details have to fit where one stands otherwise.
    full = FULL if sum(name != CHECK for name, *_ in groups) < 2 else FULL - 1
    for name, *entries in groups:
        if name == CHECK:
            yield from _to_ask(*entries)
        else:
            yield from _to_fix(name, *entries, full)


def _crypto_lines(report):
    part = cryptography(report)
    yield ""
    yield "Cryptography:", "bold"
    yield f"  {crypto_report.found(part)}."
    items = {item["id"]: item for item in part["items"]}
    if part["recommendations"]:
        step = part["recommendations"][0]
        named = [items[key] for key in step["items"]]
        yield f"  Start with: {step['title']}"
        yield f"    {_names(named, 2)}"
        if more := len(part["recommendations"]) - 1:
            yield f"  And {many(more, 'more step')}, in the report."


def unread(report):
    """What was not read or not judged, the important reasons first, as sentences."""
    summary = report["summary"]
    counts, part = report["skipped"]["counts"], report["read_in_part"]
    for name in summary["failed"]:
        yield f"Not judged: {PARTS.get(name, name)}. This part did not finish, so its results are missing"
    if summary["not_kept"]:
        yield f"{many(summary['not_kept'], 'result')} above the limit, not kept"
    for name, count in summary["cryptography_only"].items():
        yield f"{many(count, LANGUAGES[name] + ' file')} read for cryptography and secrets only"
    for name in sorted(part, key=lambda n: (n not in PACKAGES, -part[n], n)):
        if name in PACKAGES:
            yield f"Packages not checked for known weaknesses in {many(part[name], 'file')}: {PACKAGES[name]}"
        else:
            yield f"{many(part[name], 'file')} read only in part: {REASON_TEXT[name]}"
    for name in sorted(counts, key=lambda n: (-counts[n], n)):
        if name == UNSUPPORTED:
            yield f"{many(counts[name], 'file')} read for secrets at most: {REASON_TEXT[name]}"
        elif name not in ON_PURPOSE:
            yield f"{many(counts[name], 'file')} not read: {REASON_TEXT[name]}"


def _on_purpose(report):
    counts = report["skipped"]["counts"]
    names = sorted((n for n in counts if n in ON_PURPOSE), key=lambda n: -counts[n])
    total = sum(counts[name] for name in names)
    if total:
        kinds = ", ".join(REASON_TEXT[name] for name in names[:3])
        yield f"{many(total, 'file')} left out on purpose: {kinds}{' and others' if names[3:] else ''}"


def _not_read(report):
    important = list(unread(report))
    lines = [*important[:REASONS], *_on_purpose(report)]
    if lines:
        yield ""
        yield "Not read, or not judged:", "bold"
        yield from (f"  {line}" for line in lines)
    if (left := len(important) - REASONS) > 0:
        yield f"  And {many(left, 'more reason')}, in the report."


def compared(report):
    """How new the advisories are that packages were compared with, or nothing."""
    if "dependencies" in report["summary"]["failed"] or not report["advisories"]:
        return ""
    days = ", ".join(f"{day} ({name})" for name, day in report["advisories"].items())
    return f"Packages compared with advisories published until {days}."


def terminal(report):
    """The summary for a person with one minute."""
    summary = report["summary"]
    yield (
        f"{report['record_id']}  code check of {crypto_report.subject(report)}",
        "bold",
    )
    yield coverage(report)
    if text := compared(report):
        yield text
    levels = _levels(report["items"], FOUND, PROBABLE)
    bad = levels["high"] or levels["medium"]
    if report.get("comparison"):
        if not report["complete"]:
            yield UNREAD, "yellow"
        yield from check_compared.terminal(report)
        yield from _not_read(report)
        return
    first, *more = headline(report)
    yield (first, "red") if bad else first
    yield from more
    if summary["in_test_code"]:
        yield f"{summary['in_test_code']} more in test code, listed in the report."
    if not report["complete"]:
        yield UNREAD, "yellow"
    yield from _results(report)
    yield from _crypto_lines(report)
    yield from _not_read(report)


def closing():
    yield ""
    yield "These are observations, not confirmed vulnerabilities. Nothing found does not mean"
    yield "that nothing is there."


def _place(item):
    """One result with its path, in Markdown."""
    text = f"- {escape(item['path'])}, line {item['line']}: "
    if item["subject"]:
        text += f"**{escape(item['subject'])}**. "
    text += f"{escape(item['what'])}. Severity {item['severity']}: {escape(item['severity_reason'])}"
    if item["test_code"]:
        text += " In test code."
    if item["note"]:
        text += f" {escape(item['note'])}"
    text += f" ({item['id']})\n"
    way = _way(item)
    if len(way) > 1:
        for step in way:
            text += f"  - {escape(step['path'])}, line {step['line']}: {escape(step['what'])}\n"
    return text


def _places(held):
    text = "".join(map(_place, held[:MOST_PLACES]))
    if left := len(held) - MOST_PLACES:
        text += (
            f"- {many(left, 'more place')}, in check-report.json\n" if left > 0 else ""
        )
    return text


def _advice(step):
    text = ""
    for label, name in (
        ("What is wrong", "why"),
        ("Change to", "replacement"),
        ("Start with", "first_step"),
        ("How to check the change", "check"),
    ):
        if step.get(name):
            text += f"**{label}:** {escape(step[name])}\n\n"
    for example in step.get("examples", ()):
        text += f"**{escape(example['for'])}:** {escape(example['text'])}\n\n"
        if example["code"]:
            text += f"```\n{example['code'].rstrip()}\n```\n\n"
    for label, name in (
        ("What else must change", "also_change"),
        ("Do not", "avoid"),
        *((("Library support", "libraries"),) if not step.get("examples") else ()),
    ):
        if step.get(name):
            text += f"**{label}:**\n\n"
            text += "".join(f"- {escape(line)}\n" for line in step[name]) + "\n"
    return text


def _sources(step):
    if not step["sources"]:
        return ""
    return f"Sources: {', '.join(step['sources'])}, listed at the end.\n"


def _by_question(held):
    text, groups = "", {}
    for item in held:
        groups.setdefault(item["question"], []).append(item)
    for question, some in groups.items():
        text += f"**{escape(question)}**\n\n" if question else ""
        text += f"{_places(some)}\n"
    return text


def _fixes(report):
    groups = _first_group(report)
    if not groups and causes(report, CHECK):
        return ""
    if not groups:
        text = " ".join([next(headline(report)), *PARTLY])
        return f"\n## {HEADINGS[FOUND]}\n\n{text}\n"
    text = ""
    for name, entries in groups:
        text += f"\n## {HEADINGS[name]}\n"
        if name == PROBABLE:
            text += "\nAn input seems to reach a dangerous call. BlackScope can miss a check on the way, so read each way before you change something.\n"
        for number, (step, held) in enumerate(entries, 1):
            level = held[0]["severity"].capitalize()
            text += f"\n### {number}. {level}: {escape(step['title'])}\n\n"
            text += f"**What a stranger could do:** {escape(step['could'])}\n\n"
            text += f"**{many(len(held), 'place')}:**\n\n{_by_question(held)}"
            text += _advice(step) + _sources(step)
    return text


def _asked(report):
    asked = causes(report, CHECK)
    if not asked:
        return ""
    text = f"\n## {HEADINGS[CHECK]}\n\n"
    text += "BlackScope cannot tell alone whether these are right on purpose. Each can be a real weakness.\n"
    for number, (step, held) in enumerate(asked, 1):
        text += f"\n### Question {number}: {escape(step['title'])}\n\n"
        text += _by_question(held)
        text += f"**What a stranger could do if this is a mistake:** {escape(step['could'])}\n\n"
        text += _advice(step) + _sources(step)
    return text


def markdown(report):
    subject = crypto_report.subject(report)
    part = cryptography(report)
    limit = "" if report["complete"] else f" {UNREAD}"
    text = f"""# BlackScope · Private code check

Record {report["record_id"]}, {report["date"]}

Private. This report says where your code may be weak.

## Summary

**Checked:** {escape(subject)}

**Result:** {" ".join(headline(report))}

**Cryptography:** {crypto_report.found(part)}.

**Coverage:** {coverage(report)}{limit}
"""
    if days := compared(report):
        text += f"\n**Packages:** {days}\n"
    if report.get("comparison"):
        text += check_compared.markdown(report)
    text += _fixes(report) + _asked(report)
    text += "\n## Cryptography\n" + crypto_report.body(part)
    known = [item for item in report["items"] if item["answered"]]
    if known:
        text += f"\n## Answered before\n\nA person rejected these in the findings record.\n\n{_places(known)}"
    tests = [i for i in report["items"] if i["test_code"] and not i["answered"]]
    if tests:
        text += f"\n## Weaknesses in test code\n\n{_places(tests)}"
    text += "\n## Not read, or not judged\n\n"
    lines = [*unread(report), *_on_purpose(report)]
    text += "".join(f"- {escape(line)}\n" for line in lines) or "Every file was read.\n"
    text += crypto_report.listed(report)
    text += "\n## Limits\n\n"
    text += "".join(f"- {escape(line)}\n" for line in report["limits"])
    return text + crypto_report.sources(report)


def findings(report):
    """The file for `blackscope findings import`, and how many results did not fit."""
    steps = {step["id"]: step for step in report["recommendations"]}
    names, result, size = _source_ids(report["items"]), [], 0
    for item in report["items"]:
        way = WAY + ", ".join(map(where, item["steps"])) if item["steps"] else ""
        subject = f" ({item['subject']})" if item["subject"] else ""
        advice = [steps[key] for key in item["recommendations"]]
        entry = {
            "source_id": names[item["id"]],
            "title": f"{item['title']}{subject}",
            "category": item["class"],
            "component": item["path"],
            "severity": "informational" if item["test_code"] else item["severity"],
            "description": f"{_described(item)}{way}",
            "evidence": [
                {
                    "reference": f"{item['path']}:{item['line']}:{item['column']}",
                    "kind": "source location",
                }
            ],
            "remediation": "\n".join(
                f"{a['title']}. {a['replacement']}" for a in advice
            ),
        }
        size += len(json.dumps(entry)) + 400
        if len(result) == crypto_report.MAX_FINDINGS or size > crypto_report.MAX_BYTES:
            break
        result.append(entry)
    document, left = crypto_report.findings(
        cryptography(report), crypto_report.MAX_FINDINGS - len(result), size
    )
    left += len(report["items"]) - len(result)
    document["findings"] = result + document["findings"]
    document["source"]["name"] = SOURCE
    return document, left


LEVELS = {"high": "error", "medium": "warning", "low": "note"}
SCORES = {"high": "8.0", "medium": "5.0", "low": "2.0"}


def _location(place, column=None):
    region = {"startLine": place["line"]}
    if column:
        region["startColumn"] = column
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": _address(place["path"])},
            "region": region,
        }
    }


def _address(path):
    from urllib.parse import quote

    return quote(path, safe="/")


def _sarif_result(item, rule, level, text):
    return {
        "ruleId": rule,
        "level": "note" if item["test_code"] else level,
        "message": {"text": text},
        "locations": [_location(item, item["column"])],
        "partialFingerprints": {"blackscope/v1": item["id"]},
    }


def sarif(report):
    """Every result for tools that read SARIF 2.1.0, such as code scanning in CI."""
    rules, results = {}, []
    for item in report["items"]:
        rule = f"{item['class']}/{item['certainty']}"
        rules.setdefault(
            rule,
            {
                "id": rule,
                "shortDescription": {"text": item["title"]},
                "properties": {
                    "security-severity": SCORES[item["severity"]],
                    "tags": [
                        "security",
                        *(f"external/cwe/cwe-{number:03}" for number in item["cwe"]),
                    ],
                },
            },
        )
        asks = item["certainty"] == CHECK
        text = f"{item['what']}. {item['question'] or ''}".strip()
        if item["subject"]:
            text = f"{item['subject']}: {text}"
        level = LEVELS[item["severity"]]
        if asks:
            serious = group(item) == PROBABLE and level != "note"
            level = "warning" if serious else "note"
        result = _sarif_result(item, rule, level, text)
        result["properties"] = {
            "certainty": item["certainty"],
            "group": group(item),
        }
        if item.get("answered"):
            result["suppressions"] = [{"kind": "external", "status": "accepted"}]
        if len(item["steps"]) > 1:
            way = [
                {"location": _location(s) | {"message": {"text": s["what"]}}}
                for s in item["steps"]
            ]
            result["codeFlows"] = [{"threadFlows": [{"locations": way}]}]
        results.append(result)
    for item in report["cryptography"]["items"]:
        names = [n for n in (OUTDATED, VULNERABLE, UNKNOWN) if n in item["classes"]]
        if not names:
            continue
        rule = f"cryptography/{names[0]}"
        meaning = crypto_report.CLASS_TEXT[names[0]]
        rules.setdefault(
            rule,
            {
                "id": rule,
                "shortDescription": {"text": f"Cryptography: {meaning}"},
                "properties": {"tags": ["security", "cryptography"]},
            },
        )
        level = "warning" if names[0] == OUTDATED else "note"
        text = f"{item['algorithm']}: {meaning}. Found as {item['api']}."
        results.append(_sarif_result(item, rule, level, text))
    driver = report["tool"] | {"rules": [rules[name] for name in sorted(rules)]}
    driver["name"] = "BlackScope"
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": driver},
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": line}}
                            for line in unread(report)
                        ],
                    }
                ],
            }
        ],
        "properties": {
            "blackscope/recordId": report["record_id"],
            "blackscope/complete": report["complete"],
        },
    }
