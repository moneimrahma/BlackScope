"""Show a comparison with the last check, on the terminal and in the report."""

import textwrap

from .check_again import (
    GONE,
    NEW,
    OPEN,
    STILL,
    VERSION,
    items,
    left,
    said,
)
from .crypto_catalog import OUTDATED, VULNERABLE
from .crypto_report import CLASS_TEXT, where
from .findings_export import escape
from .guidance import many
from .weakness import CHECK, FOUND, SEVERITIES
from .weakness_recommend import PROBABLE, group

WIDTH = 88
MOST_PLACES, MOST_DECISIONS = 6, 10
MOST = {NEW: 12, STILL: 6, OPEN: 5, GONE: 6}
WORDS = {
    NEW: "new since last time",
    STILL: "still there",
    OPEN: "could not be compared",
    GONE: "gone",
}
TITLES = {
    NEW: "New since last time",
    STILL: "Still there",
    OPEN: "Could not be compared",
    GONE: "Gone",
}
MEANS = {
    NEW: "A change since the last check can have caused these. Look at them first.",
    STILL: "",
    OPEN: "This says neither that they are gone nor that they are still there.",
    GONE: "This scan no longer sees these. That does not show that they are repaired.",
}
KINDS = {
    FOUND: "a problem to fix",
    PROBABLE: "probably a weakness",
    CHECK: "a question",
}
START_OVER = (
    "If you updated BlackScope, a new blackscope check starts the comparison afresh."
)
ANSWERS = (
    "A question stays until the code shows the answer. What your assistant answers does not",
    "close it.",
)
HIDDEN_METHOD = "Cryptography is used, but the scan cannot see which method"
STUCK = (
    "Nothing on this list changed since the last check. Pasting the text again will probably",
    "not help. Your assistant left these places as they are, or could not repair them. The",
    "scan cannot tell which of the two it is. For each one, somebody has to decide:",
)
UNTOUCHED = (
    "Nothing changed. To the scan, the code still looks the same as in the first check.",
    "If your assistant has not worked on the text yet, start there: blackscope paste{}",
    "If it has, somebody has to decide each of these places:",
)
UNSEEN = (
    "{} could not be compared, see above. Look at them yourself, or ask a developer to."
)
IN_TESTS = "{} in test code. The report has all of them."
DECIDE = {
    FOUND: "The code shows this problem. Is there a reason to leave it?",
    "crypto": "Is this used to protect something? Then a developer should look at it.",
}
GO_ON = (
    "What you can do now:",
    "  - Look up what your assistant said about each place. It should name a file and line that",
    "    protects it, or ask you something. Answer its questions, and let it change the code.",
    "  - If you are not sure, show the report to a developer. It says for each place what could",
    "    happen, what to change and when it may stay as it is:",
    "    {}",
    "  - If there is a good reason for every place, you can stop here. They stay on this list,",
    "    because an answer changes no code. BlackScope did not check the reasons, and it misses",
    "    other weaknesses.",
    "After the next change of the code: blackscope again{} --confirm-permission",
)
QUIET = (
    "Nothing that this scan can see is left open.",
    "That does not show that your app is safe. BlackScope misses weaknesses. In our own test",
    "with three small apps, 23 of 93 planted weaknesses were still open when everything it had",
    "reported was repaired. It often misses, for example:",
    "  - a record that is not tied to its owner, so that others can read or change it",
    "  - a missing check of the sign-in or the role",
    "  - a price or an amount that the browser sends, and private data in answers and logs",
    "Check yourself who may read and change each record, and try your app as two different users.",
)


def _rank(item):
    crypto = "classes" in item
    level = SEVERITIES.index(item["severity"]) if not crypto else 0
    return item["test_code"], crypto, level


def _label(item):
    """(severity or CRYPTO, title, what kind of result it is)"""
    if "classes" in item:
        if not {OUTDATED, VULNERABLE} & {*item["classes"]}:
            return "CRYPTO", HIDDEN_METHOD, None
        name = next(n for n in (OUTDATED, VULNERABLE) if n in item["classes"])
        return "CRYPTO", f"{item['algorithm']}: {CLASS_TEXT[name]}", None
    subject = f" ({item['subject']})" if item["subject"] else ""
    return item["severity"].upper(), f"{item['title']}{subject}", KINDS[group(item)]


def _by_id(report):
    return {item["id"]: item for item in items(report)}


def _entries(report, name):
    """[(result, sentences about it)] of one group, the most serious first."""
    known, found = _by_id(report), []
    for entry in report["comparison"][name]:
        lines = [said(note) for note in entry.get("notes", ())]
        item = known.get(entry["id"]) if "id" in entry else entry.get("item")
        if why := entry.get("reason"):
            at = f": {why['path']}" if why["path"] else ""
            seen = "Seen now, but it may be older. " if "item" not in entry else ""
            lines.append(f"{seen}{why['text']}{at}.")
        if was := entry.get("was"):
            if where(was) != where(item):
                lines.insert(0, f"Last time at {where(was)}.")
        found.append((item, lines))
    return sorted(found, key=lambda pair: _rank(pair[0]))


def _wrapped(text):
    return textwrap.wrap(
        text,
        WIDTH,
        initial_indent=" " * 10,
        subsequent_indent=" " * 10,
        break_long_words=False,
        break_on_hyphens=False,
    )


def _shown(report, name):
    for item, lines in _entries(report, name):
        level, title, kind = _label(item)
        kind = f", {kind}" if kind else ""
        test = ", in test code" if item["test_code"] else ""
        yield [
            f"  {level:<6}  {title}",
            f"{'':10}{where(item)}{kind}{test}",
            *(part for line in lines for part in _wrapped(line)),
        ]


def _shown_gone(report):
    for entry in report["comparison"][GONE]:
        subject = f" ({entry['subject']})" if entry["subject"] else ""
        now = f" It is {entry['now']} now." if entry["now"] else ""
        yield [
            f"  {entry['title']}{subject}",
            f"    {where(entry)}  {entry['text']}{now}",
        ]


def terminal(report):
    compared = report["comparison"]
    day = compared["date"]
    yield ""
    yield (
        f"Compared with the last check, of {day[:10]} {day[11:16]} UTC:",
        "bold",
    )
    for name, count in ((n, compared["counts"][n]) for n in WORDS):
        style = {NEW: "red", OPEN: "yellow"}.get(name) if count else None
        yield f"  {count:>4}  {WORDS[name]}", style
    for line in compared["remarks"]:
        yield from textwrap.wrap(f"Note: {line}", WIDTH)
    for name in WORDS:
        blocks = [*(_shown_gone(report) if name == GONE else _shown(report, name))]
        if name == STILL and stuck(report):
            # All are listed at the end. Here are those with something to say about them.
            blocks = [block for block in blocks if len(block) > 2]
        if not blocks:
            continue
        yield ""
        yield f"{TITLES[name]}:", "bold"
        if MEANS[name]:
            yield f"  {MEANS[name]}"
        for block in blocks[: MOST[name]]:
            yield from block
        if (more := len(blocks) - MOST[name]) > 0:
            yield f"  And {many(more, 'more result')}. The report has all of them, its path is below."
    if any(e["reason"]["text"] == VERSION for e in compared[OPEN]):
        yield f"  {START_OVER}"


def unmoved(report):
    """Whether every result is as it was. Records from before this was kept do not say it."""
    return report["comparison"].get("nothing_moved", False)


def stuck(report):
    """Whether another round with the same text would probably change nothing."""
    compared = report["comparison"]
    return unmoved(report) and bool(left(report)[0] or compared[OPEN])


def decisions(report):
    """[(severity or CRYPTO, what a person has to decide, results)], the worst first."""
    found, (now, _, later) = {}, left(report)
    for item in sorted([*now, *later], key=_rank):
        level, title, _ = _label(item)
        if "classes" in item:
            ask = f"{title}. {DECIDE['crypto']}"
        else:
            question = item["question"] or DECIDE[FOUND]
            ask = f"{item['title']}. {question}"
        found.setdefault((level, ask), []).append(item)
    return [(*key, held) for key, held in found.items()]


def _decide(report):
    found = decisions(report)
    for number, (level, ask, held) in enumerate(found[:MOST_DECISIONS], 1):
        yield from textwrap.wrap(
            f"{number}. {level}: {ask}",
            WIDTH,
            initial_indent="  ",
            subsequent_indent="     ",
        )
        places = list(dict.fromkeys(map(where, held)))
        more = len(places) - MOST_PLACES
        text = ", ".join(places[:MOST_PLACES])
        yield f"     {text}" + (f" and {many(more, 'more place')}" if more > 0 else "")
    if (more := len(found) - MOST_DECISIONS) > 0:
        yield f"  And {many(more, 'more question')}. The report has all of them."
    if tests := left(report)[1]:
        yield f"  - {IN_TESTS.format(many(len(tests), 'result'))}"
    if waiting := report["comparison"]["counts"][OPEN]:
        yield f"  - {UNSEEN.format(many(waiting, 'result'))}"


def end_of_loop(report, name, project, path):
    """What to say in place of the next step if nothing moved.

    name and project: what paste and again need to be about this check. path: the report.
    """
    first, *rest = STUCK if report["comparison"]["code_changed"] else UNTOUCHED
    yield ""
    yield first, "bold"
    yield from (line.format(name) for line in rest)
    yield from _decide(report)
    yield ""
    first, *rest, last = GO_ON
    yield first, "bold"
    yield from (line.format(path) for line in rest)
    yield last.format(project)


def nothing_left(report):
    """What to say if there is no work for today. Empty if there is some."""
    now, tests, later = left(report)
    if now or report["comparison"][OPEN]:
        return []
    if not tests and not later:
        first, *rest = QUIET
        if report["complete"]:
            return [first, *rest]
        start = "Nothing is left open in what this scan read, but it did not read everything."
        return [start, *rest]
    lines = ["Nothing that this scan can see is left open in your app, except:"]
    if tests:
        lines.append(f"  - {many(len(tests), 'place')} in test code")
    if later:
        have = "use" if len(later) != 1 else "uses"
        lines.append(
            f"  - {many(len(later), 'place')} that {have} cryptography that only a large quantum computer"
        )
        lines.append("    could break, or whose algorithm is not visible")
    return [*lines, *QUIET[1:]]


def asks(report):
    """Whether questions are left, which only a change of the code can end."""
    now, *_ = left(report)
    return any("classes" not in i and group(i) == CHECK for i in now)


def markdown(report):
    compared = report["comparison"]
    text = f"\n## Compared with the last check\n\nThe last check is {compared['earlier']}, {compared['date']}.\n\n"
    for name, word in WORDS.items():
        text += f"- **{compared['counts'][name]}** {word}\n"
    for line in compared["remarks"]:
        text += f"\n{escape(line)}\n"
    for name in WORDS:
        if not compared[name]:
            continue
        text += f"\n### {TITLES[name]}\n\n"
        text += f"{MEANS[name]}\n\n" if MEANS[name] else ""
        if name == GONE:
            for entry in compared[name]:
                subject = f" ({entry['subject']})" if entry["subject"] else ""
                now = f" It is {entry['now']} now." if entry["now"] else ""
                text += f"- {escape(entry['title'] + subject)}: {escape(where(entry))}. {escape(entry['text'] + now)} ({entry['id']})\n"
            continue
        for item, lines in _entries(report, name):
            level, title, kind = _label(item)
            words = [level.capitalize(), *([kind] if kind else [])]
            words += ["in test code"] if item["test_code"] else []
            text += f"- {escape(title)}: {escape(where(item))}. {', '.join(words)}. {escape(' '.join(lines))} ({item['id']})\n"
    if stuck(report):
        first, *_ = STUCK if compared["code_changed"] else UNTOUCHED
        text += f"\n### What has to be decided\n\n{first}\n\n"
        for level, ask, held in decisions(report):
            places = ", ".join(dict.fromkeys(map(where, held)))
            text += f"- {escape(ask)} {level.capitalize()}. {escape(places)}\n"
        if tests := left(report)[1]:
            text += f"- {IN_TESTS.format(many(len(tests), 'result'))}\n"
        if waiting := compared["counts"][OPEN]:
            text += f"- {UNSEEN.format(many(waiting, 'result'))}\n"
    if ending := nothing_left(report):
        text += f"\n{escape(' '.join(line.strip() for line in ending))}\n"
    return text
