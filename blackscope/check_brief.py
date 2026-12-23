"""Write the text to paste into a coding assistant, and the fix briefs of a check.

brief.txt is that one text: the whole work, its rules and its end. The others hold one
step each. Everything from the scanned code goes through weakness_brief and crypto_brief,
which show a name only if it looks like an ordinary one.
"""

from . import (
    check_again,
    check_report,
    crypto_brief,
    weakness_brief,
    weakness_recommend,
)
from .guidance import many
from .weakness import CHECK, FOUND, SEVERITIES
from .weakness_recommend import PROBABLE, group

LINE = "=" * 72
# Many packages need the same work, so the plan explains it only for the first ones.
UPDATES = 5
MOST_FILES = 100
MOST_OPEN = 50
AGAIN = "blackscope again --confirm-permission"

TASK = """\
YOUR TASK

Fix everything that this text lists, in the project that is open here, from the first step
to the last. Do not wait between the steps.

- PROBLEMS: the code shows them. Repair every place.
- PROBABLE WEAKNESSES: first follow the way that is named at the place, line by line. If
  something on it already stops a harmful input, leave the place as it is and name the file
  and line that stops it. If nothing does, or if you are not sure, repair it.
- OPEN QUESTIONS: look for the answer in the code. Give it with the file and line where you
  found it. If there is no protection, repair the place.
- Some changes need a yes from the user first. The rules below name them, and they come before
  "repair". Leave these places as they are, go on with the others, and ask everything together
  at the end. Where a rule says stop or wait, it means that place only. Use plain words,
  because the user may not know about security, and say what you advise.
- One of these rules is about who may see or change something, "if the code does not already
  say it". If the routes beside a place ask for the sign-in, the code says it: add the same
  check and name it in your report. Which user may see which record is a question for the user,
  unless the code says that too.
- If the tests of the project do not run, say so, and test what you change in another way. What
  you cannot do from the code, such as reading the logs of the running app, goes on the list
  for the user. So does every change that could stop the running app: name it first.

WHAT MUST NOT HAPPEN

- Do not delete, skip or weaken a test or a check. If a test expects the unsafe behavior, say
  so and ask.
- Do not hide anything from the next scan. Do not exclude, move, rename or split code, and do
  not mark it as generated, as a test or as code of somebody else, so that a place is no
  longer reported.
- Do not make up a repair. Use no function, setting or version that you did not find in the
  installed package or its documentation. If an example needs a value that the project does not
  have, such as its own address, ask for it. Do not call a place repaired if you did not
  change and test it. If you do not know how, say so.
- An explanation closes nothing. Either the code changes, or you name the file and line of
  the protection that is already there.
"""
DONE = f"""\
WHEN EVERYTHING IS DONE

Search the project for the same mistakes at places that are not in the list. Run all tests
of the project once more. Then report to the user:

- each place by its ID: repaired and how, already protected and by which file and line, or
  waiting for an answer
- which tests you ran and what they showed, and what was not tested
- your questions to the user, and what the user must do outside the code

End your report with this, word for word:

    Now scan again, in a terminal:

        {AGAIN}

    It shows what is gone, what is still there and what is new. A result that is gone is
    not proven to be repaired.

Do not run that command yourself. With it, the user states that this code may be reviewed.
Do not say that the project is safe now. Neither you nor the scan can know that.
"""
PARTS = {
    FOUND: ("PROBLEMS", "The code shows each of these. Repair every place."),
    PROBABLE: (
        "PROBABLE WEAKNESSES",
        "Follow the way of each place first, then repair it if nothing stops the input.",
    ),
    CHECK: (
        "OPEN QUESTIONS",
        "Answer each one with a file and line of the code. Repair what has no protection.",
    ),
}
CRYPTOGRAPHY = """\
Do these last. They have rules of their own, and most need a yes from the user first. Ask for
it together with your other questions.
"""
OPEN = """\
An earlier scan reported these places. The last scan could not look at them in the same way,
so they may still be there. Look at each place yourself, and repair it if it is still open. If
a file has broken syntax or cannot be read, repair that first.
"""


def _heading(title, text):
    return f"{LINE}\n{title}\n{LINE}\n\n{text}"


def _parts(report):
    """[(part, [(recommendation with its results of this part, number of its file)])]"""
    items = {item["id"]: item for item in report["items"]}
    result = []
    for name in PARTS:
        steps = []
        for number, one in enumerate(weakness_brief.weaknesses(report), 1):
            held = [items[key] for key in one["items"] if group(items[key]) == name]
            if held:
                worst = min(held, key=lambda i: SEVERITIES.index(i["severity"]))
                some = one | {
                    "items": [item["id"] for item in held],
                    "found": weakness_recommend.found(held),
                    "severity": worst["severity"],
                    "severity_reason": worst["severity_reason"],
                }
                steps.append((some, number))
        steps.sort(key=lambda step: SEVERITIES.index(step[0]["severity"]))
        if steps:
            result.append((name, steps))
    return result


def _head(report, parts, crypto):
    text = "FIX PLAN\n\n" + weakness_brief.LIMITS
    text += f"\n{check_report.coverage(report)}\n"
    text += "".join(f"- {line}\n" for line in check_report.unread(report))
    if not parts and not crypto and not _open(report):
        return text
    text += f"\n{TASK}\nORDER OF THE WORK\n\n"
    text += "The user has each step as a file of its own too. You do not need these files.\n"
    count = 0
    for name, steps in parts:
        text += f"\n{PARTS[name][0]}\n"
        for one, number in steps:
            count += 1
            text += f"{count}. {one['title']} ({one['severity']})"
            text += f", brief-{one['id']}.txt\n" if number <= MOST_FILES else "\n"
    if crypto:
        text += (
            f"\nCRYPTOGRAPHY\n{many(len(crypto), 'step')}, at the end of this text.\n"
        )
    if held := _open(report):
        text += f"\nNOT COMPARED\n{many(len(held), 'place')} from an earlier scan, after everything else.\n"
    return text


def _open(report):
    """Results of earlier scans that the last one could not look at again."""
    compared = report.get("comparison") or {}
    return [e for e in compared.get(check_again.OPEN, ()) if "item" in e]


def _not_compared(report):
    held, lines = _open(report), [crypto_brief.BEGIN]
    for entry in held[:MOST_OPEN]:
        item, why = entry["item"], entry["reason"]
        path = weakness_brief.named(item["path"])
        what = item.get("what") or f"{item['algorithm']}, {item['api']}"
        lines.append(f"{item['id']}  {path}  line {item['line']}  {what}")
        at = f": {weakness_brief.named(why['path'])}" if why["path"] else ""
        lines.append(f"    Why it was not compared: {why['text']}{at}")
    lines.append(crypto_brief.END)
    if len(held) > MOST_OPEN:
        lines.append(f"{len(held) - MOST_OPEN} more are in the report.")
    return _heading("NOT COMPARED", OPEN) + "\nPLACES\n" + "\n".join(lines) + "\n"


def _plan(report):
    parts = _parts(report)
    part = check_report.cryptography(report)
    crypto = crypto_brief.steps(part)
    compared = report.get("comparison") or {}
    new = {entry["id"] for entry in compared.get(check_again.NEW, ())}
    plan = [_head(report, parts, crypto)]
    if parts:
        plan.append(weakness_brief.RULES)
    count = updates = 0
    done = {}
    for name, steps in parts:
        plan.append(_heading(*PARTS[name]) + "\n")
        for one, _ in steps:
            count += 1
            places = weakness_brief.places(one, report, new)
            if one["id"] in done:
                task = f"Work as in STEP {done[one['id']]}. These are its other places.\n\n{places}"
            elif one["id"].startswith(check_report.UPDATE) and updates >= UPDATES:
                task = f"Work as in the steps for other packages.\n\n{places}"
            else:
                updates += one["id"].startswith(check_report.UPDATE)
                task = weakness_brief.task(one, report, new)
                done[one["id"]] = count
            plan.append(
                f"===== STEP {count} ({one['severity']}): {one['title']} =====\n\n{task}\n"
            )
    if crypto:
        steps = many(len(crypto), "step")
        plan.append(_heading(f"CRYPTOGRAPHY, {steps}", CRYPTOGRAPHY))
        plan.append(crypto_brief.RULES)
        for number, (title, task) in enumerate(crypto, 1):
            plan.append(f"===== CRYPTOGRAPHY STEP {number}: {title} =====\n\n{task}\n")
    if _open(report):
        plan.append(_not_compared(report))
    if not parts and not crypto and not _open(report):
        return "\n".join([*plan, "The check has no recommendation.\n"])
    named = {s for one in report["recommendations"] for s in one["sources"]}
    named |= {s for one in part["recommendations"] for s in one["sources"]}
    if named:
        plan.append(crypto_brief.sources(report, named) + "\n")
    return "\n".join([*plan, DONE])


def briefs(report):
    """Return {file name: text}: the text to paste, and one text for each step."""
    crypto = crypto_brief.briefs(check_report.cryptography(report))
    crypto.pop(crypto_brief.PLAN)
    single = list(weakness_brief.briefs(report).items())[:MOST_FILES]
    return {crypto_brief.PLAN: _plan(report)} | dict(single) | crypto
