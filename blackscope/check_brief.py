"""Join the fix briefs of both parts of a check. brief.txt is the whole plan."""

from . import check_report, crypto_brief, crypto_report, weakness_brief
from .guidance import many

LINE = "=" * 72
# Many packages need the same work, so the plan explains it only for the first ones.
UPDATES = 5
MOST_FILES = 100


def _head(report, steps):
    text = "FIX PLAN\n\n" + weakness_brief.LIMITS
    text += f"\n{crypto_report.coverage(report)}\n"
    text += "".join(f"- {line}\n" for line in check_report.unread(report))
    if steps:
        text += "\nORDER OF THE WORK\nDo one step, report, and wait before the next.\n"
        text += "".join(
            f"{number}. {title} ({severity})\n"
            for number, (title, severity, _) in enumerate(steps, 1)
        )
        text += "After these comes the cryptography, at the end of this text.\n"
    return text


def briefs(report):
    """Return {file name: text}: the whole plan, and one text for each step."""
    steps = weakness_brief.steps(report)
    part = check_report.cryptography(report)
    crypto = crypto_brief.briefs(part)
    plan = [_head(report, steps)]
    if steps:
        plan.append(weakness_brief.RULES)
    updates = 0
    for number, (title, severity, task) in enumerate(steps, 1):
        name = report["recommendations"][number - 1]["id"]
        if name.startswith(check_report.UPDATE):
            updates += 1
            if updates > UPDATES:
                task = "Work as in the steps for other packages. The places are in the report."
        plan.append(f"===== STEP {number} ({severity}): {title} =====\n\n{task}\n")
    if steps:
        plan.append(weakness_brief.DONE)
        named = {s for one in report["recommendations"] for s in one["sources"]}
        plan.append(crypto_brief.sources(report, named) + "\n")
    if part["recommendations"]:
        count = many(len(part["recommendations"]), "step")
        plan.append(f"{LINE}\nCRYPTOGRAPHY, {count}\n{LINE}\n")
        plan.append(crypto.pop(crypto_brief.PLAN))
    elif not steps:
        plan.append("The check has no recommendation.\n")
    crypto.pop(crypto_brief.PLAN, None)
    single = list(weakness_brief.briefs(report).items())[:MOST_FILES]
    return {crypto_brief.PLAN: "\n".join(plan)} | dict(single) | crypto
