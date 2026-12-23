import signal

if __name__ == "__main__":
    # Until stoppable() takes over, Ctrl-C ends the program without a traceback.
    signal.signal(signal.SIGINT, signal.SIG_DFL)

import difflib
import os
import sys
import traceback

from . import (
    check,
    console,
    crypto_cli,
    dependency_data,
    doctor,
    errors,
    findings_cli,
    local_chat,
    recovery,
    retention,
    status,
    stopping,
    workflow,
)
from .advisory import explain
from .policy import Denied, encode, require
from .storage import WRITTEN

# Command groups from other modules, one line each: (heading, name, register).
# register(commands) adds its parser and calls set_defaults(run=function(args)).
# A record ID argument must be called id, so that refusals and hints can use it.
EXTENSIONS = (
    ("Check your own code", "check", check.register),
    ("Check your own code", "paste", check.register_paste),
    ("Check your own code", "again", check.register_again),
    ("Check your own code", "show", check.register_show),
    ("Check your own code", "crypto", crypto_cli.register),
    ("Check your own code", "advisories", dependency_data.register),
    ("Track findings from elsewhere", "findings", findings_cli.register),
)


def show(data):
    console.result(encode(data).decode())


def run_doctor(args):
    report = doctor.examine()
    if args.json:
        show(report)
    else:
        console.styled(doctor.render(report))
    return 0 if all(c["passed"] for c in report["checks"]) else 1


def run_rehearse(args):
    from .rehearsal import run

    changes = run(
        approve_outline=args.approve_synthetic_outline, progress=console.progress
    )
    if not console.terminal(sys.stdout):
        show(changes)
    console.message("Synthetic lab only. Workers stopped; nothing published.")
    for stage in ("before", "after"):
        console.message(f"{stage}: ~/.blackscope/{changes[stage]}/report.md")
    if args.approve_synthetic_outline:
        console.message(
            f"Synthetic draft: ~/.blackscope/{changes['before']}/education.md"
        )
    if console.terminal(sys.stdout):
        console.result(
            f"See what changed: blackscope compare {changes['before']} {changes['after']}"
        )


def run_init(args):
    if args.delete_by is not None:
        require(args.demo, "Custom deadline requires --demo")
        require(len(args.delete_by) == 1)
    if args.live_authorization is not None:
        key = workflow.initialize(args.live_authorization, live=True)
    else:
        key = workflow.initialize(
            args.authorization,
            delete_by=args.delete_by[0] if args.delete_by else None,
        )
    args.created = key
    console.result(key)


def run_validate(args):
    _, context = workflow.validate(args.id)
    console.result(
        {
            "https": "Authorization valid for one HTTPS resource.",
            "lab": "Authorization valid only for the isolated exercise.",
            "scan": "Authorization valid for keeping one code scan. It permits no request.",
            "check": "Authorization valid for keeping one code scan. It permits no request.",
            "findings": "Authorization valid for holding imported findings. It permits no review or request.",
        }.get(context["source"], "Authorization valid for offline review.")
    )


def run_assess(args):
    workflow.assess(args.id, args.snapshot)
    console.result("Offline snapshot checked. Private evidence recorded.")


def run_collect(args):
    console.progress(
        "Checking permission, then making the one permitted request (up to 10 seconds)"
    )
    workflow.collect_once(args.id, confirmed=args.confirm_https)
    console.result("Private HTTPS metadata recorded.")


def run_review(args):
    result = workflow.review(args.id, mock=args.mock)[2]
    console.message(f"{result['summary']} {result['limitations']}")
    for finding in result["findings"]:
        console.message(
            f"{finding['rule']}: {finding['severity']} severity, {finding['confidence']} confidence"
        )
    show(result)


def run_compare(args):
    show(workflow.compare(args.id, args.after))


def run_explain(args):
    _, context, result = workflow.review(args.id)

    def current():
        require(
            workflow.validate(args.id)[1] == context,
            "Authorization changed during explanation",
        )

    delivery = local_chat.Delivery()
    with delivery.told():
        if args.provider == "local":
            from .interpretation import interpret

            if args.response is not None:
                raise Denied("Response files require manual exchange")
            advice = interpret(
                result,
                args.rule,
                consent=args.confirm_local,
                current=current,
                delivery=delivery,
            )
        else:
            if args.confirm_local:
                raise Denied("Local consent requires the local provider")
            advice = explain(result, args.rule, args.response)
        output = encode(advice).decode()
        current()
        stopping.check()
    console.result(output)


def run_report(args):
    console.result(workflow.write_report(args.id))
    console.message(
        f"Private reports: ~/.blackscope/{args.id}/report.md and report.json"
    )


def run_approve(args):
    workflow.approve(
        args.id,
        args.rule,
        args.report_sha256,
        after=args.after,
        after_sha256=args.after_sha256,
        **{name: getattr(args, name) for name in workflow.ATTESTATIONS},
    )
    console.result("Local education.md saved. Nothing published.")


def run_status(args):
    view = status.survey(args.id)
    if args.json:
        show(view)
    else:
        console.styled(status.render(view))


def run_recover(args):
    if args.confirm is None:
        with recovery.activity(alone=True):
            plan = recovery.plan(args.id)
        if plan is None:
            console.result("Nothing to recover. This record was not interrupted.")
            return
        text = f"Found:  {plan.happened}\nAction: {plan.effect}\n"
        if plan.spare:
            text += f"Removes temporary files: {', '.join(plan.spare)}\nBlackScope names its own unfinished files this way. If one is yours, move it out first.\n"
        if plan.irreversible:
            text += f"Permanently removes: {', '.join(plan.irreversible)}\n"
        console.result(
            f"{text}Nothing has been changed yet. To go ahead:\n"
            f"  blackscope recover {args.id} --confirm {plan.code}"
        )
        return
    done = recovery.recover(args.id, args.confirm)
    removed = "unfinished" if done.irreversible else "empty"
    console.result(
        f"Recovered. The {removed} record was removed."
        if done.drop_folder
        else "Recovered."
    )


def run_revoke(args):
    workflow.revoke(args.id)
    console.result("Local authorization revoked.")


def _accepted(args):
    return "".join(
        f" --{name}" for name in ("unverified", "unidentified") if getattr(args, name)
    )


def run_retention(args):
    summary = retention.inspect(
        args.id,
        accept_unverified=args.unverified,
        accept_unidentified=args.unidentified,
    )
    if not summary["verified"]:
        named = (
            f"This record's ID is in: {', '.join(summary['named_by'])}. No other record ID was found."
            if summary["identified"]
            else "Nothing in the folder says which record this is, so it may be another one. Look at every listed file yourself."
        )
        console.message(
            f"This version cannot check the content of this record. It checked only the file names and that each file is private and yours. {named} Deleting it needs {_accepted(args).strip()} again."
        )
    show(summary)


def run_delete(args):
    require(
        len(args.confirm_delete) == len(args.inventory_sha256) == 1,
        "Repeat the exact record ID",
    )
    retention.delete(
        args.id,
        args.confirm_delete[0],
        args.inventory_sha256[0],
        accept_unverified=args.unverified,
        accept_unidentified=args.unidentified,
    )
    console.result(
        "Record files deleted. The ID stays reserved. This is not secure erasure."
    )


GROUPS = (
    ("Start here, with fictional data only", ("doctor", "rehearse")),
    ("Set up a record", ("init", "validate")),
    ("Record evidence, once per record", ("assess", "collect")),
    ("Read the result", ("review", "report", "compare", "explain")),
    ("Share one lesson, only with separate consent", ("approve",)),
    (
        "Look after your records",
        ("status", "recover", "revoke", "retention", "delete"),
    ),
)

# name: (function, one-line summary, example, more help)
COMMANDS = {
    "doctor": (
        run_doctor,
        "check that this computer can run BlackScope",
        "blackscope doctor",
        "Checks Python, OpenSSL, isolation, home folder permissions and free space. Changes nothing and uses no network.",
    ),
    "rehearse": (
        run_rehearse,
        "review a fictional application twice, start to finish",
        "blackscope rehearse",
        "Works on Linux with x86-64 only. Runs two isolated synthetic HTTPS reviews on this computer and prints their comparison as JSON.",
    ),
    "init": (
        run_init,
        "start a private record and print its ID",
        "blackscope init --demo",
        "Checks the permission, stores a private copy and prints the new record ID.",
    ),
    "validate": (
        run_validate,
        "check that permission for a record still stands",
        "blackscope validate ID",
        "Checks the stored permission only. It cannot confirm who gave it.",
    ),
    "assess": (
        run_assess,
        "record controls from an offline snapshot",
        "blackscope assess ID --snapshot FILE",
        "Uses no network. A demo record takes no snapshot file.",
    ),
    "collect": (
        run_collect,
        "make the one permitted HTTPS request",
        "blackscope collect ID --confirm-https",
        "Works on Linux with x86-64 only. Contacts a real host. The attempt is used up before the request, even if it fails, and is never repeated.",
    ),
    "review": (
        run_review,
        "show the observations as JSON",
        "blackscope review ID",
        "Writes nothing. Prints the same content that report saves.",
    ),
    "report": (
        run_report,
        "write the private report once and print its fingerprint",
        "blackscope report ID",
        "Saves report.md for people and report.json for tools in the private record.",
    ),
    "compare": (
        run_compare,
        "compare an earlier and a later record",
        "blackscope compare EARLIER_ID LATER_ID",
        "Both permissions must still stand and match. A change is not proof of a fix.",
    ),
    "explain": (
        run_explain,
        "choose a fixed explanation for one gap",
        "blackscope explain ID --provider exchange --rule RULE",
        "Manual exchange accepts any recorded negative observation and sends nothing. Local selection requires a negative hardening recommendation and separate permission.",
    ),
    "approve": (
        run_approve,
        "record consent and save one local teaching draft",
        "blackscope approve ID --rule RULE --report-sha256 SHA256 \\\n"
        "    --founder-notified --acknowledged --remediation-confirmed --publication-approved",
        "Confirm only what really happened. Saves education.md in the record. Nothing is published.",
    ),
    "status": (
        run_status,
        "list records, where each one stands and what to do next",
        "blackscope status",
        "Changes nothing. Names, addresses and findings are left out. --json gives the same facts to scripts.",
    ),
    "recover": (
        run_recover,
        "settle a record after an interrupted command",
        "blackscope recover ID",
        "First shows what it found and what it would do. Repeat with --confirm CODE to go ahead. It never restores a used request or reverses a withdrawal.",
    ),
    "revoke": (
        run_revoke,
        "withdraw permission for a record, for good",
        "blackscope revoke ID",
        "Blocks every further use except inspection and deletion. Deletes nothing.",
    ),
    "retention": (
        run_retention,
        "show what is stored for a record and when to delete it",
        "blackscope retention ID",
        "Prints file names, the deadline and an inventory fingerprint as JSON.",
    ),
    "delete": (
        run_delete,
        "delete the files of one inspected record",
        "blackscope delete ID --confirm-delete ID --inventory-sha256 SHA256",
        "Run retention first and copy its inventory_sha256. The ID stays reserved. This is not secure erasure.",
    ),
}


def arguments(name, command):
    add = command.add_argument
    if name not in ("doctor", "rehearse", "init"):
        if name == "status":
            add("id", nargs="?", help="show only this record")
        else:
            add("id", help="record ID from init or status")
    if name in ("doctor", "status"):
        add("--json", action="store_true", help="print JSON for scripts")
    match name:
        case "rehearse":
            add(
                "--approve-synthetic-outline",
                action="store_true",
                help="simulate consent and save one synthetic local draft",
            )
        case "init":
            inputs = command.add_mutually_exclusive_group(required=True)
            inputs.add_argument(
                "--demo", action="store_true", help="synthetic example only"
            )
            inputs.add_argument(
                "--authorization",
                metavar="FILE",
                help="private 0600 JSON for offline review",
            )
            inputs.add_argument(
                "--live-authorization",
                metavar="FILE",
                help="separate single-resource HTTPS authorization",
            )
            add(
                "--delete-by",
                metavar="TIME",
                action="append",
                help="shorten demo expiry (UTC YYYY-MM-DDTHH:MM:SSZ); manual deletion only",
            )
        case "assess":
            add(
                "--snapshot",
                metavar="FILE",
                help="private 0600 JSON; omit only for a demo",
            )
        case "collect":
            add(
                "--confirm-https",
                action="store_true",
                required=True,
                help="consume the one authorized HTTPS attempt",
            )
        case "review":
            add(
                "--mock",
                action="store_true",
                help="exercise the inert interpretation contract",
            )
        case "compare":
            add("after", help="later record ID")
        case "explain":
            add("--provider", choices=["exchange", "local"], required=True)
            add(
                "--confirm-local",
                action="store_true",
                help=(
                    "attest you have separate permission to send one rule, negative "
                    "observation and choices to the offline service at "
                    "~/.blackscope-inference/chat.sock; a private grant alone "
                    "does not give that permission"
                ),
            )
            add("--rule", required=True, help="rule name shown by review")
            add(
                "--response",
                metavar="FILE",
                help="private 0600 JSON; omit to show request",
            )
        case "approve":
            add("--rule", required=True, help="rule name shown by review")
            add(
                "--report-sha256",
                required=True,
                metavar="SHA256",
                help="fingerprint of the report you read",
            )
            add("--after", metavar="ID", help="also approve comparison with this ID")
            add(
                "--after-sha256",
                metavar="SHA256",
                help="reviewed follow-up report fingerprint",
            )
            for flag, help_text in zip(
                workflow.ATTESTATIONS,
                (
                    "the founder was told privately",
                    "the founder acknowledged it",
                    "a person confirmed the change",
                    "separate permission to share this one topic",
                ),
                strict=True,
            ):
                add(
                    "--" + flag.replace("_", "-"),
                    action="store_true",
                    required=True,
                    help=help_text,
                )
        case "recover":
            add("--confirm", metavar="CODE", help="code shown with the current plan")
        case "retention":
            add(
                "--unverified",
                action="store_true",
                help="also accept a record whose content this version cannot check",
            )
            add(
                "--unidentified",
                action="store_true",
                help="with --unverified: also accept files that do not say which record they are",
            )
        case "delete":
            add(
                "--unverified",
                action="store_true",
                help="confirm deletion although the content cannot be checked",
            )
            add(
                "--unidentified",
                action="store_true",
                help="with --unverified: confirm deletion although no file says which record it is",
            )
            add(
                "--confirm-delete",
                metavar="ID",
                action="append",
                required=True,
                help="type the record ID again",
            )
            add(
                "--inventory-sha256",
                metavar="SHA256",
                action="append",
                required=True,
                help="inventory_sha256 from retention",
            )


def parse(argv):
    parser = console.Parser(prog="blackscope", allow_abbrev=False)
    parser.add_argument(
        "--version", action="version", version=f"blackscope {doctor.version()}"
    )
    commands = parser.add_subparsers(
        dest="command", required=True, parser_class=console.Parser
    )
    for name, (run, summary, example, details) in COMMANDS.items():
        command = console.add_command(commands, name, summary, example, details)
        command.set_defaults(run=run)
        arguments(name, command)
    for _, _, register in EXTENSIONS:
        register(commands)
    extensions = {}
    for title, name, _ in EXTENSIONS:
        extensions.setdefault(title, []).append(name)
    own = extensions.pop("Check your own code", [])
    parser.overview = console.Overview(
        "BlackScope: private review of your code, settings and findings",
        [("Check your own code", own), *GROUPS, *extensions.items()],
        commands.choices,
        "ID is the 32-character record ID that init prints. status lists them.\n"
        "Nothing contacts a network except collect, advisories update, and check and again\n"
        "for a repository address. Each needs its own confirmation first.\n"
        "More on one command: blackscope COMMAND --help\n",
    )
    return parser.parse_args(argv)


def suggestion(argv):
    """Name a close command. The typed text itself is never repeated."""
    words = [word for word in argv if not word.startswith("-")]
    names, prefix = [*COMMANDS, *(name for _, name, _ in EXTENSIONS)], ""
    groups = {
        "findings": findings_cli.COMMANDS,
        "crypto": crypto_cli.COMMANDS,
        "advisories": dependency_data.COMMANDS,
    }
    if words[:1] and words[0] in groups:
        prefix = f"{words[0]} "
        words, names = words[1:], groups[words[0]]
    if words and words[0] not in names:
        near = difflib.get_close_matches(words[0], names, n=1)
        return prefix + near[0] if near else None
    return None


def hint(args):
    """Suggest one next step, for a person at a terminal only."""
    key = getattr(args, "created", None) or getattr(args, "id", None)
    if not console.terminal(sys.stderr):
        return
    if args.command in (
        "doctor",
        "status",
        "explain",
        "compare",
        "check",
        "again",
        "paste",
        "show",
        "crypto",
    ):
        return
    if getattr(args, "action", None) in findings_cli.NO_HINT:
        return
    if args.command == "recover" and args.confirm is None:
        return
    if args.command == "retention":
        text = f"blackscope delete {key} --confirm-delete ID --inventory-sha256 SHA256{_accepted(args)} (only if you may discard every listed file)"
    elif key is None:
        text = "blackscope status (lists both exercise records)"
    else:
        try:
            steps = status.describe(key)["next"]
        except (Denied, OSError):
            return
        if not steps:
            return
        text = f"{steps[0]['command']} ({steps[0]['why']})"
    console.message(f"Next: {text}", "dim")


def refuse(title, lines, label="Denied"):
    console.message(f"{label}: {title}", "red")
    for line in lines:
        console.message(f"  {line}")


def execute(args):
    if args.command in ("status", "doctor", "recover"):
        return args.run(args) or 0
    with recovery.activity(
        create=args.command in ("init", "rehearse", "check")
        or (args.command, getattr(args, "action", None)) == ("crypto", "scan")
    ):
        return args.run(args) or 0


def main(argv=None):
    args = before = code = problem = None
    WRITTEN.clear()
    with stopping.stoppable() as stop:
        try:
            try:
                stop.open()
                args = parse(argv)
                before = errors.snapshot(getattr(args, "id", None))
                code = execute(args)
                stopping.check()
                if not code:
                    hint(args)
                stop.closed = True
            except (Exception, KeyboardInterrupt) as error:
                problem = error
                stop.closed = True
        except KeyboardInterrupt as error:
            # A signal came while the lines above were dealing with another problem.
            problem = error
            stop.closed = True
        if problem or stop.received:
            return failed(args, argv, problem, before, stop)
    # The last moment for a signal is while the old handlers are put back.
    return failed(args, argv, None, before, stop) if stop.received else code


def interrupted(args, before, stop):
    lines = [] if args is None else errors.changes(args, before)
    title = "the command was stopped before it finished"
    if stop.delivered or stop.finished and WRITTEN:
        title = "the command was told to stop, but its work was already complete"
        if not stop.delivered:
            lines.append("Its result may not have been shown.")
    lines.append("Next: blackscope status (shows what to do now)")
    refuse(title, lines, "Interrupted")
    return 128 + (stop.received[0] if stop.received else signal.SIGINT)


def failed(args, argv, error, before, stop):
    if stop.received or isinstance(error, KeyboardInterrupt):
        return interrupted(args, before, stop)
    if isinstance(error, console.OutputLost):
        lines = [] if args is None else errors.changes(args, before)
        lines.append("Next: blackscope status (shows what was saved)")
        refuse("the result could not be written to its destination", lines, "Failed")
        return 3
    if isinstance(
        error,
        (Denied, OSError, ValueError, RecursionError, RuntimeError, OverflowError),
    ):
        if args is None and not isinstance(error, errors.Usage):
            refuse(errors.reason(error), ["Next: blackscope --help"])
            return 2
        title, lines = errors.explain(args, error, before)
        near = None
        if args is None:
            near = suggestion(sys.argv[1:] if argv is None else argv)
        if near:
            lines.insert(1, f"Did you mean: blackscope {near}")
        refuse(title, lines)
        return 2
    frames = [
        f"{frame.filename.rpartition('/')[2]}:{frame.lineno}"
        for frame in traceback.extract_tb(error.__traceback__)
        if os.path.dirname(frame.filename) == os.path.dirname(__file__)
    ]
    where = f" at {frames[-1]}" if frames else ""
    lines = [
        f"Why:  a fault in BlackScope ({type(error).__name__}{where}), not in your data. Details are left out because they may be private.",
        "Next: blackscope status (shows whether a record was affected)",
    ]
    refuse("BlackScope stopped unexpectedly", lines, "Failed")
    return 3


if __name__ == "__main__":
    sys.exit(main())
