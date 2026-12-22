import argparse
import sys

from . import findings_cli, retention, workflow
from .advisory import explain
from .policy import Denied, encode, require


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Denied("Invalid arguments; see --help")


def parse(argv):
    parser = Parser(
        description="BlackScope · authorized configuration review", allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)
    rehearsal = commands.add_parser(
        "rehearse", help="run two isolated synthetic HTTPS reviews", allow_abbrev=False
    )
    rehearsal.add_argument(
        "--approve-synthetic-outline",
        action="store_true",
        help="simulate consent and save one synthetic local draft",
    )
    init = commands.add_parser(
        "init", help="start a private assessment", allow_abbrev=False
    )
    inputs = init.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--demo", action="store_true", help="synthetic example only")
    init.add_argument(
        "--delete-by",
        action="append",
        help="shorten demo expiry (UTC YYYY-MM-DDTHH:MM:SSZ); manual deletion only",
    )
    inputs.add_argument("--authorization", metavar="FILE", help="private 0600 JSON")
    inputs.add_argument(
        "--live-authorization",
        metavar="FILE",
        help="separate single-resource HTTPS authorization",
    )
    for name, help_text in (
        ("validate", "check authorization"),
        ("retention", "inspect one private assessment inventory and deadline"),
        ("delete", "unlink one reviewed assessment inventory; not secure erasure"),
        ("assess", "record controls once"),
        ("collect", "make one authorized public HTTPS request"),
        ("revoke", "block further use but allow private housekeeping"),
        ("review", "show private structured observations"),
        ("compare", "compare two authorized snapshots in chronological order"),
        (
            "explain",
            "Manual exchange accepts any recorded negative observation and sends nothing. Local selection requires a negative hardening recommendation and separate permission.",
        ),
        ("report", "write private JSON and Markdown once"),
        ("approve", "record human attestation and save one local educational draft"),
    ):
        command = commands.add_parser(
            name, help=help_text, description=help_text, allow_abbrev=False
        )
        command.add_argument("id", help="private assessment ID from init")
        if name == "delete":
            command.add_argument(
                "--confirm-delete", metavar="ID", action="append", required=True
            )
            command.add_argument("--inventory-sha256", action="append", required=True)
        if name == "compare":
            command.add_argument("after", help="later assessment ID")
        if name == "explain":
            command.add_argument(
                "--provider", choices=["exchange", "local"], required=True
            )
            command.add_argument(
                "--confirm-local",
                action="store_true",
                help=(
                    "attest you have separate permission to send one rule, negative "
                    "observation and choices to the offline service at "
                    "~/.blackscope-inference/chat.sock; a private grant alone "
                    "does not give that permission"
                ),
            )
            command.add_argument("--rule", required=True)
            command.add_argument(
                "--response",
                metavar="FILE",
                help="private 0600 JSON; omit to show request",
            )
        if name == "assess":
            command.add_argument(
                "--snapshot",
                metavar="FILE",
                help="typed operator JSON; omit only for demo",
            )
        if name == "collect":
            command.add_argument(
                "--confirm-https",
                action="store_true",
                required=True,
                help="consume the one authorized HTTPS attempt",
            )
        if name == "review":
            command.add_argument(
                "--mock",
                action="store_true",
                help="exercise the inert interpretation contract",
            )
        if name == "approve":
            command.add_argument(
                "--after", help="also approve comparison with this later ID"
            )
            command.add_argument(
                "--after-sha256", help="reviewed follow-up report fingerprint"
            )
            command.add_argument("--rule", required=True)
            command.add_argument("--report-sha256", required=True)
            for flag in workflow.ATTESTATIONS:
                command.add_argument(
                    "--" + flag.replace("_", "-"), action="store_true", required=True
                )
    findings_cli.register(commands)
    return parser.parse_args(argv)


def main(argv=None):
    try:
        args = parse(argv)
        match args.command:
            case "rehearse":
                from .rehearsal import run

                changes = run(approve_outline=args.approve_synthetic_outline)
                print(encode(changes).decode(), end="")
                print(
                    "Synthetic lab only. Workers stopped; nothing published.",
                    file=sys.stderr,
                )
                for stage in ("before", "after"):
                    print(
                        f"{stage}: ~/.blackscope/{changes[stage]}/report.md",
                        file=sys.stderr,
                    )
                if args.approve_synthetic_outline:
                    print(
                        f"Synthetic draft: ~/.blackscope/{changes['before']}/education.md",
                        file=sys.stderr,
                    )
            case "findings":
                findings_cli.run(args)
            case "init":
                if args.delete_by is not None:
                    require(args.demo and len(args.delete_by) == 1)
                if args.live_authorization is not None:
                    print(workflow.initialize(args.live_authorization, live=True))
                else:
                    print(
                        workflow.initialize(
                            args.authorization,
                            delete_by=args.delete_by[0] if args.delete_by else None,
                        )
                    )
            case "retention":
                print(encode(retention.inspect(args.id)).decode(), end="")
            case "delete":
                require(len(args.confirm_delete) == len(args.inventory_sha256) == 1)
                retention.delete(
                    args.id, args.confirm_delete[0], args.inventory_sha256[0]
                )
                print(
                    "Assessment records unlinked. Retired ID retained. Not secure erasure."
                )
            case "validate":
                _, context = workflow.validate(args.id)
                print(
                    "Authorization valid for one HTTPS resource."
                    if context["source"] == "https"
                    else "Authorization valid only for the isolated exercise."
                    if context["source"] == "lab"
                    else "Authorization valid for offline review."
                )
            case "collect":
                workflow.collect_once(args.id, confirmed=args.confirm_https)
                print("Private HTTPS metadata recorded.")
            case "revoke":
                workflow.revoke(args.id)
                print("Local authorization revoked.")
            case "assess":
                workflow.assess(args.id, args.snapshot)
                print(
                    "Offline snapshot checked. Private evidence recorded. Next: review."
                )
            case "compare":
                print(encode(workflow.compare(args.id, args.after)).decode(), end="")
            case "explain":
                _, context, result = workflow.review(args.id)

                def current():
                    require(
                        workflow.validate(args.id)[1] == context,
                        "Authorization changed during explanation",
                    )

                if args.provider == "local":
                    from .interpretation import interpret

                    if args.response is not None:
                        raise Denied("Response files require manual exchange")
                    advice = interpret(
                        result, args.rule, consent=args.confirm_local, current=current
                    )
                else:
                    if args.confirm_local:
                        raise Denied("Local consent requires the local provider")
                    advice = explain(result, args.rule, args.response)
                output = encode(advice).decode()
                current()
                print(output, end="")
            case "review":
                result = workflow.review(args.id, mock=args.mock)[2]
                print(result["summary"], result["limitations"], file=sys.stderr)
                for finding in result["findings"]:
                    print(
                        f"{finding['rule']}: {finding['severity']} severity, {finding['confidence']} confidence",
                        file=sys.stderr,
                    )
                print(encode(result).decode(), end="")
            case "report":
                print(workflow.write_report(args.id))
                print(
                    f"Private reports: ~/.blackscope/{args.id}/report.md and report.json",
                    file=sys.stderr,
                )
            case "approve":
                workflow.approve(
                    args.id,
                    args.rule,
                    args.report_sha256,
                    after=args.after,
                    after_sha256=args.after_sha256,
                    **{name: getattr(args, name) for name in workflow.ATTESTATIONS},
                )
                print("Local education.md saved. Nothing published.")
        return 0
    except Denied as error:
        print(f"Denied: {error}", file=sys.stderr)
    except (OSError, ValueError, RecursionError, RuntimeError, OverflowError):
        print(
            "Denied: missing, unsafe, invalid or already written data.", file=sys.stderr
        )
    return 2


if __name__ == "__main__":
    sys.exit(main())
