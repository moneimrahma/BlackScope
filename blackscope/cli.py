import argparse
import sys

from . import workflow
from .policy import Denied, encode


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Denied("Invalid arguments; see --help")


def parse(argv):
    parser = Parser(
        description="BlackScope · offline snapshot review", allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser(
        "init", help="start a private assessment", allow_abbrev=False
    )
    inputs = init.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--demo", action="store_true", help="synthetic example only")
    inputs.add_argument("--authorization", metavar="FILE", help="private 0600 JSON")
    for name, help_text in (
        ("validate", "check authorization"),
        ("assess", "record controls once"),
        ("review", "show private structured observations"),
        ("report", "write private JSON and Markdown once"),
        ("approve", "record human attestation and save one local educational draft"),
    ):
        command = commands.add_parser(name, help=help_text, allow_abbrev=False)
        command.add_argument("id")
        if name == "assess":
            command.add_argument("--snapshot", metavar="FILE")
        if name == "approve":
            command.add_argument("--rule", required=True)
            command.add_argument("--report-sha256", required=True)
            for flag in workflow.ATTESTATIONS:
                command.add_argument(
                    "--" + flag.replace("_", "-"), action="store_true", required=True
                )
    return parser.parse_args(argv)


def main(argv=None):
    try:
        args = parse(argv)
        match args.command:
            case "init":
                print(workflow.initialize(args.authorization))
            case "validate":
                workflow.validate(args.id)
                print("Authorization valid for offline review.")
            case "assess":
                workflow.assess(args.id, args.snapshot)
                print("Private evidence recorded.")
            case "review":
                print(encode(workflow.review(args.id)[2]).decode(), end="")
            case "report":
                print(workflow.write_report(args.id))
            case "approve":
                workflow.approve(
                    args.id,
                    args.rule,
                    args.report_sha256,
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
