"""Turn a refusal into what happened, why, and the safe next step.

Every sentence here is fixed text. Input values, paths, names and record
contents are never repeated. File names shown are BlackScope's own.
"""

import errno
import os
import re

from . import status
from .assessment import RULES, demo
from .policy import Denied, authorize, decode, now
from .recovery import BUSY, FILES
from .storage import LIMIT, regular, store

GENERIC = "Invalid or incomplete record"
MISSING = object()

STATUS = "blackscope status"
DOCTOR = "blackscope doctor"
GRANT_FILE = "Correct the private authorization file to match the owner's written permission. Never widen or extend it yourself."
NEW_GRANT = "Stop. Ask the owner for new written permission. Never extend the old one."
KEEP = "Keep the record unchanged and private. Check it with: blackscope status {id}"

# reason: (why, next step). {id} becomes the record ID the operator typed.
REASONS = {
    "Invalid assessment ID": (
        "A record ID is exactly 32 characters, using 0-9 and a-f.",
        "Copy the ID from: blackscope status",
    ),
    "Authorization revoked": (
        "Permission for a record in this command was withdrawn. That cannot be undone.",
        "See what is stored and when to delete it: blackscope status {id}",
    ),
    "Authorization not currently valid": (
        "The present time is outside the start and expiry times in the permission.",
        NEW_GRANT,
    ),
    "Exercise expired": (
        "Exercises last one day at most.",
        "Start a new one: blackscope rehearse",
    ),
    "Assessment retired": (
        "This record was deleted, or its deletion was started. Its ID cannot be used again.",
        "blackscope status {id}",
    ),
    "Authorization changed": (
        "The stored permission is not the one this work started with.",
        KEEP,
    ),
    "Authorization changed during explanation": (
        "The stored permission changed while the command ran, so the answer was withheld.",
        KEEP,
    ),
    "Authorization unavailable before disclosure": (
        "Permission could not be confirmed just before sending, so nothing was sent.",
        "blackscope status {id}",
    ),
    "HTTPS grant mismatch": (
        "The record ID does not belong to the permission stored in it.",
        KEEP,
    ),
    "Private record changed": (
        "A stored file is not in the form BlackScope writes.",
        KEEP,
    ),
    "Evidence integrity check failed": (
        "The evidence no longer matches its receipt or its permission.",
        KEEP,
    ),
    "Report changed": ("report.md is not the text BlackScope wrote.", KEEP),
    "Report does not match its evidence": (
        "The saved report was changed, or an older version wrote it with different wording. It was not rewritten, and it cannot be approved.",
        "Review the current report text yourself. To approve one, make a new record under valid permission.",
    ),
    "Report format not supported by this version": (
        "A newer version of BlackScope wrote this report.",
        "Use that newer version for this record. The report was left as it is.",
    ),
    "Unsafe private directory": (
        "A record folder is not a real folder that only you can open.",
        DOCTOR,
    ),
    "A trusted, non-shared home is required": (
        "Other accounts can write to your home folder, or you do not own it.",
        DOCTOR,
    ),
    "Git storage denied": (
        "Private records must never be stored inside a Git checkout.",
        DOCTOR,
    ),
    "Unsafe private file": (
        "The file must belong to you, and only you may read or write it.",
        "Set its mode with chmod 600, then repeat the command.",
    ),
    "Indirect paths denied": (
        "The path passes through a symbolic link.",
        "Give the real path of the file.",
    ),
    "Regular files only": (
        "The path is a folder, pipe or device.",
        "Give the path of an ordinary JSON file.",
    ),
    "Input exceeds 64 KiB": (
        "Input files are limited to 64 KiB.",
        "Provide only the documented fields. See blackscope {command} --help",
    ),
    "Output exceeds 64 KiB": (
        "Stored files are limited to 64 KiB.",
        "Record fewer controls in a new record.",
    ),
    "Duplicate JSON fields": (
        "The file names the same field twice, so its meaning is unclear.",
        "Remove the repeated field, then repeat the command.",
    ),
    "Numeric fields are unsupported": (
        "The file contains a number. Only text, lists, true and false are accepted.",
        "Remove or correct that field, then repeat the command.",
    ),
    "Owner approval required": (
        "The authorization file does not have status approved.",
        "Set it only after the owner has approved in writing.",
    ),
    "Unsupported activity": (
        "The activities field does not match this kind of record.",
        "Use snapshot-review with --authorization, or public-https-metadata with --live-authorization. The owner must have agreed to it.",
    ),
    "Empty effective scope": (
        "The exclusions remove every listed asset.",
        GRANT_FILE,
    ),
    "One exact HTTPS asset required": (
        "An HTTPS permission covers exactly one host name.",
        GRANT_FILE,
    ),
    "Unsupported HTTPS resource": (
        "Only the home page or /.well-known/security.txt of the listed host can be read.",
        GRANT_FILE,
    ),
    "Public DNS name required": (
        "Internal and reserved host names are never contacted.",
        GRANT_FILE,
    ),
    "Invalid isolated exercise": (
        "This is not an exercise that BlackScope created.",
        KEEP,
    ),
    "Custom deadline requires --demo": (
        "Only a demo can shorten its own deadline.",
        "Agree the expiry with the owner and set it in the authorization file.",
    ),
    "This permission does not cover holding imported findings": (
        "The permission file must list exactly one activity, hold-imported-findings.",
        "See docs/findings.md",
    ),
    "Separate HTTPS consent required": (
        "This record's permission does not cover an HTTPS request.",
        "blackscope status {id}",
    ),
    "Snapshot assessment required": (
        "This record is for HTTPS or a rehearsal and takes no snapshot.",
        "blackscope status {id}",
    ),
    "Use the built-in fixture only for demo assessments; otherwise supply a snapshot": (
        "A demo takes no snapshot. Every other offline record needs one.",
        "blackscope assess --help",
    ),
    "Asset outside exact authorized scope": (
        "The snapshot names an asset that the permission does not list, or excludes.",
        "Check the snapshot. Do not add the asset to the permission without the owner.",
    ),
    "Redirects are unsupported": (
        "Snapshots cannot contain redirects.",
        "Record only controls of the authorized asset.",
    ),
    "Expected boolean observations": (
        "Every control must be true or false, without quotes.",
        "Leave out controls you are unsure about.",
    ),
    "Contradictory Secure cookie observations": (
        "secure cannot be true while none_secure is false.",
        "Check the cookies again. Leave out controls you are unsure about.",
    ),
    "Controls inconsistent with HTTPS resource": (
        "The recorded controls do not fit the address that was read.",
        KEEP,
    ),
    "Unsupported report claims": ("The report failed its internal check.", KEEP),
    "Review scope or evidence mismatch": (
        "The report failed its internal check.",
        KEEP,
    ),
    "Unsupported or duplicate finding": ("The report failed its internal check.", KEEP),
    "Finding failed evidence review": ("The report failed its internal check.", KEEP),
    "Require chronological observations with matching owner, scope, source and disclosure terms": (
        "The two records differ in owner, scope, kind or terms, or the second is not later.",
        "Give the earlier ID first. Check both with: blackscope status",
    ),
    "Private-only authorization": (
        "The owner's permission says results stay private.",
        "Do not share this. Sharing needs a new permission that allows separate approval.",
    ),
    "Review the current report before approving": (
        "The fingerprint does not match the saved report.",
        "Read the report, then copy its Report ID from: blackscope status {id}",
    ),
    "No such observation": (
        "The report has no finding for that rule.",
        "Choose a rule listed under findings in: blackscope review {id}",
    ),
    "Choose a recorded observation": (
        "The record has no gap for that rule.",
        "Choose a rule listed under findings in: blackscope review {id}",
    ),
    "Choose a recorded negative hardening observation": (
        "Local selection accepts only a recorded gap that is a hardening recommendation.",
        "Choose a rule from: blackscope review {id}",
    ),
    "Missing human attestation": (
        "All four confirmations are required.",
        "Confirm only what really happened. See blackscope approve --help",
    ),
    "Supply both follow-up ID and fingerprint": (
        "--after and --after-sha256 belong together.",
        "Give both, or neither.",
    ),
    "No supporting follow-up observation": (
        "The later record does not show this rule changing from a gap to present.",
        "Check with: blackscope compare",
    ),
    "Explicit private local inference consent required": (
        "Local selection sends one observation to another program on this computer.",
        "Add --confirm-local only if you have separate permission for that.",
    ),
    "Response files require manual exchange": (
        "--response works only with --provider exchange.",
        "blackscope explain --help",
    ),
    "Local consent requires the local provider": (
        "--confirm-local works only with --provider local.",
        "blackscope explain --help",
    ),
    "Sealed assessments only": (
        "This older record has no seal, so its original permission cannot be checked.",
        KEEP,
    ),
    "Unexpected or incomplete inventory": (
        "The folder is missing a file or holds one that does not belong.",
        "blackscope status {id}",
    ),
    "Unrecognized file in record": (
        "The folder holds a file that BlackScope did not write, or one with unsafe settings.",
        "Move your own files elsewhere. Leave BlackScope's files as they are.",
    ),
    "Record files are missing": (
        "Files are missing that an interrupted command would not have removed.",
        KEEP,
    ),
    "Permission belongs to another record": (
        "The permission file inside names a different record ID.",
        KEEP,
    ),
    "Inspect inventory again": (
        "The record changed after you inspected it, or the fingerprint is wrong.",
        "Look again before deleting: blackscope retention {id}",
    ),
    "Repeat the exact assessment ID": (
        "The confirmation does not match the record you named.",
        "Type the same ID after --confirm-delete.",
    ),
    "Deletion incomplete or uncertain; preserve retirement marker and check privately": (
        "Some files may remain. The record is blocked from any other use.",
        "Finish it with: blackscope recover {id}",
    ),
    "Draft not tied to a recorded observation": (
        "The approval names a finding that the report does not have.",
        KEEP,
    ),
    "Lab requires Linux x86-64 with seccomp": (
        "The rehearsal needs isolation that this computer does not offer.",
        DOCTOR,
    ),
    "Lab unavailable or failed; no fallback": (
        "The fictional application could not be started or did not answer.",
        DOCTOR,
    ),
    "Lab shutdown failed": ("The fictional application did not stop cleanly.", DOCTOR),
    "Withdrawal was started but not finished": (
        "Someone tried to withdraw permission and the command was interrupted. The record is blocked until that is settled.",
        "blackscope recover {id}",
    ),
    BUSY: (
        "Records are changed by one command at a time.",
        "Wait for the other command to finish, then repeat this one.",
    ),
    "Nothing to recover": (
        "No interrupted work was found in this record.",
        "blackscope status {id}",
    ),
    "Recovery code does not match this record": (
        "The code was mistyped, or the record changed since you read the plan.",
        "Read the current plan: blackscope recover {id}",
    ),
    "Already written": (
        "Records are written once and never replaced.",
        "blackscope status {id}",
    ),
    "Disk is full": (
        "There was no room to save.",
        "Free some space, then check: blackscope status",
    ),
    "Record is in use": (
        "Another command is using this record.",
        "Wait for it to finish, then repeat this one.",
    ),
}


class Usage(Denied):
    """Bad arguments. why names only BlackScope's own options."""

    def __init__(self, why, help_command):
        super().__init__("Invalid arguments; see --help")
        self.why = why
        self.help_command = help_command


def reason(error):
    if isinstance(error, Denied):
        return str(error)
    if isinstance(error, FileExistsError):
        return "Already written"
    if isinstance(error, FileNotFoundError):
        return "A needed file does not exist"
    if isinstance(error, BlockingIOError):
        return "Record is in use"
    if isinstance(error, PermissionError):
        return "The system refused access to a file"
    if isinstance(error, OSError) and error.errno in (errno.ENOSPC, errno.EDQUOT):
        return "Disk is full"
    names = {kind.__name__ for kind in type(error).__mro__}
    if "SSLError" in names:
        return "The secure connection could not be verified"
    if isinstance(error, TimeoutError):
        return "The connection timed out"
    if isinstance(error, ConnectionError):
        return "The connection failed"
    if isinstance(error, (ValueError, RecursionError)):
        return "Not valid JSON in the accepted form"
    return "missing, unsafe, invalid or already written data"


def snapshot(key=None):
    """Names only, to say truthfully what a stopped command changed."""
    try:
        root = store()
        if key is None:
            return set(os.listdir(root))
        if not re.fullmatch("[0-9a-f]{32}", key):
            return set()
        return set(os.listdir(root / key)) & (FILES | {".retired"})
    except (Denied, OSError, RuntimeError):
        return set()


SETTLED = (
    BUSY,
    "Record is in use",
    "Disk is full",
    "Inspect inventory again",
    "Repeat the exact assessment ID",
    "Deletion incomplete or uncertain; preserve retirement marker and check privately",
)
WRITERS = (
    "init",
    "rehearse",
    "assess",
    "collect",
    "report",
    "approve",
    "recover",
    "revoke",
    "delete",
)


def changes(args, before):
    """One line for commands that write. Read-only commands change nothing."""
    if before is None or args.command not in WRITERS:
        return []
    return [_changes(getattr(args, "id", None), before)]


def _changes(key, before):
    after = snapshot(key)
    if key is None:
        new = len(after - before)
        if not new:
            return "No record was created."
        return f"{new} private record{'s were' if new > 1 else ' was'} created before it stopped. List with: blackscope status"
    saved, gone = sorted(after - before), sorted(before - after)
    if not saved and not gone:
        return "Nothing in the record was changed."
    parts = []
    if saved:
        parts.append(f"Saved before it stopped: {', '.join(saved)}.")
    if gone:
        parts.append(f"Removed before it stopped: {', '.join(gone)}.")
    return " ".join(parts)


def _read(path):
    with regular(path, private=True) as stream:
        return decode(stream.read(LIMIT + 1))


def _grant_problem(path, live):
    """Find the first authorization field that fails, by name only."""
    at = now()
    good = demo(at) | (
        {"activities": ["public-https-metadata"], "resource": "https://demo.example/"}
        if live
        else {}
    )
    record = _read(path)
    if type(record) is not dict:
        return "The file must contain one JSON object."
    missing = sorted(good.keys() - record.keys())
    if missing:
        return f"Missing fields: {', '.join(missing)}."
    extra = len(record.keys() - good.keys())
    if extra:
        hint = (
            " resource belongs only in a --live-authorization file."
            if "resource" in record and not live
            else ""
        )
        return f"The file has {extra} field(s) that are not accepted.{hint}"
    groups = [(name,) for name in good if name not in ("assets", "resource")]
    groups.append(("assets", "resource") if live else ("assets",))
    for group in groups:
        candidate = good | {name: record[name] for name in group}
        if group == ("exclusions",):
            candidate["assets"] = ["unused.example"]
            if live:
                candidate["resource"] = "https://unused.example/"
        try:
            authorize(candidate, at, live=live)
        except (Denied, TypeError, ValueError):
            return f"Check this field: {' and '.join(group)}."
    return None


def _snapshot_problem(path):
    record = _read(path)
    if type(record) is not dict:
        return "The file must contain one JSON object."
    missing = sorted({"asset", "controls"} - record.keys())
    if missing:
        return f"Missing fields: {', '.join(missing)}."
    extra = len(record.keys() - {"asset", "controls", "declarations"})
    if extra:
        return f"The file has {extra} field(s) that are not accepted. Only asset, controls and declarations are."
    controls = record["controls"]
    if type(controls) is not dict or not controls:
        return "controls must name at least one control."
    unknown = len(controls.keys() - RULES.keys())
    if unknown:
        return f"{unknown} control name(s) are not in the documented list."
    return "Check the asset name and the optional declarations."


def _input_problem(args):
    """Explain a bad input file, once the generic checks have refused it."""
    try:
        if args.command == "init" and (args.live_authorization or args.authorization):
            live = args.live_authorization is not None
            problem = _grant_problem(
                args.live_authorization or args.authorization, live
            )
            return problem and (problem, GRANT_FILE)
        if args.command == "assess" and args.snapshot is not None:
            return _snapshot_problem(args.snapshot), "blackscope assess --help"
    except FileNotFoundError:
        return (
            "The input file does not exist.",
            "Check the path, then repeat the command.",
        )
    except (Denied, OSError, ValueError, RecursionError, RuntimeError):
        return None
    return None


def _record_problem(args, record):
    """Explain a refusal from the present state of the record."""
    if record is None:
        return None
    if record["condition"] != "normal":
        return record["detail"], record["next"][0]["command"] if record[
            "next"
        ] else STATUS
    first = f"{record['next'][0]['command']} ({record['next'][0]['why']})"
    if record["permission"]["state"] != "active":
        if args.command == "revoke" and record["permission"]["state"] == "withdrawn":
            return "This record was already withdrawn. It stays withdrawn.", first
        return f"Permission for this record is {record['permission']['state']}.", first
    if args.command == "assess" and record["evidence"] == "recorded":
        return "This record already has evidence. Evidence is recorded once.", first
    if args.command == "collect" and record["attempt"] == "spent":
        return (
            "The one permitted request was already used. It is never repeated.",
            first,
        )
    if args.command in ("review", "report", "explain", "compare", "approve"):
        if record["evidence"] == "none":
            return "This record has no evidence yet.", first
        if args.command == "report" and record["report"] == "recorded":
            return (
                "This record already has a report. Reports are written once.",
                "Read the report and its Report ID with: blackscope status {id}",
            )
        if args.command == "approve" and record["report"] == "none":
            return "This record has no report yet.", first
        if args.command == "approve" and record["draft"] == "recorded":
            return (
                "This record already has an approved draft. Only one is allowed.",
                first,
            )
    return None


def _find_problem(args):
    """Look at each record the command names. Prefer the one that explains it."""
    result = None, None, None
    for key in (getattr(args, "id", None), getattr(args, "after", None)):
        if not isinstance(key, str) or not re.fullmatch("[0-9a-f]{32}", key):
            continue
        try:
            record = status.describe(key)
        except FileNotFoundError:
            return key, MISSING, None
        except Exception:
            record = None
        problem = _record_problem(args, record)
        if problem or result[0] is None:
            result = key, record, problem
        if problem:
            break
    return result


def explain(args, error, before):
    """Return (reason, [lines]). Never raises for a damaged record."""
    if isinstance(error, Usage):
        return str(error), [f"Why:  {error.why}", f"Next: {error.help_command}"]
    title = reason(error)
    found = REASONS.get(title)
    known, record, problem = _find_problem(args)
    if record is MISSING:
        title = "No such record"
        found = (
            "There is no record with this ID in ~/.blackscope.",
            "List your records: blackscope status",
        )
    elif (
        record
        and record["condition"] == "interrupted"
        and args.command != "recover"
        and title not in (BUSY, "Disk is full")
    ):
        found = problem
    elif args.command == "collect" and record and record["attempt"] == "spent":
        spent = "The one permitted request is used, whether or not an answer arrived."
        detail = f" {found[0]}" if found else ""
        found = (spent + detail, "Do not try again. See blackscope status {id}")
    elif title in ("Already written", GENERIC) or found is None:
        found = (
            problem
            or _input_problem(args)
            or found
            or (
                "The request does not meet a safety rule for this command.",
                f"blackscope {args.command} --help",
            )
        )
    if (
        args.command in ("retention", "delete")
        and not args.unverified
        and record is not MISSING
        and title not in SETTLED
        and not (record and record["condition"] in ("interrupted", "retired"))
        and known
        and status.removable(known)
    ):
        found = (
            f"{found[0]} Its content cannot be checked by this version.",
            "If it is yours and you still want to delete it: blackscope retention {id} --unverified",
        )
    if args.command == "init" and title == "Already written":
        found = (
            "This permission reference was already used here. One reference allows one record.",
            "Find that record with: blackscope status. A new record needs a new reference from the owner.",
        )
    why, following = found
    following = following.replace("{command}", args.command)
    following = following.replace(" {id}", f" {known}" if known else "")
    return title, [
        *changes(args, before),
        f"Why:  {why}",
        f"Next: {following}",
    ]
