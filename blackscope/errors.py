"""Turn a refusal into what happened, why, and the safe next step.

Every sentence here is fixed text. Input values, paths, names and record
contents are never repeated. File names shown are BlackScope's own.
"""

import errno
import os
import re

from . import crypto_store, status
from .assessment import RULES, demo
from .findings_store import EXPORTS, is_event
from .policy import Denied, authorize, decode, now, permit_findings
from .recovery import BUSY, FILES, Foreign
from .retention import Unidentified
from .storage import LIMIT, RETIRED, WRITTEN, regular, store

GENERIC = "Invalid or incomplete record"
FINDINGS_ACTIVITY = "hold-imported-findings"
MISSING = object()

STATUS = "blackscope status"
DOCTOR = "blackscope doctor"
OWN = "To check your own code: blackscope check DIRECTORY --confirm-permission"
GRANT_FILE = "Correct the private authorization file to match the owner's written permission. Never widen or extend it yourself."
NEW_GRANT = "Stop. Ask the owner for new written permission. Never extend the old one."
KEEP = "Keep the record unchanged and private. Check it with: blackscope status {id}"

# reason: (why, next step). {id} becomes the record ID the operator typed.
REASONS = {
    "Invalid record ID": (
        "The record ID comes first. It is exactly 32 characters, using 0-9 and a-f.",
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
        'The path contains ".." or passes through a symbolic link.',
        "Give the full path, as printed by: realpath FILE",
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
        "The owner must agree to it. See blackscope findings init --help",
    ),
    "This record does not permit holding imported findings": (
        "This record is for something else. Findings need their own record and permission.",
        "Start one with: blackscope findings init --authorization FILE",
    ),
    "This command does not apply to imported findings": (
        "This record holds findings that somebody else prepared. This command works on configuration reviews.",
        "blackscope findings status {id}",
    ),
    "This command does not apply to a code scan": (
        "This record holds a scan of source code. This command works on configuration reviews.",
        "blackscope show {id}",
    ),
    "This record is not a code scan": (
        "show reads the records that check and crypto scan make.",
        "Copy the ID of a code scan from: blackscope status",
    ),
    "There is no check to compare with": (
        "BlackScope keeps no usable check of that project. A check that was deleted, withdrawn or has expired does not count.",
        "Start with: blackscope check DIRECTORY --confirm-permission",
    ),
    "There is no check of this folder": (
        "paste prints the text of the project whose folder you are in, so that the text of another project does not reach the wrong assistant.",
        "Go to the folder of the project, or name the check: blackscope paste ID. The summary of a check begins with its ID.",
    ),
    "Name the directory to check again": (
        "The path of that project has unusual characters, so BlackScope does not guess it.",
        "blackscope again DIRECTORY --confirm-permission",
    ),
    "This record has no text to paste": (
        "The version that made this record did not write one.",
        "Make a new one: blackscope check DIRECTORY --confirm-permission",
    ),
    "This permission does not cover a code scan": (
        "The stored permission is for something else.",
        KEEP,
    ),
    "The saved code scan was changed": (
        "A file of this scan is missing or is not the one BlackScope wrote.",
        KEEP,
    ),
    "The directory is missing or cannot be read": (
        "There is no directory you can open at the path you gave.",
        "Check the path, then repeat the command.",
    ),
    "Name the directory to read": (
        "The name of the directory is empty. BlackScope does not guess which one you mean.",
        "Give the directory that holds the code.",
    ),
    "That is not a directory you can read": (
        "A scan needs a directory, not a single file.",
        "Give the directory that holds the code.",
    ),
    "Private records are not scanned": (
        "The path is inside ~/.blackscope, which holds your private records.",
        "Give the directory that holds your code.",
    ),
    "The deletion time is not accepted": (
        "--delete-by must be a future UTC time within one year.",
        "Write it like 2030-01-31T18:00:00Z, or leave it out for 30 days.",
    ),
    "The deletion time passed during the scan": (
        "The scan took longer than the time you allowed, so nothing was saved.",
        "Repeat the command with a later --delete-by, or leave it out.",
    ),
    "The scan report is too large": (
        "One file of a scan is limited to 128 MiB.",
        "Scan one part of the code at a time.",
    ),
    "The permission file is not valid JSON": (
        "The file could not be read as one JSON object.",
        "Correct the file. Its fields are listed in: blackscope findings init --help",
    ),
    "The input file is not a private regular file": (
        'The input must be a regular file you own with mode 0600, not a link, and its path must not contain a link or "..".',
        "Make a private copy: install -m 600 SOURCE PRIVATE_COPY",
    ),
    "The input file is missing or cannot be read": (
        "There is no readable file at the path you gave.",
        "Check the path, then repeat the command.",
    ),
    "The result is too large to store": (
        "One change to a findings record is limited to 48 MiB.",
        "Import fewer findings at a time, or name fewer items.",
    ),
    "The export is too large": (
        "One export is limited to 256 MiB.",
        "Start a new record for the next files. This record stays usable.",
    ),
    "This record has reached its history limit": (
        "A record holds at most 5,000 changes and 128 MiB of history.",
        "Start a new record: blackscope findings init --authorization FILE",
    ),
    "This record has reached its import limit": (
        "A record holds at most 64 imports and 20,000 reported findings.",
        "Start a new record: blackscope findings init --authorization FILE",
    ),
    "Findings history is inconsistent": (
        "Files in this record were changed, removed or damaged outside BlackScope.",
        KEEP,
    ),
    "The system clock is earlier than the last recorded action": (
        "Actions are recorded in time order.",
        "Correct this computer's clock, then repeat the command.",
    ),
    "The record could not be checked": (
        "A file could not be read while permission was checked again, so the answer was withheld.",
        "blackscope status {id}",
    ),
    "--stdout needs one --format": (
        "Only one document can be printed at a time.",
        "Add --format json, --format markdown or --format sarif.",
    ),
    "That item is not in this record": (
        "Item IDs belong to one record and differ between records.",
        "Copy the ID from: blackscope findings list {id}",
    ),
    "The --of item is not in this record": (
        "Item IDs belong to one record and differ between records.",
        "Copy the ID from: blackscope findings list {id}",
    ),
    "Item IDs look like F- followed by 16 hexadecimal characters": (
        "One of the item IDs is not in that form. The record ID comes first, then the item.",
        "Copy the ID from: blackscope findings list {id}",
    ),
    "Name an item": (
        "An action needs one to 5,000 items.",
        "Copy an ID from: blackscope findings list {id}",
    ),
    "An item is named twice": (
        "Each item can be named once in a command.",
        "Remove the repeated ID, then repeat the command.",
    ),
    "Name at least two items that are distinct": (
        "distinct records that items differ from each other.",
        "Give both IDs of the pair from: blackscope findings duplicates {id}",
    ),
    "An item cannot be a duplicate of itself": (
        "The item and --of name the same ID.",
        "Give the item to keep after --of. See blackscope findings duplicates {id}",
    ),
    "confirm needs at least one evidence reference": (
        "Confirming means naming what you looked at.",
        "Add --evidence REFERENCE.",
    ),
    "A name is required": (
        "--by is blank.",
        "Give your own name after --by.",
    ),
    "The name is longer than 200 characters": (
        "--by takes a short name.",
        "Give a shorter name after --by.",
    ),
    "Use a plain name without contact details or secrets": (
        "--by looks like it contains an address, a number or a secret, which would be removed.",
        "Give only a name after --by.",
    ),
    "A reason is required": (
        "--reason is blank.",
        "Say why, in your own words, after --reason.",
    ),
    "The reason is longer than 5000 characters": (
        "--reason takes a short explanation.",
        "Shorten it, and name longer notes with --evidence.",
    ),
    "Too many evidence references": (
        "One action takes at most 20 references.",
        "Name the most important ones.",
    ),
    "An evidence reference is too long": (
        "A reference has at most 2,000 characters.",
        "Give a file name or a short pointer, not the evidence itself.",
    ),
    "An evidence reference is blank or contains control characters": (
        "Such a reference points to nothing.",
        "Give a file name or another pointer after --evidence.",
    ),
    "An evidence reference repeats": (
        "Two references are the same, or look the same after secrets were removed.",
        "Name each reference once.",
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
        "Read the report, then copy its fingerprint from: blackscope status {id}",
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
    "Inspect inventory again": (
        "The record changed after you inspected it, or the fingerprint is wrong.",
        "Look again before deleting: blackscope retention {id}",
    ),
    "Repeat the exact record ID": (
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
        "rehearse and collect work only on Linux with x86-64.",
        OWN,
    ),
    "Collect requires Linux x86-64": (
        "rehearse and collect work only on Linux with x86-64.",
        OWN,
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
    "The change was saved, but the disk then reported an error": (
        "The change is complete. Do not repeat the command.",
        "Check the disk, then the record: blackscope status {id}",
    ),
    "Record is in use": (
        "Another command is using this record.",
        "Wait for it to finish, then repeat this one.",
    ),
    "This record has no SARIF form": (
        "It was made by crypto scan, or by check before version 0.5.",
        "Use --json, or run blackscope check again and add --sarif.",
    ),
    "The number of processes is not accepted": (
        "--jobs takes a whole number from 1 to 64.",
        "Leave it out to use the processors that are free.",
    ),
    "That address is not accepted": (
        "Only a repository on github.com can be downloaded, without a login, branch or file in its address.",
        "Give https://github.com/OWNER/REPO, and a branch with --branch. For any other place, make a copy yourself and give its directory.",
    ),
    "Download options need a GitHub address": (
        "A local directory is read as it is and nothing is downloaded.",
        "Leave out --confirm-download, --branch and --commit.",
    ),
    "The download needs its own confirmation": (
        "This is the one part of the check that uses the network. Nothing was contacted.",
        "Repeat the command and add --confirm-download with the same address.",
    ),
    "The confirmed address is a different one": (
        "The address after --confirm-download is not the one to be checked. Nothing was contacted.",
        "Type the same address in both places.",
    ),
    "The advisory download needs its own confirmation": (
        "Nothing was contacted. The download is one public file that is the same for everybody, so it does not say which packages you use.",
        "Repeat the command and add --confirm-download with the address that blackscope advisories show prints.",
    ),
    "That is not the address of these advisories": (
        "Only the public export of the package index you named can be downloaded. Nothing was contacted.",
        "Copy the address from: blackscope advisories show",
    ),
    "Give a file or a confirmed download, not both": (
        "One copy comes from one place.",
        "Leave out --file or --confirm-download.",
    ),
    "The advisory download did not succeed": (
        "The connection failed, was cut off or gave an unexpected answer. An older copy, if there was one, is unchanged.",
        "Try again later, or download the file yourself and use --file.",
    ),
    "The advisory file cannot be used": (
        "It is not a complete OSV export of that package index. An older copy, if there was one, is unchanged.",
        "Use the unchanged all.zip from the address that blackscope advisories show prints.",
    ),
    "Another advisory update is running": (
        "Only one update at a time may write the kept copies. They are unchanged.",
        "Wait until the other one is done, then repeat the command.",
    ),
    "The kept advisories were changed": (
        "The file does not have the form in which BlackScope wrote it.",
        "Replace it: blackscope advisories update",
    ),
    "Give a branch or a commit, not both": (
        "One download holds one state of the code.",
        "Leave out --branch or --commit.",
    ),
    "The commit must be a full hash": (
        "GitHub gives out a commit by its whole hash only.",
        "Give all 40 characters, using 0-9 and a-f.",
    ),
    "That branch name is not accepted": (
        "The name has a form or a character that is not supported here.",
        "Give the full commit hash with --commit instead.",
    ),
    "Git is not installed": (
        "Downloading a repository uses the git program, and it was not found on PATH.",
        "Install git, or make a copy yourself and give its directory.",
    ),
    "Git does not work": (
        "The git program on PATH could not be run or gave no version.",
        "Check it with: git --version",
    ),
    "Git is too old": (
        "The download needs options that git has since version 2.34.",
        "Update git, or make a copy yourself and give its directory.",
    ),
    "Your git settings send this address elsewhere": (
        "A url.insteadOf setting replaces exactly this address. Nothing was contacted.",
        "Remove that setting, or make a copy yourself and give its directory.",
    ),
    "The repository was not found, or needs a login": (
        "GitHub gives the same answer in both cases. BlackScope never asks for a login. It uses the one that git already has.",
        "Check the address. For a private repository, set up git's login first, for example with: gh auth setup-git",
    ),
    "GitHub refused the login": (
        "The login that git has does not allow reading this repository.",
        "Check that your account may read it, then repeat the command.",
    ),
    "The repository has moved": (
        "GitHub answered with another address, and it was not followed.",
        "Open the address in a browser and use the one it leads to.",
    ),
    "The repository is empty": (
        "It has no commit on its main branch.",
        "Name a branch that has one with --branch.",
    ),
    "That branch is not in the repository": (
        "GitHub has no branch with exactly this name there.",
        "Check the name. Tags are not branches: use --commit for them.",
    ),
    "That commit is not in the repository": (
        "GitHub does not give out this hash as a commit of this repository.",
        "Copy the full hash of a commit from the repository.",
    ),
    "GitHub could not be reached": (
        "The connection failed.",
        "Check the network and any proxy, then repeat the command.",
    ),
    "The download did not succeed": (
        "git stopped with an error. Its message is not shown, because it can contain text from outside.",
        "Try git ls-remote with the same address to see the message.",
    ),
    "The download took too long": (
        "A download may take 10 minutes, and reading it 5. Everything was stopped and removed.",
        "Make a copy yourself and give its directory.",
    ),
    "The repository is too big": (
        "Limits are 512 MiB to download, 1 GiB unpacked and 100,000 files, and 256 MiB of the disk must stay free. Everything was removed.",
        "Make a copy yourself and give its directory.",
    ),
    "The downloaded copy cannot be read": (
        "The repository holds data that git cannot list in the usual way.",
        "Make a copy yourself and give its directory.",
    ),
}

# What explain adds to a refusal once it tried to send a request.
DELIVERY = (
    "The request was already sent to the local service, which may keep it",
    "Nothing was sent to the local service",
)
FINDINGS_FORMATS = (
    "See the accepted formats in docs/findings.md, then import a corrected file."
)
# The same for reasons that name an item or a position, as (pattern, why, next).
# {item} becomes the item the reason starts with. The first match is used.
PATTERNS = tuple(
    (re.compile(pattern), why, following)
    for pattern, why, following in (
        (
            r"(?P<item>F-\S+) is duplicate\. ",
            "A marked duplicate is not worked on separately.",
            "Work on the item it repeats, shown by: blackscope findings show {id} {item}. If they are separate, use split.",
        ),
        (
            r"(?P<item>F-\S+) is \S+\. split ",
            "Only an item marked as a duplicate can be split.",
            "blackscope findings show {id} {item}",
        ),
        (
            r"(?P<item>F-\S+) is (external-report|needs-evidence)\. (claim-fixed|close) ",
            "Only a confirmed issue can be fixed and closed.",
            "Confirm the issue first: blackscope findings confirm {id} {item} --by NAME --reason TEXT --evidence REFERENCE",
        ),
        (
            r"(?P<item>F-\S+) is confirmed\. close ",
            "Only a claimed fix can be closed.",
            "Record the fix first: blackscope findings claim-fixed {id} {item} --by NAME --reason TEXT",
        ),
        (
            r"(?P<item>F-\S+) is (remediation-claimed|closed|false-positive)\. (?!reopen)",
            "The item has already moved past this step.",
            "To change that decision: blackscope findings reopen {id} {item} --by NAME --reason TEXT",
        ),
        (
            r"F-\S+ is confirmed\. (reject|reopen|needs-evidence|confirm) ",
            "The item is already confirmed. This version cannot take a confirmation back.",
            "If it was a mistake, say so to whoever reads the export. The history cannot be edited.",
        ),
        (
            r"(?P<item>F-\S+) is \S+\. ",
            "This step does not apply to an item in that state.",
            "blackscope findings show {id} {item}",
        ),
        (
            r"(?P<item>F-\S+) needs a different reviewer",
            "Whoever confirmed an issue or claimed its fix cannot also close it. Names are compared, not verified.",
            "Ask somebody else to check the fix and close it under their own name.",
        ),
        (
            r"(?P<item>F-\S+) needs an evidence reference",
            "Closing needs something new, not what the item already lists.",
            "Give --evidence for the new check, such as the retest notes.",
        ),
        (
            r"F-\S+ is not in this record",
            "Item IDs belong to one record and differ between records.",
            "Copy the ID from: blackscope findings list {id}",
        ),
        (
            r"(?P<item>F-\S+) is itself a duplicate",
            "A duplicate must point to an item that is kept.",
            "Use the item it repeats, shown by: blackscope findings show {id} {item}",
        ),
        (
            r"Other items are marked as duplicates of (?P<item>F-\S+)",
            "An item that others point to cannot become a duplicate itself.",
            "Split them first. They are listed by: blackscope findings show {id} {item}",
        ),
        (
            r"Nothing imported\. (Finding|Run|Result|Rule) [0-9]",
            "That entry is not in the accepted form. Entries are counted from 1, in file order. One bad entry stops the whole file.",
            FINDINGS_FORMATS,
        ),
        (
            r"Nothing imported\. The file is not in the requested format",
            "--format names another format than the file has.",
            "Leave out --format to detect it.",
        ),
        (
            r"Nothing imported\. |The input file is larger than ",
            "The file cannot be accepted as it is.",
            FINDINGS_FORMATS,
        ),
        (
            r"Input exceeds [0-9]+ KiB",
            "A stored file is larger than BlackScope writes.",
            KEEP,
        ),
    )
)


def guidance(title):
    """Return (why, next step) for a reason, or None."""
    title = re.sub(f"\\. ({'|'.join(DELIVERY)})$", "", title)
    if title in REASONS:
        return REASONS[title]
    for pattern, why, following in PATTERNS:
        if match := pattern.match(title):
            item = match.groupdict().get("item") or ""
            return why, following.replace("{item}", item)
    return None


DELETE_BY = (
    "--delete-by must be a future UTC time before the demo ends, within one day.",
    "Write it like 2030-01-31T18:00:00Z, with today's or tomorrow's date.",
)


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
    """Names and file identities, to say truthfully what a stopped command changed."""
    try:
        root = store()
        if key is None:
            return dict.fromkeys(os.listdir(root))
        if not re.fullmatch("[0-9a-f]{32}", key):
            return {}
        names = {
            name
            for name in os.listdir(root / key)
            if name in FILES
            or name == RETIRED
            or name in EXPORTS.values()
            or crypto_store.FILES.fullmatch(name)
            # A numbered event is one whole change. Its index is not worth naming.
            or is_event(name)
        }
        return {name: (root / key / name).lstat().st_ino for name in names}
    except (Denied, OSError, RuntimeError):
        return {}


SETTLED = (
    BUSY,
    "Record is in use",
    "Disk is full",
    "Inspect inventory again",
    "Repeat the exact record ID",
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
    "check",
    "again",
)
REVIEW_ONLY = (
    "assess",
    "collect",
    "review",
    "report",
    "compare",
    "explain",
    "approve",
)
READERS = ("status", "list", "show", "duplicates", "suggest")


def changes(args, before):
    """One line for commands that write. Read-only commands change nothing."""
    writes = args.command in WRITERS
    if args.command == "crypto":
        writes = args.action == "scan"
    if args.command == "findings":
        writes = args.action == "init" or args.action not in READERS and "id" in args
    if before is None or not writes:
        return []
    return [_changes(getattr(args, "id", None), before)]


def _changes(key, before):
    """Name only what this command wrote. Another one may have run meanwhile."""
    after = snapshot(key)
    if key is None:
        new = len({record for record, _ in WRITTEN} & after.keys() - before.keys())
        if not new:
            return "No record was created."
        return f"{new} private record{'s were' if new > 1 else ' was'} created before it stopped. List with: blackscope status"
    ours = {name for record, name in WRITTEN if record == key}
    saved = sorted(n for n in ours & after.keys() if after[n] != before.get(n))
    gone = sorted(ours & before.keys() - after.keys())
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


def _grant_problem(path, live, *, findings=False):
    """Find the first authorization field that fails, by name only."""
    at = now()
    good = demo(at) | (
        {"activities": ["public-https-metadata"], "resource": "https://demo.example/"}
        if live
        else {}
    )
    if findings:
        good["activities"] = [FINDINGS_ACTIVITY]
        del good["assets"], good["exclusions"]
    record = _read(path)
    if type(record) is not dict:
        return "The file must contain one JSON object."
    if findings and record.keys() & {"schema", "runs"}:
        return "This is a findings file, not a permission file."
    for_findings = record.get("activities") == [FINDINGS_ACTIVITY]
    if for_findings and not findings:
        return "This permission is for imported findings, not for a review."
    if findings and "activities" in record and not for_findings:
        return "This permission is not for imported findings. activities must be exactly hold-imported-findings."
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
    if not findings:
        groups.append(("assets", "resource") if live else ("assets",))
    for group in groups:
        candidate = good | {name: record[name] for name in group}
        if group == ("exclusions",):
            candidate["assets"] = ["unused.example"]
            if live:
                candidate["resource"] = "https://unused.example/"
        try:
            if findings:
                permit_findings(candidate, at)
            else:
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
            if problem and "imported findings" in problem:
                return problem, "blackscope findings init --authorization FILE"
            return problem and (problem, GRANT_FILE)
        if args.command == "findings" and args.action == "init":
            problem = _grant_problem(args.authorization, False, findings=True)
            return problem and (
                problem,
                f"{GRANT_FILE} Its fields are listed in: blackscope findings init --help",
            )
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
    if record["source"] == "findings" and args.command in REVIEW_ONLY:
        return guidance("This command does not apply to imported findings")
    if record["source"] in crypto_store.REPORTS and args.command in REVIEW_ONLY:
        return guidance("This command does not apply to a code scan")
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
                "Read the report. Its fingerprint is in: blackscope status {id}",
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
    command = f"blackscope {args.command}"
    if getattr(args, "action", None):
        command += f" {args.action}"
    found = guidance(title)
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
        wrong_file = None if problem else _input_problem(args)
        if wrong_file and title == GENERIC and args.command != "assess":
            title = "The permission file is not accepted"
        if args.command == "init" and args.delete_by and not problem:
            wrong_file = DELETE_BY
        found = (
            problem
            or wrong_file
            or found
            or (
                "The request does not meet a safety rule for this command.",
                f"{command} --help",
            )
        )
    if (
        args.command in ("retention", "delete")
        and not args.unverified
        and record is not MISSING
        and title not in SETTLED
        and not (record and record["condition"] in ("interrupted", "retired"))
        and known
        and (flags := status.removal(known))
    ):
        found = (
            f"{found[0]} Its content cannot be checked by this version.",
            f"If it is yours and you still want to delete it: blackscope retention {{id}} {flags}",
        )
    if (
        args.command == "recover"
        and args.confirm
        and record
        and record is not MISSING
        and record["condition"] == "interrupted"
        and title not in (*SETTLED, "Recovery code does not match this record")
        and (flags := status.removal(known))
    ):
        found = (
            f"{found[0]} Recovery cannot finish this record.",
            f"If it is yours and you want to delete it: blackscope retention {{id}} {flags}",
        )
    if isinstance(error, Unidentified):
        found = (
            f"It holds {', '.join(error.files)}. None of them names a record, so it may be another one.",
            "Look at every file yourself. If all of it is yours to delete: blackscope retention {id} --unverified --unidentified",
        )
    if isinstance(error, Foreign):
        found = (
            f"{error.name} holds the ID of another record. Nothing can be deleted or replaced under this ID.",
            f"If you moved {error.name} here, move it to ~/.blackscope/ID, with the ID it holds. If you renamed the folder, give it back that ID. Otherwise keep all of it private and unchanged.",
        )
    if args.command == "init" and title == "Already written":
        found = (
            "This permission reference was already used here. One reference allows one record.",
            "Find that record with: blackscope status. A new record needs a new reference from the owner.",
        )
    why, following = found
    following = following.replace("blackscope {command}", command)
    following = following.replace(" {id}", f" {known}" if known else "")
    changed = [] if title.startswith("Nothing imported") else changes(args, before)
    return title, [
        *changed,
        f"Why:  {why}",
        f"Next: {following}",
    ]
