# Using the command line

`blackscope --help` lists every command by task. `blackscope COMMAND --help`
shows its options, an example and the exit codes. Start with these two, which
use fictional data and no network:

```sh
blackscope doctor
blackscope rehearse
```

## Check your own code

```sh
blackscope check DIRECTORY --confirm-permission
blackscope paste
blackscope again --confirm-permission
blackscope show ID
```

`check` reads the code in one directory and says what to fix, what is probably a
weakness and what only you can answer. `--confirm-permission` states that you own the code or
may review it. Nothing in the directory is run or changed, and no network is used unless you
give and confirm a [GitHub address](github.md). `show` prints a saved summary again. The exit
code is 0 for a finished check, whatever it found.

`paste` prints only the text that tells your coding assistant to fix everything, so you can send
it to the clipboard. It takes the last check of the project whose folder you are in. `paste ID`
prints the text of any other check. `again` checks the same project once
more and says [what is new, still there or gone](check.md#what-the-comparison-says).

| Option of `check` | Use |
| --- | --- |
| `--json`, `--sarif` | Print the whole report, or [the results for CI](check.md#use-it-in-ci), instead of the summary |
| `--track new`, `--track ID` | Also put the results into a [findings record](check.md#follow-the-fixes) |
| `--jobs NUMBER` | How many processes read files |
| `--delete-by TIME` | When your use ends, 30 days from now if you leave it out |

`again` has `--json` too.

`crypto scan` is the cryptography part of `check` alone, and `crypto show` is the same as
`show`.

`advisories` keeps public advisories, so that lock files can be compared with them. Only
`advisories update` with a confirmed address downloads anything. See
[Packages with known advisories](dependencies.md).

## Find your place

```sh
blackscope status
blackscope status ID
blackscope status --json
```

`status` changes nothing. For each private record it shows the permission
window, whether permission was withdrawn, whether the one HTTPS attempt is
spent, what is stored, when deletion is due and the next command. It checks the
evidence and report in the same way as review and approval. Names, addresses
and findings are left out. Record IDs are still private.

| Heading | Meaning |
| --- | --- |
| waiting for evidence | Permission is stored. Nothing has been recorded yet. |
| ready to report, report written | Evidence passed its checks. |
| no result, attempt spent | The one permitted request was used and gave no evidence. |
| NEEDS RECOVERY | A command was interrupted. Use `recover`. |
| DELETE DUE | Permission ended or was withdrawn. Inspect, then delete by hand. |
| places to change, places to look at, scan saved | A record of [your code](#check-your-own-code). |
| open findings, no open findings | A record of [imported findings](findings.md), counted by state. |
| other kind of record | Another version keeps it. Not checked here. |
| report cannot be checked | The evidence is sound. The saved report was changed or written by another version. |
| DO NOT USE | The files do not pass their checks. BlackScope leaves them alone. |
| deleted | Only the reserved ID remains. |

## Output and exit codes

- **stdout** carries the result only: an ID, a fingerprint, JSON or one sentence.
- **stderr** carries messages and refusals. Progress, next-step hints and color
  appear only when it is a terminal. Set `NO_COLOR` to any value to turn color off.
- `status` also names temporary folders that a killed `check` left behind, with the
  command that removes them. It removes nothing itself.
- `status` and `doctor` accept `--json`. Their `schema` field names the format.

| Code | Meaning |
| --- | --- |
| 0 | Done. |
| 1 | `doctor` found something to fix, or `check`, `again` or `crypto scan` found files of code or settings but could not read a single one. |
| 2 | Refused. Lines after `Denied:` say what changed, why, and what to do next. |
| 3 | BlackScope stopped unexpectedly, or could not deliver the result (for example, a full disk or closed pipe). Work may have been saved. Run `blackscope status`. |
| 130, 143, 129 | Stopped by Ctrl-C, a termination request or a closed terminal. If the work was already saved, the message says so. |

A refusal never repeats what you typed or what a file contains. It may name a
documented field, one of BlackScope's own files, or the ID you gave.

## After an interruption

```sh
blackscope status
blackscope recover ID
blackscope recover ID --confirm CODE
```

The second command shows what was found and what would be done. Nothing changes
until you repeat it with the code it shows. The code stops working if the record
changes. If recovery is itself interrupted, run it again.

| Interrupted | What can be left | What recovery does |
| --- | --- | --- |
| `init` | An empty record, or an unfinished permission file | Removes the empty record. Run `init` again. A finished record is kept and `status` shows its ID. |
| `assess`, `collect` | Evidence without its receipt | Checks the evidence against its permission, then writes the receipt. If permission has ended, removes the evidence so the record can be deleted normally. |
| `collect` | A spent attempt and no evidence | Nothing to recover. The request may or may not have been sent, and it is never repeated. Ask for new permission. |
| `report` | `report.json` without `report.md` | Checks it against the evidence, then writes the matching text. If permission has ended, removes it. |
| `approve` | An approval without a draft | Removes the approval. Approve again only if consent still stands. |
| `revoke` | A withdrawal that was not put in place | Records the withdrawal if it was fully written. Otherwise the record is still active: run `revoke` again. |
| `delete` | Some files behind the deletion marker | Removes the rest. The ID stays reserved. |
| `check`, `crypto scan` | A report whose record was not completed | Removes the unfinished report. Run the scan again. |
| `rehearse` | One or two records in any state above | Each record is settled alone. Start a new rehearsal. |

Any interrupted save can also leave a temporary file. Recovery names it, removes it
and keeps the finished file. A file of your own whose name is `tmp` and eight
lowercase letters, digits or underscores looks the same, so move it out first. `validate`, `review`, `compare`, `explain`,
`retention`, `status` and `doctor` write nothing to a record.

Limits to know:

- A receipt written by recovery shows changes made after the recovery. It cannot
  show changes made between the interruption and the recovery.
- Recovery refuses a record that holds files it does not recognize, or that lacks
  files an interruption would not remove. It never edits evidence. If it cannot
  finish a record, it names the command that lets you delete it.
- It is tested by killing processes before each write. Sudden power loss and
  failing disks are not tested.
- `recover` will not run while another BlackScope command is running. Code that
  imports the package directly, or an older version, is not detected.

## Deleting a record that cannot be checked

`retention` and `delete` normally check that every file still matches its
permission and evidence. That fails for records from version 0.1.0, for reports
whose wording came from another version, and for changed or damaged files. You can
still delete your own record by saying so in both steps:

```sh
blackscope retention ID --unverified
blackscope delete ID --confirm-delete ID --inventory-sha256 SHA256 --unverified
```

BlackScope then checks only that every file name is one it uses and that each is a
private regular file of yours with no links. It also looks for record IDs in the
files. If any file names another record, nothing can be deleted under this ID, with
any option, and `recover` and `findings export` refuse too. The output says
`"verified": false`, `named_by` lists the files that name this record, and the
fingerprint does not work without `--unverified`. Such a record still cannot be
approved. Files with other names are never deleted: move them out first.

If no file names a record, BlackScope cannot tell which one it is. It refuses, lists
the files and asks you to look at them. If they are yours to delete, add
`--unidentified` next to `--unverified` in both steps.

## Reports

`report.md` starts with what matters, the first action and what was not checked.
Each finding then gives its evidence reference, confidence, next step, when that
step may not apply and how to check the change. `report.json` holds the same
content with `"schema": "blackscope-report/2"`.

Reports saved by the previous version have no `schema` field. They still verify,
keep their fingerprint and can still be approved, inspected and deleted. They are
never rewritten. A report that matches neither form is left as it is. It cannot be
approved, but its evidence can still be reviewed and the record can be deleted.
Older versions of BlackScope refuse the new format.

## For contributors: adding a command group

Write a module with `register(commands)` that calls `commands.add_parser(...)`
and `set_defaults(run=function)`. `function(args)` prints its result with
`console.result`, and may return an exit code. Raise `Denied` with fixed text to
refuse, and give it a reason and a next step in `errors.REASONS`. Then add one line
to `EXTENSIONS` in `cli.py`. If the group keeps its own kind of sealed record, add a
read-only function to `status.OTHER_KINDS` and compiled patterns for its file names
to `recovery.OTHER_FILES`. Until then `status` lists such a record as another kind,
and `recover` and `--unverified` refuse it as soon as it holds one of those files.
