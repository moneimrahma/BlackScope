# Review findings that somebody else prepared

Use this when you already have security findings, from a manual review or a
scanner, and want one private place to check what supports them, remove
duplicates, track fixes and record who verified them. Everything is offline.
Import never discovers, tests, opens or contacts anything.

Sanitize the file yourself first. Import removes some
[secret formats](#what-redaction-covers) as a second safeguard, not the first.

## Walk through the fictional example

From the checkout, with `blackscope` installed:

```sh
private=$(mktemp -d)
for name in permission.json review.json scan.sarif; do
  install -m 600 "examples/findings/$name" "$private/$name"
done
record=$(blackscope findings init --authorization "$private/permission.json")
blackscope findings import "$record" "$private/review.json"
blackscope findings import "$record" "$private/scan.sarif"
blackscope findings status "$record"
blackscope findings list "$record"
```

You now have four items, all `external-report`. The review listed one finding
twice, so it became one item with two occurrences. Two items name the same
category and component in different sources, so BlackScope asks you to decide.
Copy the two IDs from this list. `kept` is the one titled "Members can open
another member's booking":

```sh
blackscope findings duplicates "$record"
kept=F-REPLACE_ME
other=F-REPLACE_ME
blackscope findings duplicate "$record" "$other" --of "$kept" \
  --by "Ann Lee" --reason "Same missing owner check"
blackscope findings confirm "$record" "$kept" \
  --by "Ann Lee" --reason "Reproduced from the notes" --evidence evidence/ex-1-notes.txt
blackscope findings claim-fixed "$record" "$kept" \
  --by "Bo Kim" --reason "Owner check added"
blackscope findings close "$record" "$kept" \
  --by "Cy Fox" --reason "Retested with two members" --evidence retest/ex-1.txt
blackscope findings show "$record" "$kept"
blackscope findings export "$record"
```

`close` fails if you use Ann Lee or Bo Kim, or if you reuse evidence that is
already on the item. If the two suspected items were separate problems, use
`distinct` instead of `duplicate`.

Add `--json` to any command for machine-readable output. A refusal exits with
2, says on stderr why and what to do next, and changes nothing. There is one
exception: if the disk reports an error just after a change was saved, the message
says "The change was saved". Do not repeat that command.

## What each state means

| State | Meaning | Next |
| --- | --- | --- |
| `external-report` | The source says so. Nobody here has checked it | `confirm`, `reject`, `needs-evidence`, `duplicate` |
| `needs-evidence` | A reviewer could not decide yet | `confirm`, `reject`, `duplicate` |
| `confirmed` | A named reviewer confirmed it with evidence | `claim-fixed`, `duplicate` |
| `remediation-claimed` | A named person says it is fixed | `close` by somebody else, `reopen` |
| `closed` | Somebody typed another name and an evidence reference that was not on the item yet | `reopen` |
| `false-positive` | A named reviewer rejected it | `reopen` |
| `duplicate` | It repeats another item | `split` |

A source can say that a finding is verified, fixed, suppressed or absent. That
is shown as a source claim and never changes the state. An item missing from a
later file is reported as not present in that file, never as fixed.

Names are what you typed. They are compared without regard to case or extra
spaces, but nobody is authenticated. An agreement on who reviews what is yours
to keep.

## Prepare your own files

The permission file must contain exactly the fields in
[the example](../examples/findings/permission.json), with the activity
`hold-imported-findings`. A snapshot or HTTPS permission does not cover this,
and this one permits no collection.

Input can be SARIF 2.1.0 or BlackScope findings JSON. The second is described by
[a JSON Schema](findings-import.schema.json) and
[an example](../examples/findings/review.json). If one finding is invalid nothing
is imported, and the message gives its position, such as `Finding 2` for the
second one.

| Limit | Value |
| --- | --- |
| One file | 5 MiB, 5,000 findings, 32 levels of nesting |
| One SARIF file | 32 runs. In each tool component, 5,000 rules |
| One finding | 50 evidence entries or locations, 50 fingerprints of each kind |
| Text | 20,000 characters for a description, remediation, message or help text, 2,000 for any other value |
| One import when stored | 48 MiB. Rule help is stored with every result, so a small file with long help and many results can pass this. It is refused as "too large to store" |
| One record | 64 imports, 20,000 occurrences, 5,000 changes, 128 MiB |
| Suspected pairs | 10,000 listed. `status` and `duplicates` say when there are more |

From SARIF, BlackScope reads the tool name and version, rules, and each result's
rule, level, kind, message text, locations, fingerprints, suppressions and
baseline state. Other properties are counted as ignored. Remote URIs, embedded
file contents and external property files are never stored or opened. The rule ID
is used as the category.

Rules are read from the tool and its extensions. A result's rule ID decides, even
if its index points to another rule. If that rule is not listed, or several
different rules share its ID and no index picks one, BlackScope does not guess.
The result keeps its own rule ID as title and gets SARIF's default level,
`warning`, which is medium, unless it states a level or kind. Import counts these
results as `unresolved rules` under "Ignored input". A result that names no rule at
all is titled "(no rule given)" and is never merged with another.

Two results without a location are the same only if their message, its ID and
arguments, the index of the file they point to and, where no full name is given, the names of
their logical locations are equal. Other properties, such as `guid`, may change
with every scan and are not compared. Otherwise they stay two
items. With the same rule and message they are listed as suspected duplicates,
with the reason `same-message-without-location`. Two items that one file lists
separately, with nothing in that file to link them, are not suspected later.

## Decide what to look at next

```sh
blackscope findings suggest "$record" order
blackscope findings suggest "$record" duplicates
blackscope findings suggest "$record" claims
```

These use fixed rules, need no model and change nothing. Each prints the reason
and, where there is something to do, the command to run. Names and reasons are
left empty in it, and the command is refused until you fill them in.

- `order` lists items that wait for a review decision: highest reported
  severity first, then items reported again after closure, claimed fixes, new
  reports and items waiting for evidence, then those with usable evidence, then
  those with more sources. Confirmed items wait for a fix, so they are left out.
- `duplicates` calls a suspected pair a duplicate when both cite the same
  evidence, share a partial fingerprint, share most of the words of both texts, or one left
  the latest file when the other appeared. Otherwise it says undecided. It never
  says that two items are separate.
- `claims` lists items that claim to be verified, fixed or a false positive, or
  that report high or critical severity, and flags those without usable
  evidence. Nothing flagged does not mean the claim is true.

You can also ask a model you run yourself. Read
[what is sent and what the answer can do](prompt-injection-defenses.md#optional-suggestions-for-imported-findings)
first.

## What redaction covers

Every string from the file, and every name, reason and reference you type, is
checked before it is written. Characters that control a terminal or draw nothing
are removed. These are then replaced by a marker such as `[redacted:header]`:

- private key blocks, common prefixed API keys and JWTs
- the whole value of `Authorization` and `Cookie` headers, to the end of the
  header, and `Bearer` or `Basic` values on their own
- the value of any key whose name contains password, passphrase, secret, token,
  credential, API key, access key or private key, in the usual spellings, in
  text, JSON, YAML, XML, table, environment, query string and command line form
- credentials in URLs, email addresses, phone numbers and payment card numbers

When it is unclear where a value ends, the rest of the line is removed. Plain
sentences such as "Token: the session token is not rotated after login" and
topics such as "password policy: 12 characters" stay readable.

Not covered: personal names, postal addresses, confidential facts in prose,
encoded or split secrets, secrets under an unrelated name, passwords without a
label, and phone numbers in local formats without a label. A passphrase of four
or more plain words that includes common words such as "the" and "in" is read as a
sentence. Ordinary text can also be removed by mistake. Read the result before
sharing it.

From SARIF, only file paths that stay on the reporting machine are kept. Any
other address, such as a web, network share or `javascript:` address, is left out
and counted. Addresses written inside a message stay there as plain text.

Two values that look equal only because both were redacted are never merged.

## Records, exports and deletion

Each change is one numbered file in `~/.blackscope/RECORD/`. It is saved whole or
not at all, also when a command covers many items. After an interruption, run
`status` and repeat the command if the change is missing.

Each change carries the hash of the one before it, and `findings-head.json` holds
the number of changes and the last hash, or the one before if the last command
was interrupted. An edited, missing or reordered file blocks further use, also
when the newest changes or the head file were removed. One case is not noticed:
the last change is lost after an interruption, before another change was made.

This only compares the files with each other. If someone replaces every file consistently, for example
with an older complete copy of the record, BlackScope cannot detect it. Keep an
export elsewhere if you need to notice that.

`export` writes `findings.json`, `findings.md` and `findings.sarif` in the same
folder, replacing earlier copies. They stay private: the permission does not
cover publication. No export includes the SHA-256 of an imported file, because it
could confirm a guess about a value that was redacted. The private record keeps it
to recognize a file imported twice.

The exports hold the record ID, the names of your reviewers and their reasons. What
you type after `--by` or `--reason` can also stay in your shell history.

`blackscope revoke` stops all use, including export. If it is refused because another
command is saving, the record is not withdrawn yet: repeat it. `blackscope retention` and
`blackscope delete` then work [as for other records](assessment-workflow.md#private-retention)
and remove the exports in the folder too. Your original input files and any copies
you made are yours to remove.
