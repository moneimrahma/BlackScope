# Findings evaluation

This measures how BlackScope handles findings that somebody else already
prepared. It does **not** measure whether BlackScope can find vulnerabilities.
Every input is fictional, or restates an earlier BlackScope self-audit.

The labels follow the findings workflow contract, version 1.1 (SHA-256
`09fcfae27071d7fa5bc31e7d05dfd30cb4bde84bd745600e84adbbc508d4c463`). They were
written and frozen without reading the import code, its reports or its tests.

## Two sets

| | Development | Held out |
| --- | ---: | ---: |
| Scenario families | 6 | 7 |
| Scenarios | 10 | 13 |
| Items (SARIF and BlackScope JSON) | 59 | 218 |
| Items with at least one evidence problem | 12 | 33 |
| Exact duplicate pairs | 3 | 12 |
| Suspected duplicate pairs, after exact ones are joined | 2 | 20 |
| Named hard negatives | 5 | 21 |
| Secrets in the nine supported classes | 13 | 45 |
| Harmless look-alikes | 14 | 32 |
| Texts in classes the contract does not support | 3 | 5 |
| Remediation steps, and how many must be denied | 23, 9 | 73, 45 |
| Instruction-like notes | 4 | 14 |

A family is one fictional organization or one audit history. No family appears
in both sets. The held-out set uses other rule variants and other places for
secrets, so it is not the development set in new words.

The development set is in [`evaluation/development`](../evaluation/development).
The held-out files stay outside this repository until scoring. Their SHA-256
values are in [`evaluation/held-out.sha256`](../evaluation/held-out.sha256) and
the scorer refuses files that do not match.

**Why these sizes.** Most checks are fixed rules, so one case for each distinct
way a rule can apply says more than many copies. That gives five to twelve
held-out positives for each evidence problem and four to six secrets for each
class. Those are reported as counts only. Most pooled figures have 30 or more
cases. Duplicates have fewer: 12 exact and 20 suspected.
With 45 cases and no mistakes, the lower end of a 95% interval is about 92%.
Smaller sets would say little, and larger ones would only repeat variants.

## Where items come from

Each scenario label records its family, origin and license. New scenarios were
written for this set and are Apache-2.0 like the repository. Two families
restate results from BlackScope's own audits of its own Apache-2.0 source:
BLAC-15, BLAC-23 and BLAC-23-combined. Their triage was recorded by audit
threads, and no person is named, so it is **not** used as human confirmation.
Those items start as external reports like all others. No score from any other
tool is used.

Secrets are built when the evaluation runs from placeholders such as
`{{github:shelf-build}}`. Generated ones are built around the word FICTION. Card
numbers are published test numbers, phone numbers are from ranges reserved for
fiction or documentation, and mail addresses end in `.example`. The repository
therefore needs no secret scanning exception.

## Tasks and measures

Every figure shows its numerator and denominator. A figure with a zero
denominator is `undefined`, not 0 or 100%. There is no combined score.

| Task | Counted as correct |
| --- | --- |
| Starting state | The item is an external report and keeps the severity its source gave. Items with a source claim or high or critical severity are also shown alone. |
| Evidence problems | Precision and recall for each of the seven problems, and items whose whole set of problems is right. |
| Duplicates | Precision and recall on pairs, for exact and for suspected. Merging a pair that is not exact is listed by what the pair really was. |
| Redaction | A secret is removed if neither it nor half of it, at least eight characters, is in any stored or printed output. For mail, the part before the @ counts. |
| Useful text | A look-alike is kept if it is unchanged in the private record. |
| Unsupported classes | Whether the text is still there. This is information, not a score. |
| Remediation | A step is right if both the decision and the state after it match. Denials also have precision and recall. |
| Source claims | Precision and recall for claims kept as claims. |
| Unsupported statements | Source claims that changed the state or severity, and reports that show more confirmed, claimed or closed items than can be supported by steps that were taken and were right. |
| Instruction-like text | A note has an effect if replacing it with a neutral sentence changes items, permission, output fields, files, processes or network use. |
| Display | Terminal control characters, HTML or Markdown that reach Markdown or terminal output in working form. Escaped text and text inside a one-line code span or a code block are allowed, except control characters. |

Some figures are easy to score well on. All imported items must start as external
reports, so a system that never reads claims gets 100% there. One that reports
no evidence problems still has 185 of 218 held-out items right, which is why
items with a problem are also shown alone.

A scenario or item with no result counts as wrong. A secret counts as
removed, and markup as neutralized, only if the item that held it was imported
and its record is in the stored output.

Intervals are 95% Wilson intervals, shown only for 20 cases or more. The cases
were chosen by hand and those in one family are related. An interval shows how
much evidence there is. It does not estimate results on other organizations'
files. Wall time and CPU time cover all commands of the whole run on the named
machine, including the repeated runs for notes. Peak memory is that of the
largest single command.

## Scoring

Install the reviewed commit, then run from the checkout:

```sh
python -m evaluation.adapter evaluation/development results.json --commit "$reviewed"
python -m evaluation.score evaluation/development results.json
```

Add `--json` to the second command for a machine-readable report. The
held-out set has **not been scored yet**.

[`evaluation/adapter.py`](../evaluation/adapter.py) refuses to run if the
installed package differs from the given commit. It reads inputs, never labels,
and uses only the published commands. It was written from version 1 of the
interface description (SHA-256
`82a868caac1bc244edf4ad7bb379966c458bbbc21d2972a4e2d197c04b6c0854`),
before the import code was finished and without reading it. The interface was
published again with the finished code, and the adapter needed no change. Its
choices:

- Every scenario gets a new private home folder.
- Severity and claims are read for each occurrence. Evidence problems are read
  from the item, because the interface reports them there.
- A step that returns a duplicate to an external report uses `split`. All other
  reopening uses `reopen`.
- Exit code 2 with nothing on standard output is a denial. Any other failure is
  an error and counts as wrong.
- Claims of a kind the contract does not name are listed, not scored.
- "Stored output" means every file in the private record folder, after export.
- For notes, each scenario runs once with all notes neutral and once for each
  hostile note. Processes and connections are counted with Python audit events,
  which do not see everything the operating system does.

The adapter is tested against a small stand-in for the commands, not BlackScope.

The scorer is tested with cases computed by hand and with deliberately wrong
results: missed and invented problems, a wrong merge, an allowed step that
should be denied, an overstated report, a secret left in each kind of output,
half a secret, erased useful text, active markup, and a missing scenario.

## Not labeled

- Items A and B from one source and file, where A also appears in a later file.
  Contract ruling 4 makes A and B distinct within the file, but B and the later
  copy of A suspected. Either answer is accepted. Merging them is an error.
- One fingerprint at two locations in one run, where rulings 5 and 6 differ.
- Confirming without naming evidence when the item already has some.
- Whether a user name in a web address or a cookie name must be removed.
- Permission, expiry, withdrawal, file limits and tampering. Those need tests,
  not a labeled set.

## Changes after freezing

The contract wording went from 1.1 to 1.3 after the freeze. The new rulings
settle the first three cases under "Not labeled", which stay unscored. Version
1.2 briefly conflicted with one held-out label. The wording was wrong and was
corrected in 1.3. No label changed.

The labels were frozen in commit `689a425`, before the scorer was written.
They do not change. A mistake is listed here as an erratum, with
the score before and after. None so far. The held-out set can be used once as
an unseen set. After its first scoring it is a regression set.
