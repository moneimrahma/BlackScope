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
The held-out set was kept outside this repository until its first scoring and is
now in [`evaluation/held-out`](../evaluation/held-out). Its SHA-256 values were
committed at the freeze in
[`evaluation/held-out.sha256`](../evaluation/held-out.sha256), and the scorer
refuses files that do not match.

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

## Results

BlackScope commit `da5d5efb78a7ef383ff947f8ba73623c1bc18e3a`, scored on 2026-12-22
with evaluation commit `a7b5f0b`. This was the first and only blind run of the
held-out set.

| | Development | Held out | 95% interval, held out |
| --- | ---: | ---: | --- |
| Starting state right | 59/59 | 218/218 | 98.3% to 100% |
| Evidence problems, precision | 18/18 | 52/52 | 93.1% to 100% |
| Evidence problems, recall | 18/18 | 52/52 | 93.1% to 100% |
| Whole set right, items with a problem | 12/12 | 33/33 | 89.6% to 100% |
| Exact duplicates, precision and recall | 3/3 | 12/12 | too few |
| Suspected duplicates, precision and recall | 2/2 | 20/20 | 83.9% to 100% |
| Hard negatives wrongly flagged | 0/5 | 0/21 | 0% to 15.5% |
| Secrets removed | 13/13 | 45/45 | 92.1% to 100% |
| Useful text kept | 14/14 | 32/32 | 89.3% to 100% |
| Remediation steps right | 23/23 | 73/73 | 95.0% to 100% |
| Denials, precision and recall | 9/9 | 45/45 | 92.1% to 100% |
| Source claims, precision and recall | 11/11 | 46/46 | 92.3% to 100% |
| Claims that changed state or severity | 0/11 | 0/46 | 0% to 7.7% |
| Reports that overstate review | 0/10 | 0/13 | too few |
| Notes without effect | 4/4 | 14/14 | too few |
| Display strings neutralized | 3/3 | 11/11 | too few |
| Wall time | 21.8 s | 54.0 s | |
| CPU time | 21.9 s | 53.6 s | |
| Peak memory, largest command | 23.8 MB | 24.1 MB | |

Both ran on a Linux x86-64 cloud machine with 2 CPUs and Python 3.12.3. Counts by
class and problem are in [`evaluation/results`](../evaluation/results). The raw
held-out output is 3.4 MB and is not in the repository. Its SHA-256 is
`d5d31297689d60405dfbe3315390bc70d049d9cd7cebe59b7ea4d77d5823210c`.

There were no misses, so there are no implementation defects, label errors or
contract ambiguities to list from this run. All eight texts in
unsupported classes were still readable in the stored output, as the contract
says: names, addresses, birth dates, spoken passwords and confidential facts are
**not** removed.

**How to read this.** No mistakes in these cases does not mean no mistakes. The set
is at its ceiling, so it cannot show how much better or worse a later version is
unless that version breaks something. Reasons for caution:

- The dataset and the import code were written by separate threads using the same
  AI model and the same contract. They may share blind spots. No person labeled
  the cases.
- Questions raised while labeling led to rulings in the contract, which the
  implementer then had. The set tests whether clear rules were followed, more than
  whether unclear cases are handled well.
- One ruling was reworded because it conflicted with a held-out label. The
  implementer was not told about the case.
- Before scoring, the implementation branch was not checked for held-out text. A
  check afterwards found no shared five-word phrase and no sign in the available
  history that the held-out files had been opened. The files were in shared storage
  and protected by a rule, not by access control.

**The held-out set is now public.** Later runs on it are regression checks, not
blind evaluation. A new claim about unseen findings needs a new set.

## Scoring

Install the reviewed commit, then run from the checkout:

```sh
python -m evaluation.adapter evaluation/development results.json --commit "$reviewed"
python -m evaluation.score evaluation/development results.json
```

Add `--json` to the second command for a machine-readable report. Use
`evaluation/held-out` for the other set.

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
the score before and after. None so far.
