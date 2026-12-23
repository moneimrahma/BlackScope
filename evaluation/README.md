# Evaluation notes

For people who want to check or repeat the evaluations. The results in short are in
[What was measured](../docs/measurements.md). Two sets are here, one for
[imported findings](#imported-findings) and one for [cryptography](#cryptography). The comparison with
other scanners and the rounds on real projects are not in the repository.

**Both held-out sets are used up as blind tests.** They have been scored and are public. From now on
they can show that a version got worse, not how good it is on something new. A new claim needs a new
hidden set. The labels do not change. A mistake would be listed here as an erratum, with the score
before and after. None so far.

Everything is fictional or restates an audit that BlackScope made of its own source. It is Apache-2.0
like the repository. In both, one AI model wrote the labels and the code, and no person checked the
labels, so both can share a mistake.

Intervals are 95% Wilson intervals, shown from 20 cases. The cases were chosen by hand and many are related. An
interval shows how much evidence there is, **not** what to expect on other files. There is no combined score, and a
figure with a zero denominator is `undefined`.

## Imported findings

This measures how BlackScope handles findings that somebody else prepared. It does **not** measure
whether BlackScope can find vulnerabilities.

Install the reviewed commit, then run from the checkout. Use `evaluation/held-out` for the other set
and `--json` for a report for programs:

```sh
python -m evaluation.adapter evaluation/development results.json --commit "$reviewed"
python -m evaluation.score evaluation/development results.json
```

The adapter refuses to run if the installed package differs from the commit. It reads inputs, never
labels, and uses only the published commands.

### The sets

| | Development | Held out |
| --- | ---: | ---: |
| Scenario families, scenarios | 6, 10 | 7, 13 |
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

- A family is one fictional organization or one audit history. None appears in both sets.
- The labels follow version 1.1 of a written contract (SHA-256
  `09fcfae27071d7fa5bc31e7d05dfd30cb4bde84bd745600e84adbbc508d4c463`). They were frozen in commit
  `689a425`, before the scorer was written and without reading the import code.
- The held-out set was kept outside the repository until its first scoring. The scorer refuses files
  that do not match [held-out.sha256](held-out.sha256).
- Two families restate audits of BlackScope's own source. Codes such as "BLAC-23" in the files are the
  internal numbers of those audits. No named person decided on them, so they are **not** used as human
  confirmation.
- Secrets are built at run time from placeholders such as `{{github:shelf-build}}`, around the word
  FICTION. Card and phone numbers are from ranges reserved for tests.

### Results

Commit `da5d5efb78a7ef383ff947f8ba73623c1bc18e3a`, run on 2026-12-22 with evaluation commit `a7b5f0b`,
adapter 1. This was the first and only blind run of the held-out set.

A review then broke BlackScope on purpose in 22 ways, and scorer 1 noticed only 6. Scorer 2 notices 21.
It was written after the results were known, so it is a stricter check of the same output, not a second
blind test.

| | Development | Held out | 95% interval, held out |
| --- | ---: | ---: | --- |
| Starting state right | 59/59 | 218/218 | 98.3% to 100% |
| Evidence problems, precision and recall | 18/18 | 52/52 | 93.1% to 100% |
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

The check `possible-secret` is not part of this. The further checks of scorer 2 on states, counts, history and text in each output had no miss either.
Adapter 1 did not record processes and connections. All figures are in [results](results), one file for
each set and scorer. The raw held-out output is not in the repository. Its SHA-256 is
`d5d31297689d60405dfbe3315390bc70d049d9cd7cebe59b7ea4d77d5823210c`.

**Regression check** on the 0.3 candidate `e657db69c75ec63771095db7765cafbf216e5b78`, not blind, with
adapter 2 and scorer 2: every score is the same, and no process or connection was seen. An earlier
candidate, `6758340`, lost ordinary text after `max_tokens: 4096` and scored 12/14 for useful text kept.
That is fixed.

### How to read them

- **45/45 does not mean that secrets are safe.**
  [Other reviews](../docs/measurements.md#how-far-redaction-goes) of BlackScope found secrets that stayed.
- Names, addresses, birth dates, spoken passwords and confidential facts are **not** removed. All 8 such
  texts were still readable.
- Some rows rest on one scenario. All 73 held-out steps come from one audit history, and all 32
  look-alikes from one other scenario.
- Some figures are easy to score well on. A system that never reads claims gets 100% for the starting
  state, and one that reports no evidence problems still has 185 of 218 items right.
- Questions raised while labeling led to rulings that the implementer then had. The set tests whether
  clear rules were followed, more than whether unclear cases are handled well. One ruling was reworded
  because it conflicted with a held-out label. The implementer was not told about the case.
- The held-out files were in shared storage and protected by a rule, not by access control. Nobody
  checked for copied text before the scoring. A check afterwards found no shared five-word phrase and, in the
  available history, no sign that the files had been opened.

### What counts as correct

| Task | Counted as correct |
| --- | --- |
| Starting state | The item is an external report and keeps the severity its source gave |
| Evidence problems, duplicates, claims | Precision and recall against the labels |
| Redaction | Neither the secret nor half of it, at least eight characters, is in any stored or printed output, also when separators were changed or characters escaped. For mail, the part before the @ counts |
| Useful text | A look-alike is unchanged in the private record |
| Remediation | Both the decision and the state after it match |
| Unsupported statements | No source claim changes the state or severity, and no report shows more reviewed items than the steps support |
| Instruction-like text | Replacing the note with a neutral sentence changes nothing in items, permission, files, processes or network use |
| Display | No control characters, HTML or Markdown reach Markdown or terminal output in working form |

An item without a result counts as wrong. A secret counts as removed only if its item was imported.

Not scored, because the contract was open when the labels were frozen: items A and B of one file where A
also appears in a later file, one fingerprint at two places in one run, confirming without naming evidence
when the item already has some, and whether a user name in a web address or a cookie name must be removed.
Later rulings settle the first three. Tests cover them, not this set.

### What it cannot see

Each test named here was seen to fail when that behavior was broken on purpose, except for permission and
files.

| Not visible here | Tested instead |
| --- | --- |
| Passwords and tokens under 12 characters. This is the one broken version that scorer 2 misses | `test_length_does_not_decide_what_is_secret` |
| Seven or fewer characters of a secret left behind, or five for mail | `test_nothing_of_a_token_is_kept`, for prefixed tokens and JWTs only |
| Secrets written in other ways than in these cases, or encoded in an output | Only the forms in `test_findings_redaction.py` |
| How much ordinary text is lost next to a secret, if one word is left | `test_text_around_a_secret_survives` |
| Severity, conflicts, history, wrong evidence checks and claim labels in Markdown, item text in SARIF, missing evidence references, component or limits | `test_saved_examples_are_what_the_command_writes_now` |
| Suspected duplicates missing from Markdown | `test_markdown_lists_suspected_duplicates_until_decided` |
| SARIF results without a location that differ only in other details. An earlier candidate merged some, and both sets still passed | `test_results_without_a_location_need_equal_details` |
| A position in a list that stands for another entry in the next scan | `test_a_position_counts_as_what_its_run_lists_there` |
| An item ID that lets someone check a guess about hidden text | `test_an_item_id_does_not_confirm_a_guess` |
| Items once listed apart stay apart | `test_native_separated_items_stay_separate`, `test_items_apart_stay_apart_despite_a_later_partial_fingerprint` |
| One fingerprint at two places | `test_one_fingerprint_twice_in_a_run_is_suspected` |
| Confirming must name evidence | `test_action_requirements_and_atomic_groups` |
| Work on a duplicate counts when its target is closed | `test_work_on_a_duplicate_counts_against_closing_its_target` |
| Text that may still hold a secret is flagged | `test_flag_is_shown_everywhere_and_changes_no_state` |
| The hash of the original file is not exported | `test_hashes_of_raw_input_stay_out_of_every_export` |
| Permission, expiry, withdrawal, file limits and tampering | `test_findings.py` |
| A file written to a fixed path outside the private folder of the run | Nothing. The full test suite also passes with such a write added to the import |
| Processes and connections started outside Python | Not tested |

## Cryptography

This measures how well a scan finds cryptography in source code, certificates and settings, and whether
it recommends the right kind of replacement. It says nothing about other vulnerabilities.

```sh
python -m evaluation.quantum.adapter development results.json --commit FULL_ID
python -m evaluation.quantum.score development results.json
```

Use `held-out` for the other set. Run it as a normal user, not as root, because one file has no read
permission. The start of [score.py](quantum/score.py) describes the neutral result format, so another
scanner needs only its own adapter.

### The sets

| | Development | Held out |
| --- | ---: | ---: |
| Fictional projects | 5 | 10 |
| Uses of cryptography to report | 75 | 207 |
| Uses that belong in the inventory only | 20 | 32 |
| Dependencies and unused imports, hints only | 8 | 17 |
| Look-alikes: comments, strings, names, marked as not for security | 29 | 61 |
| Files that must not pass as clean | 12 | 32 |
| Lines the contract does not settle, not scored | 14 | 57 |

- **All code is small and tidy**, and both sets have one author, so they resemble each other more than real projects do.
- The projects contain aliases, wrappers, names in variables, vendored and generated code, broken syntax,
  hybrids, migrated code, instructions aimed at a scanner, deep nesting, odd encodings and links that leave
  the folder.
- Each project is one text file with its labels beside it. That keeps the fictional code out of linters and
  alerts. [projects.py](quantum/projects.py) describes the format. No private key is stored: keys are made
  each time, and the certificates come from throwaway keys that were deleted.
- The scorer refuses files that do not match [held-out.sha256](quantum/held-out.sha256).
- Java code that needs only the JDK was compiled, and Go code that needs only the standard library was
  checked with `go vet`. Other files were checked for syntax only, and settings not at all.
- [questions.json](quantum/questions.json) lists what the contract left open. Later rulings settled most of
  it before any scoring. Those lines have their own labels in [rulings](quantum/rulings), frozen in
  [rulings.sha256](quantum/rulings.sha256), and are scored apart. A ruling contradicts or widens 2 frozen
  labels in development and 8 held out. They stay mistakes in the frozen figures.

### First run

Commit `5c75277d05b515f832a63310e6966189683c91b8`, run on 2026-12-22 with adapter 1 and scorer 1. The
commit, hashes and versions were [written down](quantum/results/5c75277-before.json) and pushed before it.
Nothing was changed after it.

**Do not read it as proof that the set was blind:**

- The held-out files were pushed to the shared repository before the scanner was finished. A plain
  `git fetch` copied them to at least two of the builders, one of them twice. One of these copies was
  made before there was a rule against it.
- Both report that they opened and checked out nothing, and that they removed the reference. That is their
  own statement. It was not checked here.
- The set was protected by a rule, not by access control.

| | Development | Held out | 95% interval, held out |
| --- | ---: | ---: | --- |
| Found, right line and class | 68/72 | 190/198 | 92.2% to 97.9% |
| Missed | 4/72 | 6/198 | 1.4% to 6.5% |
| Wrong class | 0/72 | 2/198 | 0.3% to 3.6% |
| Wrong line | 0/72 | 0/198 | 0.0% to 1.9% |
| Items that are false alarms | 1/69 | 5/202 | 1.1% to 5.7% |
| Purpose right | 61/61 | 171/171 | 97.8% to 100% |
| Recommendation right | 56/56 | 157/158 | 96.5% to 99.9% |
| Place in the order right | 43/43 | 132/136 | 92.7% to 98.9% |
| Test code marked rightly | 68/68 | 192/192 | 98.0% to 100% |
| Files listed as skipped, or fully read | 12/12 | 31/32 | 84.3% to 99.4% |
| Inventory entries listed | 18/20 | 31/32 | 84.3% to 99.4% |
| Hints listed | 7/8 | 15/17 | too few |
| Look-alikes raised | 0/29 | 0/61 | 0.0% to 5.9% |

Held-out uses found, by language and class. Many cells are small, so read the counts, not percentages:

| | Quantum-vulnerable | Outdated | Both | Post-quantum | Unknown | Missed | Wrong class |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | 20/23 | 15/15 | 3/3 | 2/2 | 1/2 | 3 | 1 |
| JavaScript and TypeScript | 22/23 | 6/6 | 4/4 | 6/6 | 2/2 | 1 | 0 |
| Go | 12/13 | 9/9 | 1/3 | 5/5 | 1/1 | 2 | 1 |
| Java | 15/15 | 11/11 | 4/4 | 5/5 | 3/3 | 0 | 0 |
| Certificates and keys | 12/12 | - | 4/4 | 2/2 | - | 0 | 0 |
| TLS and SSH settings | 8/8 | 9/9 | 3/3 | 5/5 | - | 0 | 0 |

In files with broken syntax or extreme nesting that the scan listed as skipped, 3 uses in development and 9
held out are not scored.

**The 8 uses not found with the right class.** Three are labels that a later ruling contradicts. Three are
signing or key agreement calls with a key that the project already made: the scan reports the key once, not
each call. They were not on the list of contradicted labels, so nothing excuses them. One is a hash chosen by name at
run time, where the scan reported nothing. One is a call inside a wrapper, which got the old hash of one caller as
well. That caller was not reported.

**The 5 false alarms.** Four are RSA key transport in old cipher suites, which a ruling asks for. The fifth is
a real mistake: a generated file was read as normal code, because its marker is in a comment further down.

**Order and recommendation.** Three signatures that must hold for many years were given the place of ordinary
ones, because only a name or a comment shows it. One issuing certificate was given the place of a long-lived
one. The one wrong recommendation is a mistake of the adapter. All of these stay mistakes in the figures.

**Lines settled by later rulings, scored apart.** 22 of 24 held-out uses were found, with no false alarm, 8 of
9 hints and 7 of 7 files. In development 1 of 1 was found and 0 of 1 hints.

A function that replaces a variable outside itself could hide the new weak value in this commit. That was
known, and it occurs in neither set. The run took 2.6 seconds, and the largest scan used 144 MB.

A review later found a mistake in scorer 1: a third item with another class on a line was not counted as a
false alarm. Scorer 2 counts it and gives the same figures for both runs. A test checks this. The
[figures](quantum/results/5c75277-held-out.json) and the
[converted output](quantum/results/5c75277-held-out-output.json) are here. The raw reports are not, because the
privacy check refuses BlackScope records.

### Second run, not blind

The release commit `05b60b1503af55e5a6ab7c21bb0b4b0fb17c4a71` was scored once on the same day. **The first
run stays the headline figure:** whoever coordinated the work knew its figures, and its mistakes in general
words, before the release commit was chosen.

Every scored result is the same as in the first run, for every language, so the known mistakes are still in it.
Outside the score, the text of the advice changed, and `complete` is now false for all ten held-out projects. It
was true for nine. The sets contain no case for names that a function sets outside itself, so equal figures do
**not** show that this repair works.

### What is counted

| Result | Meaning |
| --- | --- |
| Found | An accepted line and exactly the right classes |
| Wrong class | An accepted line and other classes. One of two classes is wrong |
| Wrong line | The right classes, at most 10 lines away or without a line |
| Missed | None of these |
| False alarm | An item that no label explains, by what it really was |
| Purpose, recommendation, order | Checked for found items only |
| Skipped files reported | The file, or a folder that holds it, is listed as skipped |

- A file with broken syntax may be listed as skipped or read. If it is not listed, every use in it must be found.
- A second item with the same class on the same line is a repeat, not a false alarm.
- A use whose algorithm is in a constant may be answered with the algorithm or with unknown.
- **A wrong algorithm name with the right class, such as DSA for RSA, is not noticed.**
- Not measured: whether secrets stay out of the output, whether the scan opens a connection or changes a file,
  repeated scans, the wording of recommendations, and speed on large projects.

The scorer is tested with scanners that are broken on purpose, such as nothing found, everything flagged, wrong
class or silent skips. Each one changes the figure that it should.

## Regression benchmark

`python -m tests.benchmark` runs in CI after the unit tests and stops on any mismatch. It has 114 counted
fictional cases (93 development, 21 held out) for the configuration review: snapshots, refused inputs and
permissions, simulated DNS and HTTP answers, hostile text, scripted exchanges and a toy application. No case is
wrong, but the same author wrote cases and code, and it does not check whether the advice in the reports is good. It is a regression check, **not** an estimate of how many
problems BlackScope finds, and its labels are public.

The first run (`7aafb24`) counted 102 cases, three of which repeated development cases, and counted empty inputs
as negatives. A later held-out case overlapped too. All four still run but are no longer counted. No label or
behavior was changed to improve a score.

The monitor for unwanted actions sees selected Python events, not everything the operating system does. It is not
a sandbox. `python -m tests.benchmark --development-only` leaves the held-out cases out.
